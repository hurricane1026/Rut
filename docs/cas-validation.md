# CAS service ticket validation

[cas-validate.rut](../examples/cas-validate.rut) implements a back-channel
profile of [CAS 1.0 /validate](https://apereo.github.io/cas/development/protocol/CAS-Protocol-Specification.html).
It requires an authority that accepts the two validation parameters in an
HTTPS form POST. A GET-only endpoint is incompatible with this profile.
The trusted service owns the browser callback at
`https://<CAS_SERVICE_HOST>/cas/callback` and calls Rut separately.

## Configuration

| Setting | Contract |
| --- | --- |
| `--tls-cert`, `--tls-key`, `--tls-client-ca` | Require inbound client certificate verification. |
| `CAS_CLIENT_PIN` | Lowercase SHA-256 hex of the designated service's DER certificate. Missing or mismatched peer identity denies access. |
| `CAS_SERVICE_HOST` | Exact trusted lowercase DNS name for the registered HTTPS service, without a port, path or query. Use a valid DNS name. |
| `CAS_VALIDATE_ENDPOINT` | Fixed [httpCall policy](language-card.md) including address, port, serverName, caFile and the authority's validation path. |

The service sends one unencoded ticket as the entire body of
`POST /cas/validate`. The supported syntax is `ST-` and 1–253 ASCII letters,
digits, underscores or hyphens. The module builds the form from that ticket
and the configured service. It ignores downstream identity headers, cookies,
Host and query parameters. No externally supplied URL selects a destination.

## Result and lifecycle

A verified HTTP 200 with exactly `yes`, LF, a subject and LF produces HTTP
200 with only the subject and `Cache-Control: no-store`. Subjects are 1–64
ASCII letters, digits, dots, underscores or hyphens. An invalid ticket shape or
a negative response (`no` with one or two LF bytes) yields 401. An unverified
or unpinned caller is rejected during the handshake or receives 403.
Missing configuration, malformed responses, non-200 statuses, TLS failure
and a 1000 ms call timeout deny the request. Upstream failures yield 503.

The CAS authority must verify the exact service, enforce ticket expiry and
atomically consume a ticket on validation. A disconnect or timeout can occur
after consumption. Rut never retries the request. Obtain a new ticket when
the outcome is uncertain. Keep tickets out of logs at both services.

The response authenticates one request. Rut retains no login session and
sets no cookies. The application owns its own session and logout, and the
CAS server owns its SSO session. This profile excludes browser redirects,
single logout notifications, proxy tickets, XML and SAML.

Run `ctest --test-dir build -R '^test_cas_validate_' --output-on-failure`.
An independent TLS fixture exercises the registered service, concurrent use
across HTTP/1 and HTTP/2, expired and foreign tickets, malformed replies, an
unavailable store, cancellation after consumption, recovery, client pins and
upstream hostname verification. Tests delete both Rut sources after startup.
They exercise protocol behavior without running a CAS product distribution.
