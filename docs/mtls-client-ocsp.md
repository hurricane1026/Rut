# Client certificate status from an external OCSP response

Use this opt-in listener mode for **one** directly issued client certificate.
An external PKI agent obtains the signed status and publishes a regular file
on the gateway host. Rut checks the response on the control thread. Neither
the gateway nor a TLS handshake contacts the responder. This mode is separate
from server certificate stapling, ACME and upstream TLS.

```sh
build/src/rut 8443 examples/mtls-pinned-auth.rut \
  --tls-cert server.pem --tls-key server-key.pem \
  --tls-client-ca issuing-ca.pem --tls-client-ocsp client-status.der
```

Set the example's `MTLS_CLIENT_PIN` to the lowercase SHA-256 DER fingerprint,
and configure `MTLS_CONSUMER_ID` and `MTLS_CREDENTIAL_ID` before compilation. Status alone never grants a
route identity. Supply one trusted issuing CA, no intermediates and no
[client CRL](mtls-client-crl.md). The listener requires a client certificate,
disables session resumption and renegotiation, and keeps normal TLS chain,
usage and lifetime checks. Only a non-CA leaf in a two-certificate verified chain with the
configured issuer and matching serial can pass. Other clients of that CA fail.

## Provisioning contract

- The startup file selects the authorized issuer and serial. Restrict write
  access to the publisher and protect the parent directory. Rut rejects a
  symbolic link at the final path component. Use atomic replacement on the
  same filesystem. A restart reads the file afresh and retains no previous
  serial or update watermark. The supervisor must preserve that binding and
  prevent rollback across restart.
- Supply a complete successful DER OCSPResponse of at most 64 KiB with a
  BasicOCSPResponse containing exactly one SingleResponse and no extensions.
  The response must be signed by the configured CA using SHA-256 with RSA.
  Embedded certificates cannot select a signer or build the trust chain.
  Delegated responders and nonce-bound queries are outside this profile.
- The CertID must match SHA-256 hashes of the configured CA subject name
  and public key and a positive serial of at most 20 bytes. The CA must
  assign unique serials and use its subject encoding for the leaf issuer.
- Use UTC whole seconds with `thisUpdate <= producedAt <= now < nextUpdate`.
  The full interval from thisUpdate to nextUpdate may span at most 24 hours.
  Keep clocks synchronized. Verification uses the real-time clock on every
  handshake. A clock rollback into a previous validity window can make an
  expired response current again. Stop admission and provision fresh
  status after such a rollback. Choose a shorter lifetime when a full day of
  stale status during a provider outage would be unacceptable.

## Refresh and failure behavior

Replace the file, then send SIGHUP. The gateway checks the same CertID and
requires a later thisUpdate. At equal thisUpdate only a transition from GOOD
to REVOKED or UNKNOWN is eligible. Either signed denial replaces a previous
GOOD status. To restore service supply a newer valid GOOD response. A valid
denial can also start the listener with no accepted clients.

A missing, invalid or expired startup file prevents startup. A rejected reload
keeps the previous decision and its original expiry. If publication stops,
new verifications fail at nextUpdate. No timeout or retry extends that limit.
Monitor the publisher and the listener's reload messages. The all-shard
acknowledgement means each shard has adopted the new verification store.
Consumer registry updates on the same signal succeed or fail independently.

A TLS object pins its verification store when initialized. Verification checks
the pinned response against the clock at the leaf callback. A handshake already
in progress can therefore complete under a still-current older response.
Established connections keep their handshake identity. Drain them separately
when a status change must terminate active sessions.

See [RFC 6960 response acceptance](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2)
and [OpenSSL OCSP verification](https://docs.openssl.org/3.5/man3/OCSP_resp_find_status/).
Run `ctest --test-dir build -R test_mtls_client_ocsp --output-on-failure` for
the local signed-response fixtures on epoll and io_uring.
