# Running a Rut program

This document explains how to build the `rut` binary and run a `.rut`
program with it.

## Fixed-endpoint TCP proxy (Linux)

A separate, single-shard process can relay TCP streams to one fixed IPv4
endpoint without loading a `.rut` program.

```bash
build/src/rut --tcp-proxy 127.0.0.1:18080 127.0.0.1:19090 --backend epoll
```

Both endpoints must be numeric IPv4 addresses. The listener may use `0.0.0.0`
and port `0` (the selected port is reported at startup). The target must be
unicast with a nonzero port. Obvious local self-loops are rejected. The backend
may be `epoll`, `io_uring`, or `auto` (the default). Explicitly requesting
io_uring fails when it is unavailable.

The proxy supports up to 128 concurrent connections, with a 16 KiB buffer per
direction for each connection. An upstream connection has a three-second
deadline. A connection closes after 60 seconds without byte progress. On EOF,
the proxy drains buffered data and forwards a write-side shutdown while the
opposite direction can continue. SIGINT and SIGTERM stop new accepts and allow
active connections up to three seconds to drain before they are closed.
The proxy allows one additional second for readiness cancellation to finish.
If cancellation does not finish within that period, it tears down the backend,
closes the remaining connections and exits with a nonzero status.
For a single-broker Kafka address arrangement, see [Kafka TCP proxy](kafka-proxy.md).

This mode cannot be combined with `.rut`, HTTP, TLS or other server options.
It does not provide load balancing, dynamic targets, SNI routing, or
application protocol inspection.

## Fixed-target TLS passthrough (Linux)

The dedicated TCP proxy can carry TLS end to end to one fixed IPv4 server.
For example, with a TLS service already listening on port 9443, run

```sh
build/src/rut --tcp-proxy 127.0.0.1:8443 127.0.0.1:9443 --backend epoll
```

A client connecting to port 8443 should verify the actual server certificate
and hostname, such as `localhost` for the test fixture. Certificate selection,
TLS versions, ALPN and client-certificate authentication belong to the client
and server. Rut relays TCP bytes and does not inspect or authenticate TLS,
require TLS, select a destination from SNI, or apply HTTP routing. Restrict
access accordingly. The fixed TCP proxy's connection, buffering and shutdown
limits apply; see [fixed-endpoint TCP proxy](#fixed-endpoint-tcp-proxy-linux).

The local [TLS passthrough test](../tests/test_cli_tls_passthrough.py) exercises
TLS 1.2 and 1.3, ALPN, mutual TLS and hostname/client-certificate rejection on
both Linux backends. Its certificates are test material only. The h2 case
checks ALPN negotiation, not HTTP/2 application semantics.

## Visible SNI routing for TLS passthrough (Linux)

A separate process can route a TCP connection to one of up to 16 fixed IPv4
targets using the visible TLS ClientHello server name.

```sh
build/src/rut --tls-passthrough 127.0.0.1:8443 \
  --sni-target a.example 127.0.0.1:9001 \
  --sni-target b.example 127.0.0.1:9002 --backend epoll
```

Names are matched exactly without ASCII case sensitivity. There is no default
target. Unknown or absent SNI, malformed or oversized ClientHello, and an
incomplete preface after three seconds cause the connection to close before
contacting an upstream. The initial byte stream is forwarded unchanged after
selection. Names and targets are static for the process lifetime.

TLS handshake, server certificate, client authentication and ALPN remain the
responsibility of the endpoints. SNI is client-supplied routing metadata, not
an authenticated identity. This profile reads only the visible outer name; it
does not inspect ECH inner names, terminate TLS, route QUIC or STARTTLS,
provide wildcards or reload the table. The current prereader requires the
ClientHello to end at a TLS record boundary. Subsequent records remain opaque.

## Fixed-endpoint UDP proxy (Linux)

For transparent QUIC relay limits and deployment, see [QUIC relay](quic-relay.md).

Run a separate single-shard process with a numeric unicast IPv4 listener and
fixed numeric unicast IPv4 target.

```bash
build/src/rut --udp-proxy 127.0.0.1:18080 127.0.0.1:19090 --backend epoll
```

The listener port may be `0`, and the selected port is reported when ready.
The target port must be nonzero. The proxy rejects obvious local self-loops.
The backend may be `epoll`, `io_uring`, or `auto` (the default). Explicitly
requesting unavailable io_uring fails. UDP and TCP proxy modes cannot be mixed
with each other, `.rut`, HTTP, TLS or other server options.

The proxy supports up to 128 active client address and port pairs. Each peer
has its own upstream socket and expires after 30 seconds without successful
datagram traffic. Datagrams up to 16 KiB, including empty datagrams, are
forwarded as whole messages. Oversized datagrams are dropped. Each direction
holds at most one pending datagram per peer, and excess datagrams may be dropped.
UDP does not guarantee delivery or request-to-response correspondence. A late
packet after port reuse cannot be isolated at the application level.

SIGINT and SIGTERM immediately begin cancellation and reclaim peers. The proxy
allows at most one second to collect cancellation completions before backend
teardown.

## MQTT client ID routing (Linux)

Run a dedicated single-shard process with two fixed client ID routes.

```bash
build/src/rut --mqtt-proxy 127.0.0.1:1883 device1 127.0.0.1:1884 device2 127.0.0.1:1885 --backend epoll
```

Each distinct ID has 1 to 23 ASCII letters or digits. Endpoints are numeric
IPv4 addresses, target ports are nonzero, and obvious local self-loops are
rejected. The listener accepts port `0` and reports the chosen port when ready.
The backend may be `epoll`, `io_uring`, or `auto`. This mode cannot be combined
with TCP, UDP, `.rut`, HTTP, TLS or other server options.

The classifier accepts plaintext MQTT 3.1.1 CONNECT with Clean Session and no
Will, username or password. A complete valid CONNECT must arrive within three
seconds. Unknown IDs and invalid or incomplete CONNECT packets are closed
without contacting either target. The selected broker receives the original
CONNECT and subsequent bytes unchanged. Client IDs are routing keys, not
proof of identity. This is not a general MQTT router or a `.rut` module.

## Fixed Dubbo Echo example

`examples/dubbo-echo.rut` exposes `POST /dubbo/echo` and calls the fixed
Dubbo2 Hessian2 method `demo.EchoService` version `1.0.0`, `echo(String)`.
Configure the trusted endpoint with `DUBBO_ENDPOINT`, for example
`{"address":"127.0.0.1","port":20880}`. The policy may use verified TLS as
described in [network clients](net-clients.md), but must omit `poolIdleMs`.
Each request opens a fresh connection and sends one call without retry.

The HTTP body must contain 1 to 31 ASCII letters, digits, dots, underscores or
hyphens. Invalid input returns 400 without opening a connection. Network
failures and responses outside the exact supported profile return 502. A
successful response must echo the input and uses the validated response bytes.
The profile uses protocol version `2.0.0` and sends fixed `path` and `version`
attachments. It accepts only a value response with no trailing bytes or one
trailing Hessian null. It does not support generic Hessian, other services,
discovery, Triple, events or connection pooling. End-to-end testing through Rut to an Apache Dubbo Go 3.3.2 provider passed
32 requests. The matrix covered HTTPS HTTP/1.1 and HTTP/2 ingress, epoll and
io_uring, and optimization levels 0 and 2, with four inputs per combination.
The provider received all 32 calls.

## Limited OAuth client credentials example

`examples/oauth-token.rut` provides a bounded, single-client demonstration of
`POST /oauth/token` and `GET /protected`. Configure `CLIENT_ID` and an independent
high-entropy `CLIENT_SECRET`, serve only over TLS, and run exactly one shard.
Use a secret derived from at least 32 random bytes. Environment values are
embedded in compiled artifacts, which must be protected as secrets. Do not log
credentials, tokens, request bodies, headers or query strings.

The token endpoint accepts canonical HTTP Basic credentials and exactly
`grant_type=client_credentials`, optionally with `scope=read` in either order.
It accepts only the exact form content type and the listed form encodings.
It rejects unknown or duplicate fields, empty fields and alternative encodings. Successful tokens are random opaque values
valid for 60 seconds and authorize only the `read` resource. This example does
not provide refresh tokens, revocation, sender binding or multi-client access.

The token endpoint limits each client IP to five attempts per minute with a
burst of five. The runtime generates 429 responses without this example’s
custom cache headers.

A non-evicting per-shard table holds 4096 token digests. A full table causes
new issuance to return 503. Expired entries are
removed only on access, so unused expired entries can eventually fill the table
and prevent further issuance. Restart clears the table. Hot reload can retain
same-layout state, so restart and replace state when changing credentials,
permissions or lifetime. A disconnect before delivery can leave a token stored.

## The execution model (read this first)

The `rut` server loads a `.rut` file at startup. Compilation runs in the
sibling `rut-compile` process; the serving process does not link or load LLVM.

```
app.rut → rut-compile: frontend → RIR → LLVM → native code/config → pipe
                                                    ↓ compiler exits
          rut: load native code, rebuild route indices → shards serve traffic
```

The compiler streams native handlers, owned configuration bytes and serialized
Vectorscan databases through a pipe. On Linux, `rut` receives the native image
into a sealed anonymous memfd and loads it through `/proc/self/fd`; the descriptor
and code remain owned until all shards join. There is no `.so` to version,
retain or deploy. The compiler uses private temporary linker files and removes
them before exiting. macOS uses an immediately unlinked temporary load file.
No source, RIR or LLVM engine is retained in the serving process.

The stream carries a protocol version and source/build-configuration fingerprint;
`rut` rejects a mismatched `rut-compile` before loading any native code.

- Ship `rut` and the matching `rut-compile` in the same directory, plus the
  `.rut` source and its imports.
- The startup host needs the compiler's LLVM dependencies and the C compiler
  driver/linker recorded by CMake (`CMAKE_C_COMPILER`). These run only during
  compilation. Vectorscan's compiler is also confined to `rut-compile`.
- `--opt 0..3` still controls handler optimization. `--compile PATH` makes
  automatic compilation explicit; the positional source path remains supported.
  There is no new language syntax.
- The artifact is a private ABI for the same build and host CPU. There is
  still no `rut build app.rut -o app` standalone executable command or
  mesh distribution/hot-reload protocol. `rut-compile` is an internal startup
  helper with binary stdout, not a persistent artifact distribution API.

## 1. Build the `rut` binary

### Experimental static Linux runtime without `.rut` loading

With a Linux musl C/C++ toolchain, `-DRUT_STATIC_RUNTIME=ON` and
`-DRUT_ENABLE_JIT=OFF` build the `rut` executable with static linkage. Run
`ctest --test-dir build -R '^test_runtime_no_dynamic_dependencies$'` to verify
that the executable has neither an ELF interpreter nor `DT_NEEDED` entries.
This profile cannot load `.rut` programs: the existing native program loader
uses `dlopen`, which does not work with a statically linked musl runtime. It
serves the existing default routes only and is not a replacement for the
ordinary `.rut`-enabled runtime. JIT and sanitizer builds reject this option.

For example, configure with the musl compiler from an Alpine build environment:

```bash
cmake -B build-static -G Ninja -DRUT_ENABLE_JIT=OFF -DRUT_STATIC_RUNTIME=ON
ninja -C build-static rut
ctest --test-dir build-static -R '^test_runtime_no_dynamic_dependencies$' --output-on-failure
```

Prerequisites: `clang++`, `cmake`, `ninja`. LLVM and Vectorscan are
required for the JIT (enabled by default via `RUT_ENABLE_JIT=ON`); the
zstd is vendored under `third_party/`; TLS uses checksum-pinned static OpenSSL built by CMake.

```bash
./dev.sh build
# or manually:
cmake -B build -G Ninja -DCMAKE_CXX_COMPILER=clang++
ninja -C build
```

This produces the server and its compiler at:

```
build/src/rut
build/src/rut-compile
```

For production, build a Release with link-time optimization (cross-module
inlining + dead-code elimination across the runtime; also shrinks the
binary). Requires clang + lld:

```bash
cmake -B build-rel -G Ninja \
  -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_COMPILER=clang \
  -DCMAKE_BUILD_TYPE=Release -DRUT_ENABLE_IPO=ON \
  -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld"
ninja -C build-rel src/rut
```

LTO optimizes the ahead-of-time-compiled runtime (event loop, HTTP
parser, helpers). It is independent of the JIT `--opt` level, which
optimizes the per-program handlers at startup.

> If you build with `-DRUT_ENABLE_JIT=OFF`, the binary still compiles but
> cannot load a `.rut` program (it will refuse a program-path argument).
> Program loading needs the JIT.

## 2. Write a `.rut` program

A program is a set of routes. The two route outcomes that are wired end
to end today are **returning a status** and **forwarding to an upstream**.

```rut
// app.rut

// Declare upstreams with an address. forward(name, load_balance: .roundRobin) proxies to it.
upstream origin at "127.0.0.1:9090"

route GET "/" {
    return 200
}

route GET "/health" {
    return 204
}

route GET "/proxy" {
    return forward(origin, load_balance: .roundRobin)          // zero-copy proxy to `origin`
}
```

Notes:

- An upstream used by `forward` normally declares a concrete address —
  `upstream X at "host:port"` or `upstream X { host: "...", port: N }`.
  A name-only or protocol-only upstream is allowed only when the host
  application pre-binds a matching slot in declaration order; the loader keeps
  that slot's address and applies only the declared metadata.
- Requests that match no route fall through to the default action
  (currently a `200`).
- See `DESIGN.md` for the full language; not every documented construct
  is JIT-backed yet (see `docs/core-capabilities.md` and the gap notes).

## 3. Run it

Pass the `.rut` path with `--compile` or as a positional argument. A source file may declare one
cleartext IPv4 wildcard listener, for example `listen :8080`; port `0` is
allowed for an ephemeral test listener:

```swift
listen :8080
route GET "/health" { return 200 }
```

```bash
./build/src/rut --compile app.rut --shards 4
# The positional form remains supported:
./build/src/rut app.rut
```

`rut` will:

1. start its sibling `rut-compile`, receive the native program over a pipe,
   wait for the compiler to exit, and load the program (prints `Loaded program: app.rut`),
2. pick an I/O backend (io_uring if available, else epoll),
3. spin up one share-nothing shard per CPU core,
4. listen on the source-declared port, or the explicit CLI port/default 8080
   when the source has no listener declaration.

An explicit CLI port may repeat an equivalent source declaration. If both are
present and differ, startup fails rather than silently choosing one.
A source `listen` declaration selects cleartext and cannot be combined with
`--tls-cert`/`--tls-key` or `--tls-identity-file`. CLI-only TLS is supported.

Then:

```bash
curl -i http://127.0.0.1:8080/         # -> 200
curl -i http://127.0.0.1:8080/health   # -> 204
curl -i http://127.0.0.1:8080/proxy    # -> proxied response from origin
```

Stop it with `Ctrl-C` (SIGINT) or SIGTERM — it drains connections
gracefully before exiting.

For a restricted two-version route selection, supply an explicit port and an
alternate source at startup.

```bash
./build/src/rut 8080 primary.rut --alternate-config alternate.rut &
pid=$!
kill -USR1 "$pid"  # select alternate
kill -USR2 "$pid"  # restore primary
```

Both programs compile before listening. Wait for `Config installed: alternate
ticket=N` or `Config installed: primary ticket=N` to confirm that every shard
accepted the selection. Requests already running may finish under the previous
configuration. The sources must be trusted and unchanged during compilation.
Only bounded literal-return routes are admitted. Imports, upstreams, listeners,
logging and other effects are excluded. See the [full profile and receipt
contract](shard-config-batches.md#preloaded-two-version-selection).

### Command-line options

| Argument | Meaning | Default |
|---|---|---|
| `<port>` (positional) | Listen port (`0` = ephemeral) | `8080` |
| `<path.rut>` (positional) | Program to load and serve | none (route-less) |
| `--compile PATH` | Compile and serve a program using the managed compiler subprocess | none |
| `--alternate-config PATH` | Preload a second restricted route-only source for signal selection (Linux/JIT, explicit port required) | none |
| `--shards N` | Number of per-core shards; one shard binds exclusively, multiple shards share the port with `SO_REUSEPORT` on Linux | auto (CPU count) |
| `--no-pin` | Do not pin shard threads to CPUs | pin on |
| `--drain N` | Graceful drain window, seconds | `30` |
| `--opt N` | JIT optimization level: `0` (low, fastest startup) .. `3` (high) | `2` |
| `--allow-limited-chunked-requests` | Opt in to bounded HTTP/1 chunked requests on eligible `@requestBodyLimit` routes | off |
| `--pool-prealloc N` | Pre-commit N buffer slices per shard | `0` (lazy) |
| `--http-cache-entries-per-shard N` | HTTP response cache entries shared by routes on each shard; power of two from 4 to 1024, four-way set associative. Values below 64 limit entries but do not reduce the 64-entry embedded storage. | `64` |
| `--max-connections-per-shard N` | Maximum connection slots allocated by each shard (Linux; macOS accepts only the default) | `16384` |
| `--upstream-keepalive-idle-timeout N` | Idle lifetime in seconds for pooled plaintext HTTP/1 upstream connections; `0` disables expiry | downstream keepalive timeout (60 seconds by default) |
| `--upstream-keepalive-max-requests N` | Maximum clean completed requests per pooled plaintext HTTP/1 upstream socket; `0` means unlimited | `0` |
| `--upstream-keepalive-pool-size N` | Maximum idle plaintext HTTP/1 upstream connections per backend, per shard (0 disables reuse; total per shard remains capped at 4096) | `4096` |
| `--tls-cert PATH` | TLS certificate (PEM); enables TLS | off |
| `--tls-key PATH` | TLS private key (PEM); required with `--tls-cert` | off |
| `--tls-identity-file PATH` | Private startup TLS identity file | off |
| `--access-log PATH` | Write access logs to PATH | off |
| `--access-log-syslog ENDPOINT` | Send access logs to a local syslog socket or a UDP collector | off |
| `--access-log-syslog-format FORMAT` | Choose `rfc3164` or `rfc5424` | RFC 3164 locally, RFC 5424 over UDP |
| `--access-log-compress` | zstd-compress access logs | off |
| `--access-log-level N` | Access log verbosity | build default |

The positional CLI port is optional when the source declares `listen :<port>`;
without either declaration the listener defaults to `:8080`.
Both program forms manage compilation automatically; users never need to invoke
`rut-compile` or manage its generated native image themselves.

`--tls-cert`/`--tls-key` must be given together. Linux TLS supports both
epoll and io_uring. Automatic selection prefers io_uring when available.

`--tls-identity-file` loads one current server leaf certificate and its matching
unencrypted PKCS#8 private key at startup. The PEM file contains a `CERTIFICATE`
block followed by a `PRIVATE KEY` block. ASCII spaces, tabs, LF and CRLF are
allowed around the blocks. The file must contain 1–65536 bytes, be a regular
file owned by the effective user, have one hard link and mode `0400` or `0600`.
The final path component cannot be a symbolic link. Keep parent directories
trusted and replace the file with an atomic rename. In-place concurrent writes
are not protected. Send SIGHUP after replacement to load the new identity.
New TLS sessions use the new certificate after publication. Sessions already created retain their
previous identity and remain usable. A failed reload retains the active identity.
Repeated signals while a publication is awaiting shard acknowledgement are
coalesced and the latest file is read after acknowledgement. The option
cannot be combined with the separate certificate/key or client CA/CRL options.
The client still verifies the server name and trust chain. Single-file identities
disable TLS session resumption and tickets. The control thread reads the trusted local file synchronously and completion depends on
filesystem and shard progress. Vault integration, configuration encryption,
client trust reload and revocation of existing sessions are unavailable.

`--upstream-keepalive-idle-timeout` is a server-wide startup setting accepting
integers from 0 through 2147483647. Idle sockets are checked on reuse and by a
periodic sweep, so unused sockets may remain open for up to one additional tick.
This setting applies to plaintext HTTP/1 upstream sockets.

`--upstream-keepalive-max-requests` is a startup-only decimal value from 0 to
2147483647. A socket is closed after its Nth clean completed request when N
is positive. Omission and 0 leave the request count unlimited.

`--upstream-keepalive-pool-size` is a startup-only decimal value from 0 to 4096. Each shard applies the limit separately to each upstream and backend pair. When the limit or the shared 4096-slot shard pool is full, completed upstream connections are closed.

`--max-connections-per-shard` is a startup-only setting. It accepts values
from 1 through 16,777,213 (the runtime maximum) and applies independently to
each shard, so aggregate capacity is approximately the configured value times
the shard count and is also limited by available file descriptors and memory.
Connection metadata scales with this setting; request and I/O buffers are
still committed on demand. HTTP/2 connection and idle-upstream pools have
their own bounded limits and are not changed by this option.

`--opt` selects how hard the JIT optimizes each handler at startup:

- `--opt 0` — skip the IR optimization pipeline. Fastest startup /
  reload, least optimized handlers. Good for development.
- `--opt 1` — light optimization.
- `--opt 2` — full `default<O2>` pipeline (default). Recommended for
  production.
- `--opt 3` — `default<O3>`; more aggressive, longer startup compile,
  rarely worth it over O2 for this workload.

The level only affects compile time and steady-state handler speed, not
correctness.

Example with TLS:

```bash
./build/src/rut 8443 \
  --tls-cert server.pem --tls-key server.key \
  app.rut
curl -k https://127.0.0.1:8443/
```

### Access logs via syslog

Use the local datagram socket exposed by syslogd, rsyslog, syslog-ng, or
systemd-journald. On Linux this is usually `/dev/log`. Use the socket path
visible to Rut when running inside a container.

```sh
rut 8080 app.rut --access-log-syslog unix:/dev/log
```

For a remote collector, enable its UDP syslog listener and pass its address.
Hostnames are resolved at startup, the port defaults to 514, and IPv6 literals
use brackets. Use `--access-log-syslog-format rfc3164` for older receivers that
expect the BSD wire format. For example, configure the
[Vector syslog source](https://vector.dev/docs/reference/configuration/sources/syslog/)
in UDP mode, or use [Fluent Bit's syslog input](https://docs.fluentbit.io/manual/4.2/data-pipeline/inputs/syslog)
in `udp` or `unix_udp` mode.

```sh
rut 8080 app.rut --access-log-syslog udp://logs.internal:514 --access-log-path-only
rut 8080 app.rut --access-log-syslog 'udp://[2001:db8::10]:1514'
```

Rut sends one access log record per datagram with facility `local0`, severity
`info`, and tag `rut-access`. The message body uses the same access log text
as file output. Use `--access-log-path-only` to omit query strings. A syslog
sink cannot be combined with a file sink, a source `accessLog` declaration,
or compression.

Delivery is best effort. An unavailable or saturated collector does not block
request handling. Rut reports locally detected send failures at shutdown.
UDP provides neither delivery acknowledgments nor encryption. For TCP, TLS,
durable queues, or vendor-specific exports, configure a local logging daemon
to receive the Unix datagrams and forward them.

### Conditional cached responses

A fresh `@cache` entry with a single valid `ETag` can answer a GET carrying one
quoted `If-None-Match` tag with 304, using weak comparison. Unsupported forms
and cache misses are forwarded without filling the cache; `only-if-cached`
returns 504 on a miss. Origin revalidation and `If-Modified-Since` are not
supported. See the [HTTP response cache](language-card.md#public-http-response-cache-implemented)
for limits and bypass rules.

## 4. Verify a change actually serves

A quick smoke test (no TLS):

```bash
printf 'route GET "/" {\n  return 200\n}\n' > /tmp/hello.rut
./build/src/rut 8080 --shards 1 /tmp/hello.rut &
sleep 1
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/   # 200
```

## Caveats / current limits

- **HTTP/1.1 only.** No HTTP/2, HTTP/3, or WebSocket upgrade yet.
- **Server TLS only.** No SNI / ALPN / mTLS / kTLS.
- **`forward` upstreams need an address** in the `.rut` (no runtime
  binding / service discovery yet).
- **No hot reload of `.rut` at runtime.** Restart to apply changes.
- Some environments (containers/sandboxes) can set up io_uring but not
  complete its operations; if requests connect but never respond, force
  the epoll backend with `--backend epoll`, or run on a host with working
  io_uring.
- **io_uring ring memory counts against `RLIMIT_MEMLOCK`.** On recent
  kernels each shard's ring costs about 632 KiB at the default
  `--max-connections-per-shard` of 16384 (on 4 KiB pages; slightly more on
  16 KiB / 64 KiB-page kernels, since the charge is rounded to whole pages) of
  the per-user locked-memory budget, shared by all processes of the user and
  not visible in `/proc`. The rings are sized from that option: a 1024-entry
  submission queue and a completion queue of twice the capacity, rounded up to
  a power of two (minimum 2048, maximum 65536), so `--max-connections-per-shard
  1024` costs about 152 KiB per shard. With the common 8 MiB default that is
  twelve shards at the default capacity and over fifty at 1024 (other io_uring
  processes of the same user share the budget). Startup's minimum accounts for
  the required primary buffer ring and optional large-buffer rings retained by
  earlier shards while later shards initialize.
  Plain HTTP with more shards (the default is one per CPU) stops at startup
  with `Failed to init shard N (errno=12, source=2)` plus a diagnostic; with TLS
  the same failure prints the diagnostic and falls back to epoll (TLS). If the
  budget is already fully used, even the one-entry startup probe fails and Rut
  silently runs on epoll. To keep io_uring, raise the limit (`ulimit -l <KiB>`,
  systemd `LimitMEMLOCK=`, container `--ulimit memlock=<bytes>`), grant
  `CAP_IPC_LOCK`, or run fewer shards. Rut never raises the limit itself.
- **Large request bodies on io_uring are a stopgap.** A proxied request body
  that arrives faster than the upstream send drains the 16 KiB receive buffer
  is refused with `413` + `Connection: close` (instead of hanging or being
  closed silently): a client that writes a body above about 16 KiB in one go
  (e.g. `curl --data-binary` of 20 KB or more), or a fast client to a slow
  origin. Bodies up to about 16 KiB and uploads paced below the upstream drain
  rate are forwarded byte-exact; the epoll backend is unaffected. Lossless
  streaming is a tracked follow-up.

For what is and isn't implemented across the language and runtime, see
`docs/core-capabilities.md`.

### Fixed-schema JSON to gRPC unary bridge

A dedicated TLS HTTP/2 listener can accept JSON and call one fixed native
h2c unary method. Start the Echo server described in
[examples/grpc](../examples/grpc/README.md), then run

```sh
build/src/rut 8443 examples/grpc-json.rut --backend epoll --shards 1 --h2 \
  --tls-cert tests/fixtures/localhost_cert.pem --tls-key tests/fixtures/localhost_key.pem \
  --grpc-json-unary /example.Echo/Unary
```

POST `application/json` to the exact method path with a JSON object containing
only a string `text`, for example `{"text":"hello"}`. Both request and
response use the fixed proto3 schema `message Message { string text = 1; }`.
The operator must ensure the configured upstream method uses this schema. The
input JSON is limited to 4096 bytes and the decoded text to 1024 bytes. Empty
strings, JSON whitespace and valid escapes are supported; duplicate, missing,
unknown, non-string or malformed fields are rejected. A successful unary reply
is returned as JSON with `Cache-Control: no-store`.

Only one exact path and one message are supported. HTTP/1, query strings,
streaming, compression, request trailers, arbitrary descriptors,
`google.api.http` mappings, generic ProtoJSON and upstream TLS are outside
this profile. The `--grpc-json-unary` and `--grpc-web-unary` options are
mutually exclusive. Client credentials and arbitrary metadata are not forwarded
to the gRPC server. The gateway maps gRPC errors to HTTP status and a fixed
JSON error, without exposing upstream messages or metadata.

### Binary gRPC-Web unary bridge

A dedicated TLS HTTP/2 listener can translate one fixed gRPC-Web unary method
into native gRPC over h2c. For the existing Echo service in
[examples/grpc](../examples/grpc/README.md), start its plaintext server and run the gateway.

```sh
build/src/rut 8080 examples/grpc-web.rut --h2 --tls-cert /path/to/cert.pem \
  --tls-key /path/to/key.pem --grpc-web-unary /example.Echo/Unary
```

Use a certificate trusted by the browser and a dedicated single-site listener.
The process-wide option selects one exact `/package.Service/Method` path and
may be configured only once. Both segments must be nonempty and valid. The
route must synchronously forward to a fixed `.http2` h2c upstream with one IPv4
backend. The bridge uses a fixed 30-second timeout. Host scopes and request
header mutations are unsupported. Normal route authorization still applies. Only POST with one uncompressed binary
`application/grpc-web` or `application/grpc-web+proto` message is supported. The protobuf message limit is 4096 bytes. The bridge constructs a native request
and does not forward browser credentials or arbitrary metadata upstream. It
rejects request trailers, compression, `grpc-timeout`, path/body rewrites,
async forwarding, invalid framing and unsupported content types. It does not
provide HTTP/1, gRPC-Web text/base64, cross-origin preflight, streaming or
multiple messages. Deploy the page and RPC at the same HTTPS origin.

For a same-origin page, this browser-console example sends the protobuf
`Message { text: "hi" }` from `echo.proto`. The response consists of a binary
message frame followed by a `0x80` trailer frame. Inspect `grpc-status` before
using a response message.

```js
const message = new Uint8Array([0x0a, 0x02, 0x68, 0x69]);
const request = new Uint8Array(5 + message.length);
new DataView(request.buffer).setUint32(1, message.length);
request.set(message, 5);
const response = await fetch('/example.Echo/Unary', {
  method: 'POST', headers: {'content-type': 'application/grpc-web+proto'},
  body: request
});
const bytes = new Uint8Array(await response.arrayBuffer());
console.log(response.status, bytes);
```

Before an upstream exchange is established, resource failures may return HTTP
503. Once established, upstream timeout, unavailability, malformed replies and
resource limits are reported as binary gRPC-Web status trailers (4, 14, 13 and
8 respectively). A failure after response publication may reset the stream.

### Rewriting a catalog request

[The catalog rewrite example](../examples/catalog-rewrite.rut) forwards to a
fixed IPv4 backend and sets `Host` to `catalog.internal:8080`. It accepts a
single resource ID containing up to 64 letters, digits, underscores or hyphens.
`/catalog/42?old=1&old=2` becomes `/items/42?view=compact`, while
`/catalog-plain/42?old=1` becomes `/items/42`. `set_path` replaces the entire
origin-form target, so it does not retain the original query. The Host header
does not select the backend address or its TLS identity. The method and body
remain unchanged. Dynamic method rewriting is not available.

Invalid Host overrides fail with 500. For ordinary H1 forwarding, they are
validated before selecting or connecting to the upstream. An invalid target
takes precedence and returns 400. H2 validates the rewritten request per stream.
