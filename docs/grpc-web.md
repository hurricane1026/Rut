# Internal gRPC-Web binary unary codec

`grpc_web.h` supplies allocation-free wire primitives for buffered binary unary
messages. The runtime also exposes a fixed-route TLS HTTP/2 unary bridge. See
[usage](usage.md#binary-grpc-web-unary-bridge) for configuration and limits.

Only `application/grpc-web` and `application/grpc-web+proto` are accepted,
using exact ASCII case-insensitive matching. Text, JSON and media type parameters
are unsupported. The input is exactly one
uncompressed data frame with up to 4096 opaque bytes. Invalid flags, client
trailers, oversized declarations, truncation and extra bytes fail separately.

The response writer accepts decoded HPACK fields, requiring one canonical
`grpc-status` from 0 through 16 and at most one `grpc-message` of up to 1024
visible ASCII bytes with valid percent escapes. Success requires exactly one
encoded data frame. Errors require none. It appends a binary trailer frame with
lowercase field names, CRLF between fields and no final newline. Buffers must not
overlap. Failed writes leave output and its reported length untouched. This is a
codec contract. The bridge supports neither streaming, compression, text mode
nor cross-origin preflight.

The bridge accepts one exact `/package.Service/Method` path on a dedicated
TLS HTTP/2 listener. It forwards synchronously to one fixed IPv4 h2c backend
and uses a 30-second timeout. Host scopes and request header mutations are
unsupported. See the usage guide for the remaining admission rules.
