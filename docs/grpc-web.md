# Internal gRPC-Web binary unary codec

`grpc_web.h` supplies allocation-free wire primitives for buffered binary unary
messages. It does not add routing or enable gRPC-Web on any listener. Existing
native gRPC, HTTP/2 and WebSocket behavior is unchanged.

Only `application/grpc-web` and `application/grpc-web+proto` are accepted,
using exact ASCII case-insensitive matching;
text, JSON and media type parameters are unsupported. The input is exactly one
uncompressed data frame with up to 4096 opaque bytes. Invalid flags, client
trailers, oversized declarations, truncation and extra bytes fail separately.

The response writer accepts decoded HPACK fields, requiring one canonical
`grpc-status` from 0 through 16 and at most one `grpc-message` of up to 1024
visible ASCII bytes with valid percent escapes. Success requires exactly one
encoded data frame; errors require none. It appends a binary trailer frame with
lowercase field names, CRLF between fields and no final newline. Buffers must not
overlap. Failed writes leave output and its reported length untouched. This is a
codec contract only; it does not integrate HTTP transport, routing, streaming,
compression, text mode, or CORS.
