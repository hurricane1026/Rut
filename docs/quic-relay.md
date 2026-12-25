# Single-origin QUIC UDP relay

A Linux Rut process can relay QUIC datagrams to one fixed IPv4 origin. The
client connects to the UDP listener, and the origin provides the certificate,
TLS 1.3 and `h3` ALPN. The client must validate the origin certificate.

```bash
build/src/rut --udp-proxy 127.0.0.1:18443 127.0.0.1:19443 --backend epoll
```

If a separate TCP service advertises HTTP/3 using `Alt-Svc`, configure it to
publish the client-reachable proxy UDP address and port. Rut does not generate
that field.

The relay uses one process and shard, fixed numeric IPv4 unicast addresses and
at most 128 client IP and port pairs. Each pair has a dedicated upstream UDP
socket. The origin sees the proxy's address. A mapping expires after 30 seconds
without successful datagram forwarding. Datagrams larger than 16 KiB are
dropped and each direction holds at most one pending datagram. UDP can lose
packets. On shutdown the relay cancels its watches without draining sessions.
There is no QUIC connection ID routing or guarantee across NAT rebinding,
connection migration or port reuse. Use a controlled network and provide
capacity management, address filtering and origin protection outside Rut.

HTTP/3 and TLS remain end-to-end between client and origin. The relay does not
hold TLS private keys or inspect SNI and HTTP messages. It cannot apply `.rut`
routes, request authentication, access-log fields, caching, protocol conversion
or per-request routing to that traffic. It does not supply an HTTP/3 upstream
client. This is UDP passthrough rather than native HTTP/3 termination.

The optional [HTTP/3 integration test](../tests/test_quic_relay.py) uses a
locally available nginx image and an HTTP/3-capable curl, with certificate
verification and parallel requests. It does not add either tool to Rut.

## Native HTTP/3 remains unimplemented

The pinned static AWS-LC build exposes candidate QUIC handshake APIs, but that
does not establish a complete QUIC or HTTP/3 implementation. The UDP relay has
no QUIC transport, HTTP/3 control streams or QPACK. A separate evaluation must
validate a mature QUIC/H3 C library with the pinned TLS backend and project
allocators, without a second TLS library, C++ runtime, exceptions, RTTI or LLVM
in the runtime. It must also cover connection ownership, quotas, timers,
congestion and flow control, cancellation, certificate rotation, QPACK bounds
and HTTP semantics. Migration, multiple shards, upstream HTTP/3 and 0-RTT need
separate decisions. No native HTTP/3 dependency is introduced here.
