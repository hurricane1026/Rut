# Single-broker Kafka TCP proxy

Rut can transparently relay a Kafka client's TCP connection to one fixed broker
using the Linux TCP proxy. This is a single-broker address arrangement. Rut does
not parse Kafka frames or rewrite Metadata, coordinator or leader addresses.

```bash
build/src/rut --tcp-proxy 127.0.0.1:19092 127.0.0.1:29092 --backend epoll
```

Configure the client with `bootstrap.servers=127.0.0.1:19092`. Configure the
broker's `EXTERNAL` listener to bind `127.0.0.1:29092` and advertise
`EXTERNAL://127.0.0.1:19092`. Use separate direct `INTERNAL` and `CONTROLLER`
listeners for broker and controller communication. A complete loopback-only
[broker environment example](../examples/kafka-proxy.env) uses PLAINTEXT for
local testing. Do not advertise the controller to clients. The fixed upstream target must not point back at Rut.

Kafka clients may open new connections using addresses from Metadata,
coordinator discovery and leader selection. Every address returned to a client
must point to the proxy for that traffic to pass through Rut. This arrangement
does not discover brokers, rewrite addresses or route across multiple brokers.
For deployment across hosts, configure reachable addresses and certificate
names on a controlled network.

The TCP proxy supports up to 128 connections, each with a 16 KiB buffer in each
direction. Those are streaming buffers, not Kafka frame limits. Connection
establishment has a three-second deadline. Connections close after 60 seconds
without byte progress. On shutdown, existing connections have up to three
seconds to drain. Clients handle disconnects and retries according to their
own configuration.

TLS and SASL pass through unchanged. Production deployments should use
`SASL_SSL` and configure clients to verify the broker certificate name. Rut
does not inspect, inject or store Kafka credentials and does not authorize
Kafka operations. The local Kafka 4.0 fixture uses PLAINTEXT for interoperability
and does not verify any SASL mechanism or TLS certificate.

The local wire fixture checks fragmented ApiVersions and Metadata exchanges,
including a second client connection to the advertised proxy address. The
optional Docker fixture uses a locally available `apache/kafka:4.0.0` image
and tests topic creation, production and consumption. No image is downloaded.
These fixtures do not establish multi-broker or security-protocol support.

This standalone proxy differs from [the Kafka HTTP client examples](kafka-s3-clients.md),
which originate bounded Kafka operations from HTTP handlers.
