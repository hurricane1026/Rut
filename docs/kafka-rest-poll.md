# Fixed Kafka REST poll

The [example](../examples/kafka-poll.rut) exposes only `POST /poll` with an
empty body and no query string. It makes one verified HTTPS GET using the fixed
`POLL` endpoint and a 1000 ms timeout. Configure its path as
`/consumers/group/instances/reader/records?timeout=200&max_bytes=2048` on the
REST Proxy instance that owns the consumer. The call sends the explicit Kafka
JSON v2 Accept header and no client Authorization, cookies, API keys, trace or
other incoming headers. The [Confluent REST Proxy API](https://docs.confluent.io/platform/current/kafka-rest/api.html)
describes consumer-instance operations.

The consumer instance must already exist on that same proxy, use JSON format,
subscribe to `lookup` and have automatic offset commit disabled. Provisioning,
subscription, explicit commits and recovery are external responsibilities. The
imported [Kafka REST module](../lib/clients/kafka_rest.rut) also resolves `KAFKA`
at load time. Supply a valid fixed HTTPS configuration for it even though this
example never calls the module's produce function or contacts that endpoint.

A successful upstream response must be HTTP 200 with one exact
`application/vnd.kafka.json.v2+json` Content-Type, safe connection headers, no
Content-Encoding and a JSON array with zero, one or two complete records. Each
record is a closed object containing topic `lookup`, null key, nonnegative signed
i32 partition, nonnegative signed i64 offset and a closed value object containing
one `id` string of one to four ASCII digits. Every row is validated before any
batch is returned. More than two rows, a malformed row, invalid media or failed
transport returns 502 without publishing a partial batch. Valid batches return
as JSON with `Cache-Control: no-store`. A caller cannot choose an endpoint,
consumer, topic or offset through the request.

Use one trusted caller with serialized requests for this consumer. The example
does not authenticate callers or enforce serialization across requests or
shards. A poll can advance the remote consumer's in-memory position even when
the response is rejected, times out or the client disconnects. The gateway does
not retry, rewind, commit or recover that position. Disabled auto-commit alone
does not prevent position advancement. Operators must coordinate explicit
recovery and commits outside this example. The byte limit is not a guarantee of
at most two records, so an oversized batch is rejected in full. This profile
provides no durable delivery, automatic replay or exactly-once guarantee. Protect
the listener and provision trusted endpoints before deployment. Tests use local
TLS fixtures and do not contact Kafka or external services.
