# Fixed Kafka REST produce

The [example](../examples/kafka-produce.rut) accepts only `POST /produce` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before any call.
The request body limit is 2 KiB.

The reusable [Kafka REST module](../lib/clients/kafka_rest.rut) constructs one
JSON record under `records` and sends it once with the Kafka REST v2 JSON media
types. The example uses the validated input object as the record value. Configure
`KAFKA` as a fixed verified HTTPS `httpCall` endpoint with path
`/topics/lookup`. Endpoint configuration determines the destination and topic.
No client-selected topic, Authorization, cookie, trace or other incoming header
is forwarded. The call timeout is 500 ms. The module does not authenticate to the
REST proxy on the caller's behalf. Use an appropriately protected deployment.
The [Confluent REST Proxy API](https://docs.confluent.io/platform/current/kafka-rest/api.html)
describes the upstream protocol.

A successful response requires HTTP 200, one exact
`application/vnd.kafka.v2+json` Content-Type, safe connection headers, no
Content-Encoding and a closed JSON object with null `key_schema_id` and
`value_schema_id` and exactly one offset row. The row has nonnegative integer
`partition` within signed i32 and nonnegative integer `offset` within signed i64.
It contains either those two fields alone or both additional `error` and
`error_code` fields set to null. Any record-level error, unexpected field,
invalid number, malformed response or transport failure rejects the entire
result. The route returns 204 for accepted output and 502 otherwise.

The module reports only a Boolean acceptance result. A timeout, disconnect or
invalid response can occur after the proxy accepted a record. It does not retry
and does not provide idempotence, transactions or exactly-once delivery. Client
retries can duplicate records. Success reflects the REST proxy's reported
record-level result, and broker durability depends on its configuration. This is
not a general Kafka producer or native Kafka wire client. The module's record
input is a caller-supplied Json value and callers must apply their own validation
and privacy policy. Protect the listener before deployment. Tests use local TLS
fixtures and do not contact Kafka or Confluent services.
