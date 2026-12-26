# Fixed Solace REST publish

The [example](../examples/solace-publish.rut) accepts only `POST /send` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before the
upstream call. The request body limit is 2 KiB.

Configure `SOL` as a fixed verified HTTPS `httpCall` endpoint with path
`/TOPIC/test/news`. The gateway submits one JSON POST with
`Solace-Delivery-Mode: persistent` and a 500 ms timeout. The topic and delivery
mode are configuration-owned. Client Authorization, cookies, trace headers,
reply-to destination, reply-wait and other incoming headers are not copied.
The route does not accept a caller-selected destination or reply path. No real
credentials are included in the example or tests. This profile does not supply
broker authentication. Configure a trusted broker or appropriately authenticated
intermediary and protect the listener before deployment.

The only accepted acknowledgement is a completed HTTP 200 with an empty body,
no Content-Encoding and safe connection headers. A failed, nonempty, malformed,
timed-out or other-status response returns 502. A valid acknowledgement returns
204. Upstream headers and body are not forwarded. The gateway makes one attempt
and does not retry. A timeout or disconnect can occur after the broker received
the message. A client retry can therefore produce duplicates.

Solace describes this pattern in its [one-way message exchange](https://docs.solace.com/API/RESTMessagingPrtl/Message-Exchange-Patterns.htm)
and [REST messaging guide](https://docs.solace.com/API/REST/Using-REST.htm). For
guaranteed messages the guide describes the broker delaying acknowledgement
until spooling succeeds. This profile checks the broker's HTTP response. It does
not prove subscriber receipt or processing, configure queues or subscriptions,
or provide exactly-once delivery. The gateway cannot independently verify broker
persistence or deployment policy. Consumer delivery, retries and dead-letter
handling remain external broker and consumer responsibilities. This is not a
general Solace producer, consumer, request/reply client or dynamic topic router.
Tests use local TLS fixtures and do not contact a real broker.
