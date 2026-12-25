# Fixed GraphQL operation cost limit

The [example](../examples/graphql-cost-limit.rut) admits two fixed JSON GraphQL operations to a shared service-wide quota. It forwards accepted requests to the configured loopback GraphQL service. Set `GQL_REDIS_ENDPOINT` to a TCP endpoint JSON object such as `{"address":"127.0.0.1","port":6379}` and configure the upstream for the deployment.

`POST /graphql` requires exactly one `Content-Type: application/json`, no content encoding or query string, and a body of at most 2 KiB. The JSON object has exactly `query`, `operationName`, and `variables`. These operations must match the following text exactly:

```graphql
query Product($id:ID!){product(id:$id){id name}}
query Products($first:Int!){products(first:$first){id name}}
```

`Product` accepts only an `id` of 1–32 ASCII letters, digits, underscores or hyphens and costs 3 units. `Products` accepts only an integer `first` from 1 to 20 and costs `1 + 2 * first`. A request costing over 20 is rejected with 429 before Redis or the upstream is contacted. Malformed JSON returns 400, invalid operations or variables return 422, and unsupported media types or encodings return 415. The normal request-body limit behavior also applies.

The first admitted request opens a 60-second window of 20 units. An atomic Redis script increments the fixed key `rut:example:gql:cost:v1` without extending its expiry, and rejects requests that exceed the remaining units. This key must be reserved exclusively for this deployment on a single-writer, no-eviction Redis instance. The example assumes the configured Redis endpoint and network are trusted. It does not guarantee persistence across failover. Redis errors, malformed replies, impossible counters and timeouts return 503. No request is retried or refunded. If an acknowledgement is lost, the client disconnects, or the upstream later fails, units may have been consumed without a delivered response.

The example strips `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`, `X-Original-URL`, `X-Rewrite-URL`, `X-GraphQL-Query`, `X-GraphQL-Variables`, and `X-GraphQL-Operation-Name` before forwarding the original JSON body. Other headers, including credentials, remain present. The trusted upstream must derive the executed operation from that body and must not interpret other headers as an operation or method override. This shared quota is not an authorization mechanism. The example supports only these fixed operations and is not a general GraphQL parser or cost estimator.
