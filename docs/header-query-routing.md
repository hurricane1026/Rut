# Bounded header and query routing

The offline [generator](../scripts/generate_header_query_routes.py) produces an ordinary
`.rut` program for a single `GET /dispatch` route. It selects a fixed upstream by the
exact pair of one `X-Tenant` header value and one raw `channel` query value. These are
client-supplied routing selectors, not authenticated identity or authorization.

Generate the checked-in example again and run it with two local HTTP origins:

```sh
python3 scripts/generate_header_query_routes.py examples/header-query-routing.json -o examples/header-query-routing.rut
build/src/rut 8080 examples/header-query-routing.rut --backend epoll --shards 1
curl -H 'X-Tenant: alpha' 'http://127.0.0.1:8080/dispatch?channel=stable'
```

The generator also writes to standard output when `-o` is omitted. It validates the
entire input before writing; file output is replaced atomically after successful
validation. Its only runtime requirement is Python's standard library, and the
generated program does not depend on Python. Target addresses and rule sets are
sorted for reproducible output; review and deploy the generated source as usual.

The input has exactly `listen` and `targets`. Listen and target ports are integers
from 1 through 65535; each target has exactly `host`, `port` and `rules`. Hosts are
canonical unicast IPv4 literals. Duplicate destinations and obvious loopback
self-loops to the listener are rejected. The generator does not inspect local
interfaces, so operators must avoid other addresses that route back to the listener.
There must be 1–4 targets, each with 1–128 rules, for at most 512 pairs. Each rule
is a two-string array `[tenant, channel]`. Tenant is 1–12 ASCII letters, digits,
underscore or hyphen; channel uses the same characters and is 1–8 bytes. Matching
is case-sensitive. Duplicate pairs, including those assigned to different targets,
are rejected. The input is limited to 64 KiB and duplicate JSON keys are rejected.

A missing or repeated header or query, invalid selector, query encoding alias,
additional query parameter, or non-exact request target receives 400 after this
route is selected. A valid pair without a configured destination receives 404.
Header names are case-insensitive; values are not split on commas. Query values
are raw and must appear exactly as `/dispatch?channel=<value>`; percent encoding,
extra segments and subpaths are rejected. Unrelated paths and methods follow
normal Rut route selection. Successful forwarding preserves the original request
target; the origin handles the request itself.

Rules are split into groups of at most 32 literal pairs, with at most 16 compiled
regular expressions in the largest configuration. No hashing or runtime rule
updates are involved. This is a bounded exact-match example, not a general
expression engine: arbitrary predicates, wildcards, priority overrides, hot-update
APIs and the full Kong routing language are outside its scope. No constant-time
or throughput guarantee is implied.
