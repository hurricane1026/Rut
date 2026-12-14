# Scoped range-audit checkpoint

Status: draft tracked scoped report, not completion. Checkpoint commit:
`324dbbe3bfbb1fbe3d45a2d1a842b8c82364f248`; baseline:
`ff50da930a10c334c92752ac39ffa6dfb770779f`. All selected commits below are
ancestors of the checkpoint. Validation provenance is historical unless the
row explicitly says checkpoint rerun; no CI or whole-project rerun is claimed.

## Selected operations

| Commit | Exact production path(s) | Scoped operation and retained bound | Validation provenance |
| --- | --- | --- | --- |
| `66e28cd32d56` | `include/rut/runtime/consistent_hash.h` | normalized square and weighted cost/product ranges; cost `1..64*2^32`, product `<2^54` | historical reported `test_hash`/focused tests |
| `1a94a1e45734` | `include/rut/runtime/cache_notify.h` | shard count `1..64`, flatten `<=4095`, remaining budget `0..16` | historical reported timer-model tests |
| `8565e4caf5e8` | `include/rut/common/route_host.h` | full-width string cursor; host labels `0..63`, authority `1..260`, checked port `0..65535` | historical reported routing tests |
| `a932c77d6ad9` | `include/rut/common/upstream_tls.h` | probe labels `0..63`, names `<=253`, bounded NUL/control scan | historical amended NUL-preserving tests |
| `b62536cdf54d` | `include/rut/runtime/string_split.h` | KMP prefix fallback and input/output cursors `0..8192`; fields `<=64` | historical reported focused split tests |
| `276524c902f2` | `include/rut/runtime/parse_ip.h` | IPv4 positions/digits and CIDR prefix scan; octets `0..255`, prefix `0..32` | historical reported parser tests |
| `f49ae3c53e54` | `include/rut/runtime/dynamic_timer.h`; `include/rut/runtime/event_loop.h` | `C=floor(INT64_MAX/64)-1`; sequence `1..C`, shard `0..63`, token `<=INT64_MAX-64`; forged slots rejected | historical reported timer tests |
| `75adeed0ca0a` | `include/rut/common/redirect_policy.h` | full-width text cursor; path/DNS cursors and policy count `<=16`; total `<=16384` | historical reported redirect/network tests |
| `1ca5da4056be` | `src/runtime/chunked_parser.cc` | parser position `0..INT64_MAX`; size-prefix multiplication and data remaining checked | historical reported parser binary tests |
| `af1e41578580` | `include/rut/runtime/callbacks_impl.h`; `src/runtime/http2_conn.cc` | backend slots `0..7`, terminal `8`; full-width header count and bounded payload/name scans | historical reported HTTP/2/health tests |
| `dd5815601798` | `include/rut/runtime/live_dns.h` | snapshot count `1..8`, cursor `0..7`; dispatch shards `1..64`; capacity is prechecked before staging and sequential queue publication | historical reported live-DNS tests |
| `fa803b94921f` | `include/rut/runtime/uuid.h` | 16 input bytes, 36 output positions, hex slots `0..15` | historical reported UUID tests |
| `3c0611a8033d` | `include/rut/common/http_header_validation.h`; `include/rut/common/http_query.h`; `include/rut/common/route_host.h` | full-width body cursor with terminal break; TAB branches advance before validation | historical reported header/query/routing tests |
| `087ee8140179` | `src/runtime/remote_jwks.cc` | authority/host/path body cursors; host `1..253`, labels `0..63`, port `1..65535`, triplet lookahead checked | historical reported issuer tests |
| `7100d437b5c3` | `src/runtime/consumer_registry.cc` | decoder capacities 64/4096; field count `0..64`, terminal query `4096`; percent stride checked | historical reported registry tests |
| `e81f92483227` | `src/compiler/mir_build.cc` | guard body `0..7`, wait body `0..3`, typed terminal progression | historical reported frontend wait tests |
| `293a219d807f` | `include/rut/runtime/bytes_concat.h` | limit `1..8192`, operands `0..8192`, checked total and arena budget | historical reported collected-values tests |
| `14d8ffd4ac76` | `src/runtime/signed_request.cc` | fixed date positions `0..28`, month body `0..11` before table offset, day-count bounds | historical reported signed-date vectors |
| `0a24daa1eb0a` | `include/rut/runtime/callbacks_impl.h` | static headers `0..31`, mutations `0..15`, aggregate count `0..48` | historical reported response-header tests |
| `a57c25b42bdd` | `src/runtime/consumer_registry.cc` | consumers `0..32`, credentials `0..64`, groups `<=16`, labels `<=128` | historical reported schema-capacity tests |
| `51abd121106d` | `src/runtime/auth.cc` | Basic/Bearer scheme and full-width authorization cursor; token/key caps retained | historical reported auth tests |
| `a07d35073949` | `src/runtime/signed_request.cc` | key ID `1..128`, target `1..8192`, OWS cursor terminal handling | historical reported signed-request tests |
| `53a9eeb1d540` | `include/rut/runtime/response_body_chain.h` | body size/spare/missing and reserve-before-publish arithmetic; post-publish copy infallible | historical reported arena/mutation tests |
| `33a1d220a14e` | `src/runtime/regex_capture.cc` | matches `0..64`, slots `0..63`, planned scan bound `<=532480`, final output `<=16384` | historical reported regex tests |
| `21fd23297c00` | `include/rut/runtime/format_integer.h` | decimal table `0..99`, reverse cursors `20/40`, pair writes require body room | historical reported formatter tests |
| `1397cb3bbb4a` | `include/rut/common/checked_index_range.h` | count `0..Cap`, body `0..Cap-1`, terminal advance without indexing | historical reported type/helper tests |
| `324dbbe3bfbb` | `src/compiler/mir_build.cc`; `src/compiler/lower_rir.cc` | tuple slots `0..9`, args `0..7`, block body slots `0..31`, timeout count `0..32`, struct fields `0..7`; guard factories run before each local array scan | checkpoint rerun: 3 frontend tests, 35 checks; existing focused regressions also rerun |

## Non-claims and failure handling

The machine-readable operation records carry the per-operation failure
semantics and valid reference IDs. In brief: `range-001..006` retain their
existing selection/parse/validation false results; `range-007` preserves timer
state on rejected handles; `range-008..010` retain parser/policy/HTTP false or
error results; `range-011` rejects before staging and then publishes queues
sequentially; `range-012` rejects before UUID output writes; `range-013..016`
retain validation, issuer-reset, authentication, and frontend-error contracts;
`range-017..020` preserve null/false/count and publication behavior;
`range-021..022` retain auth/signature failure results; `range-023..024`
preserve empty/null output on allocation or replacement failure;
`range-025..026` preserve empty/factory-false checked-container behavior; and
`range-027` returns the existing `TooManyItems`/false frontend failures before
malformed array reads. These are scoped operation summaries, not a blanket
claim about all failures in the named files.

- This checkpoint does not claim whole-project completion, a vulnerability
  count, a current remaining-count ratio, or CI status.
- Each operation is scoped to the named path/function and preserves its
  recorded failure behavior. Admission checks reject before the associated
  array read or publication; ordinary terminal cursor `try_set` failures may
  instead mean the documented normal break/return path, and are not relabeled
  as errors. No unchecked terminal cursor is used as an array index.
- The compiler row does not cover the separate raw loop in
  `expand_hir_flat_shape`, generic lookup groups, or unrelated compiler loops.
- The compiler tuple fixture marks one HIR local synthetic to defeat local
  elision; it does not claim that a ten-element tuple is valid DSL syntax. The
  struct fixture proves a guarded runtime local path, not a global malformed
  MIR-entry test.
- The `format_integer` constexpr value/division review thread
  `PRRT_kwDORsELtc7ED9rD` remains pending and is outside the completed
  formatter claim.
- Public tests, malformed-HIR guards, and historical batch reports are distinct
  evidence classes. A historical report is not relabeled as a new rerun.
- The inventory files and archives in this directory remain historical inputs;
  this checkpoint adds no claim about lexical matches that were not semantically
  reviewed.

The machine-readable record carries stable IDs, source-blob hashes, operation
scope, validation provenance, and the same non-claims: see
[checkpoint-2026-12-14.json](checkpoint-2026-12-14.json).
