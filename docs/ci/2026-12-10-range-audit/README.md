# CI and integer-range audit evidence

## C cleanup loops and bounded bit expressions

The [C proof report](c-native-proofs.md) removes twelve candidates with guarded
outgoing-loop exits, semantic boolean ranges and sound modulo/OR summaries.
Owned EC indices, new C/C++ counterexamples, numeric probes, crypto sanitizer
suites and full gate pass. 94 entries remain (86 unannotated).

## Stable member guards and fixed compile-time domains

The [member/fixed-domain report](member-fixed-domains.md) removes seventeen
candidates with stable guards, enum ranges, fixed index factories and bounded
sequence/format/retry/trim arithmetic. Reproduce and fix an LLVM constant-data
precondition crash; rollback/recovery, boundary probes, focused sanitizer suites
and full gate pass. 106 entries remain (98 unannotated).

## Compiler and JIT emission domains

The [emission report](emission-domains.md) removes twenty-seven candidates using
bounded table/operand/cursor/ART domains and producer-owned PHI instruction IDs.
Real RIR plan comparisons, the complete ordinary JIT suite, selected final-source
frontend/JIT sanitizer runs and full gate pass. 123 entries remain (115 unannotated).

## Cache cursors, finite key sets and modulo publication

The [cache/key report](cache-key-domains.md) removes fourteen candidates with
typed string/response/count intermediates and explicit unsigned hash/seqlock
modulo operations. Differential helpers, rollover and real JWKS boundary imports,
focused suites and full policy gate pass. 150 entries remain (142 unannotated).

## Analyzer folding widths and stable division exclusions

The [analyzer shift report](analyzer-shifts.md) removes fourteen candidates with
bounded widths/counts and stable division guards. One million comparisons per
operation family, compile-time contracts, unchanged optimized shift bodies and
selected frontend/type sanitizer suites pass. 164 entries remain (156 unannotated).

## Container cursors, rollback counts and static helper lengths

The [container count report](container-counts.md) removes ten candidates while
preserving packed records, full mapped counts and cleanup/publication order.
Lifecycle/state comparisons and network, Arena, routing, timer, loader and CLI
suites pass normal and sanitizers/leaks. The 120-case timer proof and ordinary
runtime ELF/no-C++ checks pass. 178 entries remain (170 unannotated).

## Parser domains and explicit 128-bit modulo operations

The [parser domain report](parser-domains.md) removes all thirteen parser and
three wrapping-fold candidates. Radix, unit, tuple, bitmap, IPv4 and suffix
ranges retain their domains; a new regression preserves large throttle totals.
One million modulo comparisons, identical -O3 bodies and selected frontend/type
suites pass normal and sanitizers/leaks. 188 entries remain (180 unannotated).

## JIT cache, frame, forest and symbol bounds

The [JIT cardinality report](jit-cardinality.md) removes all twelve remaining
codegen increments and one addition. Full JIT and name differential tests pass;
the report records the baseline UBSan/JIT metadata incompatibility and the
precise extra sanitizer configuration. 204 entries remain (196 unannotated).

## Runtime cardinalities, SPSC cursors and JWT dates

The [runtime cardinality report](runtime-cardinality.md) removes 20 candidates
while retaining native records and full timestamp/header-count domains.
Differential queue/plan/scope/date checks and network, HTTPS, JWT, webhook,
timer, access-log and dual-backend TLS tests pass normal and sanitizers/leaks.
217 entries remain (209 unannotated), with zero additions.

## AST pool headroom, profile counts and configuration IDs

The [pool/profile report](profile-pool-bounds.md) removes 17 candidates with
typed capacity subtraction, rejecting-event counts and one-based IDs. All
1,804 frontend cases pass; 94 relevant cases and 30,000 differential pool
cases pass sanitizers/leak checks. 237 entries remain (229 unannotated).

## Native intermediate bounds and guarded division

The [native inference report](native-inference.md) removes 12 candidates with
const-local range propagation, safe shift summaries and dominating division
guards. Full-width differential checks and ordinary/sanitized RIR tests pass;
parameter defaults and unsafe aliases remain diagnostic. 254 entries remain
(246 unannotated), with zero additions.

## RIR layouts and yield-heap proof bounds

The [RIR/proof report](rir-layout-yield-proof.md) removes all 16 remaining RIR
header/yield-proof candidates. 100,000 layout comparisons, RIR and scheduler/
timer tests pass ordinary and sanitizer/leak runs; the mandatory proof remains.
The project retains 266 entries (258 unannotated).

## Tool and HIR-loader counters; fixture resource cleanup

The [tool/loader report](tool-loader-counters.md) removes all 13 remaining tool/
HIR-loader/exporter candidates. Scope cleanup repairs 13 leaked JIT owners in
six tests. All 143 loader cases, Consumer CLI and writer fault checks pass normal
and sanitizer/leak runs. The project retains 282 entries (274 unannotated).

## Native loader transfers and fixed framing

The [native-loader report](native-loader-bounds.md) removes all 15 remaining
loader candidates. Native/group tests pass ordinary and sanitizer/leak runs;
the native CLI passes ELF/lifecycle and 22 production compiler-pipe scenarios.
The project retains 295 entries (287 unannotated).

## JWT token cursor and base64url bounds

The [JWT decoder report](jwt-cursor-bounds.md) removes all 16 remaining ES256/
RS256 decoder candidates. All signature/group tests and 300,000 differential
cases pass normal and sanitizer/leak runs. The project retains 310 entries.

## Metadata, policy counts and typed allocation alignment

The [metadata/policy report](metadata-policy-alignment.md) removes 41 candidates
and repairs the Arena over-alignment UB found by the native-policy sanitizer
probe. All six suites, leak checks and 500,000 authority differential cases pass.
The project retains 326 entries (318 unannotated).

## ART source cursors

The [ART report](art-source-cursors.md) removes all ten remaining ART candidates.
ART, route-selection and routing-property cases pass ordinary and sanitizer/leak
runs. The project retains 367 entries (359 unannotated).

## Route-trie finite counters

The [trie report](trie-counter-bounds.md) removes all 11 remaining trie candidates.
All trie, route-selection and routing-property cases pass normal and sanitizer/
leak runs. The project retains 377 entries (369 unannotated).

## Shared event-loop bounds

The [event-loop report](event-loop-bounds.md) removes all 23 remaining shared
loop candidates. Type, network, timer-model and health-probe suites pass ordinary
and sanitizer/leak runs. The project retains 388 entries (380 unannotated).

## Bounded counter operators and epoll arithmetic

The [counter/epoll report](counter-operators-epoll.md) adds checked range_int
steps and removes all 15 epoll candidates. Type/network sanitizer and native
CLI checks pass; six codegen pairs are identical. The project retains 411 entries.

## Parser scope, byte cursor and item counts

The [parser report](parser-counter-bounds.md) removes 11 candidates. All 1,804
configured frontend cases / 31,583 checks pass normal and sanitizer/leak runs
with all six compiler TUs freshly rebuilt. The project retains 426 entries.

## Main-program shard lifecycle bounds

The [main report](main-shard-bounds.md) removes all 15 remaining candidates in
the CLI. Normal and sanitizer lifecycle tests and the native no-C++/ELF check
pass. The project retains 437 entries.

## FlightLedger model bounds and proof consolidation

The [model report](flight-model-bounds.md) removes all 16 arithmetic candidates
and keeps the mandatory compile-time proof in one runtime source. Header-only
syntax time falls to about 31% of baseline on this host. All nine model cases
pass normal and sanitizer/leak runs; the project retains 452 entries.

## gRPC header and snapshot bounds

The [gRPC report](grpc-header-bounds.md) removes all 25 candidates in the
callback header. Its 119 cases pass normal and sanitizer/leak runs. The
project retains 468 entries.

## DNS and OAuth resource arithmetic

The [DNS/OAuth report](dns-oauth-bounds.md) removes all 26 candidates from
name cursors, compression/follow-up counters and resource/authorization
arithmetic. All 31 relevant cases pass normal and sanitizer/leak runs. The
project retains 493 entries.

## HTTP SIMD arithmetic domains

The [SIMD report](simd-bounds.md) removes all 167 candidates from six scanner
implementations. Scalar/SSE2/AVX2 pass differential and parser tests in normal
and sanitizer builds; all six targets pass syntax/plugin scans. The project
retains 519 entries.

## io_uring interval and cursor bounds

The [interval report](iouring-intervals.md) removes all 27 remaining io_uring
candidates. All 1,954 relevant cases pass normal and sanitizer/leak runs; the
project retains 686 entries.

## Retained body and arithmetic domains

The [body report](body-bounds.md) records 11 removals, a bounded response-body
member, typed interval checks and full-width checked/modulo operations. All
1,919 relevant cases pass normal and sanitizer/leak runs; 713 entries remain.

## io_uring local count bounds

The [count report](iouring-counts.md) records 19 removals in bounded local
counts and repeated copy-witness checks. The project retains 724 entries.

## Connection completion accounting

The [completion report](pending-bounds.md) records 16 unified decrement call
sites, 15 inventory removals and a full 1,766-case network pass. The project
retains 743 entries.

## Status and endpoint views

The [view report](view-bounds.md) records four candidate removals in health
bitmaps, buffer re-anchoring and I/O copy spans. The project retains 758 entries.

## Simulation engine bounds

The [simulator report](sim-bounds.md) records 39 removals, full-width checked
summary accounting and 75 passing tests in normal and sanitizer/leak runs.
The project inventory retains 762 entries.

## nginx source positions and spans

The [position report](nginx-positions.md) records all 19 remaining parser.cc
candidate removals. The project inventory retains 801 entries; API, CLI and
parser sanitizer/leak checks pass.

## nginx bounded path and body scans

The [scan report](nginx-scan.md) records 18 removals through bounded path and
quoted-body indices. The inventory retains 820 entries; API, CLI and parser
sanitizer/leak checks pass.

## Regex scratch index ranges

The [index report](regex-index.md) records seven bounded hash-table arithmetic
removals, with 838 project inventory entries remaining and a clean 762-case
JIT sanitizer/leak run.

## JIT test leak cleanup

The [cleanup report](jit-leak-cleanup.md) resolves the earlier LLVM/libgcc leak
finding through explicit engine shutdown and compiler object ownership in
eight tests. All 762 JIT cases now pass the instrumented leak-check run.

## JIT Cookie, string and counter bounds

The [helper span audit](jit-helper-spans.md) records 23 removals, native helper
sanitizer results and a broader LeakSanitizer finding reproduced on the input.
[Operator coordinates](jit-helper-span-sites.json)

## JIT query views and occurrence counts

The [query audit](jit-query-ranges.md) shares bounded request-target scanning
and admits occurrence counts before ABI publication. [Operator coordinates](jit-query-sites.json)

## nginx full-width source addresses

The [address audit](converter-addresses.md) checks source-base subtraction and
address addition. The converter's configured native arithmetic inventory is
empty. [Operator coordinates](converter-address-sites.json)

## nginx directive and delimiter positions

The [delimiter audit](converter-delimiters.md) checks keyword ends and previous
bytes before source access. [Operator coordinates](converter-delimiter-sites.json)

## nginx source cursor publication

The [cursor audit](converter-cursors.md) checks successors before compact
position updates and retains bounds through IPv4 and timeout parsing.
[Operator coordinates](converter-cursor-sites.json)

## nginx source spans

The [converter span audit](converter-spans.md) widens offset predicates and
bounds path indices. [Operator coordinates](converter-span-sites.json)

## Analyzer counts and offsets

The [analyzer audit](analyzer-counts.md) covers 153 removed positions and
the 17 remaining constant-folding operations in the Clang integer inventory.
[Operator coordinates and source hashes](analyzer-sites.json)

## 2026-12-17 scoped checkpoint

The [December 17 checkpoint](checkpoint-2026-12-17.md) records the post-rebase
inventory scope, hosted results for the audited input, and two checked RIR
call-liveness cursors.

## 2026-12-15 scoped checkpoint

The December 15 checkpoint is [23630741 evidence](checkpoint-2026-12-15.md)
with machine-readable provenance in [checkpoint-2026-12-15.json](checkpoint-2026-12-15.json).
It records 35 selected, ancestor-verified batches at checkpoint
`23630741d96365147e2a4b0d12ea34fd35e84ca0`, against baseline
`ff50da930a10c334c92752ac39ffa6dfb770779f`. The report is intentionally
scoped: lexical inventories are not vulnerability counts, and historical test
reports are not represented as a fresh full-project or CI rerun.

The [2026-12-14 checkpoint](checkpoint-2026-12-14.md) and its
[JSON provenance](checkpoint-2026-12-14.json) are immutable historical evidence;
the new report records only the eight selected batches added after that
checkpoint.

## 2026-12-14 historical scoped checkpoint

The historical scoped checkpoint was [324dbbe3 evidence](checkpoint-2026-12-14.md)
with machine-readable provenance in [checkpoint-2026-12-14.json](checkpoint-2026-12-14.json).
It records 27 selected, ancestor-verified batches at checkpoint
`324dbbe3bfbb1fbe3d45a2d1a842b8c82364f248`, against baseline
`ff50da930a10c334c92752ac39ffa6dfb770779f`. The report is intentionally
scoped: lexical inventories are not vulnerability counts, and historical test
reports are not represented as a fresh full-project or CI rerun.

## Historical inventory snapshot

The following paragraphs are historical report statements, not current
checkpoint totals. The member-step counts and empty-inventory statements below
are attributed to their historical reports and matcher limits. The [MIR block
plans and loop indices](mir-counts.txt) report
was verified at base `4c28b5bebf05e524b93f31ef3de6ce023a24bad7` as 2269
positions before its later 2056 inventory update. The checkpoint does not
claim a current whole-project remaining count: counts are unique diagnostic
source positions, not vulnerabilities or template instantiations.

The compiler pilot at the checkpoint is limited to tuple argument/metadata
slots, forward-preflight block/timeout counting, and flat struct-field
equality traversal. The `expand_hir_flat_shape` raw-shape loop remains
pending; generic lookup groups are also outside this checkpoint.

Historical member-step tracking now has 250 remaining positions (195 `++`,
55 `--`). The historical verification/model purpose group is zero. Other
runtime and compiler arithmetic remains open. The native arithmetic inventories
for `include/rut/harness/`, `src/harness/`, `traffic_replay.h` and
`src/runtime/access_log.cc` are empty.
The runtime key extractor and common rate-limit specification inventories are
also empty, as are `uri_normalize.h`, `response_read_deadline.h` and `http_tokens.cc`.

The WebSocket reports cover handshake validation, subprotocol selection,
extension formatting, in-place header rewrites and partial frame handling.
The native inventories for `ws_handshake.cc`, `ws_extensions.cc`,
`ws_terminate.cc`, `ws_frame.cc`, `ws_h2.cc` and `callbacks_h1_ws_h2.h` are
empty. The bridge batch removed 12 unannotated sites and one annotated shift.
The HTTP/2 connection and HTTP/1 parser batches cleared the inventories for
`http2_conn.cc` and `http_parser.cc`.

Each report records its base commit, scope, validation and limits. Its archive
contains reproducible commands, inventories and logs; the manifest records file
sizes and SHA-256 hashes. Earlier reports retain their historical counts.

## Migration reports

| Report | Evidence archive | Hash manifest |
| --- | --- | --- |
| [mir-counts](mir-counts.txt) | [tar.gz](mir-counts.tar.gz) | [JSON](mir-counts-manifest.json) |
| [compiler-indices](compiler-indices.txt) | [tar.gz](compiler-indices.tar.gz) | [JSON](compiler-indices-manifest.json) |
| [drain-response-ranges](drain-response-ranges.txt) | [tar.gz](drain-response-ranges.tar.gz) | [JSON](drain-response-ranges-manifest.json) |
| [request-policy-ranges](request-policy-ranges.txt) | [tar.gz](request-policy-ranges.tar.gz) | [JSON](request-policy-ranges-manifest.json) |
| [request-rewrite-ranges](request-rewrite-ranges.txt) | [tar.gz](request-rewrite-ranges.tar.gz) | [JSON](request-rewrite-ranges-manifest.json) |
| [response-rewrite-ranges](response-rewrite-ranges.txt) | [tar.gz](response-rewrite-ranges.tar.gz) | [JSON](response-rewrite-ranges-manifest.json) |
| [request-progress-ranges](request-progress-ranges.txt) | [tar.gz](request-progress-ranges.tar.gz) | [JSON](request-progress-ranges-manifest.json) |
| [backend-ranges](backend-ranges.txt) | [tar.gz](backend-ranges.tar.gz) | [JSON](backend-ranges-manifest.json) |
| [hpack-ranges](hpack-ranges.txt) | [tar.gz](hpack-ranges.tar.gz) | [JSON](hpack-ranges-manifest.json) |
| [http-parser-ranges](http-parser-ranges.txt) | [tar.gz](http-parser-ranges.tar.gz) | [JSON](http-parser-ranges-manifest.json) |
| [h2-conn-ranges](h2-conn-ranges.txt) | [tar.gz](h2-conn-ranges.tar.gz) | [JSON](h2-conn-ranges-manifest.json) |
| [ws-bridge-ranges](ws-bridge-ranges.txt) | [tar.gz](ws-bridge-ranges.tar.gz) | [JSON](ws-bridge-ranges-manifest.json) |
| [ws-terminate-ranges](ws-terminate-ranges.txt) | [tar.gz](ws-terminate-ranges.tar.gz) | [JSON](ws-terminate-ranges-manifest.json) |
| [ws-extension-ranges](ws-extension-ranges.txt) | [tar.gz](ws-extension-ranges.tar.gz) | [JSON](ws-extension-ranges-manifest.json) |
| [ws-restrict-ranges](ws-restrict-ranges.txt) | [tar.gz](ws-restrict-ranges.tar.gz) | [JSON](ws-restrict-ranges-manifest.json) |
| [http-token-ranges](http-token-ranges.txt) | [tar.gz](http-token-ranges.tar.gz) | [JSON](http-token-ranges-manifest.json) |
| [access-log-ranges](access-log-ranges.txt) | [tar.gz](access-log-ranges.tar.gz) | [JSON](access-log-ranges-manifest.json) |
| [adapter-range-counts](adapter-range-counts.txt) | [tar.gz](adapter-range-counts.tar.gz) | [JSON](adapter-range-counts-manifest.json) |
| [automaton-range-walks](automaton-range-walks.txt) | [tar.gz](automaton-range-walks.tar.gz) | [JSON](automaton-range-walks-manifest.json) |
| [binary-guard-inference](binary-guard-inference.txt) | [tar.gz](binary-guard-inference.tar.gz) | [JSON](binary-guard-inference-manifest.json) |
| [bounded-format-counters](bounded-format-counters.txt) | [tar.gz](bounded-format-counters.tar.gz) | [JSON](bounded-format-counters-manifest.json) |
| [bounded-pool-indices](bounded-pool-indices.txt) | [tar.gz](bounded-pool-indices.tar.gz) | [JSON](bounded-pool-indices-manifest.json) |
| [connection-slot-counts](connection-slot-counts.txt) | [tar.gz](connection-slot-counts.tar.gz) | [JSON](connection-slot-counts-manifest.json) |
| [division-shifts](division-shifts.txt) | [tar.gz](division-shifts.tar.gz) | [JSON](division-shifts-manifest.json) |
| [environment-range-counts](environment-range-counts.txt) | [tar.gz](environment-range-counts.tar.gz) | [JSON](environment-range-counts-manifest.json) |
| [errno-constants](errno-constants.txt) | [tar.gz](errno-constants.tar.gz) | [JSON](errno-constants-manifest.json) |
| [error-representation](error-representation.txt) | [tar.gz](error-representation.tar.gz) | [JSON](error-representation-manifest.json) |
| [explorer-range-counts](explorer-range-counts.txt) | [tar.gz](explorer-range-counts.tar.gz) | [JSON](explorer-range-counts-manifest.json) |
| [fixedvec-counts](fixedvec-counts.txt) | [tar.gz](fixedvec-counts.tar.gz) | [JSON](fixedvec-counts-manifest.json) |
| [for-range-progression](for-range-progression.txt) | [tar.gz](for-range-progression.tar.gz) | [JSON](for-range-progression-manifest.json) |
| [function-range-walks](function-range-walks.txt) | [tar.gz](function-range-walks.tar.gz) | [JSON](function-range-walks-manifest.json) |
| [guard-range-rollback](guard-range-rollback.txt) | [tar.gz](guard-range-rollback.tar.gz) | [JSON](guard-range-rollback-manifest.json) |
| [guarded-negation](guarded-negation.txt) | [tar.gz](guarded-negation.tar.gz) | [JSON](guarded-negation-manifest.json) |
| [harness-bit-ranges](harness-bit-ranges.txt) | [tar.gz](harness-bit-ranges.tar.gz) | [JSON](harness-bit-ranges-manifest.json) |
| [health-range-counters](health-range-counters.txt) | [tar.gz](health-range-counters.tar.gz) | [JSON](health-range-counters-manifest.json) |
| [json-range-cursors](json-range-cursors.txt) | [tar.gz](json-range-cursors.tar.gz) | [JSON](json-range-cursors-manifest.json) |
| [lambda-range-counters](lambda-range-counters.txt) | [tar.gz](lambda-range-counters.tar.gz) | [JSON](lambda-range-counters-manifest.json) |
| [member-range-fields](member-range-fields.txt) | [tar.gz](member-range-fields.tar.gz) | [JSON](member-range-fields-manifest.json) |
| [node-regex-counts](node-regex-counts.txt) | [tar.gz](node-regex-counts.tar.gz) | [JSON](node-regex-counts-manifest.json) |
| [parser-range-position](parser-range-position.txt) | [tar.gz](parser-range-position.tar.gz) | [JSON](parser-range-position-manifest.json) |
| [policy-byte-plans](policy-byte-plans.txt) | [tar.gz](policy-byte-plans.tar.gz) | [JSON](policy-byte-plans-manifest.json) |
| [protocol-builder-ranges](protocol-builder-ranges.txt) | [tar.gz](protocol-builder-ranges.tar.gz) | [JSON](protocol-builder-ranges-manifest.json) |
| [range-intermediates-and-counts](range-intermediates-and-counts.txt) | [tar.gz](range-intermediates-and-counts.tar.gz) | [JSON](range-intermediates-and-counts-manifest.json) |
| [range-loop-migration](range-loop-migration.txt) | [tar.gz](range-loop-migration.tar.gz) | [JSON](range-loop-migration-manifest.json) |
| [rate-spec-counts](rate-spec-counts.txt) | [tar.gz](rate-spec-counts.tar.gz) | [JSON](rate-spec-counts-manifest.json) |
| [rate-key-ranges](rate-key-ranges.txt) | [tar.gz](rate-key-ranges.tar.gz) | [JSON](rate-key-ranges-manifest.json) |
| [response-frame-ranges](response-frame-ranges.txt) | [tar.gz](response-frame-ranges.tar.gz) | [JSON](response-frame-ranges-manifest.json) |
| [response-header-ranges](response-header-ranges.txt) | [tar.gz](response-header-ranges.tar.gz) | [JSON](response-header-ranges-manifest.json) |
| [replay-range-counts](replay-range-counts.txt) | [tar.gz](replay-range-counts.tar.gz) | [JSON](replay-range-counts-manifest.json) |
| [remaining-operators](remaining-operators.txt) | [tar.gz](remaining-operators.tar.gz) | [JSON](remaining-operators-manifest.json) |
| [remaining-step-categories](remaining-step-categories.txt) | [tar.gz](remaining-step-categories.tar.gz) | [JSON](remaining-step-categories-manifest.json) |
| [resource-pool-counts](resource-pool-counts.txt) | [tar.gz](resource-pool-counts.tar.gz) | [JSON](resource-pool-counts-manifest.json) |
| [response-policy-counts](response-policy-counts.txt) | [tar.gz](response-policy-counts.tar.gz) | [JSON](response-policy-counts-manifest.json) |
| [rir-builder-counts](rir-builder-counts.txt) | [tar.gz](rir-builder-counts.tar.gz) | [JSON](rir-builder-counts-manifest.json) |
| [route-byte-pools](route-byte-pools.txt) | [tar.gz](route-byte-pools.tar.gz) | [JSON](route-byte-pools-manifest.json) |
| [route-descriptor-counts](route-descriptor-counts.txt) | [tar.gz](route-descriptor-counts.tar.gz) | [JSON](route-descriptor-counts-manifest.json) |
| [route-registration-ranges](route-registration-ranges.txt) | [tar.gz](route-registration-ranges.tar.gz) | [JSON](route-registration-ranges-manifest.json) |
| [route-table-final-counters](route-table-final-counters.txt) | [tar.gz](route-table-final-counters.tar.gz) | [JSON](route-table-final-counters-manifest.json) |
| [selector-table-counts](selector-table-counts.txt) | [tar.gz](selector-table-counts.tar.gz) | [JSON](selector-table-counts-manifest.json) |
| [signed-magnitude-range](signed-magnitude-range.txt) | [tar.gz](signed-magnitude-range.tar.gz) | [JSON](signed-magnitude-range-manifest.json) |
| [unary-negation](unary-negation.txt) | [tar.gz](unary-negation.tar.gz) | [JSON](unary-negation-manifest.json) |
| [unproved-arithmetic](unproved-arithmetic.txt) | [tar.gz](unproved-arithmetic.tar.gz) | [JSON](unproved-arithmetic-manifest.json) |
| [uri-range-counts](uri-range-counts.txt) | [tar.gz](uri-range-counts.tar.gz) | [JSON](uri-range-counts-manifest.json) |

## Classification and prior PR details

The [historical PR description](pr-description-through-function-verification.md)
preserves the full CI/gate review and per-stage explanations through function/
module verification. The active PR now provides an overview and links here.

Other classification and inspection artifacts:

- [compound-step-gate.txt](compound-step-gate.txt)
- [loop-step-gate.txt](loop-step-gate.txt)
- [remaining-member-categories.csv](remaining-member-categories.csv)
- [remaining-member-categories.md](remaining-member-categories.md)
- [remaining-proof-patterns.txt](remaining-proof-patterns.txt)
- [review.txt](review.txt)
- [step-proof.txt](step-proof.txt)
- [unary-negation-remaining.txt](unary-negation-remaining.txt)
