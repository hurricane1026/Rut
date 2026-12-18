# Bounded compiler and JIT emission domains

Base: `0a8c57c41aa37f5e8c0914648b1aee80392e8729`. Inventory 150 -> 123:
eight existing annotations, 115 unannotated candidates, twenty-seven removed,
zero additions. All configured candidates in lower_rir, compiler eBPF planning
and ART JIT codegen are cleared; jit_engine retains two native string-trim sites.

Lowering carries bounded transform/policy slots and six operand slots through
publication, with full-u32 function/block/local cursors. Local indices remain
typed until array access or a scalar API boundary. Successful PHI emission already
publishes Value::def_inst, so patch tables use that index without subtracting
one from the mutable instruction count. Header-pool error classification widens
before subtraction: an invalid over-capacity count now correctly means TooManyItems
rather than wrapping into an apparent allocation failure. Valid-input behavior,
public/native layouts and cleanup/publication order remain unchanged.

eBPF instruction look-ahead adds one as typed arithmetic; route/candidate counts
include the 128-route terminal state. JIT regex rollback admits positive full-u32
counts before deriving the last slot. LLVM context tracking admits its existing
64-slot index before publishing the increment and writing the context. ART method
and child switch counts carry finite capacities; edge chunks use bounded width,
byte iterators, packing shift and full-u32 path intermediates through LLVM
conversion. Existing physical endpoint checks and fallback behavior remain.

All 56 real verified RIR plan builds match old/current output fields and bytecode
(37 accepted, digest 9265451213921753356), ordinary and ASan/UBSan/bounds/leaks.
Exercise zero/one/two/sixteen/127/128/129 routes, static/forward/mixed, TLS, HTTP2,
appended WebSocket and rejection paths. The alternate big-endian ART packing
branch passes syntax/proof checks on this host; big-endian execution is not claimed.

Final ordinary JIT suite: 762 cases / 69065 checks,
including ART chunk comparisons, all bytes and guard pages. Final selected frontend
suite: 302 / 4824, ordinary and full
sanitizers, covering loops/lexical scopes, transforms, races and response headers.
Selected sanitized JIT suite: 31 / 2169
(ART, regex, loops, contexts and HTTP race selection). An earlier complete ordinary
frontend run passed 1805 / 31597 before the final local .index()/API extraction
refinement; retain its separate log rather than present it as a final-source run.

The extra JIT sanitizer run retains the previously documented compatibility
exception: only test_jit.cc disables UBSan function metadata checks, because JIT
entrypoints lack Clang's fn-8 metadata prefix. Changed generator/engine/lowering
TUs retain ASan/UBSan/bounds; generated machine code is not sanitizer-instrumented.
See the earlier JIT cardinality report for the baseline crash and disassembly.
Normal/sanitized frontend and JIT runs are serial because fixtures share paths.

Changed implementation and test TUs are freshly compiled; other previously
validated compiler/runtime/verifier dependency objects, native archives and LLVM
are reused. The eBPF cache normally disables that TU, so its standalone object is
compiled explicitly with the same compiler/header configuration. This is not a
clean whole-project rebuild, privileged BPF attach or whole-runtime sanitizer/TSAN
run. Final full gate exits zero: 103,308 guard endpoints, 150 production TUs and
configured headers/SIMD, conversion/result/address/index/signed-buffer checks.
Width, changed-line format, exact inventory deltas and archived source/evidence
SHA-256 hashes pass. No dependencies, language features or new annotations.
