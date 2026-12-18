# Analyzer folding widths and stable division exclusions

Base: `cefb49c93ee971774c1dddf524869558f694165e`. Inventory 178 -> 164:
eight existing annotations and 156 unannotated candidates, fourteen removed,
zero additions. All analyzer candidates are now proven by the configured gate.

Bitwise literal folds use typed widths [1,129) and shift counts [0,128).
The new dynamic overload of the existing unsigned wrapping-shift helper accepts
only count intervals wholly inside the physical operand width. Its compile-time
contract rejects signed operands, negative counts and an endpoint including the
word width. Full 128-bit modulo semantics, out-of-width shift results, sign
extension and output publication remain unchanged. Narrow wrapping folds and
integer type ranges admit [1,65), retaining their separate 128-bit branch;
sign normalization reuses checked subtraction. No public/native record changes.

The generic gate recognizes exclusion of either operand of the signed MIN/-1
exception, separately from the zero guard. Operand stability and conservative
control flow remain required. Division/modulo switch arms use a structured local
block so their zero guard dominates both operations without case-label bypass.
Fixtures retain warnings for wrong constants, operand mutation, partial exclusion
and a later label bypassing the zero test; valid guarded remainder, loop continue,
64/128-bit template instantiation and structured switch arms are accepted.
No source-name exemptions or new annotations.

One million each of bitwise folds, wrapping folds, integer type ranges and
dynamic shifts compare exact old/current function bodies, including full-width
random values and extrema. Ordinary and ASan/UBSan/bounds/leak runs agree on
digest 15871205413574709300. Optimized unsigned128 dynamic-shift function bodies
are byte-identical to the native shift. Five mandatory constexpr type/count
validators cover every valid count and zero/one/maximum values.

Selected frontend cases pass ordinary and full sanitizers: 24 cases / 443 checks;
all common-type cases pass: 46 / 256. Analyzer and relevant test TUs are freshly
compiled; other compiler/runtime/verifier objects and Debug archives reuse
previously validated builds. This is not a clean whole-project rebuild or new
JIT/network integration run. Full 103,308 endpoint guards, 150 production TUs,
configured headers/SIMD, conversion/checked-result/address gates, changed-line
format and explicit-width checks pass. Exact inventory comparison and archived
source/evidence SHA-256 hashes are verified.

The full audit also exposed two signed-buffer-index failures in the preceding
container batch's native helper lookup, whose policy log did not exit cleanly.
That earlier report's full-gate pass claim is superseded by this correction.
The helper loop now keeps a full-u32 typed cursor and extracts only .index();
lookup/table ABI and long-name rejection remain unchanged. Fresh helper and
native loader test TUs are compiled and their complete suite is rerun in both
ordinary and sanitizer/leak configurations. The final full gate must exit zero.
