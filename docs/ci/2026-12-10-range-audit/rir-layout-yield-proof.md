# RIR collected layouts and yield-heap proof bounds

Base: `4412cd051fe28bce6ab545b21fd71bf62f53f6e7`.

All nine remaining RIR header and seven yield-heap proof candidates are removed:
282 → 266 entries, including the same eight annotations (258 unannotated).
No additions, new exemptions, record-layout or language-semantic changes.

Collected-layout locals retain successful child limits (512 bytes, alignment
16, 16 strings). Mask/padding arithmetic and prospective sums retain wider
ranges before the existing rejection checks; both the boolean result and partial
failure output remain identical. Terminator lookup admits a positive full-u32
count before taking its predecessor.

The mandatory consteval yield-heap cancellation proof keeps every original
count/mask case, survivor-identity and min-heap-order assertion. Indices, masks,
retained counts and generations now carry finite domains. The production heap
algorithm and its header are unchanged; the proof TU is freshly compiled.

Validation: 100,000 baseline/current layout cases match result, partial width,
alignment and string counts, including recursive/cyclic type graphs, invalid
field counts, depth/null admission and primitive/composite types. Zero/single/
multiple-instruction terminator boundaries pass. Both ordinary and ASan/UBSan/
bounds with leak detection produce the same 25,179 accepted cases and digest.

All 123 RIR cases / 15,440 checks, 30 timer-model cases / 7,855,181 checks and
ten wait-scheduler cases / 3,846 checks pass normal and leak-enabled sanitizer.
All six compiler TUs and test TUs are freshly compiled; previously validated
runtime objects and remaining Debug dependencies are reused, not a clean full
project build. Full 103,308 endpoint fixtures, 150 production TUs and configured
header/SIMD scans pass, as do focus, width, changed-line format, exact inventory
comparison and source/evidence hashes.
