# Stable member guards and fixed compile-time domains

Base: `9cb3288c9b2167c0d726e61ba7c357f9c758ee04`. Inventory 123 -> 106:
eight existing annotations, 98 unannotated candidates, seventeen removed, zero
additions. Five are unchanged-source proofs: four guarded member decrements and
one byte-enum ABI packing shift. Remaining signed unary negation candidates are
zero in the configured inventory.

The generic gate accepts a positive member guard immediately followed by that
member's primitive decrement, with only single-statement braces/parentheses.
Object/field identity is structural, preserving implicit cast kinds/types and
CXX base paths. Reject volatile/call bases, different objects/fields, intervening
writes, negative-permitting tests, signed-to-unsigned comparison changes and
different diamond subobjects. Cast summaries include enum underlying storage
only when representable, so full-byte enum packing is bounded while wide or
negative-capable enum shifts remain diagnostic. No source-name exemptions.

checked_index_range::constant<Count>() rejects negative/over-capacity constants
at compile time. Wire/generation/send-target mandatory consteval proofs use exact
24/8/32-bit body indices. New compile-time contracts cover empty/full iteration,
invalid counts and INT64_MAX capacity. Ordinary proof objects have no imports;
sanitized ones import only ASan initialization/global registration. No new runtime
proof loop or public/native layout/dependency change.

Timer staging carries the complete signed-i64 sequence domain except the exhausted
maximum through typed addition, preserving coalescing/full/exhaustion ordering.
JWKS retries admit the full-u32 half range before doubling. Wide integer formatting
exposes its negative guard directly. RSA base64 accumulation retains explicit
unsigned wrapping-shift semantics. LLVM string trimming admits UINT32_MAX+1 for
one optional trailing NUL, then narrows through the native-u32 output boundary;
no representable output is excluded.

Boundary testing found an existing LLVM API precondition violation: all-zero i8
arrays may be ConstantAggregateZero despite LLVMIsConstantString returning true.
Calling LLVMGetAsString then reads an invalid representation. A minimal exact-body
baseline reproducer exits SIGSEGV; the new ConstantDataSequential/string checks
reject without changing outputs and pass ASan/UBSan/bounds/leaks. A permanent JIT
regression covers zero aggregates, integer constants and missing initializers after
a valid regex has already allocated a slot; check rollback, unchanged context count
and successful later compilation on the same engine.

Independent old/current checks agree on digest 9037098457968570756: 100,000 full-
i128 decimal formats, 800,000 retry transitions, 28 timer states, 2,048 real LLVM
constant-data strings and 14 trim metadata endpoints, ordinary and sanitized.
Timer probes include negative/native extrema, acknowledgements and full queues.
Positive string comparisons exclude invalid non-sequential representations; the
separate baseline-crash/current-rejection probe covers those explicitly.

Ordinary and ASan/UBSan/bounds/leak suites pass: types 46/256; integer formatting
5/470,994; public key 17/2,658; JWKS metadata 28/837; wait scheduler 10/3,846;
network 1,766/5,286,692; selected regex JIT 18/912, including the new rollback case.
Selected JIT retains the previously documented test-TU function-metadata sanitizer
exception; generated machine code is not instrumented. Changed implementation,
network/JIT and relevant test TUs are freshly compiled; other validated dependency
objects, native crypto/OpenSSL archives and LLVM reuse earlier builds. This is not
a clean whole-project rebuild, whole-library sanitizer or TSAN claim.

Final full gate exits zero: 103,308 guard endpoints, 150 production TUs, configured
headers/SIMD and all conversion/result/index/address/signed-buffer checks. Fixtures,
width/changed-line format, exact deltas and archived source/evidence hashes pass.
