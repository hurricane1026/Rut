# C cleanup-loop proofs and bounded bit expressions

Base: `b9362b5154529bfc9855ebde0309219c27b2fc43`. Inventory 106 -> 94:
eight existing annotations, 86 unannotated candidates, twelve removed, zero
additions. All nine owned crypto_ec_math.c candidates are cleared. Three
unchanged-source proofs clear the two CPU affinity macro shifts and eBPF handoff
packing; no field/layout/API or third-party source changes.

A guarded For/While step can allow direct cleanup gotos only with no LabelStmt
anywhere inside the loop. Incoming labels, outer-switch case entries, indirect
jumps/asm-goto, escaped counters and intervening writes remain rejected. The
counter guard must still prove the update fits. Function and branch proofs keep
their existing stricter control-flow rule. This recognizes outgoing EC cleanup
paths without changing their code or allocation/cleanup order.

C comparisons/logical expressions are semantically zero or one even with int
storage. Enum/native conversions retain their existing fit checks. Unsigned
remainder by a constant nonzero divisor is bounded independently of numerator
aliases; zero, signed potentially-negative and oversized counts remain diagnostic.
Nonnegative OR uses a complete covering bit mask. max(a)|max(b) would be unsound:
operands each in [0,4] can produce 7. Inner operations remain independently checked.

Owned C glue uses an eight-bit counter for its fixed 32-byte coordinate copies,
so the complete counter type plus fixed offsets fits the promoted integer type.
Normalize both BN_is_bit_set calls before constructing the two-bit table index;
the pinned OpenSSL implementation returns a single masked bit or zero, verified
from its build source and recorded with a hash. Values and selection ordering
remain unchanged for every supported API result. No big-integer/curve algorithm,
public key encoding, external dependency or crypto library source is modified.

The default policy driver now verifies an explicit C11 fixture alongside the
C++23 fixture. Positive cleanup and boolean cases pass; incoming jumps, mutation,
outer-switch entry, unsafe remainder shifts and OR-bound counterexamples retain
warnings. Numeric probes check 65,536 exact OR prefix rectangles, 65,536 unsigned
remainders, 65,536 guarded byte steps, 64 boolean pairs and 46 real Clang C left/
right-shift functions, including zero and native-u64 extreme divisors.

Fresh C EC glue and relevant test TUs are compiled normally and with full ASan/
UBSan/bounds/leaks. Both suites pass: EC public key 9 cases / 714 checks; ES256
JWT 6 / 1,737. The signer fixture tool is freshly linked and initialized with EOF
input in both configurations; this is a startup smoke check, not a signer test
suite. Other validated C++ dependency objects and native crypto/OpenSSL archives
are reused. The changed C glue itself is instrumented; this is not whole-library
sanitizer, clean whole-project, timing/constant-time or TSAN validation.

Final full policy exits zero: 103,308 guard endpoints, 150 production TUs,
configured header/SIMD and all conversion/result/index/address/signed-buffer
checks. C/C++ fixtures, Python driver syntax, width/changed-line format, exact
inventory deltas and archived source/evidence hashes pass. No exemptions or new
proof annotations; remaining ++/-- candidates are in C++ code.
