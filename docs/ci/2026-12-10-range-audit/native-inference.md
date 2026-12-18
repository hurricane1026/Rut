# Native intermediate bounds and guarded division

Base: `36fe864b82a67a578b9b22326ff1cc0124157d24`. Inventory 266 -> 254
(eight existing annotations, 246 unannotated), zero additions. Nine removals
are in integer_type.h; three occur in byte-identical production sources:
io_uring page remainder, parser throttle division and a JIT argument offset.
The sites file records every location. No per-function exemptions were added.

WideIntegerBits carries its high magnitude as [0,2^63), reconstructing all
128-bit patterns with safe native i128 intermediates. integer_fits validates
non-128 widths in [1,65) before shifting. Interval division retains its original
interval guard and adds an adjacent exact MIN128/-1 rejection. ABI, full input
domains, flags and partial results remain unchanged.

The generic gate retains const native local initializer bounds only when they
fit storage and actual computation types. It excludes parameter defaults,
references, volatile storage, dependent initializers and mutable snapshots.
Safe left-shift results may supply subsequent bounds only after proving the
count, sign and actual result width. Native division/remainder uses independent
zero and MIN/-1 exclusions on immutable, unescaped scalar operands. Direct
continue guards apply within their loop body, never from a completed nested
loop. Narrowing comparisons, mutation, address escape and partial or unrelated
guards retain diagnostics. Existing default-parameter negative fixtures caught
and prevented treating a parameter's default value as its actual value.

Validation: all arithmetic fixtures pass, including new positive and negative
cases; 103,308 generated guard endpoints and all 150 production TUs plus
configured headers/SIMD scans pass. Ordinary and ASan/UBSan/bounds/leak runs
agree on 1,000,000 full-width roundtrips, 417,605 interval cases and 1,265,302
fitting results (digest 873336189115608867). Both runs pass all 123 RIR tests /
15,440 checks. All six compiler TUs and the test TU are freshly compiled;
previously validated runtime objects and remaining Debug archives are reused,
so this is not a clean whole-project build. Ordinary linking initially lacked
copied runtime objects; the successful relink and test follow in the log.
Focus, width, changed-line format, exact inventory comparison and evidence
hashes pass. No whole-CI speed measurement is claimed for this batch.
