# Cache cursors, finite key sets and explicit modulo protocols

Base: `e1372fdb2ef904cec46cc9495cccb05c041d1615`. Inventory 164 -> 150:
eight existing annotations, 142 unannotated candidates, fourteen removed, zero
additions. All configured candidates in these three production files are cleared.

HTTP-cache directive/token cursors carry full nonnegative i64 string lengths,
including one-past positions, without shortening accepted inputs. Host counts
retain the parser's physical header bound. Buffered response length first admits
both nonnegative bounded operands, then adds typed values and admits the total;
no potentially overflowing native sum is formed before validation. The admitted
relation is equivalent to the old guarded subtraction-based limit.

JWKS scanning carries its sixteen-entry terminal count separately from [0,16)
array slots. Actual array access uses compile-time .at() bounds; duplicate and
selection/failure behavior is preserved. EC base64 accumulation, FNV/multiply
hashes and clock-derived seed mixing deliberately discard unsigned high bits:
reuse existing unsigned-only wrapping helpers and retain full u64 domains.
Seqlock birth/publication generations use explicit native-u32 wrapping addition,
retaining odd/even rollover, memory orders, descriptor stores and owner ordering.
No public/native layout, library/dependency or annotation changes.

The exact baseline/current implementation bodies pass 100,000 parser/hash/
coordinate comparisons, 60 registry publications (including u32 rollover), 28
response metadata endpoints and 72 actual JWKS imports across empty, one, sixteen,
seventeen and duplicate-key cases. Ordinary and ASan/UBSan/bounds/leak runs agree
on digest 10164898237671006671. Full suites pass in both configurations: cache
table 12 cases / 62 checks, HTTP cache 17 / 153, EC public key 9 / 714.

HTTP cache, EC public key, callbacks and selected test TUs are freshly compiled;
other compiler/runtime/verifier dependency objects and native/OpenSSL archives
reuse previously validated builds. Crypto internals in the linked native archive
are not newly sanitizer-instrumented; actual changed C++ methods and independent
probe bodies are instrumented. This is not a clean whole-project build, new
network/JIT suite or TSAN run. Full 103,308 endpoint guards, 150 production TUs,
configured header/SIMD scans, signed-buffer, conversion/result/address gates,
width and changed-line format checks pass, with full-gate exit zero. Exact
inventory deltas and archived source/evidence SHA-256 hashes are verified.
