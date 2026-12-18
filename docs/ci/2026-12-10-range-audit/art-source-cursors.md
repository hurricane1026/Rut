# ART source cursor arithmetic

Base: `4821ca1f2` (full base identity in sites.json).

All ten remaining ART arithmetic candidates are replaced with bounded source/edge
cursors. Insertion tracks an absolute source cursor separately from the matched
edge count. Matching computes one checked end before comparing the borrowed edge
span with Str::eq. Every end-addition operand is a nonnegative i64 range widened
to u64, so their sum is at most UINT64_MAX-1 and cannot wrap. The sum is admitted
back into StrLength and checked against input length before forming the view.
Full source lengths, node layouts, pool ownership and prefix rules are preserved.

All 47 ART/configuration cases / 1,517 checks, 11 route-selection cases / 26
checks and 10 routing-property cases / 103 checks pass normal and ASan/UBSan/bounds
with leak detection. Tests cover splits of promoted Node48/256, pool exhaustion
rollback, maximum route counts, method rejection and segment-prefix boundaries.
The ART source and test TUs are freshly compiled, with the just-validated current
trie object; remaining runtime/JIT/compiler archives are reused Debug objects.

A no-C++-stdlib -O3 microbenchmark checks route IDs on two million lookups per
case, four/32 branches and 16/160-byte paths, five alternating before/after runs.
Median time ratios are about 1.000, 1.027, 1.009 and 1.018. This is a local smoke
measurement, not an end-to-end performance or CI speed claim. An earlier per-byte
checked approach was discarded after a material slowdown. Reproduction source,
raw timings and build configuration are archived.

Full integer endpoint fixtures and 150 production TUs plus configured SIMD/header
scans pass. Focus, width, changed-line formatting and zero-addition inventory
comparison pass; source and evidence hashes are verified.
