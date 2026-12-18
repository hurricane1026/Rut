# Parser domains and explicit 128-bit modulo arithmetic

Base: `356c199e4510f4362087f2f6a5207561a2c21aaf`. Inventory 204 -> 188
(eight existing annotations, 180 unannotated), zero additions. All thirteen
parser candidates and three wrapping-fold candidates are removed.

Literal radix [2,17), typed byte-unit helper results, admitted positive divisors,
decimal tuple slots, status bitmap indices/bits and IPv4 prefix/octet composition
retain their finite domains. Duration suffixes use a typed cursor and bounded
slice. Preserve lexer spellings, diagnostic/failure ordering and complete integer
domains. Throttle totals retain full-u32 amounts times 1 GiB (up to nearly 2^62)
before division, rather than imposing a 4 GiB total limit. A new end-to-end
regression covers both 5 GiB / 5 seconds and UINT32_MAX GiB / UINT32_MAX seconds,
each lowering to 1 GiB/s; no syntax or language behavior changes.

Negative-literal bit encoding and existing language wrapping operations require
modulo 2^128. The existing unsigned-only wrapping helpers now admit unsigned
__int128, using the same overflow builtins; signed types remain excluded. This
preserves bit patterns without adding exemptions or using modulo for counters.
Exact/checked arithmetic remains unchanged. The language card was reviewed;
its supported spellings and Swift-exact behavior remain the same.

Validation: constexpr zero/extreme and signed-rejection checks, one million
full-width add/sub/mul triples and ASan/UBSan/bounds/leak runs agree (digest
3063615419797047523). The ordinary -O3 function bodies are byte-identical to
native unsigned128 add/sub/mul. Selected frontend groups pass ordinary/sanitized:
21 numeric/units/tuple/IPv4/health/throttle cases / 573 checks (including the new
boundary case); 20 range/wrapping/overflow cases / 647; all 45 common-type cases /
251. Selector groups can overlap; these are not a distinct-case total. Selectors
are split into groups because the runner accepts at most eight per invocation.
Normal and sanitizer variants run serially.

Parser/analyzer and relevant test TUs are freshly compiled; earlier validated
other compiler/runtime/verifier objects and Debug archives are reused, not a
clean whole-project build. Full 103,308 guard endpoints, 150 production TUs and
configured header/SIMD scans pass. Focus includes integer conversion checking;
width, changed-line format, exact inventory comparison and evidence hashes pass.
No new dependencies, ABI fields, annotations or function-name exemptions.
