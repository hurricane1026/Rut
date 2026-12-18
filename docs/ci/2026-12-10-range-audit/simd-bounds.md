# HTTP SIMD arithmetic domains

Base: `f2cab26d68a4ef4b486e1a228a06d373653d940f`.

The six HTTP scanning implementations remove 167 native arithmetic candidates:
scalar 6, SSE2 33, AVX2 40, AVX512 31, NEON 39 and SVE 18.
The complete configured inventory falls from 686 to 519 entries: eight existing
proof annotations and 511 unannotated candidates. There are no added entries
and no new proof annotations, exemptions or relaxed diagnostics.

`scan_bounds.h` retains ranges for cursors, vector strides, lanes, look-ahead
positions and canonical markers. Input positions retain the full unsigned
32-bit domain. The internal cursor allows a final vector stride beyond the
input, including SVE predicated windows, without imposing a new input limit.
Each sum is statically representable; publication into a narrower cursor is
checked. Prefix masks accept only lanes below 64. Explicit unsigned modular
subtraction represents bit masks, including an empty prefix. NEON's nibble
position uses bounded division by four. Signed AVX2 movemask results retain
all 32 bits, including the high lane. Token-validation loops keep bounded
indices and wide cursors through address formation.

Verification:

- The full integer gate accepts 103,308 fixtures, 149 production commands,
  331 cast scans and all six HTTP SIMD target profiles. All changed arithmetic,
  address, conversion, nodiscard, mixed-sign and parameter checks pass.
- Focused plugin scans pass for all six targets and the new helper. Width and
  changed-region formatting checks pass.
- Separate baseline/current objects compare every returned offset and URI
  canonical output in 9,019,715 checks per executable. Scalar, SSE2 and AVX2
  pass both ordinary and ASan/UBSan/bounds builds. Cases include all 256 byte
  values in each lane, vector/tail boundaries, resumed header terminators,
  malformed data, empty inputs and UINT32_MAX out-of-span starting positions.
- Each of scalar, SSE2 and AVX2 passes all 230 HTTP parser cases / 3,968 checks,
  both ordinary and leak-enabled ASan/UBSan/bounds runs. Test and scanner
  translation units are instrumented; other linked runtime objects are Debug.
- Compile-time contracts cover maximum cursor advancement, unsigned high
  movemask bits, prefix lanes zero/63 and NEON nibble division.
- AVX512, NEON and SVE pass cross-target syntax/plugin checks. This host has
  no AVX512 or ARM hardware; no runtime results are claimed for them.

The archive includes reproducible differential and performance drivers, exact
base source snapshots and per-function timings. Microbenchmarks use alternating
baseline/current order, eight rounds and minimum time for 50,000 scans of an
8 KiB clean buffer. They cover only this workload on this shared host and are
not a throughput guarantee. An initial AVX2 regression was reduced by retaining
32-bit masks and a wide token cursor; the final per-path ratios are recorded
in the benchmark logs. No assume-based optimizer promises or unchecked casts
were added to recover performance.
