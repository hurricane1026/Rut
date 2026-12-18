# nginx source cursor publication

Input commit `1b58aaef7274055bbd0c2184f7759a5d8afc60de`.

Stored source positions retain their unsigned 32-bit representation. Each
advance now admits the current position into `range_int`, checks the successor,
and publishes it only on success. Rejection preserves the previous position.
The gap scanner applies this to whitespace and comment scans. IPv4 endpoint
and listener scans use the same boundary, as do location delimiters and the
proxy endpoint scan. The helper deduces the stored type from its destination.

Source span lengths and IPv4 digit distances retain widened bounds through
comparison. The listener's assembled IPv4 address is bounded to the full
unsigned 32-bit range. Its next octet is formed by multiplying by 256 and
adding the validated byte, then admitted before publication. Timeout scanning
carries a typed source position, and its stop condition forms a widened
successor before comparison.

The Clang integer inventory removes 19 positions with zero additions.
Converter candidates decrease from 76 to 57. The project inventory
falls from 973 to 954, comprising eight annotations and 946
unannotated candidates. The [coordinate list](converter-cursor-sites.json)
records input positions for removed operators and final positions for those
still open. Remaining source-address and offset arithmetic needs review.

## Verification

The Linux Debug build recompiles converter.cc and relinks the API test suite,
CLI and CLI test harness against existing input-build objects and libraries.
The parser/converter suite passes 194 tests and 20,101 checks, and the CLI suite
passes 13 tests and 304 checks against the newly linked executable. Address,
undefined behavior and bounds sanitizers instrument converter.cc. Its run
passes 194 tests and 20,101 checks with leak detection enabled. Other translation
units use ordinary Debug objects. These suites include malformed spans,
comment gaps, maximum ports, IPv4 forms and exact location delimiters.

The integer gate passes 103,308 fixtures, 149 production compilation commands
and 331 commands for explicit casts. No changed arithmetic, result, conversion,
mixed-sign, parameter, field or nodiscard violations remain. The fixed-width,
changed-region format and whitespace checks pass. Hosted CI is outside this
report. The whole-project goal remains open.

[Validation archive](converter-cursors.tar.gz) and [SHA-256 manifest](converter-cursor-manifest.json)
