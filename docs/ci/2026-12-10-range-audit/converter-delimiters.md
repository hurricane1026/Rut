# nginx directive and delimiter positions

Input commit `1e3a4293589aa5a8d5e7473d90c7d596af09670a`.

Keyword-end and delimiter positions now enter the full source-offset range
before source reads. `try_source_offset` forms a widened candidate, admits it
into `range_int`, and preserves the output on rejection. The caller returns
through its existing syntax-error path. This covers location, listen,
proxy_pass, timeout, response status, body quotes and hidden-header delimiters.
A validated brace slot supplies the following gap position. Header-name and
response-body capacities bound the remaining length additions.

The Clang integer inventory removes 42 converter positions with zero
additions. Converter candidates drop from 57 to 15. The project
inventory drops from 954 to 912, including eight annotations and 904
unannotated candidates. The [coordinate list](converter-delimiter-sites.json)
records removed input positions and remaining output positions.

The remaining converter operations are reviewed separately. Full-width machine
addresses retain their existing provenance checks. Their representation exceeds
the signed storage range of range_int, so this batch preserves those arithmetic
operations in the candidate inventory. No broad safety claim follows from the
empty changed-lines gate.

## Verification

The Linux Debug build recompiles converter.cc and relinks the API test suite,
CLI and CLI test harness against input-build objects and libraries. The API
suite passes 194 cases and 20,101 checks. The CLI suite passes 13
cases and 304 checks against the newly linked converter. With address,
undefined behavior and bounds sanitizers on converter.cc, the API suite passes
194 cases and 20,101 checks. Leak detection stays enabled. Other
translation units use ordinary Debug objects. The tests include forged spans,
comment boundaries, maximum endpoints, quoted bodies and directive delimiters.

The full integer gate passes 103,308 fixtures, 149 production compilation
commands and 331 commands for casts. Changed arithmetic, conversions, checked
results, mixed-sign comparisons, parameters, fields and nodiscard checks pass.
The fixed-width, changed-region format and whitespace checks pass. Hosted CI
is outside this report. The whole-project audit continues.

[Validation archive](converter-delimiters.tar.gz) and [SHA-256 manifest](converter-delimiter-manifest.json)
