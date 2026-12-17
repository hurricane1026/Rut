# JIT Cookie, path, string and counter bounds

Input commit `1bed60b3c11d45daeb5e56bcd7faa76acf2632f4`.

Cookie scanning and parser-fallback path extraction carry the full unsigned
32-bit request position range. Trimming trailing Cookie whitespace checks the
predecessor before reading it. Borrowed slices preserve Cookie duplicate and
unique lookup semantics. General string suffix and trim helpers retain their
full nonnegative i64 length domain and use checked Str slices, including
empty and overlong-needle behavior.

HTTP frame counts admit their existing signed upper bounds before charging
one or two calls. This preserves the previous lower-domain behavior and
admission order. Regex active-scan release admits a positive stored count
before decrementing under its existing mutex. Hash and JWT allocation budget
subtractions keep their output-length bounds until the unsigned comparison
with arena usage. No public ABI or stored field layout changes.

The Clang integer inventory removes 23 positions with zero additions.
runtime_helpers.cc candidates decrease from 34 to 11. Remaining operations
comprise seven hash-table index calculations, two shifts and two guarded
128-bit division/remainder sites. They remain open in the inventory. The
project inventory decreases from 868 to 845, including eight annotations
and 837 unannotated candidates. The [coordinate list](jit-helper-span-sites.json)
records input coordinates for removals and final coordinates for remaining
operators. Counts describe source matches.

## Verification

The configured Linux Debug build recompiles runtime_helpers.cc and relinks
test_jit with the existing LLVM/JIT library set. All four shards pass 762
cases and 69,489 checks. They exercise Cookie and path semantics,
string operations, HTTP call admission, hash/JWT budgets and regex lifetime.
The integer gate passes 103,308 fixtures, 149 production commands and 331
commands for explicit casts. Changed arithmetic, conversions, checked results,
addresses, parameters, fields, mixed signs and nodiscard checks pass. Format,
fixed-width and whitespace checks pass.

Address, undefined behavior and bounds sanitizers instrument runtime_helpers.cc.
The complete helpers suite passes 47 cases and 1,205 checks with
leak detection enabled. Other translation units use ordinary Debug objects.

The broader Cookie/path/string/hash/JWT/regex/HTTP selection passes all 68
case assertions (8,662 checks), but its process exits nonzero because
LeakSanitizer reports 1,039,170 bytes in 1,875 allocations. The reported stacks
include libgcc __register_frame and LLVM. Compiling the exact input helper
source with the same flags and library set reproduces the same byte and
allocation totals after all 68 assertions pass (8,578 checks).
This baseline finding remains unresolved. It has not been suppressed, and the
broader sanitizer execution is not reported as a clean pass. The archive
includes both logs and the baseline build command.

Hosted CI is outside this report. The whole-project audit continues.

[Validation archive](jit-helper-spans.tar.gz) and [SHA-256 manifest](jit-helper-span-manifest.json)
