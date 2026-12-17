# JIT query views and occurrence counts

Input commit `52a9190535c5044e3d666d269680559e8f1cf44c`.

Request query lookup, occurrence selection, counting, collection and query-string
extraction share bounded request-target scanning. A position admits the full
unsigned 32-bit request-length domain. It advances with checked range_int
increments and publishes borrowed Str slices through the existing slice
validation. The shared scanner preserves empty values, fragments, duplicate
order, raw spelling and the earlier name-validation rules of each entry point.
It adds no allocation. QueryAll still allocates its result through its existing
arena after collecting bounded views.

The query occurrence count is bounded by its signed ABI return. A count that
cannot be represented returns the existing -1 failure value. Callback stop and
failure stay distinct through the caller's overflow flag. QueryAll rejects a
capacity failure as a whole. Header occurrence counters retain the parser's
64-header bound before publishing their existing ABI types. Public signatures
and stored representations remain unchanged.

The Clang integer inventory removes 29 positions with zero additions, including
18 increments, ten subtractions and one addition. runtime_helpers.cc candidates
drop from 63 to 34. The project inventory falls from 897 to 868, including
eight annotations and 860 unannotated candidates. The [coordinate list](jit-query-sites.json)
records removed input positions and remaining output positions. Cookie and
path fallback scanning, hash-table arithmetic and other helper operations
remain under review. Counts describe matched operator positions.

## Verification

The Linux Debug build recompiles runtime_helpers.cc and relinks test_jit
against existing input-build objects and libraries with LLVM/JIT enabled.
All four shards pass 762 tests and 69,209 checks. The unchanged
suite covers query fragments, duplicates, raw encoded spelling, empty values,
borrowed views, header selectors and generated handlers. With address,
undefined behavior and bounds sanitizers on runtime_helpers.cc, 28 selected
query/header tests pass 559 checks, with leak detection enabled. Other
translation units use ordinary Debug objects.

The full integer gate passes 103,308 fixtures, 149 production compilation
commands and 331 commands for explicit casts. Checked result, arithmetic,
conversion, address, parameter, field, mixed-sign and nodiscard checks pass.
The fixed-width, changed-region format and whitespace checks pass. Hosted CI
is outside this report. The whole-project audit remains open.

[Validation archive](jit-query-ranges.tar.gz) and [SHA-256 manifest](jit-query-manifest.json)
