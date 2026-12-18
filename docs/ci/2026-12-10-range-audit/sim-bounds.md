# Simulation engine arithmetic bounds

Input commit `9fb3ffd9437421a6b012d063f076aebb4644b3dd`.

Fixed strings now scan within their arrays. Route matching carries the pattern
capacity, path length, parameter positions and segment counters through
range_int arithmetic. Predecessors are nonnegative, successor and distance
calculations stay typed, and the static-precedence shift count carries its
[0,63) range. Existing query/fragment, prefix and parameter semantics remain.
Manifest cursors retain the admitted u32 file-size domain; token and record
counts check publication. Formatting uses a typed u32-domain cursor, reserves
the terminator and admits newline successors; duplicate string/name output
loops share the same implementation.

Capture summaries retain their full u64 domain. Existing checked arithmetic
helpers prevent count rollover without narrowing the ABI. Inconsistent
out-of-domain counts trap under the replay reader's existing convention.
Missing-entry reconciliation stages failed/total updates before publication.
Two new tests exercise exact UINT64_MAX results, idempotent reconciliation and
both classification/reconciliation overflow failures in child processes.
DESIGN.md records these contracts. No new runtime dependency or allocator is
introduced.

All 39 remaining simulate_engine.cc candidates are removed with zero inventory
additions. The project inventory falls from 801 to 762 entries, comprising eight
proof annotations and 754 unannotated candidates. The [site list](sim-bound-sites.json)
records coordinates. No new proof annotations or gate exemptions are added.

## Verification

The configured Debug build recompiles the simulator and tests, then relinks the
CLI and API suite against the current native helper object and existing library
set. Tests point their CLI subprocesses at the newly linked binary. All 75 cases
pass 710 checks. With address, undefined behavior and bounds sanitizers on
simulate_engine.cc, all 75 cases pass 710 checks with leak detection enabled.
Other translation units and CLI subprocesses use Debug objects. No sanitizer
or leak report is produced; two fatal diagnostics are expected by the overflow
child-process test. No suppression is used.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. The scoped production scan reports zero changed-line warnings. Direct
inspection of new test assertions emits framework assertion and libc wait-status
macro arithmetic diagnostics; these are recorded in focus.log, not treated as
production arithmetic candidates. Fixed-width, changed-region formatting and
whitespace checks pass. Hosted CI is outside these local results.

The [archive](sim-bounds.tar.gz) contains validation/build scripts and logs;
the [manifest](sim-bound-manifest.json) hashes source and evidence.
