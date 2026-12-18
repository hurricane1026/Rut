# io_uring interval and cursor bounds

Input commit `13d7416cf17b7d740a21bb6d31c589276e6c2cd5`.

Deferred-receive scans retain connection-table word counts, a positive modulo
divisor and bounded ring budget. Body-pump word/lane ranges prove the connection
ID and first-bit mask. The remaining-mask expression excludes the current and
all previous lanes without shifting by 64; a compile-time contract verifies
equivalence for every lane.

Response-copy and progress checks use the shared nonnegative interval predicate.
Terminal-custody begin calculations share a checked full-i64 sum whose failed
result is not published. Initial-body lengths retain typed buffer/header bounds.
Combined-send eligibility and both physical staging lengths are admitted before
changing timer, send or origin ownership. Waiting-body equations use equivalent
interval checks instead of raw sums and differences.

Idle-trim owner/range/chunk positions carry their physical table capacities.
Per-tick examined/queued counters check bounded successors before publication;
partial syscall advice remains signed until its count is bounded. Existing
queue ordering, budget stops, batch/per-slice fallback, retirement and quarantine
behavior is preserved. DESIGN.md records the contracts. No field layout,
dependency, allocator, gate exemption or proof annotation changes.

All 27 remaining io_uring candidates are removed with zero additions; its
configured arithmetic inventory is empty. The project retains 686 entries,
comprising eight proof annotations and 678 unannotated candidates. The
[coordinates](iouring-interval-sites.json) record removed and remaining sites.

## Verification

The configured Debug compiler rebuilds network, arena, types, buffer-view and
idle-trim tests against the changed inline header, linking the preceding typed
body-chain and backend objects before existing runtime libraries. All 1,766
network cases pass 5,286,692 checks; 106 arena cases pass 1,878,397; 42 type cases
pass 205; five buffer-view cases pass 84; 35 idle-trim cases pass 6,464. Together
1,954 cases pass 7,171,842 checks. The same suites pass with address, undefined
behavior and bounds instrumentation on test translation units and the body-chain
implementation. Backend/other library objects use Debug builds. Leak detection
stays enabled, no suppression is used, and no sanitizer/leak report occurs.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. Header probes report zero changed-line arithmetic, result, address,
conversion, mixed-sign, nodiscard or parameter warnings. Changed-region
formatting, explicit 32-bit and whitespace checks pass. Hosted CI is outside
these local results. Further modules remain under audit.

The [archive](iouring-intervals.tar.gz) contains commands, logs and the all-lane
mask contract; the [manifest](iouring-interval-manifest.json) hashes source and
evidence.
