# io_uring bounded local counters

Input commit `971b5c18fcf7477a1c419dc63ea6d11c80278319`.

The five exact-header/date scans iterate through the parser's 64-header table
with checked_index_range and bounded match counts. Synchronous send nesting
admits a positive count before decrementing. Batch pin and owner counts retain
the fixed event-table capacity; deferred accepts and relay queue positions
retain their storage capacities. Relay calls carry the existing 16-call turn
budget. Deferred receive counts carry the connection-capacity bound. Compact
fields are published from statically representable range_int results.

Three positive response-copy predicates share matches_positive_copy_span, which
retains endpoint ranges instead of repeating raw differences. Health bitmap
word division now uses the existing divided_by template to transfer its precise
range without a second runtime admission. Existing ownership guards, saturation
fallbacks, queue ordering and copy-witness semantics are preserved. DESIGN.md
records the bounds; no field layout or dependency changes.

The inventory removes 19 positions with zero additions, reducing io_uring from
51 to 32 candidates. The project retains 724 entries: eight proof annotations
and 716 unannotated candidates. The [site list](iouring-count-sites.json) records
coordinates. No gate exceptions or proof annotations are added.

## Verification

The configured Debug compiler rebuilds network and buffer-view tests against
the changed inline headers. All 1,766 network tests pass 5,286,692 checks. All
five buffer-view cases pass 84 checks, including a leak-enabled address,
undefined behavior and bounds sanitizer build of that test translation unit and
its inline headers. Other translation units use Debug objects. No sanitizer or
leak report occurs and no suppression is used. Network assertion counts vary
with existing scheduling-dependent test paths; all cases pass.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. Header probes report zero changed-line arithmetic, result, address,
conversion, mixed-sign, nodiscard or parameter warnings. Changed-region
formatting, explicit 32-bit and whitespace checks pass. Hosted CI is outside
these local results. Further modules remain under audit.

The [archive](iouring-counts.tar.gz) contains commands and logs;
the [manifest](iouring-count-manifest.json) hashes source and evidence.
