# Connection completion count bounds

Input commit `453570b4dce9b5d38e2f9cd9b092552f5cd1864b`.

ConnectionBase already centralizes submitted-operation increments. A matching
record_completed_op now admits the positive pending count into [1,2^32),
subtracts one in range_int and publishes a result statically representable by
the stored u32 field. A violated internal positive-count precondition traps
before publication, following the submitted-count overflow convention.

All 15 io_uring decrements and the generic asynchronous dispatch decrement
use this operation. Existing zero-count, stale-event, ownership, quarantine,
fatal-error and close-ledger guards retain their order and behavior. This
changes no field layout and adds no allocation or dependency. DESIGN.md records
the contract. A small README correction describes the preceding bitmap/view
batch as two shifts and two subtractions.

The inventory removes 15 decrement positions with zero additions. The generic
dispatch decrement was already accepted by the gate; it is unified too.
io_uring retains 51 candidates for further review. The project retains 743
entries, comprising eight proof annotations and 735 unannotated candidates.
The [site list](pending-bound-sites.json) records coordinates. No gate exceptions
or new proof annotations are introduced.

## Verification

The configured Debug compiler rebuilds network and buffer-view tests against
the changed inline headers. All 1,766 network cases pass 5,286,731 checks,
covering asynchronous dispatch, stale/duplicate completions, TLS sends, splice,
close/cancel ownership, deadlines and reclamation. All five buffer-view cases
pass 84 checks. A leak-enabled address/undefined/bounds sanitizer build of the
buffer-view test translation unit and inline headers passes the same five cases
and 84 checks with no sanitizer/leak report. Other translation units use Debug
objects; no suppression is used.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. Header probes report zero changed-line arithmetic, result, address,
conversion, mixed-sign, nodiscard or parameter warnings. Changed-region
formatting, explicit 32-bit and whitespace checks pass. Hosted CI is outside
these local results. Subsequent batches continue the audit.

The [archive](pending-bounds.tar.gz) contains validation commands and logs;
the [manifest](pending-bound-manifest.json) hashes source and evidence.
