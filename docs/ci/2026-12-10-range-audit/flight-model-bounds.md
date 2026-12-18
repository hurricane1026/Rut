# FlightLedger model arithmetic and proof consolidation

Base: `d1c0c2a9d1055b29055567948326584aaf75746c`.

All 16 configured arithmetic candidates in the ledger header are removed.
The project inventory falls from 468 to 452 entries: eight existing proof
annotations and 444 unannotated candidates. No entries, proof annotations,
exemptions or relaxed diagnostics are added.

Lane codes admit [0,5), flags [0,2), full encodings [0,1000), and compressed
two-lane encodings [0,200); -1 remains the invalid sentinel. Intermediate
products/additions retain these types. BFS indices and queue elements carry
the state domain, and head/tail publication uses an admitted slot's successor.
A full queue rejects enqueue rather than overrunning. Traversal and liveness
checks remain intact.

The existing mandatory compile-time assertion moves to the unconditional
`rut_runtime` source `src/runtime/flight_ledger.cc`. The assertion still fails
the runtime build if the model proof fails. Its evaluation runs once instead
of once per including translation unit. No model transition or proof theorem
is removed. The verifier remains callable; the full three-lane runtime proof
still runs in the tests.

Verification:

- All nine model/lifecycle cases and 3,103 checks pass normal and leak-enabled
  ASan/UBSan/bounds runs. The test TU and response-body TU are instrumented;
  other linked runtime objects remain Debug.
- A new test enumerates all 1,000 legal lane/flag encodings, requires them to
  be bounded and unique, covers the full domain and rejects an invalid lane.
- A fresh JIT-disabled CMake configuration registers the proof exactly once
  under `rut_runtime`; its actual compile command successfully builds the TU.
  The object has no undefined symbols. Freestanding AArch64 syntax also
  executes and passes its compile-time proof. No full fresh runtime link is
  claimed for that configuration.
- The full integer gate passes 103,308 fixtures, 150 production commands and
  332 cast scans. Changed-line focus, both width checks and formatting pass.
- Eight alternating Clang syntax measurements compare the exact base header
  with the final header. Minimum final/base ratio is 0.314. Before moving the
  assertion, range migration alone increased this ratio to 2.706. The dedicated
  proof TU costs about 0.44 seconds once on this host. These are isolated header
  measurements under concurrent load, not a whole-CI throughput claim.

Complete logs, CMake proof registration, exact baseline header, measurements,
source delta and hash manifest accompany the reproduction scripts.
