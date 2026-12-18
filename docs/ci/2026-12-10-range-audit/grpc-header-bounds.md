# gRPC header and snapshot bounds

Base: `11c87b3fa5566e939ed25a908d38f08bb66d1d96`.

All 25 configured arithmetic candidates in `callbacks_grpc.h` are removed.
The total inventory falls from 493 to 468 entries: eight existing proof
annotations and 460 unannotated candidates. There are zero added entries,
new annotations, exemptions or relaxed diagnostics.

Header filter accumulators retain their finite array domain. Append admits
a valid slot before storing and transfers its typed successor to the count.
Response mutations retain compaction cursors and positive counts through
removal. The helper accepts an actual fixed array and rejects capacities
outside its extent. The scalar count adapter publishes the final count even
on failure, preserving earlier successful mutations. No pointer caller or
external ABI uses this internal helper; repository-wide rg confirms all
callers pass fixed arrays. Tests cover negative, oversized and INT64_MAX
capacities without mutation, in addition to existing invalid-count cases.

Snapshot counters retain the stream-slot domain through insertion and bounded
iteration. This preserves all handle, generation and callback re-entry checks.
The opened-stream accumulator and access-log copy/look-ahead remain typed.
No connection or exchange layout, ownership or callback ordering changes.

All 119 gRPC/WebSocket cases pass in both builds: 19,803 checks normally and
19,420 checks under ASan/UBSan/bounds with leak detection (socket-driven check
counts vary). Both backend paths and failure/cancel/close scenarios run.
The test TU and response-body TU are instrumented; other linked objects remain
Debug. Existing compiler warnings are retained in the logs.

The full gate passes 103,308 fixtures, 149 production commands and 331 cast
scans. Focused changed-line diagnostics, both width checks and changed-region
formatting pass. The source delta and source/evidence hash manifest are
archived with the reproduction scripts and complete logs.
