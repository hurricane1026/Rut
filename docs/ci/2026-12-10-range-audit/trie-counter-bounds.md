# Route-trie finite counters and source cursors

Base: `7adb60c0f9b1d9d6ec40b44d2a680aa57da9f19d`.

The 11 remaining route-trie candidates are replaced with typed child-movement,
path, capture and backtracking counters. Counts include terminal positions;
indices exclude the terminal before access. Full nonnegative i64 source positions
are preserved. Packed nodes and ABI fields retain their layout.

Insertion preserves rollback and parameter ordering. The DFS stack requires a
nonempty bounded count before pop/index subtraction. Child continuation retains
its one-past-last sentinel. Specificity shifts admit depths 1–63, preserving
the zero bit at depth 64. Streaming and backtracking captures preserve truncation
and deepest method-compatible winner semantics.

Validation: all 39 trie cases / 4,651 checks, 11 route-selection cases / 26 checks
and 10 routing-property cases / 103 checks pass ordinary and ASan/UBSan/bounds with
leak detection. Existing tests exercise maximum-depth capture/truncation,
parameter-child capacity, pool exhaustion rollback and deterministic/branching
transition. The route-trie source and test TUs are freshly compiled; other
runtime/JIT/compiler archive objects are reused Debug dependencies.

Full policy fixtures, 150 production TUs and configured header/SIMD scans pass;
changed-source focus, width and format checks pass. Token/source comparison
requires zero additions and binds removed sites to this file. Source/evidence
hashes are verified by the archived publisher.
