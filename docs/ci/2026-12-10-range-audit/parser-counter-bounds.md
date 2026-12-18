# Parser scope, byte cursor and item arithmetic

Base: `be78903bd6339e5a81edb838bf9047e0c44efc0e`.

The 11 removed candidates comprise two delimiter-depth mutations, eight
byte-literal loop/escape advances and one route-group emitted count. The full
inventory falls from 437 to 426: eight existing proof annotations and 418
unannotated candidates. No entries, annotations, exemptions or relaxed gates
are added.

Delimiter depth uses the existing 6,144-token budget and restores the captured
prior range value on every scope exit. Literal decoding uses the existing
checked-index iterator across the full nonnegative i64 source-length domain.
Backslash advance checks EOF; hexadecimal decoding proves both digits before
advancing the iterator. This preserves truncated/invalid-escape error order
and decoded capacities, without narrowing valid source lengths. Route-group
counts retain the actual AST item-pool bound through publication. Grammar,
owned body storage, source limits and artifact versions are unchanged.

All 1,804 configured frontend cases / 31,583 checks pass normally and under
leak-enabled ASan/UBSan/bounds. Four disjoint framework shards cover every
registered test exactly once in each build; the archive verifies matching
normal/sanitized test-name sets and retains all eight process logs. All six
compiler TUs, the frontend test TU and response-body TU are instrumented;
remaining runtime/verifier/regex archives are the existing Debug build.

All six compiler TUs are rebuilt from current sources rather than mixing a
fresh parser with older compiler archive guards. The explicit route-statement
capacity-rejection regression also passes. To reproduce using the archived
scripts, compile the test TU with `build.py test_frontend.cc`, prepare the
runtime body/backend objects, then run `validate.py`.

The full gate passes 103,308 fixtures, 150 production commands and 332 cast
scans. Focused changed-line checks, both width scans and formatting pass.
The source delta, complete build/test logs, source hashes and archive manifest
accompany the reproduction scripts.
