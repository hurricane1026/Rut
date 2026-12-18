# AST pool headroom, RIR profiles and configuration IDs

Base: `51c4d6ad6e15d2021fbab6a65e1cedb6df060a14`. Inventory 254 -> 237
(eight existing annotations, 229 unannotated), zero additions. All seventeen
candidates in the four modified headers are eliminated, without exemptions.

Three AST byte pools retain typed source lengths, current counts and remaining
capacity. Copying keeps typed indices through the terminal state and preserves
the owned, non-null empty body view. Password and HTTP/network profile counts
include the rejecting second/seventeenth event, with unchanged guard order;
network operand counts retain positivity through timeout predecessor lookup.
Verified configuration copies carry finite table indices and one-based IDs.
Pre-bound backend checks retain the preceding preflight limit, endpoint/weight
comparison order and destination layouts. Positive transform IDs retain their
full source domain. No public field type or ABI layout changes.

Validation: 30,000 baseline/current pool cases match results, lengths, pointer
positions, unchanged failure views and every pool byte, including null inputs,
empty/full pools, over-capacity counts and UINT32_MAX lengths. Ordinary and
ASan/UBSan/bounds with leak detection produce digest 13605018531850224984.
All 1,804 configured frontend cases / 31,583 checks pass the ordinary build.
A serial sanitizer/leak run passes the 94 relevant cases / 2,409 checks selected
by run-sanitizer.sh. An initial parallel sanitizer run was stopped because
frontend imports use fixed /tmp paths; its incomplete log is not a pass result.
All six compiler TUs, the verifier TU and test TU are freshly compiled; previously
validated runtime objects and other Debug archives are reused, not a clean
whole-project build. Full 103,308 endpoint fixtures, 150 production TUs and
configured header/SIMD scans pass. Focus, width, changed-line format, exact
inventory comparison and source/evidence hashes pass.
