# Regex scratch index range audit

Input commit `d52f80d4a25f923e249edb551c9361fbc3905e30`.

RegexScratchCache retains its compact u32 storage and existing power-of-two
index allocation. Index capacities carry [64,2^31], positions [0,2^31), and
probe counts [0,2^31] including the loop terminal state. Lookup adds the
bounded start and probe before applying the existing mask; their sum is at
most 2^32-1. Deletion-chain repair and reserve-time rehash similarly retain
position ranges through successor arithmetic. Masked positions are admitted
before indexing. Existing allocation failure, empty-table, load-factor,
mutex and resource ownership behavior is preserved.

Seven raw additions/subtractions disappear with zero inventory additions.
The project inventory falls from 845 to 838 entries, comprising eight proof
annotations and 830 unannotated candidates. runtime_helpers.cc retains four
candidates: two shifts and guarded 128-bit division/remainder. They remain
open for separate review. The [site list](regex-index-sites.json) records
removed input coordinates and remaining output coordinates. DESIGN.md records
the bounds contract. No gate exemptions or new proof annotations are added.

## Verification

The configured Debug compiler rebuilds runtime_helpers.cc and relinks the
JIT test executable using the current test object, including the preceding
leak cleanup. All 762 JIT cases pass 69,218 checks in four shards with
leak detection enabled and no sanitizer report. Address, undefined behavior
and bounds sanitizers instrument runtime_helpers.cc; other translation units
use Debug objects. No leak suppressions are used. Existing regex cases cover
65-handle cache growth, entry reuse, deletion/reinsertion, cross-thread pruning
and thread-exit cleanup.

The complete integer gate passes 103,308 fixtures and the configured production
and explicit-cast scans. Changed-line arithmetic, conversions, checked-result,
address, nodiscard and mixed-sign scans report no new warnings. Changed-region
formatting, explicit 32-bit and whitespace checks pass. Hosted CI is outside
these local results.

The [archive](regex-index.tar.gz) contains build and validation commands,
logs and inventories. The [manifest](regex-index-manifest.json) hashes the
archive members and final source files.
