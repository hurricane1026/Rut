# Native loader bounded transfer and framing arithmetic

Base: `b566e9e3849660a289befbc2fd933a42be835cf0`.

All 15 remaining native-loader arithmetic candidates are removed without
changing the artifact ABI, blob-size domain or one-GiB compiler artifact limit.

- Compiler path capacity is positive before reserving the terminator. Linux
  readlink counts must fit the remaining physical buffer.
- Child-process cancellation proves a positive PID before its negative group ID.
- Compiler output uses bounded 64-KiB chunks and positive read/write results
  within the requested room. Short transfer and EINTR/cancellation behavior
  retain the original cleanup path.
- A compile-time maximum for the fixed configuration prefix combines the header,
  route capacity, aligned metadata and full uint32 relocation/symbol/regex/plan
  counts. Prefix addition therefore fits i64; the blob size remains uint64.
  Each span end is admitted and checked before constructing its pointer.
- DNS copy length, regex handle publication and rebuilt route/cache counters
  retain their actual bounds. Handle count publishes after ownership storage,
  preserving partial-load cleanup. Regex database offsets and blob size remain
  uint64; immutable copies let the gate prove guarded unsigned subtraction.

Validation: all 118 configured native-program cases pass ordinary and
ASan/UBSan/bounds with leak detection. Check totals vary with existing lifecycle
polling and are recorded separately in the logs. Three JWT-group cases / 1,554
checks also pass in both builds. The current native loader/test TUs are freshly
compiled; validated current runtime/policy/decoder objects are linked explicitly.
Other compiler/JIT/helper archives and the adjacent compiler binary are reused.
This is scoped validation rather than a clean full-project rebuild.

A freshly compiled native CLI passes -nostdlib++/ELF dependency checks and the
one-/two-shard dynamic-port lifecycle tests. The production compiler-pipe script
passes 22 cases: startup modes, interrupts during header/body transfer, compiler
process-group reaping, malformed metadata, ABI mismatch, truncated artifact and
trailing bytes. It uses the current CLI with the pinned existing compiler.

The full gate passes 103,308 endpoint fixtures and 150 production TUs plus
configured SIMD/header profiles. Focus, width, changed-line format and exact
source/token inventory comparisons pass. Source/evidence hashes are verified.
