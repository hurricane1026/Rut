# Scoped range-audit checkpoint

Status: draft tracked scoped report, not completion. This report is the
2026-12-15 delta from the immutable [2026-12-14 checkpoint](checkpoint-2026-12-14.md).
Current checkpoint: `23630741d96365147e2a4b0d12ea34fd35e84ca0`; baseline:
`ff50da930a10c334c92752ac39ffa6dfb770779f`. All 35 selected commits are
ancestor-verified; rows 001--027 remain in the prior report, and rows 028--035
are the eight selected batches added after it. Historical validation is not a
new full-project or CI rerun.

## Delta rows 028--035

| Commit | Exact production path(s) | Scoped operation, bound, and failure contract | Validation provenance |
| --- | --- | --- | --- |
| `a61606656ccc` | `include/rut/runtime/format_integer.h` | constexpr decimal buffer-size countdown; decimal value MIN..0; positive divisor 10 quotient remains in the original range; 19 nonzero iterations plus initial slot gives size 20; typed quotient preserves 20/40 contracts and avoids MIN/-1 | worker/root independent4tests470701;staticassert20/40;format/diff/signature;root targetedheader arithmeticplugin no diagnostics onchangedcountdownlines |
| `33943d40276f` | `src/runtime/hash.cc` | hash digest-parts span traversal; count 0..16 checked before parts/spans reads; body slots 0..15 and terminal 16 never indexed; invalid count/null nonzero leaves output_len zero while empty/null zero and crypto failures retain legacy behavior | worker/root5tests685checks;16distinct/lastmutation/empty for6algorithms2modes;canaryoutputlen0;format/diff/signature |
| `095360924061` | `include/rut/common/utf8.h` | UTF-8 continuation count and iteration; extra continuation count 1..3; checked body slots 0..2; truncation is rejected before continuation reads; invalid sequences return false and full-width input/pointer contracts remain | worker/root6tests2165243checks;exhaustivepayload/truncation/badcontinuation;format/diff/signature |
| `80781b53c76c` | `src/compiler/analyze.cc` | stable lookup symbols and bounded lookup loops; module functions 256, variants/structs/aliases/typealiases/imports/conformances/impls 64, protocols 32, methods/associated entries 8, generic protocols 4; factory failure preserves length/null/false/ambiguity/out-unchanged behavior | worker/root2tests17checks;workeractive9tests57checks;format/diff/signature |
| `82d67e6a1125` | `include/rut/common/checked_index_range.h; include/rut/runtime/consistent_hash.h` | typed range constants and checked iterator invariant; singleton 65 scaled by 2^32 remains representable; invalid factory input returns false/out unchanged and only impossible internal iterator invariant traps via RUT_TRAP | root/workertypes42/205;root/workerhash28/701131;freshplugin2headers noold2conversiondiag/rawtrap;format/diff/signatures |
| `eebdc2328371` | `src/compiler/mir_build.cc` | bounded count_extra root-arm, nested-arm, and guard loops; root/nested arms 0..7 and prelude guards 0..3; malformed metadata returns UnsupportedSyntax while valid BlockPlan overflow remains TooManyItems | root/workernewnested1/10;existingrecursive1/25worker;HIR8/4/0+MIRlowerinternalverify;format/diff/signatures |
| `ff6cc49502a0` | `src/compiler/mir_build.cc` | bounded type-shape scans and local index conversions; HIR shapes 512, MIR shapes 256, tuple slots 10, tuple args 8; corrupt source count/tuple shape returns UnsupportedSyntax before reads, MIR push 257 remains TooManyItems, invalid carrier remains false | root/workergroup3tests56checks incltuple38;normalrange_int_syntax_bounds_aliases_and_structural_equality1/43;format/diff/signature |
| `23630741d963` | `include/rut/runtime/io_uring_memlock.h` | io_uring_next_pow2; power 1..2^31 with exclusive endpoint 2^31+1; typed doubling next <=2^31 under the loop guard; checked update failure saturates at 2^31, with 0/1 ->1 and u32 max ->2^31 | root/worker13tests138checks andexistingconstexprendpoints;format/diff/signature;localpluginpowfunctionnoarithdiag |

The eight delta rows preserve the existing false/error contracts. Checked
factory or conversion failures occur before the associated array read; normal
terminal cursor failure is a documented loop break/return where the operation
requires a terminal state. The `io_uring_next_pow2` row was the only delta row
rerun at this checkpoint: its target passed 13 tests and 138 checks. Its
companion `round_up_page` proof is limited to unsigned modulus and checked
remaining-page arithmetic, not the whole header.

## Pending scope and non-claims

This checkpoint does not claim whole-project completion, a vulnerability count,
a remaining-count ratio, or CI status. The AST snapshot at base
`80781b53c76cd2cd222de53d198d9523a8d1a517` is scoped tool coverage, not a
vulnerability/current-remaining count; its policy failures were fixed locally
and are not a fresh full-AST pass at 236. The synthetic HIR shape-10 fixture is
not DSL ten-element tuple support, and does not prove shape-slot carrier, invalid
expand fallback, or graph acyclicity. The selected lookup symbols/loops and the
selected six type-shape scans are complete only within their explicit rows; this
does not claim all generic lookup or all shape traversal is closed. The
`format_integer` constexpr value/division review was resolved by `a616066...`
within the selected countdown scope. All other unselected arithmetic remains
open; this queue is not a completion definition.

Machine-readable stable IDs, current source blobs, ancestry, and validation
provenance are in [checkpoint-2026-12-15.json](checkpoint-2026-12-15.json).
