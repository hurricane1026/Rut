# Analyzer counts, slots and source budgets

The input was `744c76e695655499a5f81e52b32ba61b3bd383bd`. This report
compares the Clang integer gate's native arithmetic inventory on Linux.
The separate runtime matcher and the December 17 lexical checkpoint cover
different sets of operations.

The analyzer inventory fell from 170 to 17 positions. The full inventory
went from 1,174 to 1,021, including eight proof annotations. Comparing file,
operator column, source text and diagnostic across the two scans found 153
removals and zero additions. The [site list](analyzer-sites.json) records
input coordinates for removed operators and final coordinates for the
remaining ones. Each coordinate uses a one-based line and byte column.

## What changed

- Forward counts now use `range_int::try_increment()`. The method requires
  an exclusive end representable in signed storage. It forms the successor
  in a wider interval and leaves the original value unchanged on rejection.
  Compile-time tests exercise the last valid step next to `INT64_MAX`.
- Checked iterators bound HIR lookups. Statement positions carry their
  successor bounds into recursive calls. Guard offsets use widened sums,
  and combined scopes admit each entry through `FixedVec::push`.
- Host and backend literals share one port parser. Regression tests cover
  eight backends, bit seven in the failover mask, the highest IPv4 address
  and port, invalid octets and ports, and oversized AST counts.
- Imported files and built-in Crypto share checked unsigned addition. The
  budget test starts at `UINT64_MAX` and verifies that rejection preserves
  the previously charged total.

## Remaining analyzer operations

The remaining sites use the compiler's 128-bit constant representation.
Narrowing these operands to `range_int` would discard valid values.
The following manual review leaves the sites visible in the inventory.

| Area | Positions | Boundary |
| --- | ---: | --- |
| Bitwise folding | 5 | Invalid counts take a fallback branch. Valid counts are below the operand width. Sign extension shifts by 128 minus a nonzero width. |
| Division and remainder | 2 | The zero divisor is rejected. For minus one, division uses checked subtraction and remainder returns zero. |
| Explicit wrapping | 7 | The 128-bit mask has a dedicated case. Unsigned arithmetic supplies the requested modular result. Sign restoration is limited to narrower signed types, whose unsigned magnitude fits signed 128-bit storage. |
| Integer type ranges | 3 | Zero width is rejected and signed 128 has a separate case. Remaining endpoints use widths from 8 through 64 in signed 128-bit storage. |

Both callers check integer operands before wrapping. The constant evaluator
now checks width before either folding branch. The width mapping lives in
[integer_type.h](../../../include/rut/compiler/integer_type.h).

## Local verification

The local Linux Debug build reused unchanged libraries from the input revision.
It recompiled the analyzer and both test translation units. All eight frontend
shards passed (1,804 tests and 31,583 checks), including an oversized statement
list rejected before the WebSocket and wait prescans. The type suite passed
42 tests and 205 checks. With address, undefined behavior and bounds sanitizers
on the analyzer, 42 selected tests passed 547 checks. The test harness and
other libraries used ordinary Debug objects.

The integer gate passed 103,308 fixtures and checked 149 production commands
and 331 commands for explicit casts. The runtime matcher reported zero
findings across 80 translation units. Changed-region formatting, explicit
32-bit types and whitespace checks passed. Hosted CI is outside this report.

[Validation archive](analyzer-counts.tar.gz) and [SHA-256 manifest](analyzer-manifest.json)
