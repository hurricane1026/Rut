# nginx full-width source addresses

Input commit `c8c5ea4fcadbc7724175d6c1745b124aa6f67a18`.

The converter's remaining 15 arithmetic candidates formed source bases or
source addresses. These use the full uintptr_t domain, which exceeds signed
range_int storage. This batch keeps that address representation and uses
checked native arithmetic. Source offsets remain bounded by range_int.

Each source-base subtraction returns a frontend error before using an
underflow result. Borrow-coherence checks return false on addition overflow.
Redirect authority and path addresses use range_constant offsets and checked
address addition before comparison. Their
frontend validators now explicitly carry nodiscard status. The trusted byte
reader admits its offset and checks address addition before forming a pointer.
An invalid offset or address at that point traps as a violation of the caller's
existing provenance and bounds contract. User-model errors still flow through
the surrounding validation paths.

The Clang inventory removes all 15 converter candidates with zero additions.
The converter's native arithmetic inventory is empty. The project inventory
falls from 912 to 897 entries, including eight annotations and 889 unannotated
candidates. The [coordinate list](converter-address-sites.json) records the
removed input positions and source hash. Other files remain open for review.
These counts refer to matched source operators.

## Verification

The local Linux Debug build recompiles converter.cc and relinks the API suite,
CLI and CLI harness against input-build objects and libraries. All 194 API
cases pass 20,101 checks. All 13 CLI cases pass 304 checks
against the newly linked executable. With address, undefined behavior and
bounds sanitizers on converter.cc, all 194 API cases pass 20,101
checks with leak detection enabled. Other translation units use ordinary
Debug objects. These suites exercise source-provenance rejection, borrowed
span validation, redirect subspans and converter output ownership.

The full integer gate passes 103,308 fixtures, 149 production compilation
commands and 331 commands for explicit casts. Checked result, arithmetic,
conversion, parameter, field, mixed-sign and nodiscard checks pass. Fixed-width,
changed-region formatting and whitespace checks pass. Hosted CI is outside
this report. An empty converter inventory covers this configured matcher and
provides no whole-project memory-safety proof.

[Validation archive](converter-addresses.tar.gz) and [SHA-256 manifest](converter-address-manifest.json)
