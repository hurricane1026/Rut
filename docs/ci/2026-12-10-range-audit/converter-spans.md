# nginx source spans and path positions

Input commit `cd5baf8acf27f123a5dfd317987c952b60dffe41`.

The converter uses byte offsets in borrowed source spans. Subtracting native
unsigned offsets can wrap before a validation predicate sees the result.
These predicates now subtract widened `range_int` operands. Incoherent span
ordering produces a signed difference. Stored span fields and source-address
provenance retain their existing representation and validation.

Both path validators use capacity-bound indices and carry the start of the
current segment in a range. The prefix profile still requires its final slash.
The exact profile still admits either final slash shape. Both reject empty
interior segments and dot segments. IPv4 digit counts use checked increments
with a maximum of three decimal digits.

The Clang integer inventory removed 48 converter positions with zero
additions. Converter candidates went from 124 to 76. The project
inventory went from 1,021 to 973, including eight proof annotations.
The remaining positions include full-width address provenance and source
cursor arithmetic and still need review. The [coordinate list](converter-span-sites.json)
records removed input positions and remaining output positions. These counts
refer to diagnostic locations.

## Verification

The local Linux Debug build recompiled the converter and the CLI test harness,
and linked unchanged libraries and CLI main objects from the input build.
The parser/converter suite passed 194 tests and 20,101 checks. The CLI suite
passed 13 tests and 304 checks against the newly linked converter executable.
Address, undefined behavior and bounds sanitizers instrumented converter.cc.
The instrumented run passed 194 tests and 20,101 checks. Other translation units
used ordinary Debug objects. Existing tests cover malformed source metadata,
capacity limits and excluded path shapes.

The first sanitizer run found 149,830,648 leaked bytes in seven allocations.
An instrumented build of the input converter reproduced the same leak. The
issue373 golden-output test retained its analyzed HIR without an owner. It now
uses the existing unique_ptr ownership pattern. The final sanitizer run leaves
leak detection enabled and reports no leak.

The full integer gate passed 103,308 fixtures and reported zero changed
arithmetic, conversion, mixed-sign, nodiscard and field violations. It covered
149 production and 331 explicit-cast compilation commands. The changed-region
format, fixed-width and whitespace checks passed. Hosted CI is outside this
report. The project-wide audit continues.

[Validation archive](converter-spans.tar.gz) and [SHA-256 manifest](converter-span-manifest.json)
