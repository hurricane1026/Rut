# nginx source positions and compact spans

Input commit `7a07c9ec2a3188b06577a48f51a53f34d5b2a5f4`.

The lexer keeps its cursor and token start in [0,UINT32_MAX). Existing public
entry points reject source lengths at or above UINT32_MAX; the admitted range
therefore includes the final cursor. Every advance admits the successor before
publishing it. Token line/column parameters carry their full unsigned 32-bit
range until Span construction; stored compact fields and saturating line/column
behavior remain unchanged.

Canonical IPv4 parsing uses a [0,16] cursor for four at-most-three-digit octets
and their delimiters. Digit distances retain their ranges, and each base-256
address accumulation is admitted into [0,2^32) before the next octet. The
largest intermediate product fits i64. This retains leading-zero, empty-octet,
out-of-range and port rejection, including the full 255.255.255.255 endpoint.

The location counter carries its two-location ceiling. A shared checked quote
interior calculation handles log_format and local return spans. Redirect
subspans carry constant offsets through range arithmetic, and the complete
HTTP envelope admits its summed endpoint before compact publication. Existing
valid inputs preserve model bytes, diagnostics and generated output. Impossible
internal bound failures either reject the span or trap before cursor/count
publication. DESIGN.md records these contracts.

The Clang inventory removes all 19 remaining parser.cc positions with zero
additions. Its configured arithmetic candidate inventory is empty. The project
inventory decreases from 820 to 801 entries, including eight proof annotations
and 793 unannotated candidates. This is a source-match inventory result, not a
global memory-safety claim. The [site list](nginx-position-sites.json) records
input coordinates and final remaining positions. No gate exceptions or new
proof annotations are added.

## Verification

The configured Linux Debug build recompiles parser.cc and links API tests,
CLI and CLI tests using the current converter object and existing library set.
All 194 API cases pass 20,101 checks; all 13 CLI cases pass 304 checks against
the newly linked converter. With address, undefined behavior and bounds
sanitizers on parser.cc, all 194 API cases pass 20,101 checks with leak detection
enabled and no sanitizer report. Other translation units use Debug objects.
No leak suppression is used.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. Changed-line arithmetic, conversions, checked-result, address, mixed-sign,
nodiscard and parameter scans report no new warnings. Changed-region formatting,
explicit 32-bit and whitespace checks pass. Hosted CI is outside these local
results. The whole-project audit continues.

The [archive](nginx-positions.tar.gz) contains build and validation commands,
logs and inventories. The [manifest](nginx-position-manifest.json) hashes source
and evidence.
