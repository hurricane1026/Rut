# nginx bounded path and body scans

Input commit `faf4ed4c576d162779d234f5080c53db7079a649`.

Proxy replacement paths (128 bytes), proxy location paths (63), exact local
response paths (62) and access-log paths (255) carry checked_index_range
indices. Segment starts, differences and successor positions retain range_int
bounds until source access. Access-log scanning admits its existing virtual
separator at the endpoint through a wider range; short-circuiting keeps that
endpoint unread. Exact paths preserve their trailing slash and final dot-segment
rules. Existing path admission checks and byte grammar are unchanged.

Quoted local response bodies retain their existing 1–4093 byte limit. The
complete quoted length is admitted before constructing the body iterator;
opening and closing quotes are excluded, and terminal-space detection adds
two to a bounded body index. Internal spaces and all existing rejection rules
are preserved. DESIGN.md records these representation contracts.

The Clang inventory removes 18 raw operations (11 additions, five subtractions and two increments) with zero additions.
The project inventory decreases from 838 to 820 entries, including eight proof
annotations and 812 unannotated candidates. parser.cc retains 19 positions for
separate review. The [coordinates](nginx-scan-sites.json) record removed input
positions and remaining output positions. No gate exceptions or new proof
annotations are introduced.

## Verification

The configured Linux Debug build recompiles the nginx parser and converter,
then links the API tests, CLI and CLI test harness against the existing library
set. All 194 API tests pass 20,101 checks. All 13 CLI tests pass 304 checks
against the newly linked converter. With address, undefined behavior and bounds
sanitizers on parser.cc, all 194 API cases pass 20,101 checks with leak detection
enabled and no sanitizer report. Other translation units use Debug objects.
No sanitizer suppressions are used. Tests cover path/quote boundaries, maximum
lengths, malformed components, grammar rejection and generated output.

The complete integer gate passes 103,308 fixtures and configured production and
explicit-cast scans. Changed-line arithmetic, conversions, checked-result,
address, mixed-sign and nodiscard scans report no new warnings. Changed-region
formatting, explicit 32-bit and whitespace checks pass. Hosted CI is outside
these local results. The whole-project audit continues.

The [archive](nginx-scan.tar.gz) contains build/validation scripts, logs and
inventories. The [manifest](nginx-scan-manifest.json) hashes source and evidence.
