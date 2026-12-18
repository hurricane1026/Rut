# Retained body and arithmetic domains

Input commit `f3ff80ac88df9b0ff931a82027c752c51e892a64`.

ResponseBodyChain::size now retains [0,kMaxBody] as range_int through append,
commit, consume and release. Its storage size and alignment match the previous
i64 field by static assertions. Typed front and combined-length accessors carry
physical u32 node extents and retained-body bounds into connection arithmetic;
existing scalar getters remain. Signed front differences preserve malformed
node-accounting rejection. Host counts use the 64-header bound, episode updates
carry their 24-bit ceiling, and saturated downstream request counting carries
the entire preceding i64 domain without changing field layout.

A shared nonnegative interval predicate admits endpoints before subtracting;
it serves response accounting and positive copy witnesses. Existing checked
arithmetic gains failure-preserving subtraction for full-width metrics.
Intentional PRNG left shifts use a modulo operation with a compile-time shift
distance constraint and the existing wrapping product. It preserves all u64
states. Clang 22 -O2 emits identical host instructions for old and new PRNGs.
No gate exceptions, proof annotations, allocator or dependencies are added.
DESIGN.md records the contracts.

Two arena tests previously assigned impossible logical sizes directly. Those
cases now verify setter rejection without mutation. Their malformed node-length,
offset and negative-request consumption cases remain. Compile-time tests cover
shift-width rejection, wrapping endpoints, checked subtraction preserving its
input on failure, and nonnegative intervals at INT64_MIN/MAX. Existing chain
consumption and pinned-receive static contracts still compile.

The inventory removes 11 positions with zero additions, leaving 713 project
entries: eight proof annotations and 705 unannotated candidates. ConnectionBase
has no remaining configured arithmetic candidates. io_uring retains 27 for
further review. The [site list](body-bound-sites.json) records coordinates.

## Verification

The configured Debug build recompiles body-chain implementation, io_uring
backend and relevant tests, and links them before existing runtime library
objects. All 1,766 network cases pass 5,286,692 checks; all 106 arena cases pass
1,878,397; 42 type cases pass 205; and five buffer-view cases pass 84. Together
1,919 cases pass 7,165,378 checks. The same suites pass with address, undefined
behavior and bounds instrumentation on those test translation units and
response_body_chain.cc. The io_uring backend and other library objects use
Debug builds. Leak detection stays enabled; no sanitizer/leak report or
suppression occurs.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. Scoped header/implementation probes report zero changed-line arithmetic,
result, address, conversion, mixed-sign, nodiscard or parameter warnings.
Changed-region formatting, explicit 32-bit and whitespace checks pass. Hosted
CI is outside these local results. Other modules remain under audit.

The [archive](body-bounds.tar.gz) contains commands, logs and codegen evidence;
the [manifest](body-bound-manifest.json) hashes source and evidence.
