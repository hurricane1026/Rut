# DNS and OAuth resource arithmetic

Base: `a9bf8b295a0be8f5c3be2533776bd0c20b5e6ddf`. The complete configured inventory falls from 519
to 493 entries: eight existing annotations and 485 unannotated candidates.
All 26 removed candidates belong to these two sources.

DNS cursor, output-size and jump-count arithmetic now retains bounded types.
Packet positions keep their full u32 domain, output storage its real 254-byte
capacity, and compression jumps their existing sixteen-jump limit. Hostname
normalization retains its original lowercase/reject ordering, including the
terminator; configured server insertion admits an actual array slot.

CNAME follow-up admits the narrow counter in [0,8] before advancing. The ninth
follow-up is published and rejected as before. An already invalid counter,
including 255, now fails with its descriptor closed instead of wrapping to
zero. No query/cache layout or asynchronous lifecycle contract changed.

OAuth resource input is admitted against its existing [9,1024] byte domain.
Authority, IPv6 text, host labels, ports and percent escapes retain those
ranges through each intermediate. Label length still reaches the rejected
64th byte before failure. Basic authorization checks output capacity through
typed nonnegative i64 subtraction; it adds no output limit.

The source inventory delta, full gate output, exact baseline source snapshots,
focused plugin logs and source/evidence hash manifest accompany this report.
The two sources have zero remaining configured native arithmetic candidates;
no diagnostics were relaxed or proof annotations added.

Validation: all 12 DNS cases / 193 checks and 19 JWT/OAuth cases / 3,912 checks
pass normally and with ASan/UBSan/bounds and leak detection. The DNS tests add
compression depth 16/17 and CNAME counts 8/255, checking rejection and descriptor
closure. Test TUs, DNS, OAuth and response-body TUs are instrumented; other
runtime objects remain Debug. The complete integer gate, both width checks,
focused changed-line diagnostics and formatting pass.
