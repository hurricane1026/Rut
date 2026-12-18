# Main-program shard lifecycle bounds

Base: `ef761143798a46d43e24cd902daf1c676de2b771`. The complete configured inventory falls from 452
to 437 entries: eight existing annotations and 429 unannotated candidates.
The full gate checks 103,308 fixtures, 150 production commands and 332 cast
commands with zero added candidates.

All fifteen remaining configured arithmetic candidates in `src/main.cc` are
loop advancement. The loops now reuse the `shard_slots` range already admitted
at startup against `kMaxShards`. This retains typed slots through relay/study
statistics, consumer publication/adoption, spawning, backend failure checks,
drain and shutdown. A failed spawn admits its already-spawned prefix; all
members are stopped before any is joined, exactly as before. CPU pinning and
reported shard IDs convert only at their existing physical ABI boundaries.
No thread, signal, consumer ownership, callback or cleanup ordering changes.

The ordinary CLI is rebuilt using its actual native `rut` command and
`-nostdlib++`. Current DNS/OAuth/SIMD/body objects and the mandatory FlightLedger
proof object are linked explicitly; remaining archives are the existing Debug
build. The repository's ELF/no-C++ dependency checker passes on this binary.

`test_cli_exclusive_listen.py` passes on both the normal and leak-enabled
ASan/UBSan/bounds binaries. It starts one- and two-shard servers on dynamic
ports, checks exclusive/reuse binding, requires a conflicting single-shard
startup to fail before readiness, and verifies SIGTERM/drain exit and cleanup.
The sanitizer build instruments main (including its header/template code),
DNS, OAuth, SIMD and response-body TUs; other linked objects remain Debug.
The wrapper records exact commands and successful statuses in `cli-results.json`.
No forked server remains running after either test.

The full integer gate, scoped arithmetic/address/conversion checks, both width
checks and formatting pass. No candidates, proof annotations or exemptions are
added. Full baseline/current inventory delta, build/test scripts, native ELF
check, logs and source/evidence hashes accompany this report.
