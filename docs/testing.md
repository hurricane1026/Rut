# Testing Notes

## PR checks and full regressions

The CI scope job runs the CI policy/sharding controls before selecting work.
Documentation and CI-selection-tool-only changes skip native builds. Native,
build-system, test and unknown input changes use four isolated Clang Debug
runners. PR CTest selection contains all `unit` tests, both integration smoke
shards, and tests whose command names match directly changed test scripts or
C++ test source stems. This is a bounded PR smoke policy, not complete semantic
impact analysis: other integration tests and other compiler/configuration
combinations are deferred to full regression. Compiler model/mutation checks
run on relevant model/verifier/scheduler/timer/retirement changes. Formatting
and clang-tidy run for C++ source/header changes.

Main pushes, nightly runs (01:11 UTC), and manual CI runs retain the full
Clang/GCC × Debug/Release suite, with four isolated CTest shards per
configuration. Full runs also retain nginx/Envoy differentials, sanitizer,
coverage, no-JIT and no-WebSocket builds. macOS, the pinned Kong baseline and
the privileged IPv4 fixture workflows run on main, nightly and manually,
rather than on every PR. These full regressions are intentionally no longer
PR acceptance checks. The manual diagnostic modes remain available.

Each runner verifies its actual CTest selections are nonempty, disjoint and
complete for the selected scope. Tests stay serial within a runner to retain
fixed-port fixture isolation, resource locks and timeouts. Each job preserves
inventory, scope, deferred-test names, JUnit results and the CTest log. Matrix
fail-fast remains disabled.

```bash
# PR smoke scope, including a directly changed integration script:
python3 scripts/run_ci_shard.py --build-dir build --shard 1 --shards 4 \
    --pr --changed-files-json '["tests/test_redis_resp3.py"]'
# Full regression scope, inventory only:
python3 scripts/run_ci_shard.py --build-dir build --shard 1 --shards 4 --plan-only
python3 -m unittest discover -s tests -p 'test_ci_*.py'
```

The Clang Debug job on shard 2 also runs the
[required gateway regressions](nginx-security-regressions.md) whenever the
native matrix is selected. Each listed case must run once under its full name,
pass and execute at least one check.

The primary matrix uses ccache for C/C++ objects. Keys separate OS,
architecture, compiler and configuration; compiler contents, flags and
included files determine reuse. Configuration, linking and tests still run.
Absolute compiler source paths are preserved: `CCACHE_BASEDIR` rewriting is
not enabled because tests locate source fixtures and imports via `__FILE__`.
A preflight compiles a fixture-reading probe twice through ccache and runs
both binaries from a different directory. The v2 cache keys isolate objects
from the previous path-rewriting configuration.
No test results or whole build trees are restored. Shards share immutable
keys and publish after a successful build, before tests. Pinned OpenSSL
retains its existing acquisition/checksum verification. Cold builds still
cost time; cache statistics are logged.

The first full sharded run on PR #1107 passed but took 2 h 11 min end to end.
The PR smoke scope selects 148 tests from the historical 499-test inventory,
including both integration shards, versus repeating all 499 tests in each
of four configurations. New tests change these counts. This substantially
reduces work and runner contention, but a ten-minute end-to-end duration
remains a target pending remote measurement, not a guaranteed timeout.

## Runtime merge checks

The GitHub Actions check `CI scope and policy checks` aggregates the plan,
native test matrix, runtime model and sanitizer. Each selected job must
succeed. A skipped job is accepted only when the plan excludes it.
Runtime and memory changes selected by [plan_ci.py](../scripts/plan_ci.py)
run both the runtime model and Clang 22 ASan/UBSan tests.
The native Clang job runs the AST checks and their self-tests. Models cover
their specified transitions and sanitizers cover the exercised code paths.

The [Linux UAF baseline](../scripts/clang/uaf-baseline.json) requires empty
pointer, lease escape, heap and CFG inventories. CI rejects file exceptions
and checks that all four reports are present and empty on Linux Clang Debug.
A clean report covers the patterns recognized by the checks. It does not
prove that every runtime path is free of lifetime errors.

### UAF compile coverage

The [Clang driver](../scripts/check_u64_to_i64.py) accepts
`--uaf-coverage FILE` with all four strict gates enabled and no file
exceptions. Linux writes `uaf-coverage.json`. The native macOS job writes
`kqueue-uaf-coverage.json` for the backend source, its two headers and
`tests/test_kqueue.cc`. Every pull request runs both platform checks,
including changes to shared headers.

The input list comes from Git and includes project C/C++ sources, headers
and include fragments outside `third_party/`. Linux syntax-checks the Clang tools
with `--llvm-config` from the plugin build, verifies the borrow fixture and
parses the musl probes against the build headers on the Linux host. This
does not execute the probes on musl. Linux uses the JIT and GeoIP
build, SIMD profiles, eBPF planner, standalone headers, benchmark fallbacks,
examples and the simdjson probe. Linux also syntax-checks the kqueue test
and both headers. Only `src/runtime/kqueue_backend.cc` needs the native
macOS SDK. Each translation unit needs a compile
command. Clang include traces supply header coverage, including the
generated header for `include/rut/native_build_id.h.in`. A new input missing
from the platform build fails the job.

For each Linux, kqueue and RE2 coverage command, the driver requires one
completion record from each of the pointer, allocator, heap and CFG visitors.
Each visitor reports Clang's actual main file after traversing the translation
unit. The CFG visitor also finishes its borrow checks before reporting.
Missing, duplicate or unknown records and mismatched input paths fail the
audit. Each compile variant must pass independently. Rebuild the plugin when
updating the driver, since older binaries cannot emit these records.

Each completion record includes the number of warnings the visitor sent to
Clang. For each compile command, the driver compares that count with the
warnings it accepted for the same gate after parsing and path filtering,
before merging duplicate sites. A missing or extra warning fails the audit
even if the total across all gates is unchanged. The RE2 audit requires
zero warnings from every UAF visitor. Clang errors still fail compilation
directly.

For each runtime definition selected by the CFG visitor, Clang must build
a nonempty control-flow graph with at most 4096 basic blocks. The dataflow
worklist must drain within `16 * block_count + 64` steps, and every
reachable block must have an entry state. These rules also apply to selected
lambda call operators and their template specializations. An incomplete
analysis stops the audit with the function location and reason. The visitor
withholds its completion record. This diagnostic reports a coverage failure
and makes no claim that the function contains a use-after-free.

For local checks, build the [safecpp CLI](../libs/safecpp/README.md) and
point it at the native compilation database. From the Rut root, use
`--rut-root .` to select Rut's path filters and C ABI rules.

```bash
build/safecpp/safecpp check --rut-root . -p build -j 4 --sarif build/lifetimes.sarif src/runtime/http_parser.cc
```

Run the [CFG gate tests](../libs/safecpp/scripts/test_uaf_cfg_gate.py) with
the same Clang version used to build the plugin.

```bash
python3 scripts/test_uaf_cfg_gate.py build/check_u64_to_i64.so --clang clang-23
```

The report lists `seen` and `missing` files and separates `runtime_files`
from `other_files`. All listed compilations load the four plugins and C++
commands enforce Clang's consumed, thread-safety and return-stack-address
diagnostics. The plugins still apply their own location and type filters.
For example, the CFG policy checks runtime definitions, including those
instantiated by tests. A test source in `seen` does not imply its local
functions are eligible for that policy. File counts also cannot measure
inactive preprocessor branches or uninstantiated templates.

### Pinned RE2 fork

The Linux and macOS JIT jobs run a separate audit of the unsanitized
`re2` and `rut_re2_runtime` targets. CMake writes their source paths to
`re2-sources.txt`, including the two generated libc++ copies on macOS.
The driver replays their compile commands with the four plugins and makes
Clang's dangling and borrow diagnostics fatal. The runtime-specific plugin
filters still apply. The report covers the library that Rut builds, excluding
the fork's own applications, benchmarks, tests and optional PCRE adapter.

`re2-uaf-coverage.json` lists compiled, missing and failed sources and
the headers observed under the fork, including nested dependencies.
Missing source commands or missing traces for core `re2/*.h`, `util/utf.h`
and `util/strutil.h` fail the audit. To run it after building the Clang
plugin in a JIT build with `CMAKE_EXPORT_COMPILE_COMMANDS=ON`, use

```bash
python3 scripts/check_u64_to_i64.py build build/check_u64_to_i64.so \
  --clang clang-23 --audit-re2 re2-uaf-coverage.json
```

### Ownership rules

The CFG plugin checks annotated `safecpp::Borrow<T>` (re-exported as
`rut::Borrow<T>`) in every translation unit in the coverage job. Rut's
`RUT_BORROW_GUARD` maps to the [safecpp scoped borrow annotation](../libs/safecpp/README.md#scoped-borrows),
while the plugin also recognizes `rut::Borrow` from older headers.

Keep the guard local and copy scalar values before capturing them. The plugin rejects binding a separate pointer or reference
to the borrowed object or its members, returning that view, and capturing
the guard by reference. This conservative rule includes local aliases and
immediately invoked lambdas. It follows pointer and reference results of
calls. Passing a pointer or reference derived from the guard requires a
known target with a corresponding `RUT_NOESCAPE` parameter. This expands to
`[[clang::noescape]]` on Clang. The target can be a named function or a
chain of const function pointers initialized from that function. A mutable
pointer, callback parameter or cast of a function pointer does not establish
the contract. A scalar copy can still be passed by value.

The check follows explicit pointer and reference casts of local records
including erasure to `void*` and conversion back. It rejects conversion of
tracked addresses to integers and non-pointer bit copies of those addresses.
Indirect calls also check temporary record addresses like `callback(&local)`
when a field contains a borrowed pointer.

The plugin checks project definitions of annotated parameters for direct
storage, returns and forwarding to unannotated parameters. A local lambda
may capture the parameter for synchronous invocation. Returning that
closure or passing it to an unchecked callback fails the gate.

For annotated parameters the plugin follows built-in subscripts and
pointer or reference results of member calls such as `at()` and `data()`.
It tracks local element references through further aliases. For example,
`const auto& entry = table.at(i)` permits synchronous reads, while
`return &entry` and escaping reference captures fail the gate.

For overloaded subscripts on annotated parameters the plugin also tracks
local pointer aliases. It maps arguments to pointer and reference parameters
of visible direct callees, revisiting each newly borrowed parameter even
when a helper precedes the caller or recurses. Opaque calls still require a
noescape contract. The analysis tracks pointer fields assigned on local
objects or initialized in simple aggregates. It rejects whole-object copies
and checks reads of those fields for returns, stores and escaping captures.

The plugin follows local record pointers through address-taking, pointer
copies, conditional choices and reassignment. It checks field reads through
`p->field` and `(*p).field`, copies of the pointed-to record and escaping
closures. It revisits an outer loop including its nested loops until no new
aliases or borrowed fields are found, then checks subsequent statements.

For local record arrays the plugin follows built-in subscripts and pointer
offsets in either addition order, including subtraction of an offset.
Subtracting two pointers yields a plain distance. A visible member accessor
on a borrowed receiver is checked for direct stores and forwarding of
`this` or its fields, even when it returns a scalar. Pointer and reference
results are checked at the call site so synchronous reads remain valid.

This conservative AST check merges possible pointees across branches and
iterations. Reassigning a pointer does not clear an earlier borrow. Array
elements of a local scratch buffer can also be merged. The check does not
prove pointer bounds or model arbitrary casts, dynamic dispatch or aliases
hidden behind external calls. External declarations still require trusted
contracts.

### Asynchronous buffer lifetime

Rut exposes the [safecpp parameter lifetime contracts](../libs/safecpp/README.md#parameter-lifetimes)
as `RUT_NOESCAPE` and `RUT_ASYNC_RETAINED`. Use the same header for the
declaration and definition. The CFG plugin checks that the first declaration
visible in the translation unit specifies retention for each retained
parameter. A later definition may inherit it. A parameter cannot promise
synchronous use and asynchronous retention together. Rebuild the plugin
when updating the headers. The plugin also recognizes the older
`rut.async_retained` annotation.

`RUT_ASYNC_RETAINED` marks a parameter whose address the operation can keep
after the call. The event loop and backend send paths use it for payloads,
including upstream sends. The io_uring backend also marks the direct receive
destination and send vector. A cancellation request alone does not establish
that the operation has stopped using the storage.

The plugin rejects known stack addresses at these calls, including local
arrays, address-taking, offsets, casts, conditional choices and local pointer
assignments. The same contract can mark the context of a deferred callback.
A visible function body does not override the retention annotation for a
borrowed element. Use storage owned through completion, such as a connection
buffer, and keep the existing completion and cancellation accounting.

This check cannot establish the lifetime of an arbitrary incoming pointer,
verify that a pool lease stays live, or infer retention through every wrapper.
It does not prove that the correct completion retired a particular operation.

For asynchronous slot reclamation, both EventLoop and IoUringEventLoop
keep the live snapshot and finalizer private. The finalizer consumes a
`QuiescentProof` and uses its slot for both buffer release and free-list
insertion. The loop checks connection identity at close time. Clang checks
the proof's linear use, while the actual completion counts, cancellation
state and slot identity remain runtime checks. Ordinary callers cannot mint a
proof from a hand-built snapshot or decrement the count through the ledger's
raw helper. The compile-failure suite checks both access restrictions and the
linear proof diagnostics.

The Clang CFG gate checks uses of `ConnectionBase::pending_ops` in
`include/` and `src/`. Read the count by value. Use
`FlightLedger::record_submission` for newly queued operations or counts
preserved across reset, and check `FlightLedger::consume_completion` for
a terminal event whose ownership has been established. In production,
only `EventLoop<Backend>` and `IoUringEventLoop` can construct a
`CompletionDispatch` or claim a `CompletionProof` from it. They share one
dispatch across the handlers of each event. Both `claim(conn)` and
consumption check the slot, outstanding count and available operation
identity. A failed claim stays invalid even if a later submission matches.
A downstream send must match an armed target or the corresponding close
target or cancel. Upstream pause cancellation checks the pause generation
and live or closing episode. Relay polls check direction, phase, episode
and separate target and cancellation flags. The ledger clears these
owners only after a successful debit. Unknown event kinds cannot debit
a slot. Untagged operations still require handler-specific validation. The
compile-failure suite rejects claims without a connection, direct
construction, copying and claims by ordinary callers. Synthetic events in tests use
`CompletionDispatchFixture` to exercise the same checks. Clang checks for
dropped or reused proofs within a function. A second claim on the same
dispatch, an ineligible event or a slot mismatch quarantines the
connection without decrementing the count.

The gate rejects direct writes, references, addresses and pointers to
the field, including in instantiated templates. Connection reset can
initialize the count to zero. Test fixtures can inject inconsistent
states to exercise quarantine.

For downstream receive targets, pause cancellations and close
cancellations, the proof carries the operation kind and generation
captured at dispatch. The ledger rechecks the generation and outstanding
owner before decrementing. Only a successful decrement clears that owner.
An outstanding close cancellation blocks slot reuse even when the count
is zero. Test fixtures use `make_recv_close_cancel_event` to distinguish
a close cancellation from a second receive completion.

The io_uring close cancellation uses the target generation plus 255 in
the high word of `user_data`. This reserves the one-byte control tags
and keeps the two high bits clear. Receive generation allocation stops
at `kRecvGenerationMax` without wrapping. Generation zero keeps the
legacy control tag and cannot distinguish successive untagged lifetimes.

Clang cannot require a handler to claim an event or prove that a given
CQE owns a count. Keep stale-event filters in dispatch. Untagged receive
targets and other operation types still rely on
their own dispatch checks for operation identity.

Production callers cannot write the submission queue or its pending count
directly. The loop reads available capacity through `sq_available()`.
Every SQE goes through `publish_sqe()`, including partial-send retries, the
initialization NOP and shutdown requests. Only `enter_pending()` invokes
`io_uring_enter`. It marks the ring for draining before submission and
deducts only the number of SQEs accepted by the kernel. A short submission
leaves the suffix pending. Connection ownership remains live until terminal
completion. The compile-failure suite checks both raw fields and helpers.

In production, both io_uring send tables expose progress by value. Callers
can compare source identity with an expected buffer but cannot obtain the
borrowed bytes, the send vector or a mutable slot. Only the backend accesses
the mapped entries. Dispatch and TLS use restricted helpers to clear a
retired send, and the loop initializes both slots on connection reuse.
The flight ledger suite checks that partial sends keep their source while
changing tickets and that a second submission cannot replace an armed send.
A progress snapshot does not extend the lifetime of the source buffer.

The request, upstream receive and relay slots use `ReceiveSlice`. Callbacks
can access the bytes and capacity. They cannot copy the owner, detach its
lease, overwrite it or release it. The io_uring loop checks both slots
before rotating relay buffers. Synthetic connections use the test-only
`ReceiveSliceFixture` to install external storage. The production compile
tests check all three fields, and the Clang CFG suite verifies that a
pointer into a released `ReceiveSlice` is tracked.

Before returning a submission receipt, io_uring checks the start of each
send span against the connection's request, upstream receive and relay
slices. Each direction pins the slices it reads across partial writes and
deferred close. Only a matching terminal target can retire its pins through
`FlightLedger`. Cancel completions do not release send sources.

Request growth, response buffer upgrades and downgrades, and relay swaps
must preserve borrowed storage, including retained TLS plaintext. A direct
receive also pins its destination. A relay send can keep its own slice
while the independent receive slice grows. Slot reclamation and idle page
trimming wait for all send pins to drain.

The backend also owns the mapped completion queue and publishes its head
only through `publish_cq_head()`. The relay scheduler inspects at most 32
entries without consuming them. It receives copies of the event token and
failure flag. If any entries remain unexamined, the scheduler assumes
ordinary work may be pending. After shutdown the queue depth and available
submission capacity both read as zero. The flight ledger tests exercise
cursor wraparound and reject direct access to the mapping, cursors and
scheduler helper in production builds.

Both provided buffer rings and their backing arrays are private in production.
Once harvest decides to consume a selected completion, a noncopyable,
nonmovable `SelectedBuffer` returns the registered slot on scope exit, including
stale completions and errors. A deferred completion keeps its slot until
consumption. The guard exposes only bounded copying and response chain
appends. Dispatch receives no pointer into either ring. The compile-failure
suite rejects direct access to the guard, ring storage and recycling helpers.

The production io_uring loop reuses a noncopyable `CompletionBatch` bound
to that loop. A batch reserves the loop's completion queue from construction
through destruction, including callbacks and gaps between waits. Reuse that
object or end its scope before constructing another. Clang's thread safety
analysis rejects overlapping readers of the same loop in one scope. A
shard-local flag checks aliases across call boundaries without a mutex.
Separate loops can have simultaneous readers. Only the loop and the
synthetic completion fixture can construct the access key for `wait_owned`.

End the batch scope before reinitializing, shutting down or destroying the
loop or backend, including releasing or replacing slot and send storage.
Clang checks direct calls. The backend also checks the access key's lifetime
before cleanup begins, including through aliases. This guard is shard-local.
Stop and join the loop before tearing it down from another thread. Closing
individual connections during dispatch remains supported.

A live ring retains the connection slots and send tables even between
batches. Production callers use loop initialization and shutdown. Raw storage
helpers are private, and the synthetic queue fixture uses them only without a
kernel ring. A shard-local guard covers the interval from successful ring setup
through ring teardown, including initialization rollback. It also checks both
destructors before member storage can be released. Deferred configuration
epochs are released internally on proven slot reclamation or after shutdown.

After runtime submissions, shutdown withdraws unsent SQEs on the single-issuer
ring (no SQPOLL), requests cancellation of all operations, and waits for a
successful NOP with `IOSQE_IO_DRAIN`. Only this completion permits teardown.
The shutdown reader closes unclaimed accepted sockets and never runs connection
callbacks. It also runs after a sticky backend error. A ring with no runtime
submissions, including partial initialization, needs no kernel barrier.
A backend-bound `ShutdownDrain` is consumed once before releasing storage.
Missing or invalid drain evidence stops the process before unmapping buffers.
The wait uses a ten-second monotonic deadline. Synthetic tests must keep
injected completion cursors separate from kernel submissions.

The event array and count are private. After each wait, dispatch
the batch once, including an empty successful batch. Only a sticky backend
error permits `discard_failed()`. Clang checks that a batch cannot be
overwritten, dropped or dispatched twice. Direct calls to `dispatch` and
`dispatch_batch` are private in production. Synthetic event fixtures use
`RUT_TESTING` or `RUT_TEST_URING_DISPATCH`.

The batch calls `wait_owned`. It discards untagged
connection receives, sends, connects and their cancellations before
copying data, continuing a partial send or publishing an event. Valid
selected buffers are returned to the ring. Pause cancellations carry
their own generation. Relay polls use episode and phase ownership.
The raw `wait` entry point is reserved for standalone ring fixtures.
The compile-failure suite checks that neither raw waiting nor the
underlying harvest routine is public in production.

The io_uring event loop uses a linear `RecvSubmission` for downstream
multishot and bounded one-shot receives. Check the submission and record
it once. Each slot keeps a 30-bit receive generation across resets. The
backend checks it before copying selected bytes and returns stale buffers
to the ring. Dispatch checks it again before accounting. Only the terminal
event retires the target, and pause and close cancels target its exact
token. Generation exhaustion refuses a new receive. The low-level
`add_recv` and `add_recv_once` interfaces retain generation zero for
standalone backend use.

Downstream io_uring sends use a linear `SendSubmission` for memory,
direct-write completions, TLS ciphertext and asynchronous file sends.
Synchronous file sends queue no SQE and produce no receipt. Ordinary sends
share the per-slot generation counter with TLS and deadline sends. The
backend preserves the token on partial writes. Dispatch checks the armed
target before accounting, and close tracks the target and its cancellation
separately. A direct free also preserves the armed backend send generation
across reset. Neither a cancellation result nor a nonterminal event substitutes
for the target completion. Standalone backend calls can still use generation zero.

The io_uring event loop uses a linear `UpstreamSubmission` for upstream
connects, sends and receives, including health probes, response deadlines and
direct body reads. Each successful submission must be checked and recorded
once. Recording verifies the slot, upstream episode and descriptor, then
arms the corresponding direction and increments the pending count. A
deferred receive creates no receipt until a new SQE is queued.

For io_uring Connect and upstream Send, the high word of `user_data`
holds a format marker,
two cancellation bits and a 29-bit per-slot submission sequence. Target,
close cancellation and retirement cancellation share the sequence and
have separate ownership bits. The backend recovers the submitted episode
from the slot after checking the sequence and operation kind. Dispatch
and the ledger recheck both values so a harvested event cannot consume
a retry in the same episode. Outstanding owners block reuse. Exhaustion
rejects submission without wrapping. The compile-failure suite checks that
ordinary callers cannot invoke `UpstreamFlight::record`, `retire`,
`advance_target` or `FlightLedger::record_submission` directly.

On Linux the same suite checks private access diagnostics for each raw
connection receive, send, connect and cancellation helper. Production
callers use the typed submission receipts. Low-level ring tests retain
access through `RUT_TESTING` or the integration target's narrower
`RUT_TEST_RAW_URING` definition. Accept and response-read timers have
separate ownership rules.

Each partial upstream write consumes its SQE sequence before applying the
byte count. A continuation takes a fresh sequence while keeping the same
pending count. Only the final write reports the total. A cancellation
targets the latest SQE and blocks further continuations. Tests replay
both raw CQEs and harvested events across continuations and later sends.

Upstream Recv uses a separate 29-bit sequence. With bit 31 clear, bits
30 and 29 identify a receive target, close cancellation or retirement
cancellation. Pause cancellation retains its independent generation with
bit 31 set and targets the exact receive SQE. Multishot fragments share
one sequence until the terminal CQE. The backend checks ownership before
copying or committing bytes and returns valid selected buffers on stale
events. A terminal closes the copy window immediately. An empty-ring
retry obtains a fresh sequence without increasing the pending count.
Deadline arbitration checks membership before admitting a fragment to
the batch, including when a clean EOF is dispatched first.

Standalone backend connections using the episode-only format have no
submission sequence.

Relay polls and kernel timeouts for handler waits and throttling return a
linear `WaitSubmission`. Recording checks the slot, descriptor and relay
episode or timer generation before adding a single pending operation.
Only one relay direction may be armed at a time. Reusing an existing
WebSocket timer or falling back to the timer wheel adds no kernel operation.
Precise response-read timers retain their separate target and cancel flags.

Handler timers use a persistent 31-bit slot generation. The high bit of
the io_uring token identifies a close cancellation. The backend publishes
the generation in `IoEvent::result` and marks that cancellation with
`kHandlerTimerCancelAux`. A mid-wait disarm suppresses the callback and
leaves the target outstanding. Its cancel CQE is consumed by the backend
without a pending count. A close cancellation has its own pending count.

`HandlerTimerOwners` tracks the latest 31 target generations and one close
cancellation in four bytes. The ledger checks the exact owner before
decrementing. Slot reuse waits for every owner to drain. If a submission
would evict a live generation or wrap the counter, the backend declines
the precise timer and the caller applies its existing fallback. The
timer wheel can represent handler waits of up to 63 seconds.

The io_uring close path records a linear `CancelSubmission` carrying the
number of queued cancels and the corresponding ownership bits. A full SQ
can accept only part of a batch. Upstream retirement and relay retries
record each successful cancel against the retiring episode before clearing
the retry flag. The target and its cancellation retire independently.

On Linux, io_uring downstream and upstream receive pauses return a linear
`RecvPauseSubmission`. Check the result and call `record(conn)` exactly
once on success. The cancel owns a separate count from the receive target.
The loop preserves that ownership through close and blocks reclamation
until terminal completion. Upstream registration checks the slot and
episode. Dispatch ignores upstream pause completions without a matching
receive owner before generic stale-event accounting can debit the count.
A live matching nonterminal cancel or count underflow quarantines the slot.
Each slot has separate 31-bit upstream and downstream pause counters.
The cancel SQE targets the original receive token. Its own user_data
contains a marker and the next generation in the high word. The counters
survive connection reset and refuse to wrap. A failed submission may skip
a number. Harvest checks ownership and generation before exposing an event
to batch processing, then dispatch rechecks generation before accounting.
The upstream episode is recovered from the matching live or closing owner.

The coverage job verifies the `escape-error` cases in
[borrow_cases.cc](../libs/safecpp/clang/fixtures/borrow_cases.cc) alongside
Clang's built-in borrow diagnostics.

Rut marks leases, replaceable storage and pooled objects with `RUT_LEASE`,
`RUT_SLOT` and `RUT_POOLED_OBJECT`. These map to the
[safecpp resource annotations](../libs/safecpp/README.md#resource-lifetimes).
The standalone tests exercise custom view and invalidation operations without
Rut headers. The `RUT_VIEW` parameter on
[`pinned_config_ptr`](../include/rut/runtime/epoch_pin.h) ties the returned
configuration pointer to its slot. The gate still recognizes the existing
Rut names for compatibility.

In the Rut audit, the lease, slot and pooled object analysis runs on
function definitions in `src/runtime/` and `include/rut/runtime/`. It skips
dependent contexts and the trusted implementations listed in
`is_cfg_tcb_record` in the [plugin](../libs/safecpp/clang/safecpp_plugin.cc).
The file coverage report counts inputs compiled with the plugins. Individual
checks have their own scope.

The CFG gate follows direct calls through visible forwarding helpers. It
maps pointer and reference parameters back to the caller, including reordered
arguments and nested forwarders. It recognizes a single call, a returned call,
an `if` with an optional `else` and one call per arm, and an early return
followed by a call.

For example, if a helper runs `if (done) slot.release(pool);`, passing
`false` preserves aliases to the slot. Passing `true` or a value that the
checker cannot resolve makes subsequent use of those aliases a diagnostic.
Boolean parameters and their negations are tracked across direct calls.
A constant argument can rule out a path even when another argument is
unknown. The gate does not infer general branch correlations at the caller
or summarize arbitrary multi-statement bodies, indirect calls, virtual
dispatch or definitions in other translation units.

The C++ runtime check treats
`rut_crypto_span_v1` as a synchronous borrow. The C ABI keeps its
`const uint8_t* data` member in [crypto_c.h](../include/rut/runtime/crypto_c.h).
Use the descriptor in call parameters or automatic local variables. The gate
rejects persistent fields, static storage and globals that retain the descriptor
by value, pointer or reference. This check covers declared storage types.
It cannot prove the lifetime of bytes passed through arbitrary callbacks.

To compare a downloaded `runtime-arithmetic-Debug` artifact with the baseline,
extract the four JSONL reports into one directory and run
`python3 scripts/check_uaf_inventory.py --reports DIRECTORY`.
Investigate any reported findings. Release and macOS results
are checked separately and do not set these counts.

## Performance measurements

`.github/workflows/benchmarks.yml` runs nightly at 02:23 UTC and can be started
manually. Proxy TLS/io_uring latency, x86/arm64 SIMD scan/dispatch and integer
parser timing no longer run on each PR or main push. The PR integer parser
job still compiles every ISA candidate and runs each supported candidate's
correctness oracle, using `RUT_RUN_BENCHMARKS=0` to skip timing and benchmark
compilation. Manual `integer-parser` mode in CI is also correctness-only;
use the Benchmarks workflow for performance data and optional AVX-512 checks.

Performance-only CMake targets are excluded from the default build; build them
explicitly, for example `cmake --build build --target bench_scan_uri`.
Kernel probe binaries consumed by CTest and tests of benchmark tooling remain
in normal builds/checks because they verify correctness rather than measure
performance. Removing performance jobs reduces runner contention but does not
by itself establish a ten-minute full CI duration.

## Compiler and JIT leak checks

Build the frontend and loader with ASan/UBSan, keeping JIT support enabled
for the loader tests:

```bash
cmake -S . -B build-san-jit -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug -DRUT_SANITIZE=ON -DRUT_ENABLE_JIT=ON
cmake --build build-san-jit --target test_frontend test_serve_loader
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  build-san-jit/tests/test_frontend
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  build-san-jit/tests/test_serve_loader \
  serve_loader.exact_strict_local_response_source_reaches_runtime_config \
  serve_loader.pre_route_source_installs_full_owned_deduplicated_selector_table
```

The loader selection covers successful LLVM module verification and owned
local/pre-route policy loading. `LLVMVerifyModule` can allocate an empty
diagnostic even on success; the JIT must release it with `LLVMDisposeMessage`
on both success and failure. No LLVM leak suppression is needed for this path.
JIT-generated instructions are not sanitizer-instrumented; the compiler and
loader are. A run with `detect_leaks=0`, including the runtime sanitizer CI job,
provides ASan/UBSan evidence only and does not establish leak cleanliness.

Frontend fixtures own manually constructed HIR/MIR modules through scope guards.
Synthesized protocol and impl function names use the HIR's shared,
mmap-backed generated-name arena. HIR copies retain that owner; dropping its
last reference releases the names together.

## Connection State Invariants

`Connection::state` is debug and metrics state. Runtime dispatch is driven by
the four callback slots:

- `on_recv`
- `on_send`
- `on_upstream_recv`
- `on_upstream_send`

Tests should assert both the state and the slots after representative dispatch
steps. A response can be correct on the wire while still leaving stale proxy or
streaming state behind, so state-only or slot-only assertions are not enough.

The main invariants are:

- `Idle`: client and upstream fds are closed, and all callback slots are null.
- `ReadingHeader`: client fd is live, `on_recv` is `on_header_received`, and all
  send/upstream slots are null.
- `Proxying`: upstream fd is live, and active slots describe the exact proxy
  phase, such as upstream response wait, request body streaming, or early
  response deferral.
- `Sending`: client fd is live, `on_send` is active, and upstream slots are null.
  The explicit exception is streaming response body wait after response headers
  have been sent: state remains `Sending`, `on_send` is null, and
  `on_upstream_recv` is `on_response_body_recvd`.
- `ExecHandler`: a yielded JIT handler keeps all callback slots null while
  `pending_handler_fn` and `handler_state` identify the resume target.

When adding a callback path that sends a 500/502 response, include a focused
state-invariant assertion. The expected shape is `ConnState::Sending` with only
the client send slot active. This catches stale proxy/body-streaming callbacks
that would otherwise be easy to miss in wire-level tests.

## Fault Injection

Shared syscall fault injection lives in `testing/fault_injection.h` and
`testing/fault_injection.cc`. Test files should use the RAII scopes there
instead of defining local `extern "C"` syscall hooks.

Current scopes:

- `ScopedMemoryFault`: fail the Nth `mmap` call, fail `mprotect`, or both.
- `ScopedFakeSocket`: return a specific fd from the next AF_INET stream
  `socket` call.
- `ScopedRecvData`: make `recv` for one fd return optional EINTR failures and
  then deterministic bytes.
- `ScopedIoFault`: make `poll`, `read`, or `write` for one configured fd
  return transient errors, fatal errors, or short I/O. It also covers
  fd-scoped `send`, `connect`, `close`, and `fcntl` failures. Leave
  `IoFaultConfig::fd` at its default `kNoIoFaultFd` to match no fd, or set it
  to `kMatchAllIoFds` only when a test explicitly needs process-wide I/O
  faulting before the fd is known.
- `ScopedSyscallFault`: inject process-wide failures for initialization or
  path-based syscalls such as `epoll_create1`, `epoll_ctl`, `epoll_wait`,
  `timerfd_create`, `timerfd_settime`, `accept4`, `open`, `mkstemp`, and
  `unlink`.

Memory, socket, and `recv` state is thread-local and restored when the scope
exits. `ScopedIoFault` and `ScopedSyscallFault` use process-wide atomic
counters so they can fault I/O performed by helper threads. This keeps fault
setup local to a test case while allowing one shared interpose layer per test
binary.
