# safecpp

`safecpp` is a standalone, freestanding C++ safety toolkit combining compile-time safe types, Clang AST / UAF / CFG static enforcement plugins, and TLA+ formal verification helpers.

## Supported C++ Standards

- **`safecpp check` / Clang plugin gates (all 11 checks)**: **C++14, C++17, C++20, C++23, and C++26**. Pass `--std c++14` (or `c++17` / `c++20` / `c++23` / `c++26`), `-- -std=...`, or use your project's `compile_commands.json` via `-p`.
- **Core freestanding headers (C++14, C++17, C++20, C++23, C++26)**: `integer_types.h`, `trap.h`, `linear_type.h`, `complete_reset.h`, `initialized_memory.h`, `checked_arithmetic.h`, `integer_conversion_base.h`, `async_ownership.h`, `validated_view.h`, `shard_affinity.h`, `object_lifetime.h`, `sensitive_context.h`, `cstring_view.h`.
- **Extended C++20+ headers (C++20, C++23, C++26)**: `range_int.h`, `modular_int.h`, `integer_conversion.h`, `checked_index_range.h`, `byte_span.h`, `semantic_int.h`, `bounded_io.h`, and hosted `bounded_io_span.h`.

## Check C++ lifetimes and initialization with `safecpp check`

Use Python 3, CMake and a Clang compiler matching the LLVM and Clang
development packages. From the repository root, build the plugin once.

```bash
cmake -S . -B build/safecpp -DCMAKE_CXX_COMPILER=clang++ -DSAFECPP_BUILD_CLANG_PLUGIN=ON
cmake --build build/safecpp --target safecpp_clang_plugin
```

The launcher next to the plugin selects the compiler and plugin paths.
It includes safecpp headers automatically. For individual files it defaults to
C++23, supports `--std c++14|c++17|c++20|c++23|c++26`, and accepts extra compiler
flags after `--`.

```bash
build/safecpp/safecpp check example.cc -- -Iinclude -DDEBUG
build/safecpp/safecpp check --std c++17 example.cc
build/safecpp/safecpp check --checks cfg,heap example.cc
```

By default all ten Clang visitors run in one compiler invocation per
command. Use `--checks` to select a comma-separated subset.

| Check | What it covers |
| --- | --- |
| `cfg`, `borrow` | Resource lifetime, view sources, region-level storage invalidation, reentrant callback summaries and stable leases, borrow escapes, initialized byte ranges and Clang typestate diagnostics. These share one visitor and always run together. |
| `init` | Reads of uninitialized scalar locals and fields, plus missing constructor writes. |
| `reset` | Complete reset of reusable objects before publication (field policies, generation advances, retirement, callback/context pairs). |
| `lifetime` | Object lifetime, alignment/size checks on raw storage casts, and bytewise operations (`memcpy`/`memmove`/`memset`/`bzero`) on nontrivial or polymorphic owners. |
| `shard` | Transferable cross-shard message payload checks (rejects shard-local fields, raw pointers/references, and borrowed views) and shared global storage of shard-local objects. |
| `sensitive` | Explicit redaction enforcement for `SAFECPP_SENSITIVE` values passed to `SAFECPP_LOG_SINK` functions or fields. |
| `cstring` | Strict whitelist NUL-termination proofs for C-string functions (`strlen`/`strcmp`/`strchr`/`%s`, rejecting unproven `const char*`, non-NUL views, byte-pointer casts like curl CVE-2024-7264, alias overwrites, and mutable escapes), unbounded C-string calls (`strcpy`/`strcat`/`sprintf`), non-literal format strings, and off-by-one bounds (`arr[N]`, `<= N` / `p <= end` loops like Nginx CVE-2021-23017, `strncat` NUL space, `sizeof(ptr)`, unchecked `+= snprintf`). |
| `pointer` | Persistent fields containing restricted raw pointer types or borrowed spans. |
| `heap` | Raw heap operations such as `malloc`, `free`, `new` and `delete`. |
| `allocator` | Direct calls to restricted Rut pool methods and lease ownership operations. |

The existing `safecpp-cfg` command runs the same checks as
`safecpp check --checks cfg`.

For a project configured with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`, pass
the build directory or the path to `compile_commands.json`. File names
on the command line are relative to the current directory.

```bash
build/safecpp/safecpp check -p build
build/safecpp/safecpp check -p build src/example.cc
```

With no file filter, the tool checks C++ entries in the database. Each
selected command runs in its original directory, including repeated builds
of the same file. Use a trusted Clang-compatible compilation database. The
tool runs syntax checks and emits Clang diagnostics to standard error. It
requires one completion record per selected visitor for the requested file
on each successful invocation. A recorded finding fails the command even
if Clang suppresses the warning text.

| Exit code | Meaning |
| --- | --- |
| 0 | All selected invocations completed with no findings or compiler errors. |
| 1 | At least one invocation reported a finding or failed compilation. |
| 2 | Invalid input, a missing command, or missing or inconsistent plugin completion. |

The standalone checker analyzes non-system code, including project headers.
For Rut, pass `--rut-root DIR` to apply the same location filters and C ABI
rules as the project's visitors. For example, the pointer gate recognizes
the borrowed `rut_crypto_span_v1::data` field in its defining header. The
CLI checks the selected commands. Rut CI separately validates the repository
file inventory and runs platform-specific builds.

To reuse an existing plugin build directly, run
`scripts/safecpp check --plugin PATH --clang CLANG++ FILE`.

### Definite initialization of locals and fields

Run `build/safecpp/safecpp check --checks init example.cc` to select this
check alone. It also runs by default. No annotations, source instrumentation
or runtime state are required.

```cpp
struct Sample {
    int count;
    int sum = 0;
};

int average(bool ready) {
    Sample sample;
    if (ready) sample.count = 2;
    return sample.sum / sample.count;
}
```

The checker reports `read before definite initialization of 'sample.count'`
because the path with `ready == false` reaches the division. Returning early
on that path fixes the example. Initializing the count to zero would still
leave a possible division by zero, which is outside this check.

The checker follows scalar automatic variables and named scalar fields
of local objects, including nested fields, pointers, enums and bit-fields.
Each object has its own state. Assignments, in-class defaults and value
initialization establish facts. Compound assignments and increments also
read their destination. A join retains only facts established on every
reachable predecessor. Loop-local declarations reset their state on each
iteration. The checker also follows direct local references and simple
stable pointers initialized with an address.

User-provided constructors must initialize tracked fields on every normal
exit, including early returns. Initializer expressions run in declaration
order. A constructor that throws before completing need not initialize
the remaining fields. The checker also examines reads in implicit default
member initialization and defaulted copies of local objects.

This analysis is intraprocedural. It does not cover array elements, unions,
base subobjects, arbitrary aliases, heap contents or reads hidden inside
a callee. It recognizes the guaranteed result writes of Clang's generic
add, subtract and multiply overflow builtins and simple forwarding wrappers.
Other output arguments do not prove assignment. A helper that initializes
a field or a repeated condition may therefore produce a conservative
diagnostic. Functions exceeding 4,096 CFG blocks or 16,384 tracked objects
and subobjects get an incomplete-analysis diagnostic.

See the [initialization cases](clang/fixtures/definite_init_cases.cc) and
[exhaustive branch combinations](tests/test_definite_init.py). SARIF
reports use `safecpp/init`.

### Parallel checks, incremental runs and SARIF

```bash
build/safecpp/safecpp check -p build -j 4 --incremental --sarif build/lifetimes.sarif
```

- `-j N` runs up to N Clang processes concurrently. The default is one.
  Diagnostics and report entries follow the input order even with parallel jobs.
- `--incremental` reuses successful checks from `.cache/safecpp`. Set
  `--cache-dir DIR` to store them elsewhere. Clang expands includes again
  on each run. The cache compares the expanded input, working directory,
  command, selected checks, environment and tool fingerprints. It replays
  ordinary compiler warnings. Failed and incomplete checks are never cached.
  Explicit PCH files, module flags and response files passed after `--`
  disable cache reuse. The checker rejects response files such as `@args.rsp`
  in compilation databases because they can hide build output options. Expand
  those arguments in the database before checking. Use a trusted local cache
  and leave incremental mode off for independent CI verification.
- `--sarif FILE` writes SARIF 2.1.0 and keeps the usual exit status.
  Paths are relative to the Rut root or working directory when possible.
  Repeated diagnostics at the same location appear once. Suppressed findings
  still appear in the report with a file-level count. The command does
  not upload the report.

## Components

### 1. Freestanding C++23 Safety Primitives (`include/safecpp/`)
Zero C++ standard library runtime dependencies, no exceptions, no RTTI, no heap allocation:
- `integer_types.h`: Fixed-width aliases (`u8`..`u64`, `i8`..`i64`).
- `trap.h`: `SAFECPP_TRAP(...)` fail-closed logging and hardware trap.
- `checked_arithmetic.h`: `add_overflow`, `sub_overflow`, `mul_overflow`, `try_add_to`, `try_subtract_from`, and `ModularAccess`.
- `range_int.h`: Compile-time half-open bounded integer `range_int<Begin, End>`, `range_constant<V>()`, `align_up`, `bounded_remainder`, `bounded_quotient`, zero-overhead verified against raw integer assembly.
- `integer_conversion_base.h` / `integer_conversion.h`: `try_u64_to_i64`, `try_signed_magnitude`.
- `modular_int.h`: Typed wrapping domains (`ModularBits`, `WrapSeq<Tag, T>`, `TelemetryCounter`) isolated from lengths and buffer offsets.
- `checked_index_range.h`: Checked half-open `[0, Cap)` loop iterator.
- `linear_type.h`: Clang `-Wconsumed` linear typestate, region-level storage invalidation (`SAFECPP_VIEW_REGION`, `SAFECPP_INVALIDATES_REGION`, `SAFECPP_REBINDS`), and reentrant callback / stable-lease contracts (`SAFECPP_OWNER_KIND`, `SAFECPP_MAY_REENTER`, `SAFECPP_NO_REENTER`, `SAFECPP_STABLE_LEASE`).
- `complete_reset.h`: Reusable object reset contracts (`SAFECPP_REUSABLE`, `SAFECPP_RESET_FIELD`, `SAFECPP_PRESERVE`, `SAFECPP_GENERATION`, `SAFECPP_RETIRE_FIELD`, `SAFECPP_RESET_CALLBACK`, `SAFECPP_ACQUIRE`, `SAFECPP_PUBLISH`).
- `byte_span.h`: Overflow-safe byte-span containment and interval helpers.
- `object_lifetime.h`: Type/alignment-checked byte loads/stores (`try_load_bytes`, `try_store_bytes`, `try_start_lifetime_as`) and construction-state-tracked inline storage (`typed_slot<T>`).
- `semantic_int.h`: Strongly-typed `byte_count`, `element_count<T>`, `byte_offset`, `duration_*`, `timestamp`, `file_descriptor`, `opaque_token<Tag>`, and `flag_bits<Tag>` with checked unit conversions.
- `async_ownership.h`: Linear asynchronous ownership state machine (`async_slot`, `submission_ticket`, `completion_evidence`, `async_user_lease`, `quiescent_proof`) separating submission, cancel requests, terminal completion, and quiescent recycling.
- `shard_affinity.h`: `shard_id`, `shard_local<T>`, `ShardTransferable` concept, and `shard_message<Payload>` with runtime dynamic shard identity checks.
- `validated_view.h`: Staged `raw_view` -> `parsed_view` -> `normalized_view` -> `authorized_view` typestate bound to `input_version` and `policy_epoch`, plus linear `continuation_state<Decision>` across suspension.
- `sensitive_context.h`: Typed `reuse_key` (destination + credential identity + verification policy), destination-aware `sensitive_value<Tag>` forwarding, explicit log redaction (`redact()`), `explicit_zero`, and auto-wiping `secret_buffer<N>`.
- `cstring_view.h`: Guaranteed NUL-terminated `c_string_view`, off-by-one-safe `bounded_cstring_writer`, `bounded_strlen`, and NUL/CRLF/CTL validators (`SAFECPP_NUL_TERMINATED`, `SAFECPP_NON_NUL_BYTES`).
- [Bounded I/O](#bounded-reads-and-writes) for byte arrays and optional span views.

### 2. Clang AST & UAF Policy Plugin (`clang/safecpp_plugin.cc` & `scripts/`)
- Unified Clang AST plugin (`safecpp_plugin.cc`) enforcing:
  - `safecpp-u64-to-i64` (`rut-u64-to-i64`): range proofs for narrowing / signed conversions
  - `safecpp-integer-arithmetic` / `safecpp-overflow-result` / `safecpp-mixed-sign-compare`
  - `safecpp-explicit-cast-style` / `safecpp-nodiscard` / `safecpp-u32-parameters`
  - `safecpp-signed-buffer-arithmetic` / `safecpp-address-addition` / `safecpp-numeric-accumulator` / `safecpp-str-bound`
  - `safecpp-uaf-pointer-gate` / `safecpp-uaf-allocator-gate` / `safecpp-uaf-heap-gate` / `safecpp-uaf-cfg-gate` / `safecpp-uaf-init-gate` / `safecpp-uaf-reset-gate` / `safecpp-uaf-lifetime-gate` / `safecpp-uaf-shard-gate` / `safecpp-uaf-sensitive-gate`: compile-time UAF, definite-init, complete-reset, object-lifetime, shard-affinity, and sensitive-data gates
- Drivers & verification scripts (`scripts/`):
  - `check_ast_gates.py`, `check_32bit_types.py`, `check_runtime_arithmetic.py`, `check_uaf_inventory.py`, `check_range_int_codegen.py`, `bench_range_int_loop.py`, plus full gate self-test suites (`test_*_gate.py`).

### 3. Formal Verification Tooling (`tla/` & `proofs/lean/`)
- **TLA+ / TLC (`tla/`)**:
  - `acquire_tla2tools.py`: Pinned, SHA-256 verified, atomic downloader for `tla2tools.jar`.
  - `tlc_runner.py`: Reusable TLC model-checking runner and verdict classifier (`success`, `safety`, `liveness`, `deadlock`, `error`).
  - `AsyncOwnership.tla`: Bounded model of asynchronous submission, cancellation racing completion, user leases, close, and quiescent recycling with positive (`Safety` + `Settles`) and injected-fault TLC proofs.
  - `AsyncOwnershipTrace.tla`: TLC trace validation spec that replays real `safecpp::async_slot` C++ execution traces (`test_safecpp_async_ownership --emit-trace-dir`) against `AsyncOwnership.tla` and verifies fault-injected traces are rejected.
- **Lean 4 (`proofs/lean/`)**:
  - `AsyncOwnership.lean`: Unbounded, zero-dependency, zero-`sorry` Lean 4 machine-checked proofs for `safecpp::async_slot` across arbitrary generations, concurrent user lease counts, and finite/infinite traces (`reachable_safety`, `no_recycle_while_in_flight`, `no_recycle_while_active_users`, `cancel_never_recycles`, `double_completion_impossible`, `reachable_can_reach_quiescent`, unbounded weak-fairness infinite-trace liveness `fair_behavior_settles` / `fair_closing_eventually_quiescent`, representation refinement between C++ `completion_observed_` and TLA+ `completed_gen`, fault-injection counterexample theorems, kernel-proved `validateTrace_sound`, and a native zero-JVM bounded BFS counterexample explorer `bfsCheckSafety`).
  - `AsyncOwnershipTraceCheck.lean`: Executable trace validator & BFS self-checker compiled by `lake build` and verified against real C++ and fault-injected traces in `tests/test_async_ownership_lean.py` (offline / CI only; zero C++ runtime dependency).

## Bounded reads and writes

[bounded_io.h](include/safecpp/bounded_io.h) provides non-owning, noncopyable
cursors for `safecpp::u8` arrays. Include
[bounded_io_span.h](include/safecpp/bounded_io_span.h) to use fixed or dynamic
`std::span` views of the same byte type, including subviews. Each cursor
carries the next address and the remaining byte count. Keep the underlying
storage live and stable while using it.

For example, decode a length-prefixed binary record after a short file read.
The file API returned `received` bytes into a larger scratch array. The first
byte gives the payload length.

```cpp
#include "safecpp/bounded_io_span.h"

bool decode(const safecpp::u8 (&scratch)[256], safecpp::i64 received,
            std::span<safecpp::u8> output) {
    safecpp::bounded_reader input(scratch);
    safecpp::u8 length[1];
    if (!input.try_limit(received) || !input.try_read(length)) return false;
    return input.try_read(output, length[0]);
}

bool append(safecpp::bounded_writer& output, std::span<const safecpp::u8> payload) {
    return output.try_write(payload);
}
```

- `try_limit(n)` only shrinks the unread or unwritten suffix. The caller
  supplies the actual initialized input length. Capacity alone cannot
  establish which bytes an external writer initialized.
- With no count, a transfer uses the whole peer array or span. With a count,
  both ranges must fit. Negative or oversized requests return `false` before
  changing memory or advancing the cursor. Exact fits and zero bytes succeed.
  Transfers support overlap. A failure does not roll back earlier operations.
- Use `-Werror=unused-result` to reject discarded `[[nodiscard]]` results.
  Explicitly discarding a result can bypass this diagnostic. Clang lifetime
  annotations catch direct returns of cursors over local arrays.
- There is no allocation or separate written-byte counter. Dynamic lengths
  require bounds checks. The [code generation test](tests/test_bounded_io_codegen.cmake)
  compares an exact write and a dynamic read against hand-checked copies at
  `-O2`. The array API builds without C++ standard library headers.

## Check initialized byte ranges at compile time

Run `build/safecpp/safecpp check --checks cfg example.cc` on code that
includes [initialized_memory.h](include/safecpp/initialized_memory.h).
The default checks also include this analysis.

```cpp
#include "safecpp/initialized_memory.h"

void consume(const unsigned char* data SAFECPP_READS, int count);

void encode(unsigned char tag, bool flag) {
    SAFECPP_TRACK_INIT unsigned char bytes[4096];
    bytes[0] = tag;
    if (flag) bytes[1] = 42;
    else bytes[1] = 7;
    consume(bytes, 2);
}
```

Removing the `else` makes the call fail the check. Reading `bytes[2]`
also fails. Writing only the last byte of a range leaves the earlier
bytes uninitialized. The checker tracks byte intervals, intersects
facts at branch joins and iterates loops to a fixed point. A local array
declared in a loop starts a new lifetime on each iteration.

- `SAFECPP_TRACK_INIT` selects a fixed local array or `std::array` of
  1–65536 bytes with an 8-bit character element type. It also supports
  array fields accessed directly on local aggregates. Initializers can
  include runtime values and implicit zeros. The checker follows direct
  assignments from local integer variables used to populate the buffer.
- `SAFECPP_READS` on a pointer to const data promises a synchronous,
  non-retaining read of at most the following integer argument in bytes.
  This is a trusted callee contract. The checker verifies the caller's
  prefix and does not verify the implementation of the callee.
- Unknown indices, unproven lengths and escaping raw pointers can
  prevent a proof. Functions exceeding the 4096-block analysis budget
  get a diagnostic. The checker can distinguish repeated conditions on
  up to three unchanged by-value boolean parameters.

### Short reads and buffer reuse

Keep the original result type and bind the return value directly to an
unchanged local in the outer function block. Prove the capacity fits.

```cpp
#include "safecpp/initialized_memory.h"
#include <unistd.h>

void consume(const unsigned char* data SAFECPP_READS, size_t count);

void load(int fd) {
    SAFECPP_TRACK_INIT unsigned char bytes[4096];
    const auto n = ::read(fd, bytes, sizeof bytes);
    if (n < 0) return;
    consume(bytes, n);
}
```

A successful `read`, `pread`, `recv` or `recvfrom` proves only the returned
prefix. The checker verifies the readable range for `write`, `pwrite`,
`send` and `sendto`. These models rely on system declarations and require
zero flags for socket operations. The checker also recognizes `fread`
and `fwrite` with element size one. For `snprintf`,
prove both `n >= 0` and `n < capacity` before consuming the formatted
prefix. The proof excludes the terminating zero.

A modeled input invalidates previous contents within the requested range,
even if the array was previously zeroed. For a variable capacity the
checker uses its proven upper bound. Disjoint writes remain valid.
For manual reuse, put
`SAFECPP_RESET_INIT(bytes);` before writing the next record in a local
C array. This discards prior facts for all its views. Without that marker
ordinary writes preserve the other bytes. The marker never clears memory
and its argument is unevaluated in normal builds. Use a direct array name.
See the [input cases](clang/fixtures/uaf_input_cases.cc).

### External writers and completion callbacks

Use a trusted writer contract only for synchronous functions that write
at most the supplied capacity, retain no pointer, and return the actual
number of bytes written. A negative result gives no readable prefix.
The caller must establish that the requested capacity fits the view.
Status codes, element counts and would-have-written lengths need a
different model.

```cpp
#include "safecpp/initialized_memory.h"
#include <span>

using Byte = unsigned char;
void consume(const Byte* data SAFECPP_READS, std::size_t count);
int fetch(void* ctx, void* dst SAFECPP_WRITES_RETURN, std::size_t capacity);

using Reader SAFECPP_WRITER(1) = int (*)(void*, void*, std::size_t);

void load(Reader read_bytes, void* ctx) {
    SAFECPP_TRACK_INIT Byte packet[64];
    auto payload = std::span{packet}.subspan<8>();
    auto n = read_bytes(ctx, payload.data(), payload.size());
    if (n < 0) return;
    consume(payload.data(), n);
}
```

`SAFECPP_WRITES_RETURN` marks the output parameter of a direct function.
`SAFECPP_WRITER(1)` selects argument 1 using zero-based indexing on a
function pointer alias, parameter, variable or field. In both forms the
next argument is the byte capacity. A local annotated binding can describe
a third-party API without editing its header. Use the contract only when
all possible targets satisfy it. An unchanged local pointer to a known
function can reuse its contract or a simple store summary.

For an external callback receiving completed data, mark the incoming
pointer with `SAFECPP_INITIALIZED`. Its next parameter gives the number
of initialized bytes. The checker treats the input as read-only even
when the ABI requires a mutable pointer. Keep both parameters stable.

```cpp
void on_data(void* ctx, const Byte* data SAFECPP_INITIALIZED, int n) {
    if (n < 0) return;
    std::span<const Byte> bytes(data, n);
    consume(bytes.data(), bytes.size());
    if (bytes.size() < 4) return;
    auto header = bytes.first<4>();
    consume(header.data(), header.size());
}
```

The callback can also receive a `void*` and use
`static_cast<const Byte*>(data)` directly in the span constructor.
The checker validates direct calls from tracked storage. For external
invocations, the caller is trusted to provide live initialized storage
for the duration of the callback. Submission alone establishes no
initialization. This analysis does not prove asynchronous lifetime,
cancellation, exclusive ownership or that a particular completion
belongs to a specific submission. See the
[callback cases](clang/fixtures/uaf_callback_cases.cc).

### Byte intervals and bulk operations

The CFG checker analyzes all tracked arrays in a function together. A
store at offset `k` with length `n` initializes the half-open interval
`[k, k + n)`. Adjacent writes merge. Branch joins retain only bytes
initialized on both paths. Array stores, span views, counted loops and
bulk operations contribute to the same facts.

```cpp
#include "safecpp/initialized_memory.h"
#include <cstring>
#include <span>

void send_bytes(const unsigned char* data SAFECPP_READS, std::size_t count);

void encode(std::size_t n, std::size_t m) {
    SAFECPP_TRACK_INIT unsigned char source[64], packet[72];
    if (n > sizeof(source)) return;
    std::memset(source, 7, n);
    auto payload = std::span{packet}.subspan<8>();
    std::memcpy(payload.data(), source, n);
    if (m > n) return;
    std::memmove(packet, payload.data(), m);
    send_bytes(packet, m);
}
```

The comparison establishes `m <= n` on the path to the move. The
checker verifies the source against the state before copying, then
marks the destination. Here the move may overlap, so replacing it with
`memcpy` would require an additional proof that `m <= 8`.

- The checker recognizes Clang builtins for `memset`, `memcpy` and
  `memmove`, including their standard library names when recognized by
  Clang. Use standalone calls. A copy into tracked storage requires a
  proven tracked source or a byte string literal of sufficient size.
- The checker also models `std::array::fill`, `std::fill_n` and
  `std::copy_n` with recognized contiguous storage. It can infer writes
  from visible functions and directly invoked lambdas returning `void`
  with a single byte pointer or span and only constant byte stores.
- Direct comparisons with constants, known span lengths and other
  tracked counts can refine the bounds. Signed counts need a proof of
  nonnegativity. A fixed read after a variable write needs a sufficient
  lower bound on that write.
- A symbolic length can be an unchanged by-value integer parameter or
  an initialized integer local in the outer function block. The analysis
  rejects mutations and address escapes. Subview offsets must be constant.
  General arithmetic on symbolic values and indirect calls are unsupported.
- The checker adds no guards to the application. It uses existing control
  flow and rejects accesses that lack the required proof.

See the [interval cases](clang/fixtures/uaf_interval_cases.cc) and
[exhaustive four-byte branch tests](tests/test_initialized_intervals.py).

### Counted for loops

The CFG checker tracks direct subscripts using a loop-local integer that
advances by `++i` or `i++`. A constant start and an exclusive upper bound
can describe a partial interval. Comparisons using `<`, `<=` and `!=` are
supported when the checker can prove the bound and final increment fit.
A tracked span's known `size()` can supply the limit.

```cpp
#include "safecpp/initialized_memory.h"

void emit(const unsigned char* p SAFECPP_READS, unsigned length);

void fill(unsigned char n, unsigned char value) {
    SAFECPP_TRACK_INIT unsigned char bytes[256];
    for (unsigned i = 0; i < n; ++i) bytes[i] = value;
    emit(bytes, n);
}
```

Here the whole domain of the unchanged, unsigned by-value parameter
`n` fits the array. A loop from zero to `i < n` proves exactly the
prefix needed by the call. It cannot justify a read of even one fixed
byte because `n` may be zero. Larger integer types can also use
explicit range guards. A read of `n + 1` bytes requires a
separate proof for the extra byte and sufficient arithmetic width.

The checker records a store to the current element and verifies that
each path to the increment has performed it. A `continue` before the
store prevents the proof. A `break` bypasses normal completion and
contributes its own facts to the exit. The analysis adds no runtime
state or loop unrolling. See the [loop cases](clang/fixtures/uaf_loop_cases.cc).

### Shared initialization through std::span

For storage selected by `SAFECPP_TRACK_INIT`, the CFG check requires
`std::span` for local aliases and slices. It rejects saved raw pointers,
pointer arithmetic (including constant offsets) and indexing through
`.data()`. Direct indexing on the array or span remains supported.

| Rejected | Use instead |
| --- | --- |
| `auto* p = bytes;` | `auto view = std::span{bytes};` |
| `consume(bytes + 2, 4);` | `consume(view.subspan<2, 4>().data(), 4);` |
| `view.data()[1]` | `view[1]` |

Pass pointers directly to modeled operations such as `read`, `memcpy`
and `SAFECPP_READS` consumers. The checker verifies each access against
the bounds of the originating view. This rule runs under `cfg` and in
the default checks. It does not change the separate `pointer` field check.

A local `std::span` over a tracked array shares its initialization facts.
Constructing the view does not read the array. Each subview maps a
bounded interval back to the same storage. In this example either write
initializes `bytes[3]` and both are visible through the read-only view.

```cpp
#include "safecpp/initialized_memory.h"
#include <span>

void consume(const unsigned char* data SAFECPP_READS, unsigned count);

void encode(bool flag) {
    SAFECPP_TRACK_INIT unsigned char bytes[8];
    std::span full{bytes};
    auto header = full.subspan<2, 4>();
    auto field = header.subspan(1, 2);
    std::span<const unsigned char> input = field;
    if (flag) field[0] = 1;
    else bytes[3] = 2;
    header[2] = 7;
    consume(input.data(), input.size());
}
```

The CFG check recognizes named local span copies, const conversions,
`first`, `last`, `subspan`, `front`, `back` and constant subscripts.
A dynamic-extent span works when its bounds can be inferred at construction.
Lengths from the same view's `size()` or `size_bytes()` are accepted at
annotated calls. The analysis rejects out-of-view access even if the
underlying array has enough space. Rebinding, escaping views and offsets
that require runtime information are unsupported. See the
[span cases](clang/fixtures/uaf_span_cases.cc).

The driver defines `SAFECPP_ANALYZE_INIT` during syntax checking. When
loading the CFG plugin manually, add `-DSAFECPP_ANALYZE_INIT`. In ordinary
builds the annotations disappear and the reset expands to a no-op. No state, clearing, checks or
callbacks are added to the application. Run the checker in CI to enforce
the contracts. See the [control-flow cases](clang/fixtures/uaf_init_contract_cases.cc),
[assembly comparison](tests/test_initialized_memory_codegen.cmake) and
[results for 24 C++ example pairs](docs/initialized-memory-examples.md).

## Parameter lifetimes

Include `safecpp/linear_type.h` and load the `safecpp-uaf-cfg-gate` Clang plugin
to check parameter contracts.

```cpp
void inspect(const char* data SAFECPP_NOESCAPE);
void queue_send(const char* data SAFECPP_ASYNC_RETAINED);
```

`SAFECPP_NOESCAPE` promises that the callee uses the borrowed storage only
during the call. `SAFECPP_ASYNC_RETAINED` means that the operation may still
use the storage after returning. Keep it alive until completion. Declare
retention on the first declaration visible in the translation unit. The
plugin rejects both contracts on a single parameter and diagnoses known
stack addresses passed to retained parameters. It cannot compare declarations
that are never visible together. Put the contract in a shared header.

The annotations expand to nothing on non-Clang compilers. The standalone
[contract tests](clang/fixtures/uaf_contract_cases.cc) use only safecpp headers.
The plugin also includes Rut-specific checks for its resource types.

## Scoped borrows

The CFG plugin checks classes marked `SAFECPP_BORROW_GUARD`, including
specializations of an annotated class template. A guard can expose read-only
access through `operator*` and `operator->`. Copy the value you need before
the scope ends. The plugin rejects separate pointer and reference bindings,
returning the view, and capturing a guard by reference.

```cpp
struct SAFECPP_BORROW_OWNER Store {
    void reset() SAFECPP_UNBORROWED(this);
};

class SAFECPP_BORROW_GUARD ReadScope {
public:
    explicit ReadScope(Store& store) SAFECPP_BORROW_BEGIN(store);
    ~ReadScope() SAFECPP_BORROW_END;
    const char& operator*() const;
};
```

With Clang's reentrant capability support and `-Werror=thread-safety`,
the constructor and destructor annotations track shared borrows. A call to
`store.reset()` is rejected while any matching guard is live. The CFG plugin
checks escapes independently. The annotations generate no ownership or
cleanup code. The class still implements storage management and its copy
and move policy.

## Resource lifetimes

Use the annotations in `safecpp/linear_type.h` to describe which resource
owns a view and which operation ends its lifetime.

```cpp
struct SAFECPP_LEASE Ticket {
    SAFECPP_VIEW const char* inspect() const;
    SAFECPP_INVALIDATES void yield();
};

struct SAFECPP_SLOT Cell {
    SAFECPP_VIEW const char* inspect() const;
};
void replace(Cell& cell SAFECPP_INVALIDATES);
const char* read_cell(const Cell& peer, const Cell* source SAFECPP_VIEW);
const char& choose(const Cell& left SAFECPP_VIEW, const Cell& right SAFECPP_VIEW);

struct SAFECPP_POOLED_OBJECT Session {};
void retire(Session& peer, Session& target SAFECPP_INVALIDATES);
```

The CFG plugin tracks pointer and reference aliases returned by a
`SAFECPP_VIEW` member of a lease or slot. An invalidating operation makes
existing aliases stale. Passing a lease by value or rvalue reference also
consumes it. A slot can provide a fresh view after replacement.

For a direct call, put `SAFECPP_VIEW` on each lease or slot parameter that
can supply the returned pointer or reference. Pass each source by pointer
or reference. The result of `read_cell` depends on `source`. Replacing a
distinct `peer` leaves it valid. The result of `choose` may refer to either
argument, so replacing either one invalidates the view. On an instance
method, marking the method itself includes the receiver as a source.

Put `SAFECPP_VIEW` and `SAFECPP_INVALIDATES` on the first declaration in a
shared header. This lets the caller track resources without seeing the
function body. The plugin rejects late annotations on redeclarations in
the same translation unit. In an analyzed definition with a view contract,
the checker follows known return sources through getters, fields and local
aliases. It reports undeclared source parameters, an undeclared receiver
and views of local resources. A null result is valid. Unknown origins remain
unchecked, and the plugin cannot compare declarations across translation units.

Mark an invalidating member with `SAFECPP_INVALIDATES` to select its receiver,
or put the annotation on the affected parameter. For pooled objects the
checker also diagnoses subsequent use of the object itself. In the example,
`retire` invalidates `target` and leaves a distinct `peer` live.

After building the plugin, run the [resource tests](clang/fixtures/uaf_resource_cases.cc)
with the matching Clang compiler from the repository root.

```bash
clang++ -std=c++23 -fsyntax-only -Iinclude \
  -Xclang -load -Xclang build/safecpp/safecpp_plugin.so \
  -Xclang -add-plugin -Xclang safecpp-uaf-cfg-gate -Xclang -verify \
  clang/fixtures/uaf_resource_cases.cc
```

The standalone plugin emits warnings. The fixture uses `-verify` to check
both missing and unexpected diagnostics. Analysis follows direct calls and
simple visible forwarding functions within a translation unit. Existing
Rut names and Clang typestate annotations remain supported. The attributes
do not manage resources at runtime and expand to nothing outside Clang.

### Derived views and callback captures

The `cfg` and `borrow` checks follow known lease and slot sources through
local aggregate fields, `std::span`, `std::string_view` and lambda captures.
They run in the compiler and add no counters or checks to the executable.

```cpp
#include <span>
#include "safecpp/linear_type.h"

struct SAFECPP_SLOT Store {
    SAFECPP_VIEW const char* data() const;
    SAFECPP_INVALIDATES void reset();
};

struct Packet {
    std::span<const char> payload;
    int tag;
};

char example(Store& source) {
    Packet packet{{source.data(), 8}, 42};
    auto read = [part = packet.payload.subspan(2)] { return part.front(); };
    source.reset();
    packet.payload = {source.data(), 8};
    char fresh = packet.payload.front();  // OK, acquired after reset
    return read() + fresh;                // Warning, captured the old subview
}
```

A join keeps every possible owner. Replacing any of them can invalidate the
view. Assigning a new view updates only the destination field. Other fields,
independent scalar copies and previously copied views keep their own state.
A reference capture follows the current binding when the callback is used.
Accessing a direct span's size or emptiness does not read its elements.

For example, returning a slice of a local slot or passing a closure over
that slice to a `SAFECPP_ASYNC_RETAINED` parameter reports an escape. The
lifetime of a caller-owned slot passed by reference is unknown. Use the
existing guard or noescape contracts where retention must be prohibited.

The analysis follows visible aggregate initialization, defaulted assignments,
local reference aliases and direct calls. It recognizes span `first`, `last`,
`subspan`, string view `substr` and pointer extraction with `data()`. It
does not infer the behavior of arbitrary factories, custom assignment
operators, type-erased callbacks or indirect calls. A clean result cannot
establish dynamic resource identity or asynchronous completion. See the
[paired view cases](clang/fixtures/uaf_view_cases.cc) for examples.

## Standalone Build & Test

```bash
cmake -S . -B build/safecpp -DCMAKE_CXX_COMPILER=clang++ -DSAFECPP_BUILD_TESTS=ON
cmake --build build/safecpp
ctest --test-dir build/safecpp --output-on-failure
```

To build the plugin and run its parameter and resource contract tests, add
`-DSAFECPP_BUILD_CLANG_PLUGIN=ON` to the configure command. Use a Clang
compiler matching the LLVM and Clang development packages.

With Python 3 and Git available, the plugin build also runs the gate drivers
in temporary repositories. Clang's `-verify` checks fixture diagnostics and
15 pairs of valid C++ snippets. Each pair changes one expression, type or
annotation and requires silence for one variant and a specific warning for
the other. To run just these tests and the range checks, use

```bash
ctest --test-dir build/safecpp -R 'range_int|test_fixture_|test_driver_|test_gate_pairs' --output-on-failure
```

The standalone tests use small Rut declarations in `tests/compat/include`
for project-specific types referenced by the fixtures. The arithmetic and
range types come from SafeCpp's public headers. The compatibility directory
is only on the test include path.
