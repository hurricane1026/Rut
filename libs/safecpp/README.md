# safecpp

`safecpp` is a standalone, freestanding C++23 safety toolkit combining compile-time safe types, Clang AST / UAF / CFG static enforcement plugins, and TLA+ formal verification helpers.

## Check C++ lifetimes with `safecpp check`

Use Python 3, CMake and a Clang compiler matching the LLVM and Clang
development packages. From the repository root, build the plugin once.

```bash
cmake -S libs/safecpp -B build/safecpp -DCMAKE_CXX_COMPILER=clang++ -DSAFECPP_BUILD_CLANG_PLUGIN=ON
cmake --build build/safecpp --target safecpp_clang_plugin
```

The launcher next to the plugin selects the compiler and plugin paths.
It includes safecpp headers automatically. For individual files it uses
C++23 and accepts extra compiler flags after `--`.

```bash
build/safecpp/safecpp check example.cc -- -Iinclude -DDEBUG
build/safecpp/safecpp check --checks cfg,heap example.cc
```

By default all four Clang visitors run in one compiler invocation per
command. Use `--checks` to select a comma-separated subset.

| Check | What it covers |
| --- | --- |
| `cfg`, `borrow` | Resource lifetime, view sources, borrow escapes and Clang typestate diagnostics. These share one visitor and always run together. |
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
build/safecpp/safecpp check --rut-root . -p build src/runtime/http_parser.cc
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
`libs/safecpp/scripts/safecpp check --plugin PATH --clang CLANG++ FILE`.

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
  Inputs such as explicit PCH files, forced headers (`-include`), module flags,
  embed directives and response files passed after `--` run without reuse.
  Compilation database config files (`--config`) are rejected because they can
  hide output-producing options. Expand them before checking. Direct `--`
  compiler flags remain allowed and are checked without cache reuse when opaque.
  The checker rejects response files in compilation databases because they can
  hide build output options. Expand them before checking. Use a trusted local
  cache and leave incremental mode off for independent CI verification.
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
- `linear_type.h`: Clang `-Wconsumed` linear typestate, capability, and escape annotations (`SAFECPP_CONSUMABLE`, `SAFECPP_CONSUME_PARAM`, `SAFECPP_LIFETIMEBOUND`, `SAFECPP_NOESCAPE`, `SAFECPP_ASYNC_RETAINED`, `SAFECPP_BORROW_*`, `SAFECPP_UNBORROWED`, `SAFECPP_EXCLUSIVE_*`).
- `unique_ptr.h`: Pointer-sized single-object owner `UniquePtr<T, Dispose>`, opt-in `BorrowablePtr<T, Dispose>`, and compile-time + runtime checked scoped read-only `Borrow<T>`.
- `byte_span.h`: Overflow-safe byte-span containment and interval helpers.

### 2. Clang AST & UAF Policy Plugin (`clang/safecpp_plugin.cc` & `scripts/`)
- Unified Clang AST plugin (`safecpp_plugin.cc`) enforcing:
  - `safecpp-u64-to-i64` (`rut-u64-to-i64`): range proofs for narrowing / signed conversions
  - `safecpp-integer-arithmetic` / `safecpp-overflow-result` / `safecpp-mixed-sign-compare`
  - `safecpp-explicit-cast-style` / `safecpp-nodiscard` / `safecpp-u32-parameters`
  - `safecpp-signed-buffer-arithmetic` / `safecpp-address-addition` / `safecpp-numeric-accumulator` / `safecpp-str-bound`
  - `safecpp-uaf-pointer-gate` / `safecpp-uaf-allocator-gate` / `safecpp-uaf-heap-gate` / `safecpp-uaf-cfg-gate`: compile-time UAF pointer, allocator, heap, and intraprocedural CFG alias/use-after-release gates
- Drivers & verification scripts (`scripts/`):
  - `check_ast_gates.py`, `check_32bit_types.py`, `check_runtime_arithmetic.py`, `check_uaf_inventory.py`, `check_range_int_codegen.py`, `bench_range_int_loop.py`, plus full gate self-test suites (`test_*_gate.py`).

For Rut, the integer-proof driver is `scripts/check_u64_to_i64.py`. Pass
`--scan-all-arithmetic --arithmetic-inventory PATH` to include the test,
benchmark, and helper translation units in the build database. Each reported
file, line, column, and diagnostic is deduplicated across compile commands.
Add `--require-arithmetic-proofs` without a migration baseline to enforce the
entire scanned scope, or repeat `--strict-arithmetic-proofs-in PATH` to enforce
specific first-party files and directories during migration.

Rut also enables `--require-checked-operands` with `--scan-all-arithmetic`.
The plugin rejects built-in integer shifts, division and remainder, including
compound assignments, when the right operand is not an integer constant
expression. This rule applies to compiled application code, including template
instantiations. Operators spelled in system headers and the SafeCpp primitives
are outside this extra rule. The regular arithmetic audit still checks SafeCpp.

Use `ModularBits::shift_left` and `shift_right` with a `range_int` distance
inside the word width. For signed operands of the same type, use
`try_signed_divide` or `try_signed_remainder`. Both leave the output unchanged
on failure. Zero divisors fail. For the signed minimum and −1, division fails
and remainder succeeds with zero.

### 3. TLA+ Formal Verification Tooling (`tla/`)
- `acquire_tla2tools.py`: Pinned, SHA-256 verified, atomic downloader for `tla2tools.jar`.
- `tlc_runner.py`: Reusable TLC model-checking runner and verdict classifier (`success`, `safety`, `liveness`, `error`).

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
clang++ -std=c++23 -fsyntax-only -Ilibs/safecpp/include \
  -Xclang -load -Xclang /tmp/build-safecpp/safecpp_plugin.so \
  -Xclang -add-plugin -Xclang safecpp-uaf-cfg-gate -Xclang -verify \
  libs/safecpp/clang/fixtures/uaf_resource_cases.cc
```

The standalone plugin emits warnings. The fixture uses `-verify` to check
both missing and unexpected diagnostics. Analysis follows direct calls and
simple visible forwarding functions within a translation unit. Existing
Rut names and Clang typestate annotations remain supported. The attributes
do not manage resources at runtime and expand to nothing outside Clang.

## Standalone Build & Test

```bash
cmake -S libs/safecpp -B /tmp/build-safecpp -DCMAKE_CXX_COMPILER=clang++ -DSAFECPP_BUILD_TESTS=ON
cmake --build /tmp/build-safecpp
ctest --test-dir /tmp/build-safecpp --output-on-failure
```

To build the plugin and run its parameter and resource contract tests, add
`-DSAFECPP_BUILD_CLANG_PLUGIN=ON` to the configure command. Use a Clang
compiler matching the LLVM and Clang development packages.
