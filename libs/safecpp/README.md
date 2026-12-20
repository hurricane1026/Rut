# safecpp

`safecpp` is a standalone, freestanding C++23 safety toolkit combining compile-time safe types, Clang AST / UAF / CFG static enforcement plugins, and TLA+ formal verification helpers.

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

### 3. TLA+ Formal Verification Tooling (`tla/`)
- `acquire_tla2tools.py`: Pinned, SHA-256 verified, atomic downloader for `tla2tools.jar`.
- `tlc_runner.py`: Reusable TLC model-checking runner and verdict classifier (`success`, `safety`, `liveness`, `error`).

## Standalone Build & Test

```bash
cmake -S libs/safecpp -B /tmp/build-safecpp -DCMAKE_CXX_COMPILER=clang++ -DSAFECPP_BUILD_TESTS=ON
cmake --build /tmp/build-safecpp
ctest --test-dir /tmp/build-safecpp --output-on-failure
```
