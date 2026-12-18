# Bounded counter operators and epoll arithmetic

Base: `b77b6f355e5d1edf98bb32b184e9aef9ed38c2a8`. The project inventory falls from 426 to 411
entries: eight existing proof annotations and 403 unannotated candidates.
There are zero added candidates or new proof annotations.

`range_int` now supports conventional prefix/postfix `++` and `--`. Each step
first excludes the invalid endpoint, computes only within a statically
representable subrange, then widens its result into the destination. This
works at both signed-i64 extremes. Invalid runtime steps trap before arithmetic;
invalid constexpr steps fail compilation. Singleton ranges have no mutating
step. Prefix returns the updated reference; postfix returns the previous value.
No range representation, allocator, exception or RTTI behavior changes.

The nodiscard gate recognizes mutable-lvalue counter operators returning the
operand's own type as ordinary optional-result mutations. It does not exempt
const/by-value operations or separate status/result types. Explicit nodiscard
attributes still apply. Fixtures cover free/member/template/explicit-object
operators and rejection cases; no arithmetic diagnostics or proof rules are
relaxed and no function-name whitelist is added.

All 15 epoll candidates are removed. Pending stack and quota counts retain
their actual bounds through publication while physical backend fields remain
unchanged. The output accumulator now carries the nonnegative i64 wait-count
domain. The single-record snapshot is iterated directly. FD-table doubling
retains the existing connection-capacity range. The two touched casts are
replaced by bounded numeric conversions preserving the entire 32-bit event
word and the timer's INT32_MAX saturation. Stale-episode filtering, queue and
completion order, rollback and descriptor ownership stay unchanged.

Verification:

- All 44 type cases / 243 checks and 1,766 network cases / 5,286,692 checks pass
  normally and with leak-enabled ASan/UBSan/bounds. The test TUs, epoll backend
  and response-body TU are instrumented; other linked objects remain Debug.
- Compile-time contracts cover prefix/postfix values/references, singleton
  rejection and both full-width endpoints. Four in-suite trap tests plus six
  isolated boundary traps pass. Two invalid constexpr endpoints are rejected.
- The full gate passes 103,308 fixtures, 150 production commands and 332 cast
  scans. Focused diagnostics, width and formatting checks pass.
- Six Clang 22 -O2 reference pairs have identical object-code bytes: bounded
  offset, guarded increment/decrement, finite loop, event-word conversion and
  timer saturation. The object has no undefined symbols. This is a measured
  result for those examples, not a claim about all call sites or architectures.
- The native CLI is freshly rebuilt, passes the existing ELF/no-C++ dependency
  checker and its one-/two-shard dynamic-port lifecycle test.

The archive retains the complete logs, fixtures, codegen source/comparison,
negative constexpr diagnostics, runtime boundary checks and source hashes.
