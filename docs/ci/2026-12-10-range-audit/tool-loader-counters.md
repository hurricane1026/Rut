# Consumer, HIR loader and exporter counters; fixture ownership

Base: ece95ebb5721010a050b8723d5a9ed9acef2ac14. Inventory 295 → 282 (eight existing annotations and
274 unannotated candidates), zero additions. All six Consumer, six HIR loader and
one eBPF exporter arithmetic candidates are removed.

Consumer document counters preserve the full nonnegative i64 domain. A bounded
rule search retains its terminal position, then admits a slot inside the actual
rule array; static assertion limits its bitmap to 32 bits. HIR ordinals/cursors
retain the entire route-vector capacity (HTTP plus timers) and convert at JIT/
runtime ID calls. The exporter admits its private byte count and requires a
positive write within remaining room before advancing. Internal literal,
formatted-number and bounded bytecode extents retain their existing domains.

## Leak found and repaired

The full sanitizer probe exposed 13 orphaned LoadedProgram instances in six
WebSocket tests: five stack instances and eight heap instances (one seven-case
loop plus a final instance). Plain C++ storage destruction did not call the
program's explicit resource teardown. Seven scope guards now release each owner
before its storage leaves scope, including REQUIRE exits. The runtime ownership
API is unchanged.

The baseline full probe reported 11,643,278 leaked bytes / 15,115 allocations,
including LLJIT contexts, regex slots and registered frames. The six affected
cases / 1,194 checks now pass with ASan/UBSan/bounds and leak detection. The entire
143-case / 54,094-check suite also passes normal and leak-enabled sanitizer runs.
The final full runs are serial: existing fixed /tmp test paths collide across
concurrent test processes, including when TMPDIR is otherwise separated.

## Validation

- All six compiler TUs, the loader, changed tool sources and loader tests are
  freshly compiled. Current validated runtime/policy/decoder objects are linked
  explicitly; remaining LLVM/JIT/NGINX archives are reused Debug dependencies.
  This is scoped validation, not a clean full-project rebuild.
- Consumer CLI lifecycle, atomic update/rejection, redaction, capacity and private
  no-replace file checks pass for normal and sanitizer binaries. The ordinary
  tool passes the native no-C++/ELF dependency check.
- The changed export writer passes 32 baseline/current differential scenarios
  covering short writes, EINTR, zero progress and terminal errors, plus oversized
  refusal before I/O. Normal and sanitizer output/state/call counts match. These
  are file-writer checks; no active eBPF kernel integration is claimed.
- Full 103,308 integer endpoint fixtures, 150 production TUs and configured
  headers/SIMD profiles pass. Focus, width, changed-line format, exact source/token
  comparison and source/evidence hash verification pass. No exemptions added.
