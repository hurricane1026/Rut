# Metadata, JWT policy bounds and typed Arena alignment

Base: `34f51a0148af502536c8e1cdaa4c429a4e1eba9b`.

Arithmetic inventory falls from 367 to 326 (the same eight annotations plus
318 unannotated candidates), with no additions. All 20 callbacks, seven ES256
policy, seven RS256 policy and seven buffered-byte proof candidates are removed.

## Contracts

- Receive-buffer bounds flow into request-target/CONNECT indices, percent
  escapes and port parsing. Connection header counts preserve saturation at 255.
- Literal-derived reason lengths are bounded and statically checked. The public
  pointer API and the distinct normal/Envoy phrase tables remain unchanged.
- JWT key, selected-key and revoked-ID slots retain their capacity. Checked
  approved-list append rejects before a full-array write. Policy construction
  counts publish before load failure cleanup, and cleanup loops retain bounds.
- The buffered-length consteval assertion remains an independent widened-i128
  reference calculation over the existing i64 endpoint samples. Runtime byte
  accounting and the mandatory assertion are retained.

## Alignment defect found and repaired

The newly instrumented native-policy test exposed a real baseline UB: alloc_t
constructed a 64-byte-aligned NativeProgram on an eight-byte-aligned payload.
Both typed object and array allocation now use alignof(T). Ordinary alignment
uses the original allocation path; over-aligned types reserve checked padding
inside the existing arena limit and align using a bounded address remainder.
No allocator layout, backing ownership or destructor behavior changes.

Three permanent tests cover aligned objects/arrays, prior small allocations,
block growth/reset, mmap/SlicePool and oversized-request refusal without growth.
The standalone regression reproduces the baseline sanitizer alignment failure
(expected nonzero exit), then passes with the current allocator and leak checks.
Ordinary scalar/array release codegen, relocation tables and undefined imports
are identical before/after. Over-aligned requests can reserve up to alignof(T)-1
extra bytes; this is the explicit cost of their alignment guarantee.

## Validation

Ordinary and ASan/UBSan/bounds with leak detection:

- Arena: 109 cases, 1,878,430 checks.
- JWT group policies: 3 cases, 1,554 checks.
- RS256: 20 cases, 4,331 checks; ES256: 6 cases, 1,737 checks.
- Network: 1,766 cases, 5,286,692 checks.
- Health probes: 89 cases, 2,225 checks.
- CONNECT authority: 500,000 differential cases compare results against the
  pinned baseline, including IPv6/IPvFuture, escapes and port failures.

Changed runtime/test TUs are freshly compiled; network and health tests are
rebuilt for the Arena header. Prior validated epoll/body/ART/trie dependencies
are linked explicitly as recorded by build.py; remaining compiler/JIT/native
archives and the native test's adjacent rut-compile are reused build artifacts.
This is scoped validation, not a clean full-project rebuild. The first native
policy probe lacked its adjacent compiler; placing the pinned compiler symlink
restored the test. Its later sanitizer alignment failure was repaired, without
suppressing the diagnostic or disabling leak detection.

The full integer gate passes 103,308 endpoint fixtures and 150 production TUs,
plus configured header and SIMD scans. Five-source focused diagnostics, width,
changed-line formatting and exact-source inventory comparison pass. Source and
evidence hashes are checked. Run alignment_codegen.py before alignment_regression.py
when reproducing the archived baseline alignment check.
