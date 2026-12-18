# Shared event-loop arithmetic bounds

Base: `26bd2fdd6c6afc083a725e809d402d8031bcaf6b`.

All 23 remaining candidates in `include/rut/runtime/event_loop.h` are replaced
with typed counts, indices and intermediate arithmetic. Inventory: 411 → 388
entries, including the same eight documented annotations; 380 unannotated
candidates remain project-wide. No new exemptions or arithmetic candidates.

## Contracts

- DNS selection admits 1–8 addresses, preserves cursor wrap and rejects invalid
  counts before filling address storage.
- Idle timeout scaling, nonnegative elapsed time and ceiling division retain
  their ranges through the duration ABI. Full valid uint32 seconds are retained.
- Detached JIT batches are capacity-bound. Timer IDs retain their original
  scalar domain, timer dispatch bits are bounded by the 64-shard mask and timer
  fire counts retain signed-i64 saturation.
- Probe budgets, upstream/backend indices, rotating cursors and in-flight
  counters retain capacity bounds. In-flight storage allows the initial snapshot
  plus all possible new admissions, including synchronous callback completion.
- The dynamic remainder overload takes a positive range_int divisor and a full
  uint64 dividend. Zero and signed-minimum/-1 arithmetic cannot reach `%`.
  Static/runtime tests cover UINT64_MAX, divisors one, seven, eight and INT64_MAX,
  and failed admission of zero.

## Validation

Ordinary and ASan/UBSan/bounds with leak detection: 45 type cases / 251 checks,
1,766 network cases / 5,286,692 checks, 30 timer-model cases / 7,855,181 checks,
and 89 health-probe cases / 2,225 checks. Tests instantiate the modified headers;
changed test TUs are freshly compiled. Existing runtime archives and the prior
validated epoll/body/uring objects are reused; this is scoped validation rather
than a clean full-project rebuild. Both Linux I/O backends are exercised.

The full integer policy gate passes its 103,308 endpoint fixtures and 150
production translation units, SIMD profiles and configured header scans.
Changed-header diagnostic probes find no policy findings; width and changed-line
format checks pass. Archived inventory comparison checks exact source/token
identities and rejects additions. The manifest binds source and evidence hashes.
