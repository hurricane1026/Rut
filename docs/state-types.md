# State Types — Decision Record

Status: **accepted** (2026-07-13). Implementation: slices 1–2 merged
(#178, #179); slices 3–6 — the `Cache` substrate, i64 bitwise, time/max,
and `examples/ratelimit.rut` — are implemented across PRs #181–#184.
This file records the *decisions*
and their reasons. User-facing semantics live in DESIGN.md §3.3.6 and
docs/language-card.md; implementation mechanics live beside their code
(including `include/rut/runtime/cache_table.h` and `src/compiler/analyze.cc`).

## D1. The layering principle

**An algorithm either can be written by users in Rut, or it does not go
into the language.** Full inlining + one thread per shard means Rut-written
GCRA/fixed-window compiles to straight-line arithmetic plus one slot
access. Within a shard the read and update run on one thread without
suspension. Routes with explicit waits can write only in the leading region,
before any wait. Saved reads survive a yield, while fresh reads may see
another request's update. Cross-shard exactness is explicitly
out of scope until a strict table + owner-shard atomic update exist
(DESIGN.md §3.3.6). Therefore the runtime keeps only irreducible substrate
(keyed state slots, LPM tries, bloom bit math, coalescing); token bucket,
fixed window, and gauge logic are `.rut` library code
(`examples/ratelimit.rut`). `Counter<K>` is deleted from the taxonomy;
`@rateLimit`/`@throttle` stay, and can later re-sugar over the library.

## D2. The fixed-capacity axiom, and why the type is named `Cache`

A zero-malloc, mmap-preallocated hot path cannot use any of the backstops
general-purpose hash maps rely on (chains, rehash, unbounded probes), so:

> Under fixed capacity there is no third option: when capacity or a
> collision budget is exceeded, either the write fails visibly, or old
> data dies.

eBPF hit the same wall and split the answer into two *names* (`HASH`
returns `-E2BIG`; `LRU_HASH` evicts). We adopt the split: the lossy
slot table is named **`Cache`** — the universal prior for a cache
("entries may vanish; a miss is normal; always handle it") produces
exactly the right calling code, including from LLMs trained on that
prior. **`Hash<K, i64>`** stores exact keys and rejects a new key when full.
Updating a resident key still succeeds at capacity.

The user-facing red line that follows (normative, DESIGN.md §3.3.6):
**never store anything in a `Cache` whose absence yields a wrong answer**
(sessions, in-flight counts). Misses are machine-enforced on the read
side (`get -> i64?`, no force-unwrap); the name covers the write side.

## D3. Gauge does not build on `Cache`

incr/decr in-flight counting is incompatible with lossy slots: an
eviction between incr and decr leaks the count permanently. Gauge keys
are low-cardinality (per-upstream, per-route), so its substrate — when a
use case demands it — is an eBPF-`ARRAY`-style exact indexed table: no
hashing, no eviction, present-from-creation.

## D4. Deliberately rejected (with the eBPF precedent that informed each)

- Cache TTL (`ttl:`) — lazy expiry via timestamps packed into the value,
  the eBPF idiom; ten years of eBPF maps never grew a TTL. This decision does
  not remove the separately documented `LRU(..., ttl:)` API.
- Handler-side iteration/dumps — data-plane gets `get`/`set` only;
  observability belongs to the control plane (eBPF program-side vs
  syscall-side asymmetry).
- Locks and per-element timers — per-shard single thread makes every
  handler straight line a critical section already.
- Dynamic allocation modes — eBPF tried non-prealloc'd maps and reverted;
  latency determinism wins over memory efficiency.

## D5. Exact byte keys and fixed TTL in the shard-local LRU

[`LruTable`](../include/rut/runtime/lru_table.h) is a C++ runtime component.
`LRU<str, str>` declarations and JIT/native helpers use this component. Each
shard owns its table; a new program activation discards old entries, while
repeated activation of the same program is idempotent. Cross-shard sharing,
reload persistence and request coalescing remain unavailable.

- A caller supplies one positive TTL in microseconds and a hash seed at
  initialization. The key and value limits are 1–4096 and 1–16384 bytes
  respectively. Actual keys and values may be empty or contain NUL bytes.
  The combined hash index and aligned node storage must fit within 256 MiB.
  Both mappings are allocated at initialization. Destroy before reinitializing.
- The hash index maps exact keys to stable node numbers. Each node owns the
  value and a copy of the key for eviction. A successful write refreshes
  access order and expiry. Nondecreasing timestamps and a fixed TTL keep
  the expiry list sorted in write order. At capacity, a new key replaces
  the earliest expired resident first, otherwise the least recently used one.
- Use nonnegative monotonic microseconds for all operations. A backward
  timestamp or overflowing deadline rejects the operation. At or past the
  deadline, a lookup or removal discards the entry and reports a miss.
  `resident_count()` includes untouched expired entries.
- `value_size()` returns the byte length or −1 without promoting a hit.
  `get()` copies into caller storage and promotes only a successful read,
  preserving the deadline. A short destination leaves the output, length
  and access order unchanged. No caller retains a view into reusable slots.

[Unit tests](../tests/test_lru_table.cc) compare eviction, removal and expiry
against a linear reference model and exercise binary data and clock limits.

[Real-socket tests](../tests/test_lru_e2e.py) exercise the synthetic
[example](../examples/lru.rut) with both Linux backends and O0/O2. The native
and JIT loader tests cover pinned configurations and program replacement.
