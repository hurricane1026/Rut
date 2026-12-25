# Single-process configuration batches

`ConfigReloadBatch<Loop, N>` coordinates the existing single-shard tracked
installation slots for a fixed array of up to 64 shards. One control thread
owns the batch and serializes all tracked and legacy reload, join and shutdown
operations on those shards. The input count must be between one and the array
capacity. Each participating shard must be spawned, running, not draining and
identified by its array index.

`begin` validates the candidate and all slots before publishing to any shard.
It rejects missing configurations, invalid metadata, out-of-range timer pins,
password-worker requirements, stale tickets, occupied slots and unavailable
shards. After successful preflight it publishes once to each slot. A worker can
stop after preflight, so preflight is not a promise that every shard will adopt.
Tickets are positive, strictly increasing and bounded by the single-shard slot.

`poll` returns each shard phase and a batch outcome. Queued and installing are
pending. Only all installed yields installed. Some installed with other terminal
results yields partial. No installation with cancellation yields cancelled when
all slots were cancelled, and rejected when a slot failed or stopped. A timeout
is not a terminal result. `cancel_queued` attempts cancellation independently
on each queued slot and then returns the observed snapshot. `consume` is allowed
only after every slot is terminal. Use a higher ticket for a subsequent attempt.

The caller retains both old and candidate configurations while requests or slots
can reference them. Partial installation requires explicit reconciliation, such
as submitting a later configuration with a higher ticket. An installed outcome
confirms local adoption on these shards and does not prove old requests have
finished. This is an internal process-local primitive. It provides no external
management API, cross-process transaction or automatic rollback.
