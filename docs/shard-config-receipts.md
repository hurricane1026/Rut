# Single-shard configuration installation receipts

The opt-in `Shard::queue_tracked_config` interface publishes a borrowed
configuration to one already-spawned shard. One control thread owns submission,
cancellation and result consumption. That same control thread must serialize
legacy reload calls with tracked operations and with join and shutdown. The
cross-slot exclusion depends on this convention. This is an internal primitive
and does not provide a management API, multi-shard coordination or global rollout
status.
The existing `reload_config` interface remains last-wins for its legacy slot.
Tracked and legacy submissions reject each other while the other slot is pending
or a tracked result remains unconsumed.

A tracked submission requires a non-null configuration, valid timer shard and
existing policy metadata, and no password worker requirement. Tickets are
positive and strictly increasing, with a maximum of `2^61 - 1`. An unconsumed
result blocks another submission. The control block retains the ticket and phase.
Queued work can be cancelled only while its queued-to-cancelled compare-exchange
succeeds. A shard claims it by changing queued to installing before reading its
pointer. A failed cancellation or elapsed timeout leaves the operation unresolved
until its phase is observed.

The worker publishes installed only after the existing configuration adoption
and any idle upstream pool drain. Missing active configuration storage produces
failed. A queued request that was not claimed before the thread exits becomes
stopped at join. Join does not install that tracked request. Installed, failed,
cancelled and stopped results remain available until the control thread consumes
them. A consumed or older ticket is stale. The control block must outlive its
worker, and its ticket sequence must not be reset while old tickets may be used.

The caller owns the borrowed configuration and must preserve its lifetime while
it is queued, installed, or pinned by requests. An installed receipt confirms
only this shard's local adoption. It does not prove requests using an older
configuration have finished, permit early reclamation, or establish a successful
process-wide hot update. This primitive does not alter the existing legacy
reload behavior when no tracked operation is outstanding.
