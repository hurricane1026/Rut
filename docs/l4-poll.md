# Internal L4 readiness

The L4 readiness interface is an internal backend primitive. It does not expose
an L4 listener or CLI. Use a dedicated backend instance for L4. Do not share the same fd with HTTP.
HTTP processing does not accept L4 events by default.

`l4_arm(fd, watch_id, generation, mask)` arms one read or write direction. The
watch ID is unique and the full-width generation is nonzero. Read and write
may be armed independently on the same descriptor. `L4Ready` reports the watch
ID and generation with a normalized read, write, hangup or error mask, or a
negative error. Readiness is one-shot. The owner must rearm even when its
interest is unchanged and must recheck the current state before using the fd.
A hangup does not imply that buffered input has been drained.

`l4_cancel(fd, watch_id, generation)` requests cancellation. Cancellation and
the original watch have independent terminal events and may race. The owner
must stop rearming before retirement and discard stale generations. For
io_uring, submit queued polls before cancellation and collect both terminals
before closing or reusing the descriptor. On unrecoverable failure the ring
must be torn down before reclaiming outstanding descriptors. Epoll removes its
interest before close and ignores stale ready snapshots.
