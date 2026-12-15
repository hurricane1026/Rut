#pragma once

#include "rut/common/types.h"
#include "rut/runtime/io_event.h"

namespace rut {

// I/O backend concept — IoUringBackend/EpollBackend on Linux, KqueueBackend on macOS.
// Selected at compile time via template parameter — no virtual dispatch.
//
// Required interface:
//   core::Expected<void, Error> init(u32 shard_id, i32 listen_fd, u32 capacity);
//   static constexpr bool kAsyncIo;  // true for io_uring, false for epoll
//   add_accept();  // return type differs: io_uring returns bool (false = not armed,
//                  // caller retries on the next tick); level-triggered backends return void
//   bool add_recv(i32 fd, u32 conn_id);          // false if SQ full (io_uring)
//   bool add_recv_upstream(i32 fd, u32 conn_id, u32 upstream_episode);
//                                                // upstream recv (UpstreamRecv)
//   bool add_send(i32 fd, u32 conn_id, const u8* buf, u32 len);
//   bool add_send_upstream(i32 fd, u32 conn_id, const u8* buf, u32 len,
//                          u32 upstream_episode); // UpstreamSend
//   bool add_connect(i32 fd, u32 conn_id, const void* addr, u32 addr_len,
//                    u32 upstream_episode);
//   void cancel(i32 fd, u32 conn_id);
//   u32  wait(IoEvent* events, u32 max_events, Connection* conns, u32 max_conns);
//
// Proactor model: wait() returns completed I/O events.
// - io_uring: native proactor, I/O is already done when CQE arrives
// - epoll/kqueue: reactor internally, but wait() does recv/send and emits completions
//
// Error convention: IoEvent.result < 0 means -errno.
// Ordinary Error objects and sticky failure codes keep positive codes; internal
// syscall wrappers use Expected<T, Error>. Convert only at result boundaries
// with Error::negative_result()/from_negative_result(), never unchecked -code.
// Upstream producers require a valid nonzero episode; downstream and other
// synthetic/test events use the neutral episode. This is an internal CRTP
// contract, not a public IoEvent ABI change.

// Max events per wait call
static constexpr u32 kMaxEventsPerWait = 256;

// Provided buffer ring size (io_uring)
static constexpr u32 kProvidedBufCount = 2048;
static constexpr u32 kProvidedBufSize = 4096;  // 4KB per buffer

// Buffer group ID for provided buffer ring
static constexpr u16 kBufGroupId = 0;

// Shared large provided buffer ring for bounded upstream one-shot recvs. Each
// buffer matches one upstream receive slice, so a response body moves in
// slice-sized steps instead of 4 KiB steps. Buffer ids continue after the
// ordinary ring's ids: a CQE's buffer id alone identifies the owning ring.
static constexpr u32 kLargeProvidedBufCount = 1024;
static constexpr u32 kLargeProvidedBufSize = 16384;
static constexpr u16 kLargeBufGroupId = 1;
static constexpr u32 kLargeProvidedBufIdBase = kProvidedBufCount;
static_assert(kLargeProvidedBufIdBase == kProvidedBufCount,
              "large provided buffer ids must follow ordinary ids");
static_assert(kProvidedBufCount <= 0x10000u,
              "ordinary provided buffer ids must fit the CQE's 16-bit buffer id");
static_assert((kLargeProvidedBufCount &
               wrapping_sub(range_int{kLargeProvidedBufCount}.template to<u32>(), u32{1})) == 0,
              "provided buffer ring entries must be a power of two");
static_assert(range_int{kLargeProvidedBufIdBase}.template to<i64>() +
                      range_int{kLargeProvidedBufCount}.template to<i64>() <=
                  range_int{0x10000u}.template to<i64>(),
              "provided buffer ids must fit the CQE's 16-bit buffer id");

// Upstream recvs that target a bulk relay buffer (SlicePool::kBulkSliceSize)
// use a *direct* one-shot IORING_OP_RECV straight into that buffer instead of
// a provided-buffer ring: sqe->addr/len point at the caller-owned bulk
// memory, so the CQE never selects a ring buffer and no ring-to-buffer copy
// is needed. There is therefore no dedicated bulk provided-buffer ring —
// only the ordinary and large rings remain registered.

}  // namespace rut
