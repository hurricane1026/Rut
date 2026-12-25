#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/linear_type.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/error.h"
#include "rut/runtime/io_backend.h"
#include "rut/runtime/mapped_array.h"

#include <sys/epoll.h>
#include <sys/timerfd.h>

namespace rut {

// epoll backend — reactor internally, proactor API externally.
// "Reactor disguised as proactor": wait() does the recv/send
// and emits IoEvent completions, identical to io_uring's output.
//
// Fallback for Linux < 6.0 (epoll available since 3.9+ with SO_REUSEPORT).
//
// Key differences from io_uring:
//   - No provided buffer ring: allocate slice on EPOLLIN readiness
//   - No multishot: accept loop inside wait()
//   - Two syscalls per I/O (epoll_wait + recv/send) vs one batched
//   - No zero-copy send
//
struct EpollBackend {
    // epoll uses synchronous read/write: the kernel is done with user
    // buffers when the syscall returns. No deferred reclamation needed.
    static constexpr bool kAsyncIo = false;

    i32 epoll_fd = -1;
    i32 timer_fd = -1;
    i32 background_timer_wake_fd = -1;
    bool enable_background_timer_wakeup();
    void wake_background_timers();
    // One-shot timerfd for JIT handler yield precision. EpollEventLoop
    // maintains a min-heap of pending yield deadlines and re-arms this
    // fd via arm_yield_timerfd() whenever the heap's top entry changes.
    i32 yield_timer_fd = -1;
    i32 listen_fd = -1;

    // conn_id → fd mappings. Separate maps for client and upstream so that
    // proxy connections with both fds registered don't overwrite each other.
    using SocketFd = int;  // RUT_32BIT: ABI POSIX socket descriptors are int.
    static constexpr u32 kMaxFdMap = kDefaultConnectionCapacity;
    MappedArray<SocketFd> downstream_fd_map;  // downstream (client) fd per conn_id
    MappedArray<SocketFd> upstream_fd_map;    // upstream (origin) fd per conn_id

    // The registration set_fd_interest() last installed, per conn_id and side
    // (downstream, upstream), so an identical re-install skips epoll_ctl. A
    // raw epoll_ctl on the fd invalidates the record (fd = -1), and so does
    // closing or reallocating the connection: a closed fd leaves the epoll set
    // and its number may come back. Upstream tokens carry the episode, so a
    // reused upstream fd number never matches an older episode's record.
    // `gen` advances on every interest change of the slot's side, kept or
    // not, so a readiness record harvested before the change is recognisable.
    struct FdInterest {
        i32 fd = -1;
        u32 events = 0;
        u64 data = 0;
        u32 gen = 0;
    };
    MappedArray<FdInterest> fd_interest;  // 2 * capacity entries
    [[nodiscard]] static bool fd_interest_slot(u32 conn_id, IoEventType type, u32* slot) {
        range_int<0, kMaxConnectionCapacity> id;
        if (!id.try_set(conn_id)) return false;
        using Side = range_int<0, 2>;
        const auto side = (io_event_is_upstream(type) || type == IoEventType::RelayRead)
                              ? Side::constant<1>()
                              : Side::constant<0>();
        *slot = (id.template scaled_by<2>() + side).template to<u32>();
        return true;
    }
    static void reset_fd_interest(FdInterest& r) {
        const auto next = wrap_seq<GenerationSeqTag>(r.gen).next().raw();
        r = {-1, 0, 0, next};
    }

    // Epoll-owned upstream episode ownership. Zero means no active episode;
    // this table is deliberately independent from Connection::upstream_episode
    // so the lifecycle foundation can be introduced before production owners
    // start calling it. kUpstreamEpisodeExhausted is outside the 24-bit token
    // domain and is never passed to an epoll registration.
    static constexpr IoUpstreamEpisode kUpstreamEpisodeExhausted = kInvalidUpstreamEventEpisode;
    MappedArray<IoUpstreamEpisode> active_upstream_episode;

    // Pending synthetic completion events (from immediate sends). FIXED LIFO
    // stack. Scoped producers preflight this capacity before their synchronous
    // syscall; they are single-threaded and non-reentrant, so one entry check
    // reserves the only completion slot that operation can need.
    static constexpr u32 kPendingCap = 64;
    static constexpr u32 kPendingBurstQuota = 8;
    IoEvent pending_completions[kPendingCap];
    u32 pending_count = 0;
    // Event-loop owners opt in so direct backend users retain one completion
    // per fully drained send.
    bool emit_send_progress = false;
    // Consecutive synthetic completions returned by wait(); once the quota is
    // reached, wait() takes one kernel readiness record (harvested earlier or
    // by a nonblocking probe) before popping.
    u32 pending_streak = 0;

    // Readiness records harvested by one epoll_wait and not yet consumed.
    // wait() still converts a single record per call, at consumption time, so
    // each is handled against current state: a record whose connection an
    // earlier dispatch closed finds no fd, or — if the slot and fd number were
    // reused — a recv/accept that returns EAGAIN, which emits nothing.
    // A record whose connection side changed interest since the harvest
    // (ready_gen no longer matches) is dropped: level-triggered epoll reports
    // it again under the current interest.
    // 16 keeps the syscall saving without bunching replies: a batch that
    // spans every active connection (64 at 32 keep-alive clients) raised p99
    // ~40% while 8-16 matched its throughput with a lower tail than before.
    static constexpr u32 kReadyBatch = 16;
    static constexpr u32 kNoReadySlot = 0xFFFFFFFFu;
    struct epoll_event ready[kReadyBatch];
    u32 ready_slot[kReadyBatch];
    u32 ready_gen[kReadyBatch];
    u32 ready_head = 0;
    u32 ready_count = 0;

    // Outstanding partial-send state per connection.
    // When add_send() can't complete immediately (partial write or EAGAIN),
    // it records the source pointer, fd, and remaining bytes here.
    // wait() resumes the send on EPOLLOUT using this state directly,
    // not conns[conn_id].send_buf — because the source may be recv_buf (proxy).
    // remaining == 0 means no outstanding send for this conn_id.
    struct SendState {
        using BytesView = View::Borrowed;
        BytesView src;  // original buffer view passed to add_send
        i32 fd;         // fd to send on (may differ from fd_map for upstream)
        u32 offset;
        u32 remaining;
        IoEventType type;
        bool tls;
        u32 tls_wait_events;
        u32 upstream_episode;       // 0 for downstream; submission episode upstream
        u32 msg_flags = 0;          // extra flags kept for the EPOLLOUT continuation
        bool tls_shutdown = false;  // SSL_shutdown retry; owns no plaintext view
    };
    MappedArray<SendState> send_state;
    MappedArray<SendState> upstream_send_state;
    u32 connection_capacity = 0;

    core::Expected<void, Error> init_state_storage(u32 capacity);
    void destroy_state_storage();

    // Allocated only for an explicit L4 owner. Each fd has one kernel one-shot
    // registration and two independently identified logical watches.
    static constexpr i64 kL4Slots = 512;
    struct L4Watch {
        IoWatchId id = 0;
        IoWatchGeneration generation = 0;
        bool armed = false;
    };
    struct L4Fd {
        SocketFd fd = -1;
        IoWatchGeneration epoch = 0;
        L4Watch read;
        L4Watch write;
    };
    MappedArray<L4Fd> l4_fds;
    bool l4_enabled = false;
    [[nodiscard]] bool enable_l4();
    [[nodiscard]] bool l4_arm(int fd,
                              IoWatchId watch_id,
                              IoWatchGeneration generation,
                              IoL4Mask mask);
    [[nodiscard]] bool l4_cancel(int fd, IoWatchId watch_id, IoWatchGeneration generation);
    [[nodiscard]] bool l4_install(i64 slot);

    // --- Interface methods ---

    // Initialize epoll and timerfd for this shard.
    core::Expected<void, Error> init(u32 shard_id,
                                     i32 listen_fd,
                                     u32 capacity = kDefaultConnectionCapacity);

    // Register listen socket for accept events.
    void add_accept();

    // Register fd for EPOLLIN — actual recv happens inside wait().
    bool add_recv(i32 fd, u32 conn_id);
    bool add_recv_tls(Connection& c);
    // A connection slot is closed or (re)allocated: forget its registrations.
    void forget_fd_interest(u32 conn_id) {
        if (conn_id >= connection_capacity) return;
        u32 slot = 0;
        range_int<0, __int128_t{kMaxConnectionCapacity} * 2 - 1> even_slot;
        if (!fd_interest_slot(conn_id, IoEventType::Recv, &slot) || !even_slot.try_set(slot))
            return;
        reset_fd_interest(fd_interest[even_slot.to<decltype(slot)>()]);
        reset_fd_interest(fd_interest[(even_slot + range_constant<1>()).to<decltype(slot)>()]);
    }
    // An interest change set_fd_interest() did not make: drop records for fd
    // and age both sides' harvested readiness.
    void invalidate_fd_interest(u32 conn_id, i32 fd) {
        if (conn_id >= connection_capacity) return;
        u32 first_slot = 0;
        range_int<0, __int128_t{kMaxConnectionCapacity} * 2 - 1> even_slot;
        if (!fd_interest_slot(conn_id, IoEventType::Recv, &first_slot) ||
            !even_slot.try_set(first_slot))
            return;
        for (const auto side : checked_index_range<2>::constant<2>()) {
            FdInterest& r = fd_interest[(even_slot + side).to<decltype(first_slot)>()];
            if (r.fd == fd)
                reset_fd_interest(r);
            else
                r.gen = wrap_seq<GenerationSeqTag>(r.gen).next().raw();
        }
    }
    bool add_recv_upstream(i32 fd, u32 conn_id, u32 upstream_episode);

    // Suspend EPOLLIN on the downstream fd for conn_id. Used when a JIT
    // handler yields so client bytes arriving mid-wait don't spin the
    // event loop (epoll is level-triggered, so a full recv_buf + unread
    // kernel data would keep firing). The next submit_recv re-arms
    // EPOLLIN via add_recv's set_fd_interest path. No-op if the conn_id
    // has no registered downstream fd.
    void pause_recv(u32 conn_id, bool preserve_send_interest = false);

    // Suspend EPOLLIN on the upstream fd for conn_id. Used by @throttle to park
    // the proxy body pump between byte-rate windows: epoll is level-triggered, so
    // pending upstream data would otherwise keep firing UpstreamRecv and drive the
    // pipeline past the pause. submit_recv_upstream re-arms EPOLLIN on resume.
    // No-op if the conn_id has no registered upstream fd.
    void pause_upstream_recv(u32 conn_id,
                             u32 upstream_episode,
                             bool preserve_send_interest = false);

    // Stop polling a tunnel fd's READ side (drop EPOLLIN/EPOLLRDHUP so a
    // level-triggered half-close can't re-fire) while PRESERVING any in-flight
    // send on that fd (keep its EPOLLOUT so it still drains). If no send is
    // pending the fd is removed from the epoll set entirely. Used by the
    // nginx-style drain-then-close path. upstream selects the upstream fd /
    // upstream_send_state; otherwise the downstream fd / send_state.
    // Report registration failures so owners that must stop reads can fail closed.
    bool quiesce_recv(u32 conn_id, bool upstream, u32 upstream_episode);
    bool add_relay_poll(
        i32 fd, u32 conn_id, IoEventType type, u32 upstream_episode, bool parked = false);

    // Drop any partial-send bookkeeping for conn_id. MUST be called on close so
    // a leftover send_state entry (a partial send that was still in flight when
    // the connection closed) cannot be misread as live after the conn_id and fd
    // number are reused: pause_recv/add_recv preserve a pending send's EPOLLOUT
    // keyed on (remaining > 0 && ss.fd == fd), and would otherwise arm EPOLLOUT
    // and send from the stale ss.src pointer into the new connection's fd.
    void clear_send_state(u32 conn_id);

    // Strict epoll-owned lifecycle boundary. begin records ownership only
    // when the fd map and upstream partial-send state are detached. retire
    // requires the expected token to remain current and detached; on success
    // it clears ownership and advances conn.upstream_episode. These helpers
    // are invoked by the owning connect, retry, pool, health, and close paths;
    // backend registration itself remains episode-neutral.
    bool begin_upstream_episode(u32 conn_id, u32 episode);
    bool retire_upstream_episode_after_detach(Connection& conn, u32 expected_episode);

    // Detach the currently owned upstream transport and retire its episode.
    // When detached_fd is supplied, ownership of the fd is returned only after
    // a successful DEL (or already-detached ENOENT) and retire; any failure
    // closes it instead.
    bool detach_upstream(Connection& conn, i32* detached_fd = nullptr);

    // Quarantine ownership when a live epoll connection slot is released.
    // Inactive ownership remains zero; any live or malformed nonzero owner is
    // permanently exhausted so a reused conn_id cannot accept an old token.
    // Backend init/shutdown clear the whole table as part of backend rebuild.
    void quarantine_upstream_episode_on_slot_release(u32 conn_id);

    // Try immediate send. If partial/EAGAIN, register EPOLLOUT. more_follows
    // adds MSG_MORE (also on the continuation): the caller sends more of the
    // same stream from this send's completion.
    [[nodiscard]] bool add_send(decltype(Connection::fd) fd,
                                i64 connection,
                                const u8* buf RUT_ASYNC_RETAINED,
                                i64 length,
                                bool more_follows = false);
    [[nodiscard]] bool add_send_upstream(decltype(Connection::fd) fd,
                                         i64 connection,
                                         const u8* buf RUT_ASYNC_RETAINED,
                                         i64 length,
                                         i64 episode);
    [[nodiscard]] bool add_send_tls(Connection& c, const u8* buf RUT_ASYNC_RETAINED, i64 length);
    bool add_tls_shutdown(Connection& c);

    // Register fd for connect completion (EPOLLOUT).
    [[nodiscard]] bool add_connect(decltype(Connection::fd) fd,
                                   i64 connection,
                                   const void* addr,
                                   i64 address_length,
                                   i64 episode);

    // Remove fd from epoll.
    u32 cancel(i32 fd,
               u32 conn_id,
               bool recv_armed = false,
               bool send_armed = false,
               bool upstream_recv_armed = false,
               bool upstream_send_armed = false,
               bool has_upstream = false);

    // Remove listen socket from epoll. For epoll this is sufficient to stop
    // accepting — no multishot to cancel (unlike io_uring).
    void cancel_accept();

    // Wait for events, perform I/O, return completion events.
    // conns + max_conns: connection table for recv into Connection::recv_buf.
    // Keep the scheduler's infinite-wait sentinel distinct from finite timeouts.
    static constexpr i64 kInfiniteWait = range_constant<UINT32_MAX>().value();
    [[nodiscard]] i64 wait(IoEvent* events,
                           i64 max_events,
                           Connection* conns,
                           i64 max_conns,
                           i64 maintenance_timeout_ms = kInfiniteWait);

    // Shutdown and close fds.
    void shutdown();

    // Arm yield_timer_fd for a one-shot deadline `deadline_ns` in the
    // CLOCK_MONOTONIC epoch. Call with 0 to disarm. Used by
    // EpollEventLoop when its yield-timer heap changes its top deadline.
    void arm_yield_timerfd(u64 deadline_ns);

private:
    // Encode conn_id + type into epoll_event.data.u64
    static u64 encode_data(u32 conn_id, IoEventType type, u32 upstream_episode);
    static bool decode_data(u64 data, u32& conn_id, IoEventType& type, u32& upstream_episode);
};

}  // namespace rut
