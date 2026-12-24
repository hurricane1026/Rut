#pragma once

#include "core/expected.h"
#include "rut/common/linear_type.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/error.h"
#include "rut/runtime/io_backend.h"
#include <atomic>

namespace rut {

// macOS development backend. Independent EVFILT_READ / EVFILT_WRITE filters
// perform synchronous nonblocking I/O and produce the runtime's IoEvent stream.
// No epoll emulation, extra library, asynchronous buffer ownership or CPU pinning.
struct KqueueBackend {
    static constexpr bool kAsyncIo = false;
    static constexpr u32 kMaxFdMap = 16384;
    static constexpr u32 kPendingCap = 64;
    static constexpr u32 kPendingBurstQuota = 8;
    static constexpr u32 kUpstreamEpisodeExhausted = kInvalidUpstreamEventEpisode;

    u32 pending_count = 0;  // Capacity inspected by the shared health-probe scheduler.
    i32 kqueue_fd = -1;
    i32 listen_fd = -1;
    i32 downstream_fd_map[kMaxFdMap];
    i32 upstream_fd_map[kMaxFdMap];
    u32 active_upstream_episode[kMaxFdMap];

    struct SendState {
        View::Borrowed src{};
        i32 fd = -1;
        u32 offset = 0;
        u32 remaining = 0;
        IoEventType type = IoEventType::Send;
        bool tls = false;
        i16 tls_wait_filter = 0;
        u32 upstream_episode = 0;
    };
    SendState send_state[kMaxFdMap];
    SendState upstream_send_state[kMaxFdMap];

    core::Expected<void, Error> init(u32 shard_id, i32 listener);
    void shutdown();
    void add_accept();
    void cancel_accept();
    bool add_recv(i32 fd, u32 conn_id);
    bool add_recv_upstream(i32 fd, u32 conn_id, u32 episode);
    void pause_recv(u32 conn_id, bool preserve_send_interest = false);
    void pause_upstream_recv(u32 conn_id, u32 episode, bool preserve_send_interest = false);
    void quiesce_recv(u32 conn_id, bool upstream, u32 episode);
    void clear_send_state(u32 conn_id);
    [[nodiscard]] bool add_send(decltype(Connection::fd) fd,
                                i64 conn_id,
                                const u8* buf RUT_ASYNC_RETAINED,
                                i64 len);
    [[nodiscard]] bool add_send_upstream(decltype(Connection::fd) fd,
                                         i64 conn_id,
                                         const u8* buf RUT_ASYNC_RETAINED,
                                         i64 len,
                                         i64 episode);
    [[nodiscard]] bool add_send_tls(Connection& conn, const u8* buf RUT_ASYNC_RETAINED, i64 len);
    bool add_recv_tls(Connection& conn);
    [[nodiscard]] bool add_connect(
        decltype(Connection::fd) fd, i64 conn_id, const void* addr, i64 addr_len, i64 episode);
    u32 cancel(
        i32 fd, u32 conn_id, bool = false, bool = false, bool = false, bool = false, bool = false);
    bool begin_upstream_episode(u32 conn_id, u32 episode);
    bool retire_upstream_episode_after_detach(Connection& conn, u32 episode);
    bool detach_upstream(Connection& conn, i32* detached_fd = nullptr);
    void quarantine_upstream_episode_on_slot_release(u32 conn_id);
    void arm_yield_timer(u64 deadline_ns);
    void wake();
    bool enable_background_timer_wakeup() const { return kqueue_fd >= 0; }
    void wake_background_timers() { wake(); }
    i32 failure_code() const { return failure_.load(std::memory_order_acquire); }
    static constexpr i64 kInfiniteWait = range_constant<UINT32_MAX>().value();
    [[nodiscard]] i64 wait(IoEvent* events,
                           i64 max_events,
                           Connection* conns,
                           i64 max_conns,
                           i64 maintenance_timeout_ms = kInfiniteWait);

private:
    // Paused downstream reads retain EOF detection without spinning on data.
    enum class ReadMode : u8 { Disabled, Active, EofOnly };
    ReadMode downstream_read_[kMaxFdMap];
    ReadMode upstream_read_[kMaxFdMap];
    SSL* downstream_tls_[kMaxFdMap];
    i16 tls_recv_filter_[kMaxFdMap];
    u32 tls_read_hint_ = kMaxFdMap;
    IoEvent pending_[kPendingCap];
    u32 pending_streak_ = 0;
    std::atomic<i32> failure_{0};

    void fail(i32 error);
    bool valid_owner(u32 conn_id, u32 episode) const;
    bool register_read(u32 conn_id, bool upstream);
    bool arm_send(u32 conn_id, SendState& state);
    [[nodiscard]] bool queue(const IoEvent& event);
    [[nodiscard]] bool queue(decltype(IoEvent::conn_id) conn_id,
                             IoEventType type,
                             IoEvent::Result result,
                             decltype(IoEvent::upstream_episode) episode = 0,
                             u8 aux = 0);
    [[nodiscard]] i64 pop_pending(IoEvent* event, Connection* conns, i64 max_conns);
    [[nodiscard]] bool start_send(decltype(Connection::fd) fd,
                                  i64 conn_id,
                                  const u8* buf RUT_ASYNC_RETAINED,
                                  i64 len,
                                  bool upstream,
                                  i64 episode);
    i32 flush_send(SendState& state, SSL* ssl);
    bool finish_send(u32 conn_id, SendState& state, SSL* ssl, IoEvent& event);
    bool receive(Connection& conn, bool upstream, IoEvent& event);
};

}  // namespace rut
