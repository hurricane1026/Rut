#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_live_producer.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/drain.h"
#include "rut/runtime/epoll_backend.h"
#include "rut/runtime/error.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/io_backend.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/jit_dispatch.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/rate_limit.h"
#include "rut/runtime/shard_control.h"
#include "rut/runtime/slab_pool.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/tls.h"
#include "rut/runtime/upstream_concurrency.h"
#include "rut/runtime/upstream_pool.h"
#include "rut/runtime/upstream_reuse_permit.h"
#include "rut/runtime/yield_heap.h"
#include "safecpp/checked_index_range.h"
#include <atomic>
#include <utility>

#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

namespace rut {

namespace epoll_yield {

// Shared max-conn constant: both YieldHeap and EpollEventLoop derive
// their sizes from this single source so they can't drift.
static constexpr u32 kMaxConns = kDefaultConnectionCapacity;

[[nodiscard]] inline u64 monotonic_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    range_int<0> sec;
    range_int<0> nsec;
    if (!sec.try_set(ts.tv_sec) || !nsec.try_set(ts.tv_nsec)) return UINT64_MAX;
    u64 seconds = 0;
    if (mul_overflow(sec.to_u64(), u64{1'000'000'000}, &seconds)) return UINT64_MAX;
    u64 result = 0;
    if (add_overflow(seconds, nsec.to_u64(), &result)) return UINT64_MAX;
    return result;
}

// Min-heap of pending JIT yield deadlines. The heap's top entry determines
// when backend.yield_timer_fd must fire next. Entries are tagged with the
// connection's handler_gen so stale entries (connection closed and
// reassigned to a different request) are filtered on pop. handler_gen is
// a monotonic per-connection counter — strictly unique across reuse even
// under μs-granularity close/reuse churn that could alias req_start_us.
//
// Capacity: one live entry per connection at most; handler chains (yield →
// resume → yield) push a new entry each time, but the prior entry has
// already been popped. Sized at kMaxConns + small slack for safety.
struct YieldHeap {
    using Entry = yield_heap::Entry;
    // One live entry per connection at most, plus headroom for stale
    // entries that linger briefly between close and their deadline.
    // Derived from the shared epoll_yield::kMaxConns so the heap and
    // EpollEventLoop always agree on capacity.
    static constexpr u32 kCap =
        (range_int<kMaxConns, __int128_t{kMaxConns} + 1>{} + range_int<256, 257>{})
            .template to<u32>();
    MappedArray<Entry> entries;
    u32 capacity = 0;
    i64 size = 0;

    core::Expected<void, Error> init(u32 connection_count) {
        if (!validate_connection_capacity(connection_count))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if (capacity != 0)
            return capacity == connection_count
                       ? core::Expected<void, Error>{}
                       : core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        u32 entry_capacity = 0;
        if (!(range_int{connection_count} + range_int<256, 257>{}).to(&entry_capacity))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto result = entries.init(entry_capacity);
        if (!result) return core::make_unexpected(result.error());
        capacity = connection_count;
        size = 0;
        return {};
    }

    void destroy() {
        size = 0;
        capacity = 0;
        entries.destroy();
    }

    void clear() { size = 0; }
    bool empty() const { return size == 0; }
    const Entry& top() const { return entries[0]; }

    bool push(u64 deadline_ns, u32 handler_gen, u32 conn_id) {
        const auto limit = range_int{capacity} + range_constant<256>();
        if (capacity == 0 || limit <= size) return false;
        yield_heap::Index position;
        if (!position.try_set(size)) RUT_TRAP("yield heap insertion is not a writable index");
        if (position > entries.size()) RUT_TRAP("yield heap exceeds mapped capacity");
        const auto next =
            yield_heap::advance_count(position, yield_heap::checked_count(entries.size()));
        entries.data()[position.index()] = {deadline_ns, handler_gen, conn_id};
        size = next.value();
        sift_up(position);
        return true;
    }

    [[nodiscard]] i64 remove_by_conn(i64 conn_id) {
        const auto count = checked_size();
        i64 native_size = count.value();
        const auto removed = yield_heap::remove_by_conn(entries.data(), &native_size, conn_id);
        size = native_size;
        return removed;
    }

    void pop() {
        if (size == 0) return;
        const auto remaining = checked_size().max(range_constant<1>()) - range_constant<1>();
        entries[0] = entries.data()[remaining.index()];
        size = remaining.value();
        yield_heap::sift_down(entries.data(), size, 0);
    }

private:
    [[nodiscard]] yield_heap::Count checked_size() const {
        const auto count = yield_heap::checked_count(size);
        if (count > entries.size()) RUT_TRAP("yield heap exceeds mapped capacity");
        return count;
    }

    void sift_up(yield_heap::Index i) {
        while (i > 0) {
            const auto parent = (i.max(range_constant<1>()) - range_constant<1>()).divided_by<2>();
            if (entries.data()[parent.index()].deadline_ns <= entries.data()[i.index()].deadline_ns)
                break;
            Entry tmp = entries.data()[parent.index()];
            entries.data()[parent.index()] = entries.data()[i.index()];
            entries.data()[i.index()] = tmp;
            i = parent;
        }
    }
};

}  // namespace epoll_yield

// EpollEventLoop — concrete, non-template event loop for epoll backend.
//
// Epoll is synchronous: the kernel is done with user buffers when
// recv/send returns. No deferred reclamation, no pending_ops tracking,
// no armed flags, no cancel SQEs.
struct EpollEventLoop : EventLoopCRTP<EpollEventLoop> {
    static constexpr bool kSupportsConnectTimeout = true;
    EpollBackend backend;
    TimerWheel timer;
    epoll_yield::YieldHeap yield_heap;
    // Absolute deadline currently programmed into backend.yield_timer_fd.
    // 0 means disarmed. Used to avoid redundant timerfd_settime syscalls
    // when a new push does not change the heap's top.
    u64 yield_timer_armed_ns = 0;
    u32 shard_id = 0;
    // Shared cross-shard limiter for @rateLimit(scope: global) rules. Null ->
    // global rules degrade to per-shard. main.cc points every shard at one
    // shared instance.
    GlobalRateLimiter* global_rl = nullptr;
    // Shared per-upstream concurrency gauge for max-inflight limiting (null =
    // unlimited). main.cc points every shard at one shared instance.
    UpstreamConcurrency* upstream_cc = nullptr;
    bool upstream_acquire(u16 uid, u32 max) {
        return upstream_cc ? upstream_cc->try_acquire(uid, max) : true;
    }
    void upstream_release(u16 uid) {
        if (upstream_cc) upstream_cc->release(uid);
    }

private:
    std::atomic<bool> running_;
    std::atomic<bool> draining_;
    std::atomic<u64> drain_start_;
    std::atomic<i64> drain_period_;
    bool dispatching_event_batch_ = false;
    bool health_sweep_after_batch_ = false;

public:
    static constexpr u32 kMaxConns = kDefaultConnectionCapacity;
    u32 connection_capacity = 0;
    static constexpr u32 kDefaultKeepaliveTimeout = 60;
    // Deadline (seconds; coarse 1s timer-wheel resolution) for a connection in
    // the Proxying state. SCOPE: the post-connect phase only — from the upstream
    // connect completing, through request-send, until the upstream's first
    // response bytes. Firing before any response reached the client
    // (!proxy_resp_started) → 504; after streaming started → close (truncate).
    // Does NOT bound TCP connect establishment: the timer flips to this value
    // only on the first upstream I/O event (connect completion), so a *hung
    // connect* is still bounded by keepalive_timeout (ECONNREFUSED is immediate,
    // so this rarely matters). Idle keep-alive uses keepalive_timeout — a
    // separate knob. TODO: a dedicated connect-timeout if hung connects matter.
    static constexpr u32 kDefaultUpstreamTimeout = 30;
    // The epoll loop can synchronously tear down a health-probe Connection
    // (close upstream_fd, EPOLL_CTL_DEL, free the slot), so it issues active
    // health-check probes from EventLoopCRTP::sweep_health_probes. io_uring sets
    // this false — its sweep only re-arms deadlines (probing is a follow-up).
    static constexpr bool kSupportsHealthProbe = true;
    static constexpr u32 kLargeRelayBufferSize = SlicePool::kBulkSliceSize;
    SlicePool pool;
    // Per-shard HTTP/2 engine pool — lazily handed out when a connection
    // upgrades to h2. Bounded; over-cap upgrades fall back to closing the conn.
    static constexpr u32 kH2PoolCap = 2048;
    SlabPool<Http2Conn, kH2PoolCap> h2_pool;
    MappedArray<Connection> conns;
    ConnGenerationTable conn_generations;
    MappedArray<ConnectionSlotIndex> free_stack;
    u32 free_top = 0;
    ConnectionSlotCount handler_retired_count;

    u32 keepalive_timeout = kDefaultKeepaliveTimeout;
    u32 upstream_timeout = kDefaultUpstreamTimeout;
    i32 listen_fd = -1;

    // Background timers (`timer name, every: D`) are scheduled by the shared
    // EventLoopCRTP base (fire_due_timers + timer_deadline_ns/timer_fire_count),
    // so both backends drive them.
    TlsServerContext* tls_server = nullptr;

    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;

    struct CaptureRing* capture_ring = nullptr;
    static constexpr u32 kCaptureSliceSize = 8192;
    MappedArray<CaptureSlice> capture_region_;

    core::Expected<void, Error> init_slot_storage(u32 capacity, u32 id = 0) {
        if (!validate_connection_capacity(capacity))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if (connection_capacity != 0)
            return connection_capacity == capacity
                       ? core::Expected<void, Error>{}
                       : core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto c = conns.init(capacity);
        if (!c) return core::make_unexpected(c.error());
        auto f = free_stack.init(capacity);
        if (!f) {
            conns.destroy();
            return core::make_unexpected(f.error());
        }
        auto y = yield_heap.init(capacity);
        if (!y) {
            free_stack.destroy();
            conns.destroy();
            return core::make_unexpected(y.error());
        }
        auto b = backend.init_state_storage(capacity);
        if (!b) {
            yield_heap.destroy();
            free_stack.destroy();
            conns.destroy();
            return core::make_unexpected(b.error());
        }
        auto g = conn_generations.init(capacity);
        if (!g) {
            backend.destroy_state_storage();
            yield_heap.destroy();
            free_stack.destroy();
            conns.destroy();
            return core::make_unexpected(g.error());
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < capacity; ++i) {
            conns.data()[i.index()].reset();
            conns.data()[i.index()].id = i.to<unsigned>();
            conns.data()[i.index()].shard_id = bounded_remainder<256>(id).to<u8>();
            free_stack.data()[i.index()] = checked_connection_slot(i.to<unsigned>(), capacity);
        }
        free_top = capacity;
        handler_retired_count = {};
        connection_capacity = capacity;
        return {};
    }

    void destroy_slot_storage() {
        connection_capacity = 0;
        free_top = 0;
        handler_retired_count = {};
        conn_generations.destroy();
        backend.destroy_state_storage();
        yield_heap.destroy();
        free_stack.destroy();
        conns.destroy();
    }

    ShardMetrics* metrics = nullptr;
    // Registry of every shard's metrics, for the built-in /metrics endpoint to
    // aggregate across shards. Null → endpoint disabled (the default).
    ShardMetrics* const* all_shard_metrics = nullptr;
    u32 shard_metrics_count = 0;
    // Per-shard idle upstream connection pool (HTTP/1 keep-alive reuse). Wired by
    // the shard; null in tests/mocks that don't exercise reuse.
    UpstreamPool* upstream = nullptr;

    PinnedConfigSlot* config_ptr = nullptr;
    ShardControlBlock* control = nullptr;
    ShardEpoch* epoch = nullptr;
    OpaqueJitCode** jit_code_ptr = nullptr;

    core::Expected<void, Error> init(u32 id,
                                     i32 lfd,
                                     u32 pool_prealloc = 0,
                                     u32 capacity = kDefaultConnectionCapacity) {
        if (connection_capacity != 0)
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto slots = init_slot_storage(capacity, id);
        if (!slots) return core::make_unexpected(slots.error());
        shard_id = id;
        listen_fd = lfd;
        this->listener_context = {};
        running_.store(true, std::memory_order_relaxed);
        draining_.store(false, std::memory_order_relaxed);
        drain_start_.store(0, std::memory_order_relaxed);
        drain_period_.store(0, std::memory_order_relaxed);
        keepalive_timeout = kDefaultKeepaliveTimeout;
        upstream_timeout = kDefaultUpstreamTimeout;
        live_access_log = nullptr;
        capture_ring = nullptr;
        capture_region_.destroy();
        config_ptr = nullptr;
        control = nullptr;
        epoch = nullptr;
        jit_code_ptr = nullptr;
        timer.init();
        // Reserve six ordinary slices and one complete bounded response chain
        // per admitted connection. Storage is lazy and VA-reserved.
        auto pooled = pool.init(SlicePool::capacity_for_connections(connection_capacity),
                                pool_prealloc,
                                SlicePool::kMaxCachedSlices,
                                SlicePool::bulk_capacity_for_connections(connection_capacity));
        if (!pooled) {
            backend.shutdown();
            destroy_slot_storage();
            return core::make_unexpected(pooled.error());
        }
        auto h2p = h2_pool.init();
        if (!h2p) {
            pool.destroy();
            backend.shutdown();
            destroy_slot_storage();
            return core::make_unexpected(h2p.error());
        }
        auto be = backend.init(id, lfd, connection_capacity);
        if (!be) {
            h2_pool.destroy();
            pool.destroy();
            destroy_slot_storage();
            return core::make_unexpected(be.error());
        }
        backend.emit_send_progress = true;
        return {};
    }

    void run() {
        ScopedTimerControl timer_scope(this->timer_control());
        ScopedCacheNotify notify_scope(this->cache_notify_dispatch, shard_id);
        if (const RouteConfig* cfg = pinned_config_ptr(config_ptr)) {
            cfg->activate_rs256(shard_id);
            cfg->activate_es256(shard_id);
        }
        backend.add_accept();
        // Measure the first background interval from config activation.
        this->fire_due_timers();
        // Likewise reset/arm active-health state at activation so requests
        // accepted before the first 1s sweep don't route off stale numeric-slot
        // verdicts (#161 F4). Probe issue still waits for the Timeout sweep.
        this->arm_health_on_config_change();
        IoEvent events[kMaxEventsPerWait];

        while (is_running()) {
            this->drain_ready_jit_handlers();
            const RouteConfig* active_cfg = pinned_config_ptr(config_ptr);
            const bool fetch_busy = active_cfg && active_cfg->jwks_fetch_busy(shard_id);
            const bool can_block =
                !this->has_ready_jit_handlers() && this->prepare_background_wait();
            const i64 wait_ms = can_block ? this->background_timer_wait_ms(
                                                fetch_busy ? 10 : this->kBackgroundInfiniteWait)
                                          : 0;
            const auto n =
                backend.wait(events, kMaxEventsPerWait, conns, connection_capacity, wait_ms);
            if (can_block) this->finish_background_wait();
            dispatch_batch(events, n);
            poll_command();
            this->sweep_h1_tls_idle();
            // Run due timers and arm any newly activated config after reload.
            if (is_running()) {
                this->drain_cache_notifications();
                this->drain_live_dns();
                this->fire_due_timers();
            }
            // Reset/arm active-health state the instant a hot reload installs a
            // new config, so it doesn't route off stale numeric-slot verdicts
            // until the next 1s sweep (#161 F4). No-op when unchanged; advances
            // health_armed_config so the later sweep doesn't double-reset.
            this->arm_health_on_config_change();
            if (draining_.load(std::memory_order_acquire)) {
                close_listen();
                // Empty the idle upstream pool on the SHARD thread (here), not in
                // drain() (control thread) — see drain()'s note. active_count()
                // excludes pooled fds, so a shard whose only remaining work is parked
                // idle sockets must close them here or run() could exit (active_count
                // == 0 below) with backend fds still open. Idempotent: drain() no-ops
                // once the pool is empty, and drain-time completions never re-pool.
                this->clear_h1_tls_idle();
                if (upstream) upstream->drain();
                u64 start = drain_start_.load(std::memory_order_relaxed);
                i64 period = drain_period_.load(std::memory_order_relaxed);
                if (active_count() == 0) {
                    running_.store(false, std::memory_order_relaxed);
                } else {
                    u64 deadline = start;
                    if (!try_add_to(&deadline, range_int{period}.max(range_constant<0>()).to_u64()))
                        deadline = UINT64_MAX;
                    if (monotonic_secs() < deadline) continue;
                    force_close_all();
                    running_.store(false, std::memory_order_relaxed);
                }
            }
        }
        this->clear_h1_tls_idle();
        if (const RouteConfig* cfg = pinned_config_ptr(config_ptr)) cfg->cancel_jwks(shard_id);
    }

    void stop() { running_.store(false, std::memory_order_release); }
    bool is_running() const { return running_.load(std::memory_order_acquire); }
    bool is_draining() const { return draining_.load(std::memory_order_acquire); }

    void poll_command() {
        if (const RouteConfig* cur = pinned_config_ptr(config_ptr)) cur->refresh_jwks(shard_id);
        if (!control) return;
        control->adopt_consumers();
        control->acknowledge_tls_barrier();
        control->acknowledge_endpoint_barrier();
        auto* cfg = control->pending_config.exchange(nullptr, std::memory_order_acq_rel);
        u64 tracked_ticket = 0;
        if (!cfg) cfg = control->claim_tracked(&tracked_ticket);
        // A prepared worker is published before its requiring config. Acquire
        // config FIRST, then service, so config adoption cannot outrun binding.
        if (auto* passwords =
                control->pending_password_gateway.exchange(nullptr, std::memory_order_acq_rel))
            this->password_gateway = passwords;
        if (cfg && config_ptr) {
            this->clear_h1_tls_idle();
            const RouteConfig* prev = config_ptr->config_ptr();
            if (prev && prev != cfg) prev->cancel_jwks(shard_id);
            cfg->activate_rs256(shard_id);
            cfg->activate_es256(shard_id);
            config_ptr->set_borrowed(cfg);
            // A reload may repoint an upstream endpoint under the same
            // (upstream_id, backend_idx); drop idle sockets parked under the old
            // config so post-reload requests don't reuse a stale connection.
            if (upstream) upstream->drain();
        }
        if (tracked_ticket) control->finish_tracked(tracked_ticket, cfg && config_ptr);
        auto* jit = control->pending_jit.exchange(nullptr, std::memory_order_acq_rel);
        if (jit) {
            this->clear_h1_tls_idle();
            if (jit_code_ptr) *jit_code_ptr = jit;
        }
        auto* cap = control->pending_capture.exchange(nullptr, std::memory_order_acq_rel);
        if (cap && !this->set_capture(cap == kCaptureDisable ? nullptr : cap))
            control->pending_capture.store(cap, std::memory_order_release);
    }

    void epoch_enter() {
        if (epoch) {
            const u64 next =
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw();
            epoch->epoch.store(next, std::memory_order_release);
        }
    }
    void epoch_leave() {
        if (epoch) {
            const u64 next =
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw();
            epoch->epoch.store(next, std::memory_order_release);
        }
    }

    void shutdown() {
        this->clear_h1_tls_idle();
        this->dynamic_timers.clear();
        this->discard_ready_jit_handlers();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity; ++i)
            close_response_splice_pipe(conns.data()[i.index()]);
        backend.shutdown();
        h2_pool.destroy();
        pool.destroy();
        capture_region_.destroy();
        destroy_slot_storage();
    }

    void drain(i64 period_secs) {
        // Negative durations have the same immediate-close meaning as zero.
        drain_period_.store(period_secs > 0 ? period_secs : 0, std::memory_order_relaxed);
        drain_start_.store(monotonic_secs(), std::memory_order_relaxed);
        draining_.store(true, std::memory_order_release);
        // NOTE: do NOT touch the idle pool here. drain() runs on the CONTROL thread
        // (Shard::drain) while the shard's event-loop thread may be mid take_idle /
        // put_idle / sweep on the share-nothing, unsynchronized UpstreamPool —
        // mutating/closing entries here would race fd reuse and corrupt
        // idle_count/free_stack. The pool is emptied on the SHARD thread instead, in
        // run()'s drain block, the first time it observes draining_. The timerfd kick
        // below wakes that thread promptly. Completions during drain close instead of
        // pool (proxy_stream_complete / on_proxy_response_sent gate on is_draining),
        // so once drained the pool stays empty.
        if (backend.timer_fd >= 0) {
            struct itimerspec wake = {};
            wake.it_value.tv_nsec = 1;
            wake.it_interval.tv_sec = 1;
            timerfd_settime(backend.timer_fd, 0, &wake, nullptr);
        }
    }

    u32 active_count() const {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        const auto available = checked_connection_count(free_top, capacity.value());
        return active_connection_count(capacity, available, handler_retired_count)
            .template to<decltype(free_top)>();
    }

    // Allocatable Connection slots remaining. Used by start_health_probe to
    // keep a reserve for real client accepts (epoll frees slots synchronously,
    // so this is exact — no pending_free deferral as on io_uring).
    u32 free_conn_slots() const { return free_top; }

    // Lazy-allocate upstream recv buffer for proxy connections.
    // Only called when a connection starts proxying — non-proxy connections
    // never pay the cost. Returns false if SlicePool is exhausted.
    // Clear upstream fd mapping (call when upstream_fd is closed on keep-alive).
    void clear_upstream_fd(u32 conn_id) {
        if (conn_id < connection_capacity) backend.upstream_fd_map[conn_id] = -1;
    }

    // Epoll-owned upstream episode lifecycle boundary used by connect, reuse,
    // health, retry, and terminal-close owners.
    bool begin_upstream_episode(Connection& c) {
        return backend.begin_upstream_episode(c.id, c.upstream_episode);
    }

    bool retire_upstream_episode_after_detach(Connection& c, u32 expected_episode) {
        return backend.retire_upstream_episode_after_detach(c, expected_episode);
    }

    // Close/detach one logical upstream transport. A pool caller may request
    // the descriptor back; it is exposed only after synchronous DEL, map/send
    // cleanup, and strict episode retirement all succeed.
    bool detach_upstream_close(Connection& c) { return backend.detach_upstream(c); }

    bool detach_upstream_for_pool(Connection& c, i32& fd) {
        fd = -1;
        return backend.detach_upstream(c, &fd);
    }

    // Drop any partial upstream-send bookkeeping for conn_id. Called before a
    // reused-fd retry re-connects on a fresh socket: a request send that parked
    // on EPOLLOUT leaves upstream_send_state[conn_id].remaining > 0, and the fresh
    // connect's EPOLLOUT would otherwise resume that stale send (or a late
    // UpstreamSend completion would be misread as the connect result). epoll only;
    // io_uring gates the same retry on conn.upstream_send_armed instead.
    void clear_upstream_send_state(u32 conn_id) { backend.clear_send_state(conn_id); }

    // --- HTTP/1 idle upstream connection reuse (per-shard pool) ---

    // Borrow a live, connected upstream socket to `endpoint` (upstream_id,
    // backend_idx) from the idle pool, skipping the TCP connect. On a hit, install
    // it as conn.upstream_fd and route this conn's upstream completions to it.
    // Returns false (no live idle socket) → caller connects fresh. epoll is
    // synchronous, so detach/reattach is a plain EPOLL_CTL_DEL/ADD pair.
    bool reuse_idle_upstream(Connection& c, u16 upstream_id, u8 backend_idx) {
        if (!upstream || (c.request_config.pinned() &&
                          c.request_config.config_ptr()->upstreams[upstream_id].tls.enabled))
            return false;
        i32 completed = 0;
        const i32 fd = upstream->take_idle(upstream_id, backend_idx, &completed);
        if (fd < 0) return false;
        // Establish a new owner before publishing the borrowed fd in the map.
        if (!backend.begin_upstream_episode(c.id, c.upstream_episode)) {
            ::close(fd);
            return false;
        }
        c.reset_passive_health_observations();
        c.upstream_fd = fd;
        c.upstream_completed_requests = completed;
        if (c.id < connection_capacity) backend.upstream_fd_map[c.id] = fd;
        return true;
    }

    // Return conn.upstream_fd to the idle pool for a later request to the same
    // endpoint instead of closing it. Fully detaches the fd from epoll first
    // (EPOLL_CTL_DEL + clear send state + clear the fd↔conn map) so no stale event
    // can fire on it while it's parked. Closes the fd if the pool is full. The
    // caller has verified both sides are keep-alive and the response framed cleanly.
    [[nodiscard]] bool return_idle_upstream(Connection& c,
                                            u16 upstream_id,
                                            u8 backend_idx,
                                            RUT_CONSUME_PARAM UpstreamReusePermit&& permit) {
        const i64 kProvenConnId = permit.consume();
        if (kProvenConnId != range_int{c.id}.value())
            RUT_TRAP("UpstreamReusePermit conn_id mismatch");
        if (c.upstream_fd < 0 || !upstream) return false;
        i32 fd = -1;
        if (!detach_upstream_for_pool(c, fd)) return false;
        if (fd >= 0 &&
            !upstream->put_idle(fd,
                                upstream_id,
                                backend_idx,
                                bounded_remainder<u64{1} << 32u>(monotonic_secs()).to<unsigned>(),
                                c.upstream_completed_requests))
            ::close(fd);
        return true;
    }

    // Drop any partial/EAGAIN upstream request send still buffered for this
    // connection. epoll retains such a send in upstream_send_state with `src`
    // pointing at pending_synth; when an h2 proxy is torn down (its upstream fd is
    // closed) that send can never legitimately complete, yet the stale entry would
    // make a later EPOLLOUT on a reused upstream fd ship pending_synth's (by then
    // overwritten) bytes to the next backend. Reset it so the handle_epollout guard
    // (remaining==0 / !src / fd<0) skips it. io_uring has no equivalent: its
    // in-flight send is an SQE that pins pending_synth via h2_proxy_synth_quarantined
    // until the CQE drains, so this method is epoll-only (reached via requires-guard).
    void discard_upstream_send(Connection& c) {
        if (c.id < connection_capacity)
            backend.upstream_send_state[c.id] = {
                {}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
    }

    // Stop polling the upstream fd without closing it (close_conn still ::closes
    // it). epoll is level-triggered and delivers EPOLLHUP/EPOLLERR even with the
    // interest mask zeroed, so a backend that closes during the pre-tunnel 101
    // drain to a slow client would otherwise spin the loop redelivering the EOF.
    // io_uring needs no equivalent (a cancelled recv does not re-fire), so this
    // method is epoll-only and the WS callback reaches it via a requires-guard.
    void ws_unpoll_upstream(Connection& c) {
        if (c.upstream_fd >= 0) backend.quiesce_recv(c.id, /*upstream=*/true, c.upstream_episode);
    }

    // Symmetric to ws_unpoll_upstream for the downstream (client) fd: stop epoll
    // from redelivering a client half-close (EPOLLRDHUP) while a tunnel close is
    // deferred behind a still-draining client→upstream send. close_conn ::closes
    // the fd later.
    void ws_unpoll_client(Connection& c) {
        if (c.fd >= 0) backend.quiesce_recv(c.id, /*upstream=*/false, 0);
    }

    bool proxy_header_size_allowed(const Connection& c, ParseStatus status, u32 header_end) const {
        if (!pool.is_bulk(c.upstream_recv_slice.data())) return true;
        if (status == ParseStatus::Complete) return header_end <= SlicePool::kSliceSize;
        if (status == ParseStatus::Incomplete)
            return c.upstream_recv_buf.len() <= SlicePool::kSliceSize;
        return true;
    }

    bool alloc_upstream_buf(ConnectionBase& c) {
        if (c.upstream_recv_slice) return true;
        SliceLease s = pool.alloc_lease();
        if (!s) return false;
        c.upstream_recv_slice.store_into_empty(s.transfer());
        c.upstream_recv_buf.bind(c.upstream_recv_slice.data(), SlicePool::kSliceSize);
        return true;
    }

    bool alloc_response_header_buf(ConnectionBase& c) {
        if (c.response_header_slice) return true;
        SliceLease s = pool.alloc_lease();
        if (!s) return false;
        c.response_header_slice.store_into_empty(s.transfer());
        c.response_header_buf.bind(c.response_header_slice.data(), SlicePool::kSliceSize);
        return true;
    }

    // Acquire reassembly and output slices for both WebSocket directions.
    // All-or-nothing: frees a partial acquisition on pool exhaustion. Freed in
    // free_conn_impl after the backend has cancelled its send state.
    bool alloc_ws_terminate_bufs(ConnectionBase& c) { return c.alloc_ws_buffers(pool); }

    [[nodiscard]] SliceLease alloc_ws_handshake_slice() { return pool.alloc_lease(); }
    void free_ws_handshake_slice(RUT_CONSUME_PARAM SliceLease&& slice) { slice.release(pool); }

    // --- CRTP implementations (no if constexpr — epoll only) ---

    Connection* alloc_conn_impl() {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        if (free_top == 0) return nullptr;
        SliceLease rs = pool.alloc_lease();
        if (!rs) return nullptr;
        SliceLease ss = pool.alloc_lease();
        if (!ss) {
            rs.release(pool);
            return nullptr;
        }
        decltype(Connection::id) id = 0;
        bool acquired = false;
        while (free_top != 0) {
            id = pop_connection_slot(free_stack.data(), &free_top, capacity)
                     .template to<decltype(Connection::id)>();
            if (conn_generations.acquire(id)) {
                acquired = true;
                break;
            }
        }
        if (!acquired) {
            ss.release(pool);
            rs.release(pool);
            return nullptr;
        }
        backend.forget_fd_interest(id);
        conns[id].reset();
        conns[id].id = id;
        conns[id].shard_id = bounded_remainder<256>(shard_id).to<u8>();
        conns[id].listener_context = this->listener_context;
        conns[id].bind_request_receive_buffer(rs.transfer());
        conns[id].json_arena.backend.pool = &pool;
        conns[id].send_slice.store_into_empty(ss.transfer());
        conns[id].send_buf.bind(conns[id].send_slice.data(), SlicePool::kSliceSize);
        return &conns[id];
    }

    bool alloc_h2_impl(Connection& c) {
        if (!c.h2.empty()) return true;  // already attached
        auto lease = h2_pool.alloc_lease();
        if (!lease) return false;
        c.h2.store(h2_pool, lease.transfer());
        return true;
    }

    void free_conn_impl(Connection& c) {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        c.req_path_canon = {};
        c.h1_routing_path.release(pool);
        if (c.health_probe_guard_inherited) release_health_probe_guard(c);
        close_response_splice_pipe(c);
        c.release_gauge_leases();
        c.json_arena.destroy();
        u32 cid = c.id;
        const bool gen_exhausted = conn_generations.release(cid);
        timer.remove(&c);
        c.ws_handshake_slice.release(pool);
        c.ws_handshake_offers_len = 0;
        c.ws_handshake_phase = WsHandshakePhase::None;
        // Sync backend: kernel is done with buffers. Free immediately.
        c.recv_slice.release(pool);
        c.send_slice.release(pool);
        if (pool.is_bulk(c.upstream_recv_slice.data())) {
            SliceLease bulk = c.upstream_recv_slice.take();
            if (bulk) bulk.release_after_overwrite(pool);
        } else {
            c.upstream_recv_slice.release(pool);
        }
        c.response_header_slice.release(pool);
        c.free_ws_codecs(pool);
        c.ws_c2u_msg.release(pool);
        c.ws_u2c_msg.release(pool);
        c.ws_c2u_out.release(pool);
        c.ws_u2c_out.release(pool);
        if (Http2Conn* h2 = c.h2.resolve(h2_pool)) h2_clear_outbound(*h2);
        c.h2.release(h2_pool);
        backend.quarantine_upstream_episode_on_slot_release(cid);
        c.reset();
        if (!gen_exhausted)
            publish_reclaimed_connection_slot(free_stack.data(),
                                              &free_top,
                                              handler_retired_count,
                                              capacity,
                                              checked_connection_slot(cid, connection_capacity),
                                              range_int{c.handler_gen});
    }

    static constexpr i64 kResponseSpliceMinimum = 65'536L;
    static constexpr u32 kResponseSpliceChunkSize = 64u * 1024u;

    // Admit only the current, fully framed plaintext GET response. No history,
    // route-size inference or body-inspection policy is bypassed.
    bool response_splice_eligible(const Connection& c) const {
        return !c.h1_tls_upstream && c.id < connection_capacity && c.fd >= 0 &&
               c.upstream_fd >= 0 && c.fd != c.upstream_fd &&
               valid_upstream_episode(c.upstream_episode) &&
               backend.active_upstream_episode[c.id] == c.upstream_episode &&
               backend.upstream_fd_map[c.id] == c.upstream_fd &&
               backend.downstream_fd_map[c.id] == c.fd && !c.tls_active &&
               c.protocol == ConnProtocol::Http11 && c.response_policy_id == 0 &&
               c.resp_body_mode == BodyMode::ContentLength &&
               c.response_read_deadline_buffering == ForwardResponseBufferingMode::None &&
               c.req_method == std::to_underlying(LogHttpMethod::Get) &&
               c.req_body_mode == BodyMode::None && c.req_body_remaining == 0 &&
               !c.request_body_fully_buffered && !c.req_body_streamed &&
               c.request_upload_complete && c.throttle_down_bps == 0 && c.http_cache_ttl == 0 &&
               c.http_cache_mutation_host == 0 && !c.is_ws_terminate_route && !c.h1_tls_upstream &&
               c.resp_body_remaining >= kResponseSpliceMinimum && c.upstream_recv_buf.len() == 0 &&
               !c.upstream_recv_armed && !c.upstream_recv_direct_armed && !c.upstream_send_armed &&
               !c.send_armed && c.upstream_relay_send_len == 0 && !c.relay_owner.active() &&
               c.relay_owner.segment_len == 0 && c.relay_owner.segment_sent == 0 &&
               !c.relay_owner.read_armed && !c.relay_owner.write_armed &&
               !c.relay_owner.read_cancel_owned && !c.relay_owner.write_cancel_owned &&
               !c.relay_owner.read_cancel_retry && !c.relay_owner.write_cancel_retry &&
               !c.relay_owner.close_pending && backend.send_state[c.id].remaining == 0 &&
               backend.upstream_send_state[c.id].remaining == 0 &&
               c.response_read_deadline_owner_is_neutral() && !c.is_ws_tunnel && !c.is_ws_terminate;
    }

    bool arm_response_splice_after_prefix(Connection& c, u32 send_len) {
        if (send_len == 0 || c.upstream_recv_buf.len() != send_len) return false;
        // Eligibility is checked again after the ordinary prefix send retires.
        if (c.tls_active || c.response_policy_id != 0 ||
            c.resp_body_mode != BodyMode::ContentLength ||
            c.resp_body_remaining < kResponseSpliceMinimum || c.throttle_down_bps != 0 ||
            c.http_cache_ttl != 0 || c.http_cache_mutation_host != 0 ||
            !c.response_read_deadline_owner_is_neutral())
            return false;
        return true;
    }

    void close_response_splice_pipe(Connection& c) {
        if (c.relay_owner.pipe_read >= 0) ::close(c.relay_owner.pipe_read);
        if (c.relay_owner.pipe_write >= 0) ::close(c.relay_owner.pipe_write);
        c.relay_owner = {};
    }

    bool arm_epoll_splice(Connection& c, bool write) {
        auto& r = c.relay_owner;
        if (write && !backend.quiesce_recv(c.id, true, r.upstream_episode)) return false;
        if (!write &&
            !backend.add_relay_poll(c.fd, c.id, IoEventType::RelayWrite, r.upstream_episode, true))
            return false;
        if (!backend.add_relay_poll(write ? c.fd : c.upstream_fd,
                                    c.id,
                                    write ? IoEventType::RelayWrite : IoEventType::RelayRead,
                                    r.upstream_episode))
            return false;
        r.phase = write ? RelayPhase::Writing : RelayPhase::Reading;
        r.write_armed = write;
        r.read_armed = !write;
        return true;
    }

    bool start_response_splice(Connection& c) {
        if (!response_splice_eligible(c)) return false;
        auto& r = c.relay_owner;
        if (r.pipe_read < 0 || r.pipe_write < 0) {
            int fds[2];
            if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return false;
            if (::fcntl(fds[1], F_SETPIPE_SZ, kResponseSpliceChunkSize) <
                range_int{kResponseSpliceChunkSize}.value()) {
                ::close(fds[0]);
                ::close(fds[1]);
                return false;
            }
            r.pipe_read = fds[0];
            r.pipe_write = fds[1];
        }
        r.phase = RelayPhase::Reading;
        r.source_fd = c.upstream_fd;
        r.destination_fd = c.fd;
        r.upstream_episode = c.upstream_episode;
        if (!backend.add_relay_poll(
                c.fd, c.id, IoEventType::RelayWrite, r.upstream_episode, true)) {
            close_response_splice_pipe(c);
            this->close_conn(c);
            return true;
        }
        r.read_armed = true;
        on_response_splice_event(c,
                                 {c.id, 1, 0, 0, IoEventType::RelayRead, 0, 0, c.upstream_episode});
        return true;
    }

    void on_response_splice_event(Connection& c, const IoEvent& ev) {
        auto& r = c.relay_owner;
        if (!r.active() || ev.upstream_episode != r.upstream_episode ||
            c.upstream_episode != r.upstream_episode || c.upstream_fd != r.source_fd ||
            c.fd != r.destination_fd)
            return;
        if (ev.result < 0) {
            this->close_conn(c);
            return;
        }
        const bool write = ev.type == IoEventType::RelayWrite;
        if ((write && (r.phase != RelayPhase::Writing || !r.write_armed)) ||
            (!write && (ev.type != IoEventType::RelayRead || r.phase != RelayPhase::Reading ||
                        !r.read_armed)))
            return;
        r.read_armed = r.write_armed = false;
        // Bound each owner turn to two pipe segments (four syscalls). Other
        // ready connections can run before this owner gets another turn.
        for ([[maybe_unused]] const auto calls : ::safecpp::checked_index_range<4>::constant<4>()) {
            const bool writing = r.segment_len != 0;
            range_int<0> body_remaining;
            if (!writing && !body_remaining.try_set(c.resp_body_remaining)) {
                this->close_conn(c);
                return;
            }
            using SegmentSize =
                range_int<0, range_constant<kResponseSpliceChunkSize>().value() + 1>;
            SegmentSize segment_len, segment_sent;
            if (!segment_len.try_set(r.segment_len) || !segment_sent.try_set(r.segment_sent) ||
                segment_sent.value() > segment_len.value()) {
                this->close_conn(c);
                return;
            }
            const i64 want =
                writing ? (segment_len - segment_sent).value()
                        : body_remaining.min(range_constant<kResponseSpliceChunkSize>()).value();
            SegmentSize requested;
            if (!requested.try_set(want)) {
                this->close_conn(c);
                return;
            }
            ssize_t n;
            do {
                n = writing ? ::splice(r.pipe_read,
                                       nullptr,
                                       c.fd,
                                       nullptr,
                                       requested.to_u64(),
                                       SPLICE_F_MOVE | SPLICE_F_NONBLOCK)
                            : ::splice(c.upstream_fd,
                                       nullptr,
                                       r.pipe_write,
                                       nullptr,
                                       requested.to_u64(),
                                       SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            } while (n < 0 && errno == EINTR);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!arm_epoll_splice(c, writing)) this->close_conn(c);
                return;
            }
            range_int<1, __int128_t{UINT32_MAX} + 1> completed;
            if (!completed.try_set(n) || completed.value() > want) {
                this->close_conn(c);
                return;
            }
            if (writing) {
                i64 body_sent_after = c.resp_body_sent;
                i64 sent_after = 0;
                if (body_sent_after < 0 || !try_add_to(&body_sent_after, completed.value()) ||
                    !(segment_sent + completed).to(&sent_after) || sent_after > r.segment_len) {
                    this->close_conn(c);
                    return;
                }
                r.segment_sent = sent_after;
                c.resp_body_sent = body_sent_after;
                if (r.segment_sent == r.segment_len) r.segment_len = r.segment_sent = 0;
                if (r.segment_len == 0 && c.resp_body_remaining == 0) {
                    const i32 pipe_read = r.pipe_read, pipe_write = r.pipe_write;
                    r = {};
                    r.pipe_read = pipe_read;
                    r.pipe_write = pipe_write;
                    if (!backend.add_recv(c.fd, c.id)) {
                        this->close_conn(c);
                        return;
                    }
                    proxy_stream_complete<EpollEventLoop>(this, c);
                    return;
                }
            } else {
                range_int<0> remaining_after;
                i64 body_bytes_after = r.body_bytes;
                if (body_bytes_after < 0 || !try_add_to(&body_bytes_after, completed.value()) ||
                    !remaining_after.try_set((body_remaining - completed).value())) {
                    this->close_conn(c);
                    return;
                }
                r.segment_len = completed.value();
                r.segment_sent = 0;
                r.body_bytes = body_bytes_after;
                c.resp_body_remaining = remaining_after.value();
            }
            timer.refresh(&c,
                          c.state == ConnState::Proxying ? upstream_timeout : keepalive_timeout);
        }
        if (!arm_epoll_splice(c, r.segment_len != 0)) this->close_conn(c);
    }

    // Promote only a large self-framed plaintext body, between sends. Epoll
    // recv resolves the current buffer at dispatch time; no kernel receive
    // operation retains the old address. A partial downstream send does.
    static constexpr u32 kBulkRelayMinRemaining = 128 * 1024;

    void upgrade_upstream_recv_to_bulk(Connection& c) {
        u8* current = c.upstream_recv_slice.data();
        if (current == nullptr || pool.is_bulk(current) || c.tls_active ||
            c.resp_body_mode != BodyMode::ContentLength ||
            c.resp_body_remaining < range_constant<kBulkRelayMinRemaining>().value() ||
            c.id >= connection_capacity || backend.send_state[c.id].remaining != 0)
            return;
        SliceLease bulk = pool.alloc_bulk_overwrite_lease();
        if (!bulk) return;
        const u32 buffered = c.upstream_recv_buf.len();
        if (buffered != 0) __builtin_memcpy(bulk.data(), c.upstream_recv_buf.data(), buffered);
        const i64 bulk_cap = bulk.capacity();
        c.upstream_recv_slice.store(pool, bulk.transfer());
        c.upstream_recv_buf.bind(c.upstream_recv_slice.data(), bulk_cap);
        c.upstream_recv_buf.commit(buffered);
    }

    // Do not retain a bulk buffer on an idle keep-alive connection. Ordinary
    // pool exhaustion is harmless: close or a later response boundary retries.
    void release_upstream_relay_slice(Connection& c) {
        u8* bulk = c.upstream_recv_slice.data();
        if (!pool.is_bulk(bulk) || c.upstream_recv_buf.len() != 0 || c.id >= connection_capacity ||
            backend.send_state[c.id].remaining != 0)
            return;
        SliceLease ordinary = pool.alloc_lease();
        if (!ordinary) return;
        SliceLease old_bulk = c.upstream_recv_slice.take();
        c.upstream_recv_slice.store_into_empty(ordinary.transfer());
        c.upstream_recv_buf.bind(c.upstream_recv_slice.data(), SlicePool::kSliceSize);
        if (old_bulk) old_bulk.release_after_overwrite(pool);
    }

    void release_completed_proxy_receive_buffer(Connection& c) { release_upstream_relay_slice(c); }

    bool submit_recv_impl(Connection& c) {
        const Http2Conn* h2 = c.h2.resolve(h2_pool);
        if (c.tls_active && (c.h1_tls_transport || (h2 && h2->grpc.upstream)))
            return backend.add_recv_tls(c);
        return backend.add_recv(c.fd, c.id);
    }

    [[nodiscard]] bool submit_send_impl(Connection& c, const u8* buf RUT_ASYNC_RETAINED, i64 len) {
        if (c.tls_active) {
            return backend.add_send_tls(c, buf, len);
        }
        return backend.add_send(c.fd, c.id, buf, len, c.plaintext_send_has_follow_up(len));
    }

    bool submit_ws_tls_shutdown_impl(Connection& c) { return backend.add_tls_shutdown(c); }

    bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len) {
        if (!begin_upstream_episode(c)) return false;
        return backend.add_connect(c.upstream_fd, c.id, addr, addr_len, c.upstream_episode);
    }

    [[nodiscard]] bool submit_send_upstream_impl(Connection& c,
                                                 const u8* buf RUT_ASYNC_RETAINED,
                                                 i64 len) {
        return backend.add_send_upstream(c.upstream_fd, c.id, buf, len, c.upstream_episode);
    }

    bool submit_recv_upstream_impl(Connection& c) {
        const bool submitted = backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode);
        if (submitted) this->arm_response_body_idle(c);
        return submitted;
    }

    void pause_upstream_recv_impl(Connection& c) {
        backend.pause_upstream_recv(c.id, c.upstream_episode, c.ws_client_send_pending);
    }

    // Minimal teardown for a health-probe Connection (fd == -1, no downstream).
    // Deliberately does NOT touch metrics / epoch / access-log / keepalive — a
    // probe never ran a real request, so none of close_conn's per-request
    // side-effects apply. Removes the probe socket from epoll, closes it, drops
    // the fd-map + send-state bookkeeping, and returns the slot to the free list.
    void free_health_probe(Connection& c) {
        if (c.h1_tls_upstream) h1_tls_detach(this, c);
        release_health_probe_guard(c);
        backend.detach_upstream(c);
        if (c.id < connection_capacity) {
            backend.downstream_fd_map[c.id] = -1;
        }
        this->free_conn(c);  // timer.remove + free slices + return slot (no metrics)
    }

    void close_conn_impl(Connection& c) {
        // A health probe never ran a real request: route it through the minimal
        // teardown so no metrics/epoch/access-log counters move (covers the rare
        // keepalive-timeout / drain / force-close path that reaches a stalled
        // probe; the normal probe lifecycle frees via free_probe_conn).
        if (c.is_health_probe) {
            free_probe_conn(this, c);
            return;
        }
        // epoch_held covers a suspended HTTP/2 async (wait/proxy) stream pinning
        // the config epoch without an h1-style req_start_us (see event_loop.h).
        if (c.req_start_us != 0 || c.epoch_held) epoch_leave();
        c.epoch_held = false;
        // Release any held upstream concurrency slot (catch-all for failure /
        // non-keep-alive completion; the held flag makes a prior release a no-op).
        if (c.upstream_slot_held) {
            upstream_release(c.upstream_slot_uid);
            c.upstream_slot_held = false;
        }
        // If a yield is scheduled, drop its heap entry now so a long wait
        // doesn't keep an unused heap slot occupied until its deadline. Both a
        // pending JIT handler and a @throttle-paused proxy pump park on the heap
        // (arm_yield_timer / arm_throttle_timer); a throttled connection sets
        // throttle_paused, not pending_handler_fn, so a client that disconnects
        // behind a long low-rate throttle would otherwise leave a stale entry
        // until its deadline. Rearm in case this conn owned the heap's top.
        if (c.pending_handler_fn || c.throttle_paused || c.yield_armed) {
            if (yield_heap.remove_by_conn(c.id) > 0) rearm_yield_timerfd();
        }
        if (c.fd >= 0) {
            ::close(c.fd);
            c.fd = -1;
        }
        if (c.tls_active && c.tls) {
            destroy_tls_session(c.tls);
            c.tls = nullptr;
            c.tls_active = false;
            c.tls_handshake_complete = false;
        }
        backend.detach_upstream(c);
        // Clear downstream fd map to prevent stale fd matching after reuse.
        if (c.id < connection_capacity) backend.downstream_fd_map[c.id] = -1;
        backend.forget_fd_interest(c.id);
        // Drop any in-flight partial-send bookkeeping so a reused conn_id+fd
        // cannot resurrect a stale send (see EpollBackend::clear_send_state).
        backend.clear_send_state(c.id);
        if (metrics) {
            if (c.req_start_us != 0) {
                metrics->on_request_inactive();
            }
            if (c.metrics_client()) metrics->on_close();
        }
        this->free_conn(c);
    }

    // --- Yield timer (ms precision via one-shot timerfd + min-heap) ---

    // Schedule a JIT handler yield wake-up in `ms` milliseconds. Unlike
    // timer.add (1-second resolution, slotted wheel), this pushes an
    // absolute CLOCK_MONOTONIC deadline onto yield_heap and re-arms
    // backend.yield_timer_fd when the heap's top deadline moves earlier.
    // Slots should be cleared before calling — no recv/send in flight.
    //
    // Takes the conn off the keepalive wheel while the precise timer
    // owns its wakeup — otherwise waits longer than keepalive_timeout
    // get resumed early by the wheel's 1-second tick. Keepalive gets
    // re-armed automatically by dispatch()'s timer.refresh when the
    // handler resumes and submits its next I/O.
    //
    // Returns false if the request can't be scheduled faithfully —
    // yield_heap is full AND the wait exceeds what the 1-second wheel
    // fallback can represent (~63s). Caller fails the request.
    [[nodiscard]] bool schedule_yield_timer(Connection& conn, u32 ms) {
        timer.remove(&conn);
        // Epoll is level-triggered: with all callback slots null during
        // yield, an adversarial peer sending bytes while recv_buf is
        // full would keep waking us on EPOLLIN for no work. Suspend
        // recv interest until the next submit_recv rearms it.
        backend.pause_recv(conn.id);
        u64 now = epoll_yield::monotonic_ns();
        const u64 delay_ns = range_int(ms).scaled_by<1'000'000>().to_u64();
        u64 deadline = 0;
        if (add_overflow(now, delay_ns, &deadline)) deadline = UINT64_MAX;
        if (yield_heap.push(deadline, conn.handler_gen, conn.id)) {
            conn.yield_armed = true;
            rearm_yield_timerfd();
            return true;
        }
        // Heap full — fall back to 1-second timer wheel, but only if
        // the wait fits. 64 slots × 1s: seconds in [1, 63] land
        // faithfully; 64+ would wrap mod-64. Fail the request
        // rather than silently shorten the wait.
        const u32 secs = TimerWheel::yield_fallback_seconds(ms);
        if (secs == 0) return false;
        conn.yield_armed = true;
        timer.add(&conn, secs);
        return true;
    }

    // (Re-)arm backend.yield_timer_fd for the current heap top. Called after
    // every push and after every drain. Uses yield_timer_armed_ns to skip
    // redundant timerfd_settime calls.
    void rearm_yield_timerfd() {
        if (yield_heap.empty()) {
            if (yield_timer_armed_ns != 0) {
                backend.arm_yield_timerfd(0);
                yield_timer_armed_ns = 0;
            }
            return;
        }
        u64 top = yield_heap.top().deadline_ns;
        if (top == yield_timer_armed_ns) return;
        backend.arm_yield_timerfd(top);
        yield_timer_armed_ns = top;
    }

    void disarm_yield_timer(Connection& conn) {
        if (!conn.yield_armed) return;
        conn.yield_armed = false;
        timer.remove(&conn);
        if (yield_heap.remove_by_conn(conn.id) > 0) rearm_yield_timerfd();
    }

    // Park a @throttle-paused proxy connection on the precise (sub-second) yield
    // timer for `delay_ns`, reusing the per-shard yield_heap. Tagged with
    // handler_gen so a close+reuse before it fires is filtered as stale on drain.
    // Returns false if the heap is full — the caller falls back to the keepalive
    // wheel (throttle_resume re-checks the budget, so a coarse wake is safe).
    [[nodiscard]] bool arm_throttle_timer(Connection& conn, u64 delay_ns) {
        if (!conn.ws_shutdown_deadline_armed)
            timer.remove(&conn);  // precise timer owns the wakeup; off the keepalive wheel
        u64 kDeadline = 0;
        if (add_overflow(epoll_yield::monotonic_ns(), delay_ns, &kDeadline)) kDeadline = UINT64_MAX;
        if (yield_heap.push(kDeadline, conn.handler_gen, conn.id)) {
            rearm_yield_timerfd();
            return true;
        }
        return false;
    }

    // Drain all heap entries whose deadline has passed. An entry resumes either a
    // @throttle-paused proxy pump or a pending JIT handler (skipping stale entries
    // whose handler_gen no longer matches — the slot was closed and reused before
    // the timer fired).
    void drain_yield_heap() {
        u64 now = epoll_yield::monotonic_ns();
        while (!yield_heap.empty() && yield_heap.top().deadline_ns <= now) {
            auto entry = yield_heap.top();
            yield_heap.pop();
            if (entry.conn_id >= connection_capacity) continue;
            auto& c = conns[entry.conn_id];
            if (c.handler_gen != entry.handler_gen) continue;  // stale
            if (const Http2Conn* h2 = c.h2.resolve(h2_pool); h2 && h2->grpc.timer_deadline_us) {
                grpc_deadline_fired(this, c);
                continue;
            }
            if (c.throttle_paused) {
                throttle_resume<EpollEventLoop>(this, c);
                continue;
            }
            if (!c.pending_handler_fn) continue;
            if (c.pending_yield_kind != jit::YieldKind::Timer &&
                !yield_kind_matches_event(c.pending_yield_kind, IoEventType::HandlerTimer))
                continue;
            c.yield_armed = false;
            c.resume_event_kind = jit::YieldKind::Timer;
            c.resume_event_result = 0;
            resume_jit_handler<EpollEventLoop>(this, c);
        }
        rearm_yield_timerfd();
    }

    // fire_due_timers() is provided by the shared EventLoopCRTP base.

    // --- Dispatch ---

    void request_health_sweep_after_batch() { health_sweep_after_batch_ = true; }

    void drain_deferred_health_sweep() {
        if (!health_sweep_after_batch_) return;
        health_sweep_after_batch_ = false;
        if (!is_draining()) this->sweep_health_probes();
    }

    void resolve_response_body_idle_expiries() {
        if (!this->response_body_idle_expiries_pending) return;
        this->response_body_idle_expiries_pending = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity; ++i) {
            Connection& c = conns.data()[i.index()];
            if (!c.response_body_idle_expiry_pending) continue;
            if (c.fd >= 0 && c.upstream_fd >= 0 &&
                c.response_body_idle_episode == c.upstream_episode &&
                c.on_upstream_recv == &on_response_body_recvd<EpollEventLoop>) {
                c.response_body_idle_expiry_pending = false;
                this->close_conn(c);
            } else {
                this->disarm_response_body_idle(c);
            }
        }
    }

    void dispatch_batch(const IoEvent* events, i64 count) {
        const bool was_dispatching = dispatching_event_batch_;
        dispatching_event_batch_ = true;
        for (::safecpp::range_int<0> i; i < count; ++i) {
            dispatch(events[i.index()]);
        }
        dispatching_event_batch_ = was_dispatching;
        if (!dispatching_event_batch_) {
            resolve_response_body_idle_expiries();
            this->resolve_upstream_write_idle_expiries(connection_capacity);
            resume_connect_retries(this, connection_capacity);
            drain_deferred_health_sweep();
        }
    }

    void dispatch(const IoEvent& ev) {
        // Reject tagged upstream completions before timer refresh, handler
        // resume, callback dispatch, or armed-state changes. The generic
        // dispatch_event() fence remains as defense in depth for callers that
        // route directly through it.
        if (io_event_is_upstream(ev.type) &&
            (ev.conn_id >= connection_capacity || !valid_upstream_episode(ev.upstream_episode) ||
             conns[ev.conn_id].upstream_episode != ev.upstream_episode ||
             backend.active_upstream_episode[ev.conn_id] != ev.upstream_episode))
            return;
        switch (ev.type) {
            case IoEventType::Accept:
                on_accept(ev);
                break;
            case IoEventType::HandlerTimer:
                // yield_timer_fd expired; drain all entries at/past the
                // current clock.
                drain_yield_heap();
                break;
            case IoEventType::Timeout: {
                i32 ticks = ev.result > 0 ? ev.result : 1;
                const auto max_ticks = range_constant<TimerWheel::kSlots>().to<decltype(ticks)>();
                if (ticks > max_ticks) ticks = max_ticks;
                const bool catchup_reaches_probe_timeout =
                    ticks > 1 && ticks >= range_int{upstream_timeout}.value();
                // A Timeout makes due health checks eligible, but the sweep must run
                // only after every event from this backend.wait() batch has drained.
                // Earlier I/O completions in the same batch can free a probe slot
                // before the Timeout event, and stale trailing events address only
                // conn_id; launching a replacement probe inline could reuse that slot
                // before those stale events are ignored.
                //
                // If timerfd coalesced enough ticks to cross upstream_timeout, do
                // not launch fresh probes after replaying those ticks: the same
                // catch-up dispatch would have immediately reaped new probes as
                // stalled before their I/O can run. Skip this sweep; the next timer
                // event retries due probe deadlines after the catch-up batch is gone.
                if (!catchup_reaches_probe_timeout && !is_draining())
                    request_health_sweep_after_batch();
                for (::safecpp::range_int<0, INT32_MAX + 1LL> t; t < ticks; ++t) {
                    timer.advance([this](Connection* c) {
                        // A stalled active health probe: it accepted the connect
                        // (or stayed pending) but never produced a parseable
                        // response within upstream_timeout. Record a health FAILURE
                        // for its backend (an unresponsive backend is unhealthy)
                        // and tear the probe down. MUST come first: a probe has
                        // fd == -1, so falling through to respond_upstream_timeout
                        // would client_send to fd -1. record_probe_if_current pins
                        // the launching config, so a timeout straddling a hot
                        // reload frees without recording against the wrong
                        // upstream; free_probe_conn clears probe_in_flight so the
                        // next sweep re-probes.
                        if (c->response_body_idle_armed) {
                            c->response_body_idle_armed = false;
                            c->response_body_idle_expiry_pending = true;
                            this->response_body_idle_expiries_pending = true;
                            return;
                        }
                        if (c->upstream_write_idle_armed) {
                            c->upstream_write_idle_armed = false;
                            c->upstream_write_idle_expiry_pending = true;
                            this->upstream_write_idle_scan_pending = true;
                            return;
                        }
                        if (c->is_health_probe) {
                            record_probe_if_current(
                                this, *c, ActiveProbeOutcome::Timeout, monotonic_us());
                            free_probe_conn(this, *c);
                            return;
                        }
#if RUT_ENABLE_WEBSOCKET
                        if (ws_handle_timer_tick(this, *c)) return;
#endif
                        // A timer can now expire for two reasons:
                        //   (1) keepalive — close the connection (existing).
                        //   (2) a JIT handler yielded with wait(ms), or wait-any
                        //       chose timeout as its completion event.
                        if (c->pending_handler_fn &&
                            (c->pending_yield_kind == jit::YieldKind::Timer ||
                             (c->yield_armed && yield_kind_matches_event(c->pending_yield_kind,
                                                                         IoEventType::Timeout)))) {
                            c->yield_armed = false;
                            c->resume_event_kind = jit::YieldKind::Timer;
                            c->resume_event_result = 0;
                            resume_jit_handler<EpollEventLoop>(this, *c);
                        } else if (const Http2Conn* h2 = c->h2.resolve(h2_pool);
                                   h2 && (h2->grpc.active || h2->grpc.upstream)) {
                            grpc_tick<EpollEventLoop>(this, *c);
                        } else if (c->connect_retry_pending) {
                            connect_retry_scan_pending = true;
                            if (monotonic_us() >= c->connect_retry_deadline_us)
                                this->close_conn(*c);
                            else
                                timer.refresh(c, 1);
                        } else if (c->connect_timeout_episode != 0 &&
                                   c->connect_timeout_episode == c->upstream_episode) {
                            expire_connect_attempt(this, *c);
                        } else if (c->state == ConnState::Proxying && !c->proxy_resp_started) {
                            // Upstream stalled before responding → 504. A genuine
                            // in-flight h2 proxy stream reframes as h2 (raw h1 504
                            // bytes would corrupt the stream); anything else uses
                            // the HTTP/1 path.
                            if (const Http2Conn* h2 = c->h2.resolve(h2_pool);
                                c->protocol == ConnProtocol::Http2 && h2 != nullptr &&
                                h2->async_stream != 0)
                                h2_proxy_timeout<EpollEventLoop>(this, *c);
                            else
                                respond_upstream_timeout<EpollEventLoop>(this, *c);
                        } else if (c->throttle_paused) {
                            // @throttle: a new byte-rate window has opened — resume
                            // the parked client send.
                            throttle_resume<EpollEventLoop>(this, *c);
                        } else {
                            this->close_conn(*c);
                        }
                    });
                }
                // Evict idle pooled upstream sockets past the keepalive deadline
                // (1s-granular) — bounds dead-socket accumulation for endpoints that
                // never get another request to trigger take_idle's probe.
                if (upstream)
                    upstream->sweep(
                        bounded_remainder<u64{1} << 32u>(monotonic_secs()).to<unsigned>(),
                        keepalive_timeout);
                if (draining_.load(std::memory_order_acquire)) {
                    u64 start = drain_start_.load(std::memory_order_relaxed);
                    i64 period = drain_period_.load(std::memory_order_relaxed);
                    u64 now = monotonic_secs();
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity;
                         ++i) {
                        if (const Http2Conn* h2 = conns.data()[i.index()].h2.resolve(h2_pool);
                            conns.data()[i.index()].fd >= 0 &&
                            conns.data()[i.index()].state == ConnState::ReadingHeader && h2 &&
                            h2->grpc.active && !h2->goaway_sent)
                            on_h2_data<EpollEventLoop>(
                                this,
                                conns.data()[i.index()],
                                {i.to<unsigned>(), 1, 0, 0, IoEventType::Recv, 0});
                        if (const Http2Conn* h2 = conns.data()[i.index()].h2.resolve(h2_pool);
                            conns.data()[i.index()].fd >= 0 &&
                            conns.data()[i.index()].state == ConnState::ReadingHeader &&
                            !(h2 && h2->grpc.active) &&
                            should_drain_close(i.to<unsigned>(), start, now, period)) {
                            this->close_conn(conns.data()[i.index()]);
                        }
                    }
                }
                break;
            }
            case IoEventType::Recv:
            case IoEventType::Send:
            case IoEventType::UpstreamConnect:
            case IoEventType::UpstreamRecv:
            case IoEventType::UpstreamSend:
                if (ev.conn_id < connection_capacity) {
                    auto& conn = conns[ev.conn_id];
                    // A plaintext proxy send still owns a full receive buffer.
                    // No bytes were consumed by this ENOBUFS: suspend the upstream
                    // until the send callback retires its prefix and resumes reads.
                    // Stale tokens and submission failures retain fail-closed handling.
                    if (ev.type == IoEventType::UpstreamRecv && ev.result == -ENOBUFS &&
                        ev.aux == 0 && ev.upstream_episode != 0 &&
                        ev.upstream_episode == conn.upstream_episode &&
                        backend.active_upstream_episode[conn.id] == conn.upstream_episode &&
                        !conn.tls_active && conn.response_policy_id == 0 &&
                        conn.response_read_deadline_owner_is_neutral() &&
                        conn.on_upstream_recv == nullptr &&
                        (conn.on_send == &on_response_header_sent<EpollEventLoop> ||
                         conn.on_send == &on_response_body_sent<EpollEventLoop> ||
                         conn.on_send == &on_proxy_response_sent<EpollEventLoop>) &&
                        conn.upstream_recv_buf.capacity() != 0 &&
                        conn.upstream_recv_buf.write_avail() == 0 && conn.upstream_fd >= 0 &&
                        conn.upstream_fd != conn.fd &&
                        backend.upstream_fd_map[conn.id] == conn.upstream_fd &&
                        backend.upstream_send_state[conn.id].remaining == 0 &&
                        backend.send_state[conn.id].remaining != 0 &&
                        backend.send_state[conn.id].fd == conn.fd) {
                        if (!backend.quiesce_recv(conn.id, true, conn.upstream_episode))
                            this->close_conn(conn);
                        break;
                    }
                    if (ev.aux == kEpollSendProgressAux && ev.type == IoEventType::Send) {
                        if (!conn.h1_tls_transport && !conn.response_header_timeout_armed &&
                            !conn.response_body_idle_armed &&
                            !conn.response_body_idle_expiry_pending && !conn.throttle_paused &&
                            !conn.upstream_write_idle_armed &&
                            !conn.upstream_write_idle_expiry_pending &&
                            conn.connect_timeout_episode == 0 && !conn.connect_retry_pending &&
                            !conn.ws_shutdown_deadline_armed)
                            timer.refresh(&conn,
                                          conn.state == ConnState::Proxying ? upstream_timeout
                                                                            : keepalive_timeout);
                        break;
                    }
                    if (conn.on_recv || conn.on_send || conn.on_upstream_recv ||
                        conn.on_upstream_send) {
                        // A @throttle-paused connection's timer is owned by the
                        // byte-rate window (refresh(&conn, 1) in the pump gate);
                        // don't let stray events (e.g. a stale -ENOBUFS on the
                        // upstream fd) bump it back to the keepalive timeout, which
                        // would strand the parked pump until keepalive expiry.
                        // A health probe is functionally an upstream request but
                        // stays in the default (Idle) state, so the Proxying check
                        // alone would refresh its deadline to keepalive_timeout
                        // (60s) on every connect/send event — overwriting the
                        // upstream_timeout (30s) bound start_health_probe armed and
                        // delaying the stalled-probe reap. Special-case it here
                        // (least blast radius: no ConnState semantics touched, so
                        // the proxy-timeout 504 / traffic-capture paths that key off
                        // Proxying stay untouched for a probe with fd == -1).
                        if (!conn.h1_tls_transport && !conn.response_header_timeout_armed &&
                            !conn.response_body_idle_armed &&
                            !conn.response_body_idle_expiry_pending && !conn.throttle_paused &&
                            !conn.upstream_write_idle_armed &&
                            !conn.upstream_write_idle_expiry_pending &&
                            conn.connect_timeout_episode == 0 && !conn.connect_retry_pending &&
                            !conn.is_health_probe && !conn.ws_shutdown_deadline_armed) {
                            const Http2Conn* h2 = conn.h2.resolve(h2_pool);
                            timer.refresh(&conn,
                                          h2 && (h2->grpc.active || h2->grpc.upstream) ? 1
                                          : conn.state == ConnState::Proxying ? upstream_timeout
                                                                              : keepalive_timeout);
                        }
                        this->dispatch_event(conn, ev);
                    } else if (conn.pending_handler_fn) {
                        if (!conn.jit_ready_queued &&
                            yield_kind_matches_event(conn.pending_yield_kind, ev.type)) {
                            disarm_yield_timer(conn);
                            conn.resume_event_kind = yield_kind_from_event(ev.type);
                            conn.resume_event_result = ev.result;
                            resume_jit_handler<EpollEventLoop>(this, conn);
                            break;
                        }
                        // Mid-yield (all callback slots null while the yield timer
                        // owns the wakeup). Close on terminal recv (peer FIN / RST /
                        // hang-up) so a client disconnect during wait(ms) can't
                        // keep the slot allocated until the deadline fires.
                        // close_conn takes the yield timer down via yield_heap
                        // remove_by_conn in close_conn_impl.
                        if (ev.type == IoEventType::Recv && ev.result <= 0) {
                            this->close_conn(conn);
                        }
                    }
                }
                break;
            case IoEventType::RelayRead:
            case IoEventType::RelayWrite:
                if (ev.conn_id < connection_capacity && ev.aux == 0 && !ev.has_buf && !ev.more &&
                    valid_upstream_episode(ev.upstream_episode) &&
                    backend.active_upstream_episode[ev.conn_id] == ev.upstream_episode) {
                    on_response_splice_event(conns[ev.conn_id], ev);
                }
                break;
            case IoEventType::ResponseReadTimer:
            case IoEventType::L4Ready:
            case IoEventType::L4Cancel:
            case IoEventType::Count:
                // io_uring owns relay poll events; epoll stays on the copy
                // fallback and must never route these into legacy callbacks.
                // These io_uring-only cases are inert for epoll too.
                break;
        }
        if (!dispatching_event_batch_) {
            resolve_response_body_idle_expiries();
            this->resolve_upstream_write_idle_expiries(connection_capacity);
            drain_deferred_health_sweep();
        }
    }

private:
    using Self = EpollEventLoop;

    void on_accept(const IoEvent& ev) {
        if (ev.result < 0) return;
        Connection* c = this->alloc_conn();
        if (!c) {
            ::close(ev.result);
            return;
        }
        c->fd = ev.result;
        struct sockaddr_in peer = {};
        socklen_t peer_len = sizeof(peer);
        if (::getpeername(c->fd, reinterpret_cast<struct sockaddr*>(&peer), &peer_len) == 0 &&
            peer.sin_family == AF_INET) {
            c->peer_addr = peer.sin_addr.s_addr;
            c->peer_port = ntohs(peer.sin_port);
        }
        if (tls_server) {
            auto tls_result = create_tls_server_ssl(tls_server, c->fd);
            if (!tls_result) {
                ::close(c->fd);
                c->fd = -1;
                this->free_conn(*c);
                return;
            }
            c->tls_active = true;
            c->tls_handshake_complete = false;
            c->tls = tls_result.value();
        }
        c->state = ConnState::ReadingHeader;
        c->keep_alive = !draining_.load(std::memory_order_relaxed);
        c->on_recv = &on_header_received<Self>;
        timer.add(c, keepalive_timeout);
        if (metrics) metrics->on_accept();
        this->submit_recv(*c);
    }

    void close_listen() {
        if (listen_fd >= 0) {
            backend.cancel_accept();
            ::close(listen_fd);
            listen_fd = -1;
        }
    }

public:
    void force_close_all() {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity; ++i) {
            // A health probe deliberately has fd == -1 with upstream_fd >= 0 (no
            // downstream socket), so the fd >= 0 guard alone would leak its
            // upstream socket + slot when graceful drain hits its deadline mid-
            // probe. Route it through free_probe_conn (clears probe_in_flight,
            // then free_health_probe closes upstream_fd + EPOLL_CTL_DEL + returns
            // the slot). free_health_probe touches only the still-live loop/backend
            // (epoll set, fd maps, slice pool), all valid here — force_close_all
            // runs inside run() before running_ is cleared. Mirrors the io_uring
            // deferred-idle fd-leak fix (PR #160).
            if (conns.data()[i.index()].is_health_probe) {
                free_probe_conn(this, conns.data()[i.index()]);
            } else if (conns.data()[i.index()].fd >= 0) {
                this->close_conn(conns.data()[i.index()]);
            }
        }
    }
};

}  // namespace rut
