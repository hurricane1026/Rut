#pragma once

// Shared test infrastructure — mock event loop, real socket helpers.

#include "completion_dispatch_fixture.h"
#include "mock_backend.h"
#include "receive_slice_fixture.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/modular_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "safecpp/checked_index_range.h"
#ifdef __APPLE__
#include "rut/runtime/kqueue_event_loop.h"
#else
#include "rut/runtime/epoll_event_loop.h"
#endif
#include "rut/runtime/error.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/io_uring_init_failure.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/shard_control.h"
#include "rut/runtime/socket.h"
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/traffic_capture.h"
#include "test.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

// The mock queues store their live count separately from their backing arrays.
template <typename T, size_t Capacity, typename Count>
inline T& append_mock_entry(T (&entries)[Capacity], Count& count) {
    range_int<0, Capacity> index;
    if (!index.try_set(count) || !try_add_to(&count, 1u)) test::test_arithmetic_failure();
    return index.at(entries);
}

template <typename T, size_t Capacity, typename Count>
inline T& remove_mock_entry(T (&entries)[Capacity], Count& count) {
    range_int<0, Capacity> index;
    if (!try_subtract_from(&count, 1u) || !index.try_set(count)) test::test_arithmetic_failure();
    return index.at(entries);
}

// Mock loops borrow fixture memory. Only production receive bindings take a pool lease.
template <typename Size>
inline void bind_test_receive_buffer(ConnectionBase& conn, u8* data, Size bytes) {
    range_int<0, __int128_t{UINT32_MAX} + 1> capacity;
    if (!capacity.try_set(bytes)) RUT_TRAP("invalid mock receive buffer size");
    conn.clear_raw_request_target_witness();
    ReceiveSliceFixture::slot(conn.recv_slice) = SliceSlot::from_raw(data, capacity.value());
    conn.recv_slice_capacity = capacity.to<decltype(conn.recv_slice_capacity)>();
    conn.recv_buf.bind(data, capacity.value());
}

// ---- Mock event loop (64 conns, for unit tests) ----

struct SmallLoop : EventLoopCRTP<SmallLoop> {
    SlicePool* h1_route_pool_ = nullptr;
    MockBackend backend;
    TimerWheel timer;
    u32 shard_id = 0;
    bool running = true;
    bool close_on_failed_send = false;
    u32 send_submit_attempts = 0;
    UpstreamConcurrency* upstream_cc = nullptr;
    bool fail_response_header_alloc = false;
    bool fail_next_recv_submit = false;
    bool fail_next_upstream_recv_submit = false;

    static constexpr u32 kMaxConns = 64;
    static constexpr u32 kBufSize = 4096;  // test buffer size per direction
    Connection conns[kMaxConns];
    ConnGenerationTable conn_generations;
    Connection* external_conns = nullptr;
    i64 external_conns_count = 0;
    static constexpr i64 kMaxExternalH2 = 8;
    Http2Conn* external_h2[kMaxExternalH2]{};
    i64 external_h2_gen[kMaxExternalH2]{};
    u32 free_stack[kMaxConns];
    u32 free_top = 0;

    [[nodiscard]] SlicePool* h1_routing_path_pool() const { return h1_route_pool_; }

    ~SmallLoop() { conn_generations.destroy(); }

    void bind_h2(Connection& c, Http2Conn* h2) {
        unbind_h2(c);
        if (h2 == nullptr) return;
        for (::safecpp::range_int<0, __int128_t{kMaxExternalH2} + 1> i; i < kMaxExternalH2; ++i) {
            if (external_h2[i.index()] == nullptr) {
                test::add_test_count(external_h2_gen[i.index()]);
                external_h2[i.index()] = h2;
                c.h2.slot_handle = H2Handle{i.value(), external_h2_gen[i.index()]};
                return;
            }
        }
        RUT_TRAP("SmallLoop::bind_h2 slot table full");
    }

    void unbind_h2(Connection& c) {
        const H2Handle h = c.h2.handle();
        if (h.valid() && h.index >= 0 && h.index < kMaxExternalH2 &&
            external_h2_gen[h.index] == h.gen) {
            external_h2[h.index] = nullptr;
        }
        c.h2.reset();
    }

    [[nodiscard]] Http2Conn* resolve_h2_impl(H2Handle handle) const {
        if (!handle.valid() || handle.index < 0 || handle.index >= kMaxExternalH2) return nullptr;
        if (external_h2_gen[handle.index] != handle.gen) return nullptr;
        return external_h2[handle.index];
    }

    void setup_external_conns(Connection* storage, i64 count) {
        external_conns = storage;
        external_conns_count = count > 0 ? count : 0;
        conn_generations.destroy();
        if (external_conns_count > 0 && conn_generations.init(external_conns_count).has_value()) {
            for (::safecpp::range_int<0> i; i < external_conns_count; ++i) {
                if (!conn_generations.acquire(i.value()))
                    RUT_TRAP("SmallLoop::setup_external_conns failed to acquire generation");
            }
        }
    }

    [[nodiscard]] Connection* resolve_conn_impl(ConnHandle handle) {
        if (!conn_generations.is_live(handle)) return nullptr;
        if (external_conns) {
            if (handle.index < 0 || handle.index >= external_conns_count) return nullptr;
            return &external_conns[handle.index];
        }
        if (handle.index < 0 || handle.index >= kMaxConns) return nullptr;
        return &conns[handle.index];
    }
    u32 keepalive_timeout = 60;
    bool draining = false;
    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;
    struct CaptureRing* capture_ring = nullptr;
    MappedArray<CaptureSlice> capture_region_;
    ShardMetrics* metrics = nullptr;
    ShardMetrics* const* all_shard_metrics = nullptr;
    u32 shard_metrics_count = 0;

    u32 ws_client_write_shutdowns = 0;
    bool end_ws_client_stream_impl(Connection& c) {
        if (c.ws_upstream_send_pending) return false;
        test::add_test_count(ws_client_write_shutdowns);
        return true;
    }

    // Inline buffer storage for tests (no SlicePool dependency).
    u8 recv_storage[kMaxConns][kBufSize];
    u8 send_storage[kMaxConns][kBufSize];
    u8 upstream_recv_storage[kMaxConns][kBufSize];
    u8 response_header_storage[kMaxConns][kBufSize];
    alignas(64) u8 ws_handshake_storage[SlicePool::kSliceSize];
    bool fail_ws_handshake_alloc = false;
    bool ws_handshake_in_use = false;
    u32 ws_handshake_free_calls = 0;
    alignas(64) u8 ws_terminate_storage[4][SlicePool::kSliceSize];
    bool ws_terminate_in_use = false;
    u32 ws_terminate_owner_id = 0;

    // The zero-prefix TLS-overflow resume path does not process TLS input,
    // but its template requires the production loop interface to be present.
    bool process_buffered_tls_input(Connection& /*conn*/) { return true; }

    bool is_draining() const { return draining; }
    bool upstream_acquire(u16 uid, u32 max) {
        return upstream_cc ? upstream_cc->try_acquire(uid, max) : true;
    }
    void upstream_release(u16 uid) {
        if (upstream_cc) upstream_cc->release(uid);
    }

    // Per-shard control plane pointers (mirrors EventLoop for testing).
    PinnedConfigSlot* config_ptr = nullptr;
    ShardControlBlock* control = nullptr;
    ShardEpoch* epoch = nullptr;
    OpaqueJitCode** jit_code_ptr = nullptr;

    // Epoch helpers — functional when epoch pointer is wired.
    void epoch_enter() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }
    void epoch_leave() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }

    // Poll the per-shard control block (mirrors EventLoop::poll_command).
    void poll_command() {
        if (!control) return;
        auto* cfg = control->pending_config.exchange(nullptr, std::memory_order_acq_rel);
        if (cfg && config_ptr) config_ptr->set_borrowed(cfg);
        auto* jit = control->pending_jit.exchange(nullptr, std::memory_order_acq_rel);
        if (jit && jit_code_ptr) *jit_code_ptr = jit;
        auto* cap = control->pending_capture.exchange(nullptr, std::memory_order_acq_rel);
        if (cap && !set_capture(cap == kCaptureDisable ? nullptr : cap))
            control->pending_capture.store(cap, std::memory_order_release);
    }

    void setup() {
        running = true;
        close_on_failed_send = false;
        send_submit_attempts = 0;
        upstream_cc = nullptr;
        fail_response_header_alloc = false;
        fail_ws_handshake_alloc = false;
        ws_handshake_in_use = false;
        ws_handshake_free_calls = 0;
        ws_terminate_in_use = false;
        fail_next_recv_submit = false;
        fail_next_upstream_recv_submit = false;
        draining = false;
        access_log = nullptr;
        live_access_log = nullptr;
        capture_ring = nullptr;
        capture_region_.destroy();
        metrics = nullptr;
        all_shard_metrics = nullptr;
        shard_metrics_count = 0;
        config_ptr = nullptr;
        control = nullptr;
        epoch = nullptr;
        jit_code_ptr = nullptr;
        keepalive_timeout = 60;
        free_top = kMaxConns;
        external_conns = nullptr;
        external_conns_count = 0;
        for (::safecpp::range_int<0, __int128_t{kMaxExternalH2} + 1> i; i < kMaxExternalH2; ++i)
            external_h2[i.index()] = nullptr;
        conn_generations.destroy();
        if (!conn_generations.init(kMaxConns).has_value())
            RUT_TRAP("SmallLoop::setup failed to initialize conn_generations");
        timer.init();
        for (::safecpp::range_int<0, __int128_t{kMaxConns} + 1> i; i < kMaxConns; ++i) {
            conns[i.index()].reset();
            conns[i.index()].id = i.to<unsigned>();
            free_stack[i.index()] = i.to<unsigned>();
        }
        backend.init(0, -1);
    }

    void clear_upstream_fd(u32 /*conn_id*/) {}

    bool alloc_upstream_buf(ConnectionBase& c) {
        if (c.upstream_recv_slice) return true;
        u32 id = c.id;
        if (id >= kMaxConns) return false;
        ReceiveSliceFixture::slot(c.upstream_recv_slice) =
            SliceSlot::from_raw(upstream_recv_storage[id], kBufSize);
        c.upstream_recv_buf.bind(upstream_recv_storage[id], kBufSize);
        return true;
    }

    bool alloc_response_header_buf(ConnectionBase& c) {
        if (fail_response_header_alloc) return false;
        if (c.response_header_slice) return true;
        c.response_header_slice = SliceSlot::from_raw(response_header_storage[c.id], kBufSize);
        c.response_header_buf.bind(response_header_storage[c.id], kBufSize);
        return true;
    }

    [[nodiscard]] SliceLease alloc_ws_handshake_slice() {
        if (fail_ws_handshake_alloc || ws_handshake_in_use) return SliceLease{};
        ws_handshake_in_use = true;
        return SliceLease::adopt_raw(ws_handshake_storage, SlicePool::kSliceSize);
    }

    void free_ws_handshake_slice(RUT_CONSUME_PARAM SliceLease&& slice) {
        u8* const ptr = slice.release_ownership();
        if (ptr != ws_handshake_storage || !ws_handshake_in_use)
            RUT_TRAP("Test fixture released an unowned WebSocket handshake slice");
        ws_handshake_in_use = false;
        test::add_test_count(ws_handshake_free_calls);
    }

    bool alloc_ws_terminate_bufs(ConnectionBase& c) {
        if (ws_terminate_in_use || c.ws_buffer_capacity() != SlicePool::kSliceSize) return false;
        if (c.ws_downstream_deflate.enabled || c.ws_upstream_deflate.enabled) return false;
        if (c.ws_c2u_msg || c.ws_u2c_msg || c.ws_c2u_out || c.ws_u2c_out) return false;
        c.ws_c2u_msg = SliceSlot::from_raw(ws_terminate_storage[0], SlicePool::kSliceSize);
        c.ws_u2c_msg = SliceSlot::from_raw(ws_terminate_storage[1], SlicePool::kSliceSize);
        c.ws_c2u_out = SliceSlot::from_raw(ws_terminate_storage[2], SlicePool::kSliceSize);
        c.ws_u2c_out = SliceSlot::from_raw(ws_terminate_storage[3], SlicePool::kSliceSize);
        ws_terminate_owner_id = c.id;
        ws_terminate_in_use = true;
        return true;
    }

    void free_ws_terminate_bufs(ConnectionBase& c) {
        if (!ws_terminate_in_use || c.id != ws_terminate_owner_id) return;
        if (c.ws_c2u_msg.data() != ws_terminate_storage[0] ||
            c.ws_u2c_msg.data() != ws_terminate_storage[1] ||
            c.ws_c2u_out.data() != ws_terminate_storage[2] ||
            c.ws_u2c_out.data() != ws_terminate_storage[3])
            RUT_TRAP("Test fixture WebSocket buffer ownership mismatch");
        c.ws_c2u_msg = {};
        c.ws_u2c_msg = {};
        c.ws_c2u_out = {};
        c.ws_u2c_out = {};
        ws_terminate_in_use = false;
    }

    Connection* alloc_conn_impl() {
        if (free_top == 0) return nullptr;
        auto id = remove_mock_entry(free_stack, free_top);
        if (!conn_generations.acquire(id))
            RUT_TRAP("SmallLoop::alloc_conn_impl failed to acquire generation");
        conns[id].reset();
        conns[id].id = id;
        conns[id].listener_context = this->listener_context;
        bind_test_receive_buffer(conns[id], recv_storage[id], kBufSize);
        conns[id].send_slice = SliceSlot::from_raw(send_storage[id], kBufSize);
        conns[id].send_buf.bind(send_storage[id], kBufSize);
        conns[id].response_header_slice =
            SliceSlot::from_raw(response_header_storage[id], kBufSize);
        conns[id].response_header_buf.bind(response_header_storage[id], kBufSize);
        return &conns[id];
    }
    void free_conn_impl(Connection& c) {
        u32 cid = c.id;
        timer.remove(&c);
        c.req_path_canon = {};
        if (SlicePool* route_pool = h1_routing_path_pool())
            c.h1_routing_path.release(*route_pool);
        else if (!c.h1_routing_path.empty())
            RUT_TRAP("SmallLoop missing HTTP/1 routing path pool");
        // MockBackend::kAsyncIo == false: sync backend, free immediately.
        free_ws_terminate_bufs(c);
        SliceLease handshake_slice = c.ws_handshake_slice.take();
        if (handshake_slice) free_ws_handshake_slice(handshake_slice.transfer());
        c.ws_handshake_offers_len = 0;
        c.ws_handshake_phase = WsHandshakePhase::None;
        unbind_h2(c);
        c.reset();
        const bool exhausted = conn_generations.release(cid);
        if (!exhausted) append_mock_entry(free_stack, free_top) = cid;
    }
    bool submit_recv_impl(Connection& c) {
        if (fail_next_recv_submit) {
            fail_next_recv_submit = false;
            return false;
        }
        return backend.add_recv(c.fd, c.id);
    }
    bool submit_send_impl(Connection& c, const u8* buf, u32 len) {
        test::add_test_count(send_submit_attempts);
        const bool submitted = backend.add_send(c.fd, c.id, buf, len);
        if (!submitted && close_on_failed_send) close_conn(c);
        return submitted;
    }
    bool submit_send_upstream_impl(Connection& c, const u8* buf, u32 len) {
        return backend.add_send_upstream(c.upstream_fd, c.id, buf, len, c.upstream_episode);
    }
    bool submit_recv_upstream_impl(Connection& c) {
        if (fail_next_upstream_recv_submit) {
            fail_next_upstream_recv_submit = false;
            return false;
        }
        return backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode);
    }
    bool pause_recv(Connection& c) {
        backend.pause_recv(c.id);
        return true;
    }
    void pause_upstream_recv_impl(Connection& c) {
        backend.pause_upstream_recv(c.id, c.upstream_episode);
    }
    bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len) {
        return backend.add_connect(c.upstream_fd, c.id, addr, addr_len, c.upstream_episode);
    }
    // Test shim: record the ms for assertions, fall back to 1s wheel so
    // pending_handler_fn is still re-entered when the test ticks.
    u32 last_yield_ms = 0;
    [[nodiscard]] bool schedule_yield_timer(Connection& c, u32 ms) {
        last_yield_ms = ms;
        const u32 secs = TimerWheel::yield_fallback_seconds(ms);
        if (secs == 0) return false;
        // timer.add doesn't detach an existing entry — calling it twice
        // on the same connection would double-insert and corrupt the
        // intrusive list. Production loops remove first; mirror that
        // so keepalive-armed conns can yield safely.
        timer.remove(&c);
        c.yield_armed = true;
        timer.add(&c, secs);
        return true;
    }
    void close_conn_impl(Connection& c) {
        if (c.req_start_us != 0) epoch_leave();
        // Mirror real EventLoop: cancel in-flight I/O before freeing.
        if (c.fd >= 0) {
            backend.cancel(c.fd, c.id);
            c.fd = -1;
        }
        if (c.upstream_fd >= 0) {
            backend.cancel(c.upstream_fd, c.id);
            c.upstream_fd = -1;
        }
        if (metrics) {
            if (c.req_start_us != 0) {
                metrics->on_request_inactive();
            }
            metrics->on_close();
        }
        this->free_conn(c);
    }

    // Inject + dispatch convenience.
    // For Recv events with result>0, simulates what a real backend does:
    // append mock data into the connection's recv_buf (or upstream_recv_buf
    // for UpstreamRecv). Syncs ev.result to actual committed bytes, or
    // -ENOBUFS if buffer full.
    void inject_and_dispatch(IoEvent ev) {
        if ((ev.type == IoEventType::Recv || ev.type == IoEventType::UpstreamRecv) &&
            ev.result > 0 && ev.conn_id < kMaxConns) {
            auto& buf = (ev.type == IoEventType::UpstreamRecv) ? conns[ev.conn_id].upstream_recv_buf
                                                               : conns[ev.conn_id].recv_buf;
            u32 n = static_cast<u32>(ev.result);
            u32 avail = buf.write_avail();
            if (avail == 0) {
                ev.result = -ENOBUFS;
            } else {
                if (n > avail) n = avail;
                // Write deterministic mock bytes before commit so data()-based
                // tests see meaningful content (repeating 0x00..0xFF pattern).
                u8* dst = buf.write_ptr();
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < n; ++j)
                    dst[j.index()] = ::rut::test::checked_test_integer<u8>(j.to<unsigned>() & 0xFF);
                buf.commit(n);
                ev.result = static_cast<i32>(n);
            }
        }
        backend.inject(ev);
        IoEvent events[8];
        u32 n = backend.wait(events, 8);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) dispatch(events[i.index()]);
    }

    void dispatch(const IoEvent& ev) {
        switch (ev.type) {
            case IoEventType::Accept: {
                if (ev.result < 0) return;
                Connection* c = this->alloc_conn();
                if (!c) return;
                c->fd = ev.result;
                c->state = ConnState::ReadingHeader;
                c->on_recv = &on_header_received<SmallLoop>;
                timer.add(c, keepalive_timeout);
                this->submit_recv(*c);
                break;
            }
            case IoEventType::Timeout:
                timer.advance([this](Connection* c) {
#if RUT_ENABLE_WEBSOCKET
                    if (ws_handle_timer_tick(this, *c)) return;
#endif
                    // Mirror EpollEventLoop/IoUringEventLoop: a tick can
                    // represent either keepalive expiry (close) or a JIT
                    // yield fallback (resume). schedule_yield_timer on
                    // this mock uses the wheel, so tests exercising
                    // wait(...) reach this branch.
                    if (c->pending_handler_fn &&
                        (c->pending_yield_kind == jit::YieldKind::Timer ||
                         (c->yield_armed &&
                          yield_kind_matches_event(c->pending_yield_kind, IoEventType::Timeout)))) {
                        c->yield_armed = false;
                        c->resume_event_kind = jit::YieldKind::Timer;
                        c->resume_event_result = 0;
                        resume_jit_handler<SmallLoop>(this, *c);
                    } else {
                        this->close_conn(*c);
                    }
                });
                break;
            case IoEventType::Recv:
            case IoEventType::Send:
            case IoEventType::UpstreamConnect:
            case IoEventType::UpstreamRecv:
            case IoEventType::UpstreamSend:
                if (ev.conn_id < kMaxConns) {
                    auto& conn = conns[ev.conn_id];
                    if (conn.on_recv || conn.on_send || conn.on_upstream_recv ||
                        conn.on_upstream_send) {
                        if (!conn.ws_shutdown_deadline_armed)
                            timer.refresh(&conn, keepalive_timeout);
                        this->dispatch_event(conn, ev);
                    } else if (conn.pending_handler_fn && !conn.jit_ready_queued &&
                               yield_kind_matches_event(conn.pending_yield_kind, ev.type)) {
                        if (conn.yield_armed) {
                            conn.yield_armed = false;
                            timer.remove(&conn);
                        }
                        conn.resume_event_kind = yield_kind_from_event(ev.type);
                        conn.resume_event_result = ev.result;
                        resume_jit_handler<SmallLoop>(this, conn);
                    }
                }
                break;
            case IoEventType::HandlerTimer:
            case IoEventType::ResponseReadTimer:
            case IoEventType::RelayRead:
            case IoEventType::RelayWrite:
            case IoEventType::L4Ready:
            case IoEventType::L4Cancel:
            case IoEventType::Count:
                break;
        }
    }

    // Find connection by fd
    Connection* find_fd(i32 fd) {
        for (::safecpp::range_int<0, __int128_t{kMaxConns} + 1> i; i < kMaxConns; ++i)
            if (conns[i.index()].fd == fd) return &conns[i.index()];
        return nullptr;
    }
};

inline IoEvent make_ev(u32 conn_id, IoEventType type, i32 result, u16 buf_id = 0, u8 has_buf = 0) {
    return {conn_id, result, buf_id, has_buf, type, 0};
}

inline IoEvent make_recv_target_event(const Connection& conn, i64 result, bool more = false) {
    IoEvent event{};
    if (!range_int{result}.to(&event.result)) RUT_TRAP("invalid receive test result");
    event.conn_id = conn.id;
    event.type = IoEventType::Recv;
    event.more = more;
    event.non_upstream_generation = conn.recv_generation;
    return event;
}

inline IoEvent make_connect_event(const Connection& conn,
                                  decltype(IoEvent::result) result,
                                  IoUpstreamEpisode episode,
                                  u8 aux) {
    IoEvent event{conn.id, result, 0, 0, IoEventType::UpstreamConnect, 0, aux, episode};
    event.upstream_generation = conn.connect_flight.generation();
    return event;
}

// Fixtures that rewind the SQ or enter a callback directly must also
// consume the corresponding Connect receipt, as production dispatch does.
inline void consume_staged_connect(Connection& conn) {
    CompletionDispatchFixture flight(make_connect_event(conn, 0, conn.upstream_episode, 0));
    if (!FlightLedger::consume_completion(conn, flight.claim(conn)))
        RUT_TRAP("invalid staged connect completion");
    conn.upstream_connect_armed = false;
}

inline IoEvent make_upstream_recv_event(
    const Connection& conn, i64 result, IoUpstreamEpisode episode, u8 aux, bool more = false) {
    IoEvent event{conn.id, 0, 0, 0, IoEventType::UpstreamRecv, 0, aux, episode};
    if (!range_int{result}.to(&event.result)) RUT_TRAP("invalid upstream receive test result");
    event.more = more;
    event.upstream_generation = conn.recv_flight.generation();
    event.upstream_recv_ticket = event.upstream_generation != 0;
    return event;
}

inline void consume_staged_upstream_recv(Connection& conn) {
    CompletionDispatchFixture flight(make_upstream_recv_event(conn, 0, conn.upstream_episode, 0));
    if (!FlightLedger::consume_completion(conn, flight.claim(conn)))
        RUT_TRAP("invalid staged upstream receive completion");
    conn.upstream_recv_armed = false;
}

inline IoEvent make_upstream_send_event(const Connection& conn,
                                        i64 result,
                                        IoUpstreamEpisode episode,
                                        u8 aux) {
    IoEvent event{conn.id, 0, 0, 0, IoEventType::UpstreamSend, 0, aux, episode};
    if (!range_int{result}.to(&event.result)) RUT_TRAP("invalid upstream send test result");
    event.upstream_generation = conn.send_flight.generation();
    event.upstream_send_ticket = event.upstream_generation != 0;
    return event;
}

// Fixtures that rewind the SQ or enter a callback directly must also
// consume the corresponding Send receipt, as production dispatch does.
inline void consume_staged_upstream_send(Connection& conn) {
    CompletionDispatchFixture flight(make_upstream_send_event(conn, 0, conn.upstream_episode, 0));
    if (!FlightLedger::consume_completion(conn, flight.claim(conn)))
        RUT_TRAP("invalid staged upstream_send completion");
    conn.upstream_send_armed = false;
}

inline IoEvent make_recv_close_cancel_event(const Connection& conn, i64 result) {
    auto event = make_recv_target_event(conn, result);
    event.aux = kDownstreamCloseCancelAux;
    return event;
}

inline IoEvent make_pause_event(const Connection& conn,
                                IoEventType type,
                                decltype(IoEvent::result) result) {
    IoEvent event{conn.id, result, 0, 0, type, 0, kPauseCancelAux};
    if (type == IoEventType::UpstreamRecv) {
        event.upstream_episode = conn.upstream_episode;
        event.pause_generation = conn.upstream_recv_pause_generation;
    } else {
        event.pause_generation = conn.recv_pause_generation;
    }
    return event;
}

inline IoEvent make_ev_more(u32 conn_id, IoEventType type, i32 result, u8 more) {
    return {conn_id, result, 0, 0, type, more};
}

// ---- Async mock backend (kAsyncIo = true) for io_uring-style tests ----

struct AsyncMockBackend {
    static constexpr bool kAsyncIo = true;

    static constexpr u32 kMaxOps = 256;
    MockOp ops[kMaxOps];
    u32 op_count = 0;
    i32 timer_fd = -1;
    bool fail_connect = false;
    bool fail_upstream_recv = false;
    bool fail_upstream_send = false;

    static constexpr u32 kMaxEvents = 256;
    IoEvent pending[kMaxEvents];
    u32 pending_count = 0;

    core::Expected<void, Error> init(u32 /*shard_id*/, i32 /*listen_fd*/) {
        op_count = 0;
        pending_count = 0;
        timer_fd = -1;
        fail_connect = false;
        fail_upstream_recv = false;
        fail_upstream_send = false;
        return {};
    }

    void add_accept() {
        if (op_count < kMaxOps) {
            append_mock_entry(ops, op_count) = {MockOp::Accept, -1, 0, nullptr, 0};
        }
    }

    bool add_recv(i32 fd, u32 conn_id) {
        if (op_count < kMaxOps) {
            append_mock_entry(ops, op_count) = {MockOp::Recv, fd, conn_id, nullptr, 0};
        }
        return true;
    }

    bool add_recv_upstream(i32 fd, u32 conn_id, u32 /*upstream_episode*/ = 1) {
        if (fail_upstream_recv) return false;
        return add_recv(fd, conn_id);
    }

    bool add_send(i32 fd, u32 conn_id, const u8* buf, u32 len) {
        if (op_count < kMaxOps) {
            append_mock_entry(ops, op_count) = {MockOp::Send, fd, conn_id, buf, len};
        }
        return true;
    }

    bool add_send_upstream(
        i32 fd, u32 conn_id, const u8* buf, u32 len, u32 /*upstream_episode*/ = 1) {
        if (fail_upstream_send) return false;
        return add_send(fd, conn_id, buf, len);
    }

    bool add_connect(
        i32 fd, u32 conn_id, const void* /*addr*/, u32 /*len*/, u32 /*upstream_episode*/ = 1) {
        if (fail_connect) return false;
        if (op_count < kMaxOps) {
            append_mock_entry(ops, op_count) = {MockOp::Connect, fd, conn_id, nullptr, 0};
        }
        return true;
    }

    u32 cancel(i32 fd,
               u32 conn_id,
               bool /*recv_armed*/ = false,
               bool /*send_armed*/ = false,
               bool /*upstream_recv_armed*/ = false,
               bool /*upstream_send_armed*/ = false,
               bool /*has_upstream*/ = false) {
        if (op_count >= kMaxOps) return 0;
        append_mock_entry(ops, op_count) = {MockOp::Cancel, fd, conn_id, nullptr, 0};
        return 1;
    }

    void cancel_accept() {}
    void shutdown() {}

    void inject(IoEvent ev) {
        if (pending_count < kMaxEvents) {
            append_mock_entry(pending, pending_count) = ev;
        }
    }

    u32 wait(IoEvent* events, u32 max, Connection* /*conns*/ = nullptr, u32 /*max_conns*/ = 0) {
        u32 n = pending_count < max ? pending_count : max;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) {
            events[i.index()] = {};
            events[i.index()] = pending[i.index()];
        }
        if (pending_count > kMaxEvents) test::test_arithmetic_failure();
        IoEvent* destination = pending;
        for (const IoEvent *source = pending + n, *end = pending + pending_count; source != end;)
            *destination++ = *source++;
        if (!try_subtract_from(&pending_count, n)) test::test_arithmetic_failure();
        return n;
    }

    const MockOp* last_op(MockOp::Type type) const {
        if (op_count > kMaxOps) test::test_arithmetic_failure();
        for (const MockOp* cursor = ops + op_count; cursor != ops;)
            if ((--cursor)->type == type) return cursor;
        return nullptr;
    }

    u32 count_ops(MockOp::Type type) const {
        u32 n = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < op_count; ++i) {
            if (ops[i.index()].type == type) test::add_test_count(n);
        }
        return n;
    }

    void clear_ops() { op_count = 0; }
};

// Async mock backend that fails add_recv (returns false).
struct FailRecvAsyncMockBackend : AsyncMockBackend {
    bool add_recv(i32 /*fd*/, u32 /*conn_id*/) { return false; }
    bool add_recv_upstream(i32 fd, u32 conn_id, u32 /*upstream_episode*/ = 1) {
        return add_recv(fd, conn_id);
    }
};

// ---- Async mock event loop (64 conns, io_uring-style deferred reclaim) ----

struct AsyncSmallLoop : EventLoopCRTP<AsyncSmallLoop> {
    AsyncMockBackend backend;
    TimerWheel timer;
    u32 shard_id = 0;
    bool running = true;
    bool fail_pause_recv = false;
    UpstreamConcurrency* upstream_cc = nullptr;
    bool fail_response_header_alloc = false;

    static constexpr u32 kMaxConns = 64;
    static constexpr u32 kBufSize = 4096;
    Connection conns[kMaxConns];
    ConnGenerationTable conn_generations;
    u32 free_stack[kMaxConns];
    u32 free_top = 0;

    ~AsyncSmallLoop() { conn_generations.destroy(); }

    u32 pending_free[kMaxConns];
    u32 pending_free_count = 0;

    u32 keepalive_timeout = 60;
    bool draining = false;
    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;
    struct CaptureRing* capture_ring = nullptr;
    MappedArray<CaptureSlice> capture_region_;
    ShardMetrics* metrics = nullptr;

    u8 recv_storage[kMaxConns][kBufSize];
    u8 send_storage[kMaxConns][kBufSize];
    u8 upstream_recv_storage[kMaxConns][kBufSize];
    u8 response_header_storage[kMaxConns][kBufSize];

    // The zero-prefix TLS-overflow resume path does not process TLS input,
    // but its template requires the production loop interface to be present.
    bool process_buffered_tls_input(Connection& /*conn*/) { return true; }

    bool is_draining() const { return draining; }
    bool upstream_acquire(u16 uid, u32 max) {
        return upstream_cc ? upstream_cc->try_acquire(uid, max) : true;
    }
    void upstream_release(u16 uid) {
        if (upstream_cc) upstream_cc->release(uid);
    }

    // Per-shard control plane pointers (mirrors EventLoop for testing).
    PinnedConfigSlot* config_ptr = nullptr;
    ShardControlBlock* control = nullptr;
    ShardEpoch* epoch = nullptr;
    OpaqueJitCode** jit_code_ptr = nullptr;

    // Epoch helpers — functional when epoch pointer is wired.
    void epoch_enter() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }
    void epoch_leave() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }

    void clear_upstream_fd(u32 /*conn_id*/) {}

    bool alloc_upstream_buf(ConnectionBase& c) {
        if (c.upstream_recv_slice) return true;
        u32 id = c.id;
        if (id >= kMaxConns) return false;
        ReceiveSliceFixture::slot(c.upstream_recv_slice) =
            SliceSlot::from_raw(upstream_recv_storage[id], kBufSize);
        c.upstream_recv_buf.bind(upstream_recv_storage[id], kBufSize);
        return true;
    }

    bool alloc_response_header_buf(ConnectionBase& c) {
        if (fail_response_header_alloc) return false;
        if (c.response_header_slice) return true;
        c.response_header_slice = SliceSlot::from_raw(response_header_storage[c.id], kBufSize);
        c.response_header_buf.bind(response_header_storage[c.id], kBufSize);
        return true;
    }

    void setup() {
        running = true;
        fail_pause_recv = false;
        upstream_cc = nullptr;
        fail_response_header_alloc = false;
        draining = false;
        access_log = nullptr;
        live_access_log = nullptr;
        capture_ring = nullptr;
        capture_region_.destroy();
        metrics = nullptr;
        config_ptr = nullptr;
        control = nullptr;
        epoch = nullptr;
        jit_code_ptr = nullptr;
        keepalive_timeout = 60;
        free_top = kMaxConns;
        pending_free_count = 0;
        conn_generations.destroy();
        if (!conn_generations.init(kMaxConns).has_value())
            RUT_TRAP("SmallLoop::setup failed to initialize conn_generations");
        timer.init();
        for (::safecpp::range_int<0, __int128_t{kMaxConns} + 1> i; i < kMaxConns; ++i) {
            conns[i.index()].reset();
            conns[i.index()].id = i.to<unsigned>();
            free_stack[i.index()] = i.to<unsigned>();
        }
        backend.init(0, -1);
    }

    Connection* alloc_conn_impl() {
        if (free_top == 0) return nullptr;
        auto id = remove_mock_entry(free_stack, free_top);
        if (!conn_generations.acquire(id))
            RUT_TRAP("SmallLoop::alloc_conn_impl failed to acquire generation");
        conns[id].reset();
        conns[id].id = id;
        bind_test_receive_buffer(conns[id], recv_storage[id], kBufSize);
        conns[id].send_slice = SliceSlot::from_raw(send_storage[id], kBufSize);
        conns[id].send_buf.bind(send_storage[id], kBufSize);
        conns[id].response_header_slice =
            SliceSlot::from_raw(response_header_storage[id], kBufSize);
        conns[id].response_header_buf.bind(response_header_storage[id], kBufSize);
        return &conns[id];
    }

    void free_conn_impl(Connection& c) {
        u32 cid = c.id;
        timer.remove(&c);
        const bool exhausted = conn_generations.release(cid);
        if (c.pending_ops == 0) {
            // No in-flight ops: reclaim immediately.
            c.reset();
            if (!exhausted) append_mock_entry(free_stack, free_top) = cid;
        } else {
            // Defer until CQEs drain pending_ops to 0.
            const SliceSlot rs = ReceiveSliceFixture::slot(c.recv_slice);
            const SliceSlot ss = c.send_slice;
            const SliceSlot us = ReceiveSliceFixture::slot(c.upstream_recv_slice);
            u32 ops = c.pending_ops;
            c.reset();
            ReceiveSliceFixture::slot(conns[cid].recv_slice) = rs;
            conns[cid].recv_slice_capacity = !rs.empty() ? kBufSize : 0;
            conns[cid].send_slice = ss;
            ReceiveSliceFixture::slot(conns[cid].upstream_recv_slice) = us;
            conns[cid].pending_ops = ops;
            append_mock_entry(pending_free, pending_free_count) = cid;
        }
    }

    bool submit_recv_impl(Connection& c) {
        if (c.recv_armed) return true;
        if (backend.add_recv(c.fd, c.id)) {
            test::add_test_count(c.pending_ops);
            c.recv_armed = true;
            return true;
        }
        return false;
    }
    bool pause_recv(Connection&) { return !fail_pause_recv; }
    bool submit_send_impl(Connection& c, const u8* buf, u32 len) {
        if (backend.add_send(c.fd, c.id, buf, len)) {
            test::add_test_count(c.pending_ops);
            c.send_armed = true;
            return true;
        }
        return false;
    }
    bool submit_send_upstream_impl(Connection& c, const u8* buf, u32 len) {
        if (backend.add_send_upstream(c.upstream_fd, c.id, buf, len, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            c.upstream_send_armed = true;
            return true;
        }
        return false;
    }
    bool submit_recv_upstream_impl(Connection& c) {
        if (c.upstream_recv_armed) return true;
        if (backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            c.upstream_recv_armed = true;
            return true;
        }
        return false;
    }
    bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len) {
        if (backend.add_connect(c.upstream_fd, c.id, addr, addr_len, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            return true;
        }
        return false;
    }

    // Test shim matching SmallLoop's: drive the legacy wheel so existing
    // 1-second tick tests continue to resume the handler.
    u32 last_yield_ms = 0;
    [[nodiscard]] bool schedule_yield_timer(Connection& c, u32 ms) {
        last_yield_ms = ms;
        const u32 secs = TimerWheel::yield_fallback_seconds(ms);
        if (secs == 0) return false;
        // timer.add doesn't detach an existing entry — calling it twice
        // on the same connection would double-insert and corrupt the
        // intrusive list. Production loops remove first; mirror that
        // so keepalive-armed conns can yield safely.
        timer.remove(&c);
        c.yield_armed = true;
        timer.add(&c, secs);
        return true;
    }

    void close_conn_impl(Connection& c) {
        if (c.req_start_us != 0) epoch_leave();
        if (c.pending_ops > 0) {
            test::add_test_count(c.pending_ops,
                                 backend.cancel(c.fd,
                                                c.id,
                                                c.recv_armed,
                                                c.send_armed,
                                                c.upstream_recv_armed,
                                                c.upstream_send_armed,
                                                c.upstream_fd >= 0));
        }
        c.fd = -1;
        c.upstream_fd = -1;
        if (metrics) {
            if (c.req_start_us != 0) {
                metrics->on_request_inactive();
            }
            metrics->on_close();
        }
        this->free_conn(c);
    }

    void reclaim_slot(u32 cid) {
        // Inline reclaim from dispatch: push to free_stack, remove from pending_free.
        append_mock_entry(free_stack, free_top) = cid;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < pending_free_count; ++i) {
            if (pending_free[i.index()] == cid) {
                pending_free[i.index()] = remove_mock_entry(pending_free, pending_free_count);
                break;
            }
        }
    }

    void reclaim_pending() {
        u32 remaining = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < pending_free_count; ++i) {
            auto cid = pending_free[i.index()];
            if (conns[cid].pending_ops == 0) {
                append_mock_entry(free_stack, free_top) = cid;
            } else {
                append_mock_entry(pending_free, remaining) = cid;
            }
        }
        pending_free_count = remaining;
    }

    void dispatch(const IoEvent& ev) {
        switch (ev.type) {
            case IoEventType::Accept: {
                if (ev.result < 0) return;
                Connection* c = this->alloc_conn();
                if (!c) return;
                c->fd = ev.result;
                c->state = ConnState::ReadingHeader;
                c->on_recv = &on_header_received<AsyncSmallLoop>;
                timer.add(c, keepalive_timeout);
                this->submit_recv(*c);
                break;
            }
            case IoEventType::HandlerTimer:
                if (ev.conn_id < kMaxConns) {
                    auto& conn = conns[ev.conn_id];
                    if (conn.pending_ops > 0) test::subtract_test_count(conn.pending_ops);
                    const bool matching_generation =
                        ev.result == static_cast<i32>(conn.yield_timer_gen);
                    const bool was_yield_armed = conn.yield_armed;
                    if (matching_generation) {
                        conn.yield_armed = false;
                        timer.remove(&conn);
                    }
                    if (conn.pending_handler_fn && matching_generation &&
                        (conn.pending_yield_kind == jit::YieldKind::Timer ||
                         (was_yield_armed &&
                          yield_kind_matches_event(conn.pending_yield_kind,
                                                   IoEventType::HandlerTimer)))) {
                        conn.resume_event_kind = jit::YieldKind::Timer;
                        conn.resume_event_result = 0;
                        resume_jit_handler<AsyncSmallLoop>(this, conn);
                    } else if (conn.pending_ops == 0 && !conn.pending_handler_fn && conn.fd < 0) {
                        reclaim_slot(ev.conn_id);
                    }
                }
                break;
            case IoEventType::Timeout:
                timer.advance([this](Connection* c) {
#if RUT_ENABLE_WEBSOCKET
                    if (ws_handle_timer_tick(this, *c)) return;
#endif
                    // See SmallLoop: a tick resumes yielded JIT handlers and
                    // otherwise closes on keepalive expiry.
                    if (c->pending_handler_fn &&
                        (c->pending_yield_kind == jit::YieldKind::Timer ||
                         (c->yield_armed &&
                          yield_kind_matches_event(c->pending_yield_kind, IoEventType::Timeout)))) {
                        c->yield_armed = false;
                        c->resume_event_kind = jit::YieldKind::Timer;
                        c->resume_event_result = 0;
                        resume_jit_handler<AsyncSmallLoop>(this, *c);
                    } else {
                        this->close_conn(*c);
                    }
                });
                break;
            case IoEventType::Recv:
            case IoEventType::Send:
            case IoEventType::UpstreamConnect:
            case IoEventType::UpstreamRecv:
            case IoEventType::UpstreamSend:
                if (ev.conn_id < kMaxConns) {
                    auto& conn = conns[ev.conn_id];
                    // Async CQE accounting: decrement pending_ops on final CQE.
                    if (!ev.more) {
                        if (conn.pending_ops > 0) test::subtract_test_count(conn.pending_ops);
                        if (ev.type == IoEventType::Recv) conn.recv_armed = false;
                        if (ev.type == IoEventType::Send) conn.send_armed = false;
                        if (ev.type == IoEventType::UpstreamSend) conn.upstream_send_armed = false;
                        if (ev.type == IoEventType::UpstreamRecv) conn.upstream_recv_armed = false;
                    }
                    if (conn.on_recv || conn.on_send || conn.on_upstream_recv ||
                        conn.on_upstream_send) {
                        if (!conn.ws_shutdown_deadline_armed)
                            timer.refresh(&conn, keepalive_timeout);
                        this->dispatch_event(conn, ev);
                    } else if (conn.pending_handler_fn && !conn.jit_ready_queued &&
                               yield_kind_matches_event(conn.pending_yield_kind, ev.type)) {
                        if (conn.yield_armed) {
                            conn.yield_armed = false;
                            timer.remove(&conn);
                        }
                        conn.resume_event_kind = yield_kind_from_event(ev.type);
                        conn.resume_event_result = ev.result;
                        resume_jit_handler<AsyncSmallLoop>(this, conn);
                    } else {
                        // Stale CQE: if all ops complete, reclaim immediately.
                        if (conn.pending_ops == 0) {
                            reclaim_slot(ev.conn_id);
                        }
                    }
                }
                break;
            case IoEventType::RelayRead:
            case IoEventType::RelayWrite:
                break;
            case IoEventType::ResponseReadTimer:
            case IoEventType::L4Ready:
            case IoEventType::L4Cancel:
            case IoEventType::Count:
                break;
        }
    }

    // Inject + dispatch convenience (mirrors SmallLoop).
    void inject_and_dispatch(IoEvent ev) {
        if ((ev.type == IoEventType::Recv || ev.type == IoEventType::UpstreamRecv) &&
            ev.result > 0 && ev.conn_id < kMaxConns) {
            auto& buf = (ev.type == IoEventType::UpstreamRecv) ? conns[ev.conn_id].upstream_recv_buf
                                                               : conns[ev.conn_id].recv_buf;
            u32 n = static_cast<u32>(ev.result);
            u32 avail = buf.write_avail();
            if (avail == 0) {
                ev.result = -ENOBUFS;
            } else {
                if (n > avail) n = avail;
                u8* dst = buf.write_ptr();
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < n; ++j)
                    dst[j.index()] = ::rut::test::checked_test_integer<u8>(j.to<unsigned>() & 0xFF);
                buf.commit(n);
                ev.result = static_cast<i32>(n);
            }
        }
        backend.inject(ev);
        IoEvent events[8];
        u32 n = backend.wait(events, 8);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) dispatch(events[i.index()]);
    }

    Connection* find_fd(i32 fd) {
        for (::safecpp::range_int<0, __int128_t{kMaxConns} + 1> i; i < kMaxConns; ++i)
            if (conns[i.index()].fd == fd) return &conns[i.index()];
        return nullptr;
    }
};

// ---- Async loop with failing recv backend ----

struct FailRecvAsyncSmallLoop : EventLoopCRTP<FailRecvAsyncSmallLoop> {
    FailRecvAsyncMockBackend backend;
    TimerWheel timer;
    u32 shard_id = 0;
    bool running = true;

    static constexpr u32 kMaxConns = 64;
    static constexpr u32 kBufSize = 4096;
    Connection conns[kMaxConns];
    ConnGenerationTable conn_generations;
    u32 free_stack[kMaxConns];
    u32 free_top = 0;

    ~FailRecvAsyncSmallLoop() { conn_generations.destroy(); }

    u32 keepalive_timeout = 60;
    bool draining = false;
    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;
    struct CaptureRing* capture_ring = nullptr;
    MappedArray<CaptureSlice> capture_region_;
    ShardMetrics* metrics = nullptr;

    u8 recv_storage[kMaxConns][kBufSize];
    u8 send_storage[kMaxConns][kBufSize];
    u8 upstream_recv_storage[kMaxConns][kBufSize];
    u8 response_header_storage[kMaxConns][kBufSize];

    bool is_draining() const { return draining; }

    // Per-shard control plane pointers (mirrors EventLoop for testing).
    PinnedConfigSlot* config_ptr = nullptr;
    ShardEpoch* epoch = nullptr;

    // Epoch helpers — functional when epoch pointer is wired.
    void epoch_enter() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }
    void epoch_leave() {
        if (epoch)
            epoch->epoch.store(
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw(),
                std::memory_order_release);
    }

    void clear_upstream_fd(u32 /*conn_id*/) {}

    bool alloc_upstream_buf(ConnectionBase& c) {
        if (c.upstream_recv_slice) return true;
        u32 id = c.id;
        if (id >= kMaxConns) return false;
        ReceiveSliceFixture::slot(c.upstream_recv_slice) =
            SliceSlot::from_raw(upstream_recv_storage[id], kBufSize);
        c.upstream_recv_buf.bind(upstream_recv_storage[id], kBufSize);
        return true;
    }

    bool alloc_response_header_buf(ConnectionBase& c) {
        if (c.response_header_slice) return true;
        c.response_header_slice = SliceSlot::from_raw(response_header_storage[c.id], kBufSize);
        c.response_header_buf.bind(response_header_storage[c.id], kBufSize);
        return true;
    }

    void setup() {
        running = true;
        draining = false;
        access_log = nullptr;
        live_access_log = nullptr;
        metrics = nullptr;
        config_ptr = nullptr;
        epoch = nullptr;
        keepalive_timeout = 60;
        free_top = kMaxConns;
        conn_generations.destroy();
        if (!conn_generations.init(kMaxConns).has_value())
            RUT_TRAP("SmallLoop::setup failed to initialize conn_generations");
        timer.init();
        for (::safecpp::range_int<0, __int128_t{kMaxConns} + 1> i; i < kMaxConns; ++i) {
            conns[i.index()].reset();
            conns[i.index()].id = i.to<unsigned>();
            free_stack[i.index()] = i.to<unsigned>();
        }
        backend.init(0, -1);
    }

    Connection* alloc_conn_impl() {
        if (free_top == 0) return nullptr;
        auto id = remove_mock_entry(free_stack, free_top);
        if (!conn_generations.acquire(id))
            RUT_TRAP("SmallLoop::alloc_conn_impl failed to acquire generation");
        conns[id].reset();
        conns[id].id = id;
        bind_test_receive_buffer(conns[id], recv_storage[id], kBufSize);
        conns[id].send_slice = SliceSlot::from_raw(send_storage[id], kBufSize);
        conns[id].send_buf.bind(send_storage[id], kBufSize);
        conns[id].response_header_slice =
            SliceSlot::from_raw(response_header_storage[id], kBufSize);
        conns[id].response_header_buf.bind(response_header_storage[id], kBufSize);
        return &conns[id];
    }

    void free_conn_impl(Connection& c) {
        u32 cid = c.id;
        timer.remove(&c);
        c.reset();
        const bool exhausted = conn_generations.release(cid);
        if (!exhausted) append_mock_entry(free_stack, free_top) = cid;
    }

    bool submit_recv_impl(Connection& c) {
        if (c.recv_armed) return true;
        if (backend.add_recv(c.fd, c.id)) {
            test::add_test_count(c.pending_ops);
            c.recv_armed = true;
            return true;
        }
        return false;
    }
    bool submit_send_impl(Connection& c, const u8* buf, u32 len) {
        if (backend.add_send(c.fd, c.id, buf, len)) {
            test::add_test_count(c.pending_ops);
            return true;
        }
        return false;
    }
    bool submit_send_upstream_impl(Connection& c, const u8* buf, u32 len) {
        if (backend.add_send_upstream(c.upstream_fd, c.id, buf, len, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            return true;
        }
        return false;
    }
    bool submit_recv_upstream_impl(Connection& c) {
        if (c.upstream_recv_armed) return true;
        if (backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            c.upstream_recv_armed = true;
            return true;
        }
        return false;
    }
    bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len) {
        if (backend.add_connect(c.upstream_fd, c.id, addr, addr_len, c.upstream_episode)) {
            test::add_test_count(c.pending_ops);
            return true;
        }
        return false;
    }
    u32 last_yield_ms = 0;
    [[nodiscard]] bool schedule_yield_timer(Connection& c, u32 ms) {
        last_yield_ms = ms;
        const u32 secs = TimerWheel::yield_fallback_seconds(ms);
        if (secs == 0) return false;
        // timer.add doesn't detach an existing entry — calling it twice
        // on the same connection would double-insert and corrupt the
        // intrusive list. Production loops remove first; mirror that
        // so keepalive-armed conns can yield safely.
        timer.remove(&c);
        c.yield_armed = true;
        timer.add(&c, secs);
        return true;
    }
    void close_conn_impl(Connection& c) {
        if (c.req_start_us != 0) epoch_leave();
        c.fd = -1;
        c.upstream_fd = -1;
        this->free_conn(c);
    }

    void dispatch(const IoEvent&) {}
};

// Keep the existing bounded retry for transient ENOMEM. Persistent ENOMEM and
// every non-unsupported setup/mmap error fail the current test instead of being
// hidden by its legacy SKIP call.
inline bool io_uring_init_error_is_unsupported(
    Error error, IoUringInitFailureDetail detail = IoUringInitFailureDetail::None) {
    if (error.source != Error::Source::IoUring) return false;
    if (error.code == ENOSYS || error.code == EOPNOTSUPP || error.code == EPERM ||
        error.code == EACCES)
        return true;
    return error.code == EINVAL &&
           (detail == IoUringInitFailureDetail::QueueSetupFeatureFlagsUnsupported ||
            detail == IoUringInitFailureDetail::ProvidedBufferRingUnsupported);
}

template <typename LoopOrBackend>
inline IoUringInitFailureDetail io_uring_init_failure_detail(const LoopOrBackend& value) {
    if constexpr (requires { value.init_failure_detail(); }) {
        return value.init_failure_detail();
    } else if constexpr (requires { value.backend.init_failure_detail(); }) {
        return value.backend.init_failure_detail();
    } else if constexpr (requires { value.loop->backend.init_failure_detail(); }) {
        return value.loop != nullptr ? value.loop->backend.init_failure_detail()
                                     : IoUringInitFailureDetail::None;
    } else {
        return IoUringInitFailureDetail::None;
    }
}

inline void report_unexpected_io_uring_init_failure(const Error& error, const char* stage) {
    char message[192];
    (void)snprintf(message,
                   sizeof(message),
                   "unexpected io_uring initialization failure at %s (errno=%d, source=%u)",
                   stage,
                   error.code,
                   static_cast<unsigned>(error.source));
    rut::test::report_external_failure(__FILE__, __LINE__, message);
}

inline void report_unexpected_test_setup_failure(const char* message) {
    rut::test::report_external_failure(__FILE__, __LINE__, message);
}

template <typename Loop>
inline bool init_iouring_loop_with_retry(Loop& loop,
                                         const char* stage = "loop.init",
                                         u32 connection_capacity = kDefaultConnectionCapacity) {
    Error failure{};
    bool failed = false;
    for ([[maybe_unused]] const auto attempt : ::safecpp::checked_index_range<40>::constant<40>()) {
        auto result = [&] {
            if constexpr (requires { loop.init(0, -1, 0, connection_capacity); })
                return loop.init(0, -1, 0, connection_capacity);
            else
                return loop.init(0, -1);
        }();
        if (result.has_value()) return true;
        failure = result.error();
        failed = true;
        if (failure.code != ENOMEM) break;
        usleep(25000);
    }
    if (failed && !io_uring_init_error_is_unsupported(failure, io_uring_init_failure_detail(loop)))
        report_unexpected_io_uring_init_failure(failure, stage);
    return false;
}

#define SKIP_IF_IO_URING_UNSUPPORTED_OR_FAIL(init_result, backend, stage)                  \
    do {                                                                                   \
        if (!(init_result)) {                                                              \
            const Error init_error_ = (init_result).error();                               \
            if (io_uring_init_error_is_unsupported(init_error_,                            \
                                                   io_uring_init_failure_detail(backend))) \
                SKIP("io_uring unavailable");                                              \
            report_unexpected_io_uring_init_failure(init_error_, (stage));                 \
            return;                                                                        \
        }                                                                                  \
    } while (0)

// io_uring loops leave conns[] untouched until alloc_conn() hands a slot out
// (see IoUringEventLoop::slots_initialized). Tests that poke conns[i] directly
// without allocating call this first: it applies the same first-hand-out
// initialisation to slots [slots_initialized, n) and advances the watermark.
template <typename Loop>
inline void test_initialize_slots(Loop& loop, u32 n) {
    loop.initialize_slots_to(n);
}

// ---- Real socket helpers ----

#ifdef __APPLE__
using RealLoop = KqueueEventLoop;
#else
using RealLoop = EpollEventLoop;
#endif

inline u16 get_port(i32 fd) {
    struct sockaddr_in a;
    socklen_t l = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr*>(&a), &l);
    return __builtin_bswap16(a.sin_port);
}

inline i32 connect_to(u16 port) {
    i32 fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = __builtin_bswap16(port);
    a.sin_addr.s_addr = __builtin_bswap32(0x7F000001);
    if (connect(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

inline i32 create_bound_client_socket(u16 client_port, u16* out_bound_port = nullptr) {
    i32 fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = __builtin_bswap16(client_port);
    local_addr.sin_addr.s_addr = __builtin_bswap32(0x7F000001);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&local_addr), sizeof(local_addr)) < 0) {
        close(fd);
        return -1;
    }
    if (out_bound_port != nullptr) {
        struct sockaddr_in bound_addr;
        memset(&bound_addr, 0, sizeof(bound_addr));
        socklen_t l = sizeof(bound_addr);
        if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&bound_addr), &l) < 0) {
            close(fd);
            return -1;
        }
        *out_bound_port = __builtin_bswap16(bound_addr.sin_port);
    }
    return fd;
}

inline bool connect_bound_client_socket(i32 fd, u16 server_port) {
    struct sockaddr_in remote_addr;
    memset(&remote_addr, 0, sizeof(remote_addr));
    remote_addr.sin_family = AF_INET;
    remote_addr.sin_port = __builtin_bswap16(server_port);
    remote_addr.sin_addr.s_addr = __builtin_bswap32(0x7F000001);
    if (connect(fd, reinterpret_cast<struct sockaddr*>(&remote_addr), sizeof(remote_addr)) < 0) {
        close(fd);
        return false;
    }
    return true;
}

inline bool send_all(int fd, const char* d, size_t len) {
    while (len != 0) {
        const ssize_t written = send(fd, d, len, MSG_NOSIGNAL);
        if (written <= 0 || !try_subtract_from(&len, written)) return false;
        d += written;
    }
    return true;
}

inline i64 test_mono_ms() {
    return bounded_quotient<1'000'000>(rut::monotonic_ns()).value();
}

inline u64 test_monotonic_ns_ago(u64 nanoseconds) {
    u64 earlier = 0;
    if (sub_overflow(rut::monotonic_ns(), nanoseconds, &earlier)) test::test_arithmetic_failure();
    return earlier;
}

inline int recv_timeout(int fd, char* buf, size_t len, int ms) {
    // SO_RCVTIMEO makes recv() non-restartable (man 7 signal): a stop/cont
    // cycle on a loaded CI runner interrupts it with EINTR even though no
    // handler exists. Field evidence (PR #186 dump): step=recv-101-nothing
    // errno=4. Retry with the remaining budget instead of surfacing a
    // spurious failure; a genuinely expired budget still returns -EAGAIN.
    i64 deadline = 0;
    if (add_overflow(test_mono_ms(), ms, &deadline)) return -EOVERFLOW;
    for (;;) {
        i64 remaining = 0;
        if (sub_overflow(deadline, test_mono_ms(), &remaining)) return -EOVERFLOW;
        range_int<1> left;
        if (remaining > 0 && !left.try_set(remaining)) return -EOVERFLOW;
        timeval tv{};
        const auto millis = bounded_remainder<1000>(left.to_u64());
        if (add_overflow(divide_const<1000>(left.value()), 0, &tv.tv_sec) ||
            mul_overflow(millis.value(), 1000, &tv.tv_usec))
            return -EOVERFLOW;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        const ssize_t n = recv(fd, buf, len, 0);
        if (n >= 0) {
            auto received = 0;
            return add_overflow(n, 0, &received) ? -EOVERFLOW : received;
        }
        if (errno != EINTR) {
            auto error = 0;
            return sub_overflow(0, errno, &error) ? -EOVERFLOW : error;
        }
        if (test_mono_ms() >= deadline) {
            // Leave errno matching the synthetic timeout: callers that
            // record errno (the ws-flake setup evidence) must see EAGAIN,
            // not the last EINTR this loop absorbed.
            errno = EAGAIN;
            return -EAGAIN;
        }
    }
}

template <typename Byte, size_t Capacity, typename Offset>
inline int recv_timeout_into(int fd, Byte (&buffer)[Capacity], Offset offset, int timeout_ms) {
    static_assert(__is_same(Byte, char) || __is_same(Byte, u8));
    size_t start = 0;
    size_t remaining = 0;
    if (add_overflow(offset, 0, &start) || sub_overflow(Capacity, start, &remaining)) {
        errno = EOVERFLOW;
        return -EOVERFLOW;
    }
    return recv_timeout(fd, reinterpret_cast<char*>(buffer + start), remaining, timeout_ms);
}

inline size_t test_cstr_length(const char* text) {
    return __builtin_strlen(text);
}

inline bool has_200(const char* buf, i32 n) {
    if (n < 3) return false;
    for (const char *p = buf, *last = buf + n - 2; p != last; ++p)
        if (p[0] == '2' && p[1] == '0' && p[2] == '0') return true;
    return false;
}

// Byte-literal substring search over a fixed-length buffer. Returns true
// iff `[needle, needle+nlen)` appears anywhere in `[hay, hay+hlen)`.
// Handles nlen == 0 (always true) and nlen > hlen (always false).
inline bool buf_contains(const char* hay, i64 hlen, const char* needle, i64 nlen) {
    if (nlen == 0) return true;
    if (nlen < 0 || nlen > hlen || !hay || !needle) return false;
    const char* const limit = (hay + hlen) - nlen + 1;
    const auto needle_size = range_int{nlen}.max(range_constant<1>()).to_u64();
    for (const char* p = hay; p != limit; ++p)
        if (__builtin_memcmp(p, needle, needle_size) == 0) return true;
    return false;
}

// Return the byte offset immediately after the first HTTP header terminator.
template <typename Byte>
inline i64 find_test_http_header_end(const Byte* bytes, i64 length) {
    static_assert(__is_same(Byte, char) || __is_same(Byte, u8));
    if (length < 4) return 0;
    const Byte* const limit = bytes + length - 3;
    for (const Byte* cursor = bytes; cursor != limit; ++cursor) {
        if (__builtin_memcmp(cursor, "\r\n\r\n", 4) != 0) continue;
        return test::checked_test_sum<i64>(cursor - bytes, 4);
    }
    return 0;
}

struct LoopThread {
    RealLoop* loop;
    pthread_t thread;
    i32 max_iters;
    // When set, the hang-guard bounds TIME instead of iteration count: the
    // loop serves until this many wall-clock milliseconds elapse (checked on
    // every wakeup), and max_iters is ignored. An LT-ready fd (e.g. an idle
    // EPOLLOUT registration) can make backend.wait return immediately every
    // call and burn max_iters in milliseconds, killing the loop under the
    // test's feet mid-scenario; conversely an idle loop only wakes on the
    // 1 Hz timerfd, so an iteration cap is also far too SLOW a guard there.
    // Tests whose client drives a multi-round-trip conversation should set
    // this to cover the whole conversation; stop() remains the normal exit.
    i64 max_run_ms = 0;
    static i64 mono_ms() { return test_mono_ms(); }
    static void* run(void* arg) {
        auto* lt = static_cast<LoopThread*>(arg);
        auto* lp = lt->loop;
        lp->backend.add_accept();
        IoEvent events[256];
        i32 iters = 0;
        i64 deadline = 0;
        if (lt->max_run_ms > 0 && add_overflow(mono_ms(), lt->max_run_ms, &deadline))
            test::test_arithmetic_failure();
        while (lp->is_running()) {
            lp->drain_ready_jit_handlers();
            u32 n = lp->backend.wait(events,
                                     256,
                                     lp->conns,
                                     RealLoop::kMaxConns,
                                     lp->has_ready_jit_handlers() ? 0u : ~u32{0});
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i)
                lp->dispatch(events[i.index()]);
            if (deadline != 0) {
                if (mono_ms() >= deadline) break;
            } else {
                test::add_test_count(iters);
                if (iters >= lt->max_iters) break;
            }
        }
        return nullptr;
    }
    void start() { pthread_create(&thread, nullptr, run, this); }
    void stop() {
        loop->stop();
        pthread_join(thread, nullptr);
    }
};

struct TestServer {
    MappedUnique<RealLoop> loop;
    i32 listen_fd = -1;
    u16 port = 0;
    LoopThread lt{};

    bool setup(i32 iters) {
        loop = make_mapped<RealLoop>();
        if (!loop) return false;
        auto lfd_result = create_listen_socket(0);
        if (!lfd_result) {
            loop.reset();
            return false;
        }
        listen_fd = lfd_result.value();
        port = get_port(listen_fd);
        if (!loop->init(0, listen_fd)) {
            close(listen_fd);
            loop.reset();
            return false;
        }
        lt.loop = loop.get();
        lt.thread = {};
        lt.max_iters = iters;
        lt.start();
        return true;
    }
    void teardown() {
        lt.stop();
        loop->shutdown();
        close(listen_fd);
        loop.reset();
    }
};

// Valid HTTP response for proxy tests. Must be parseable by HttpResponseParser.
static const char kMockHttpResponse[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "\r\n"
    "OK";
static constexpr u32 kMockHttpResponseLen = sizeof(kMockHttpResponse) - 1;

// Write a valid HTTP response into conn's upstream_recv_buf and dispatch UpstreamRecv.
// This replaces inject_and_dispatch for upstream response events so the
// response parser sees valid HTTP (inject_and_dispatch writes garbage bytes).
template <typename Loop>
static void inject_upstream_response(Loop& loop, Connection& conn) {
    conn.upstream_recv_buf.reset();
    u8* dst = conn.upstream_recv_buf.write_ptr();
    for (::safecpp::range_int<0, __int128_t{kMockHttpResponseLen} + 1> j; j < kMockHttpResponseLen;
         ++j)
        dst[j.index()] = ::rut::byte_value(kMockHttpResponse[j.index()]);
    conn.upstream_recv_buf.commit(kMockHttpResponseLen);
    IoEvent ev =
        make_ev(conn.id, IoEventType::UpstreamRecv, static_cast<i32>(kMockHttpResponseLen));
    // Inject directly without going through inject_and_dispatch (which would
    // overwrite our carefully crafted upstream_recv_buf with garbage bytes).
    loop.backend.inject(ev);
    IoEvent events[8];
    u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);
}

#define HTTP_REQ "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
#define HTTP_REQ_LEN 27
