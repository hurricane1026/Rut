// Idle keep-alive buffer trim on the io_uring loop (IoUringEventLoop::sweep_idle_trim),
// which is driven from the timer wheel.
//
// Real-loop tests drive an actual IoUringEventLoop single-threaded against real
// loopback sockets: the test thread alternates client I/O with backend.wait() +
// dispatch_batch() (what run() does), and injects the 1 Hz Timeout tick directly
// with loop->dispatch() so no test sleeps for real seconds. The loop's own timerfd is
// slowed to 10 s so a stray real tick cannot perturb the tick arithmetic.

#include "receive_slice_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/iouring_event_loop.h"
#include "rut/runtime/json.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"
#include "test_helpers.h"
#include <iostream>
#include <string>

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <unistd.h>

using namespace rut;

namespace {

// Fault injection for IoUringEventLoop's idle-trim page release (see
// detail::test_idle_trim_inject). Each knob defaults to "no fault".
i64 g_fail_point = -1;               // probe step (PidfdOpen / ProbeAdvise) that fails
i64 g_batch_allowed = -1;            // ranges process_madvise may take per call (-1: all)
const u8* g_fail_slice_a = nullptr;  // per-slice madvise fails for these two slices
const u8* g_fail_slice_b = nullptr;
// Once the retry budget proves that this process cannot create a ring, later
// test cases must skip immediately instead of repeating the same 10-second wait.
bool g_iouring_permanently_unavailable = false;
Error g_iouring_last_init_error{};

}  // namespace

namespace rut::detail {

i64 test_idle_trim_inject(u8 point, u64 arg) noexcept {
    switch (point) {
        case IdleTrimPidfdOpen:
        case IdleTrimProbeAdvise:
            return g_fail_point == point ? 0 : -1;
        case IdleTrimBatchAdvise:
            return g_batch_allowed;
        case IdleTrimSliceAdvise: {
            const u8* p = reinterpret_cast<const u8*>(arg);
            return (p == g_fail_slice_a || p == g_fail_slice_b) ? 0 : -1;
        }
        default:
            return -1;
    }
}

}  // namespace rut::detail

namespace {

// Restores every injection knob when a test ends, however it ends.
struct InjectGuard {
    ~InjectGuard() {
        g_fail_point = -1;
        g_batch_allowed = -1;
        g_fail_slice_a = nullptr;
        g_fail_slice_b = nullptr;
    }
};

u64 g_big_body_calls = 0;
constexpr u32 kBigBodyLen = 1u << 20;
char g_big_body[kBigBodyLen];

// ReturnStatus 200 with response body #1 (carried in upstream_id).
u64 big_body_handler(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    test::add_test_count(g_big_body_calls);
    return jit::HandlerResult{jit::HandlerAction::ReturnStatus, 200, 1, 0, jit::YieldKind::HttpGet}
        .pack();
}

// Timer wait, then 204: a `wait(ms)` route — pending_handler_fn set while parked.
u64 waiting_handler(void*, jit::HandlerCtx* ctx, const u8*, u32, void*) {
    if (ctx != nullptr && ctx->state == 7) return jit::HandlerResult::make_status(204).pack();
    return jit::HandlerResult::make_yield_payload(7, jit::YieldKind::Timer, 400).pack();
}

u32 resident_pages(const u8* p, u32 len) {
    range_int<1, u64{1} << 32u> page_size;
    if (!page_size.try_set(sysconf(_SC_PAGESIZE)) ||
        bounded_remainder(reinterpret_cast<uintptr_t>(p), page_size) != 0)
        return 0xffffffffu;
    unsigned char vec[16];
    size_t pages = 0;
    u64 quotient = 0;
    if (!safecpp::try_unsigned_divide(len, page_size.to_u64(), &quotient) ||
        add_overflow(quotient, bounded_remainder(len, page_size) != 0 ? 1u : 0u, &pages))
        return 0;
    checked_index_range<sizeof(vec)> resident;
    if (!decltype(resident)::try_make(pages, &resident)) return 0;
    if (mincore(const_cast<u8*>(p), len, vec) != 0) return 0xffffffffu;
    u32 n = 0;
    for (const auto i : resident) test::add_test_count(n, i.at(vec) & 1u);
    return n;
}

u32 slice_page_count() {
    range_int<1, SlicePool::kSliceSize + 1> page_size;
    if (!page_size.try_set(sysconf(_SC_PAGESIZE)) ||
        bounded_remainder(SlicePool::kSliceSize, page_size) != 0)
        return 0;
    decltype(slice_page_count()) quotient = 0;
    if (!safecpp::try_unsigned_divide(SlicePool::kSliceSize, page_size.to_u64(), &quotient))
        return 0;
    return quotient;
}

void touch_slice_pages(u8* slice, u32 page_size) {
    range_int<1, SlicePool::kSliceSize + 1> stride;
    if (!stride.try_set(page_size) || bounded_remainder(SlicePool::kSliceSize, stride) != 0)
        test::test_arithmetic_failure();
    for (::safecpp::range_int<0> offset; offset < SlicePool::kSliceSize;
         test::add_test_count(offset, page_size))
        *reinterpret_cast<volatile u8*>(slice + offset.to_u64()) = 1;
}

bool slice_pages_are_independent() {
    return slice_page_count() != 0;
}

void drain_client(i32 fd, std::string& out) {
    char buf[65536];
    for (;;) {
        const ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) return;
        out.append(buf, static_cast<size_t>(n));
    }
}

// True once `data` holds `count` complete responses; sets `total` to the byte length
// of the first `count` (Content-Length framed; header-only when absent).
bool complete_responses(const std::string& data, u32 count, size_t* total) {
    size_t pos = 0;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        const size_t he = data.find("\r\n\r\n", pos);
        if (he == std::string::npos) return false;
        size_t body = 0;
        const size_t cl = data.find("Content-Length: ", pos);
        if (cl != std::string::npos && cl < he) {
            size_t value_start = 0;
            if (add_overflow(cl, 16u, &value_start) || value_start > he) return false;
            body = strtoul(data.c_str() + value_start, nullptr, 10);
        }
        if (add_overflow(he, 4u, &pos) || !try_add_to(&pos, body) || pos > data.size())
            return false;
    }
    if (total != nullptr) *total = pos;
    return true;
}

struct TrimRig {
    void* storage = MAP_FAILED;
    IoUringEventLoop* loop = nullptr;
    RouteConfig cfg{};
    PinnedConfigSlot active{};
    i32 lfd = -1;
    u16 port = 0;
    bool listening = false;
    bool up = false;
    bool need_trim = true;  // fail init (tests SKIP) when process_madvise is unusable

    // capacity: slot count. server_sndbuf != 0 shrinks accepted sockets' send buffers.
    bool init(u32 capacity, bool listen_socket, u32 server_sndbuf = 0) {
        if (g_iouring_permanently_unavailable) {
            report_unexpected_io_uring_init_failure(g_iouring_last_init_error,
                                                    "cached prior io_uring init failure");
            return false;
        }
        storage = mmap(nullptr,
                       sizeof(IoUringEventLoop),
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS,
                       -1,
                       0);
        if (storage == MAP_FAILED) {
            report_unexpected_io_uring_init_failure(Error::from_errno(Error::Source::Mmap),
                                                    "idle-trim test storage mmap");
            return false;
        }
        loop = new (storage) IoUringEventLoop();
        if (listen_socket) {
            auto l = create_listen_socket(0);
            if (!l.has_value()) {
                report_unexpected_io_uring_init_failure(l.error(), "idle-trim listener creation");
                return false;
            }
            lfd = l.value();
            port = get_port(lfd);
            if (server_sndbuf != 0)
                setsockopt(lfd, SOL_SOCKET, SO_SNDBUF, &server_sndbuf, sizeof(server_sndbuf));
            listening = true;
        }
        // Keep the existing bounded ENOMEM retry, then report persistent resource
        // failure instead of calling it unavailable.
        bool inited = false;
        Error init_error{};
        IoUringInitFailureDetail init_detail = IoUringInitFailureDetail::None;
        for (::safecpp::range_int<0, 41> attempt; attempt < 40 && !inited; ++attempt) {
            if (attempt.to<unsigned>() != 0) {
                usleep(250 * 1000);
                loop->~IoUringEventLoop();
                loop = new (storage) IoUringEventLoop();
            }
            auto r = loop->init(0, lfd, 0, capacity);
            inited = r.has_value();
            if (!inited) {
                init_error = r.error();
                init_detail = loop->backend.init_failure_detail();
                if (io_uring_init_error_is_unsupported(init_error, init_detail) ||
                    init_error.code != ENOMEM)
                    break;
            }
        }
        if (!inited) {
            if (!io_uring_init_error_is_unsupported(init_error, init_detail)) {
                g_iouring_last_init_error = init_error;
                g_iouring_permanently_unavailable = true;
                report_unexpected_io_uring_init_failure(init_error, "idle-trim loop.init");
            }
            return false;
        }
        up = true;
        if (need_trim && loop->idle_trim_pidfd < 0) return false;
        loop->config_ptr = &active;
        active = PinnedConfigSlot::borrowed(&cfg);
        if (listening) {
            // Slow the loop's own 1 Hz timerfd so only injected ticks drive the test.
            itimerspec its{};
            its.it_interval.tv_sec = 10;
            its.it_value.tv_sec = 10;
            if (loop->backend.timer_fd >= 0)
                timerfd_settime(loop->backend.timer_fd, 0, &its, nullptr);
            loop->backend.add_accept();
        }
        return true;
    }

    ~TrimRig() {
        if (loop != nullptr) {
            if (up) {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < loop->slots_initialized; ++i)
                    if (loop->conns.data()[i.index()].fd >= 0 &&
                        loop->conns.data()[i.index()].fd < 100000)
                        ::close(loop->conns.data()[i.index()].fd);
                loop->shutdown();
            }
            loop->~IoUringEventLoop();
        }
        if (lfd >= 0) ::close(lfd);
        if (storage != MAP_FAILED) munmap(storage, sizeof(IoUringEventLoop));
    }

    template <typename Pred>
    bool pump(Pred pred, i64 max_ms = 8000) {
        IoEvent events[kMaxEventsPerWait];
        const i64 deadline = test::checked_test_sum<i64>(test_mono_ms(), max_ms);
        while (!pred()) {
            if (test_mono_ms() > deadline) return false;
            const u32 n = loop->backend.wait(
                events, kMaxEventsPerWait, loop->conns, loop->connection_capacity);
            loop->dispatch_batch(events, n);
        }
        return true;
    }

    void tick(i32 n = 1) { loop->dispatch(make_ev(0, IoEventType::Timeout, n)); }

    Connection* live_conn() {
        // Slots at or past slots_initialized were never handed out (zero bytes).
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < loop->slots_initialized; ++i)
            if (loop->conns.data()[i.index()].fd >= 0) return &loop->conns.data()[i.index()];
        return nullptr;
    }

    i32 connect_client(u32 rcvbuf = 0) {
        const i32 fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (rcvbuf != 0) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = __builtin_bswap16(port);
        a.sin_addr.s_addr = __builtin_bswap32(0x7F000001);
        if (connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    // Send `req`, pump until `count` complete responses arrived; returns the bytes.
    bool exchange(i32 cli, const char* req, std::string& resp, u32 count = 1) {
        resp.clear();
        if (!send_all(cli, req, static_cast<u32>(strlen(req)))) return false;
        return pump([&] {
            drain_client(cli, resp);
            return complete_responses(resp, count, nullptr);
        });
    }

    bool wait_idle() {
        return pump([&] {
            Connection* c = live_conn();
            return c != nullptr && loop->idle_trim_eligible(*c);
        });
    }
};

// The contract under test (spelled out, not read from the loop's constant, so a change
// to the loop's minimum idle age cannot silently move the goalposts): nothing is trimmed
// before a connection has been idle this many wheel ticks.
constexpr u32 kMinIdleTicks = 5;

constexpr const char kReqA[] = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
constexpr const char kReqB[] = "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";
constexpr const char kReqBig[] = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
constexpr const char kReqWait[] = "GET /wait HTTP/1.1\r\nHost: x\r\n\r\n";

// Register the routes every real-loop test uses.
bool add_routes(TrimRig& r) {
    for (::safecpp::range_int<0, __int128_t{kBigBodyLen} + 1> i; i < kBigBodyLen; ++i)
        g_big_body[i.index()] =
            ::rut::test::checked_test_sum<char>('a', remainder_const<23u>(i.to<unsigned>()));
    return r.cfg.add_static("/a", kRouteMethodGet, 200) &&
           r.cfg.add_static("/b", kRouteMethodGet, 204) &&
           r.cfg.add_response_body_view(g_big_body, kBigBodyLen) == 1u &&
           r.cfg.add_jit_handler("/big", kRouteMethodGet, &big_body_handler) &&
           r.cfg.add_jit_handler("/wait", kRouteMethodGet, &waiting_handler);
}

}  // namespace

// ---------------------------------------------------------------------------
// SlicePool::bound_slice_valid
// ---------------------------------------------------------------------------

TEST(slice_pool_discard, returns_pages_of_a_bound_slice_and_keeps_it_bound) {
    const auto expected_pages = slice_page_count();
    if (expected_pages == 0) SKIP("host pages exceed SlicePool slices");
    SlicePool pool;
    REQUIRE(pool.init(512).has_value());
    u8* s = pool.alloc();
    REQUIRE(s != nullptr);
    __builtin_memset(s, 0x5a, SlicePool::kSliceSize);
    CHECK_EQ(resident_pages(s, SlicePool::kSliceSize), expected_pages);
    const u32 avail = pool.available();
    CHECK(pool.bound_slice_valid(s));
    CHECK_EQ(madvise(s, SlicePool::kSliceSize, MADV_DONTNEED), 0);
    CHECK_EQ(resident_pages(s, SlicePool::kSliceSize), 0u);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < SlicePool::kSliceSize;
         ::rut::test::add_test_count(i, 509))
        CHECK_EQ(s[i.index()], 0u);
    CHECK_EQ(pool.available(), avail);  // still bound: free stack untouched
    CHECK(pool.bound_slice_valid(s));
    // The slice stays fully usable and frees normally.
    s[7] = 1;
    pool.free(s);
    CHECK_EQ(pool.available(), test::checked_test_sum(avail, 1u));
    u8* again = pool.alloc();
    CHECK(again == s);
    CHECK_EQ(again[7], 0u);  // the free path's zero-fill invariant still holds
    pool.free(again);
    pool.destroy();
}

TEST(slice_pool_discard, refuses_free_misaligned_foreign_and_bulk_pointers) {
    SlicePool pool;
    REQUIRE(pool.init(512, 0, SlicePool::kMaxCachedSlices, 4).has_value());
    u8* s = pool.alloc();
    REQUIRE(s != nullptr);
    __builtin_memset(s, 1, SlicePool::kSliceSize);
    CHECK(pool.bound_slice_valid(s));
    CHECK(!pool.bound_slice_valid(s + 16));  // not slice-aligned
    CHECK(!pool.bound_slice_valid(nullptr));
    u8 local[8];
    CHECK(!pool.bound_slice_valid(local));  // foreign
    pool.free(s);
    CHECK(!pool.bound_slice_valid(s));  // free slice: not bound
    u8* bulk = pool.alloc_bulk();
    REQUIRE(bulk != nullptr);
    CHECK(!pool.bound_slice_valid(bulk));
    pool.free(bulk);
    pool.destroy();
}

// ---------------------------------------------------------------------------
// Real loop: trim, reuse, activity, non-whitelisted states
// ---------------------------------------------------------------------------

TEST(iouring_connect, invalid_signed_inputs_fail_before_reserving_sqe) {
    IoUringBackend backend{};
    backend.connection_capacity = 1;
    CHECK_FALSE(backend.add_connect(-1, -1, nullptr, 0, 1));
    CHECK_FALSE(backend.add_connect(-1, 1LL << 32, nullptr, 0, 1));
    CHECK_FALSE(backend.add_connect(-1, 0, nullptr, -1, 1));
    CHECK_FALSE(backend.add_connect(-1, 0, nullptr, 1LL << 32, 1));
    CHECK_FALSE(backend.add_connect(-1, 0, nullptr, 0, -1));
    CHECK_FALSE(backend.add_connect(-1, 0, nullptr, 0, 1LL << 32));
    CHECK_EQ(backend.pending, 0);
}

TEST(iouring_send, invalid_signed_inputs_fail_before_reserving_sqe) {
    IoUringBackend backend{};
    backend.connection_capacity = 1;
    static const u8 byte = 'x';
    CHECK_FALSE(backend.add_send(-1, -1, &byte, 1));
    CHECK_FALSE(backend.add_send(-1, 0, &byte, -1));
    CHECK_FALSE(backend.add_send(-1, 0, &byte, 1LL << 31));
    CHECK_FALSE(backend.add_send(-1, 0, &byte, 1, -1));
    CHECK_FALSE(backend.add_send(-1, 0, &byte, 1, 1LL << 32));
    CHECK_FALSE(backend.add_send_upstream(-1, -1, &byte, 1, 1));
    CHECK_FALSE(backend.add_send_upstream(-1, 0, &byte, -1, 1));
    CHECK_FALSE(backend.add_send_upstream(-1, 0, &byte, 1LL << 31, 1));
    CHECK_FALSE(backend.add_send_upstream(-1, 0, &byte, 1, -1));
    CHECK_FALSE(backend.add_send_upstream(-1, 0, &byte, 1, 1LL << 32));
    CHECK_EQ(backend.pending, 0);
}

TEST(iouring_send, invalid_direct_write_inputs_fail_before_reserving_sqe) {
    IoUringBackend backend{};
    backend.connection_capacity = 1;
    static const u8 byte = 'x';
    CHECK_FALSE(backend.add_send_after_direct_write(-1, -1, &byte, 1, 0, 0));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, -1, 0, 0));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, 1LL << 31, 0, 0));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, 1, -1, 0));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, 1, 2, 0));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, 1, 0, -1));
    CHECK_FALSE(backend.add_send_after_direct_write(-1, 0, &byte, 1, 0, 0, nullptr, -1));
    CHECK_EQ(backend.pending, 0);
}

TEST(iouring_send, invalid_file_send_inputs_fail_before_reserving_sqe) {
    IoUringBackend backend{};
    backend.connection_capacity = 1;
    bool wrote_all = true;
    CHECK_FALSE(backend.add_send_file(0, -1, 0, 0, 1, 0, false, &wrote_all));
    CHECK_FALSE(wrote_all);
    CHECK_FALSE(backend.add_send_file(0, 0, 0, -1, 1));
    CHECK_FALSE(backend.add_send_file(0, 0, 0, 1LL << 32, 1));
    CHECK_FALSE(backend.add_send_file(0, 0, 0, 0, -1));
    CHECK_FALSE(backend.add_send_file(0, 0, 0, 0, 0));
    CHECK_FALSE(backend.add_send_file(0, 0, 0, 0, 1LL << 31));
    CHECK_FALSE(backend.add_send_file(0, 0, 0, 0, 1, -1));
    CHECK_EQ(backend.pending, 0);
}

TEST(iouring_idle_trim, connection_json_arena_uses_pool_and_quotes_escapes) {
    TrimRig r;
    if (!r.init(2, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c = r.loop->alloc_conn();
    REQUIRE(c != nullptr);
    CHECK_EQ(c->json_arena.backend.pool, &r.loop->pool);
    REQUIRE(c->json_arena.init(&r.loop->pool));
    CHECK(c->json_arena.alloc(32) != nullptr);

    char encoded[64]{};
    json::Writer writer{encoded};
    CHECK(json::quote(lit_str("a\n\""), writer));
    const Str result{encoded, writer.len};
    CHECK(result.eq(lit_str("\"a\\u000a\\\"\"")));
}

TEST(iouring_idle_trim, idle_keepalive_trimmed_once_then_serves_next_request) {
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    const i32 cli = r.connect_client();
    REQUIRE_GE(cli, 0);
    std::string first;
    REQUIRE(r.exchange(cli, kReqA, first));
    REQUIRE(r.wait_idle());
    Connection* c = r.live_conn();
    REQUIRE(c != nullptr);
    u8* const recv_slice = c->recv_slice.data();
    u8* const send_slice = c->send_slice.data();
    // Serving a request dirtied pages in both bound slices.
    CHECK_GE(resident_pages(recv_slice, SlicePool::kSliceSize), 1u);
    CHECK_GE(resident_pages(send_slice, SlicePool::kSliceSize), 1u);

    // Not trimmed before the idle threshold, trimmed right after it.
    ::safecpp::range_int<0, 21> ticks;
    while (r.loop->idle_trim_conns == 0 && ticks < 20) {
        r.tick();
        ticks++;
    }
    CHECK_GE(ticks.value(), kMinIdleTicks);
    CHECK_LE(ticks.value(), kMinIdleTicks + 2);
    CHECK_EQ(r.loop->idle_trim_conns, 1u);
    CHECK_EQ(r.loop->idle_trim_madvise, 2u);
    CHECK_EQ(resident_pages(recv_slice, SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(send_slice, SlicePool::kSliceSize), 0u);
    // Bindings are untouched.
    CHECK(c->recv_slice.data() == recv_slice && c->send_slice.data() == send_slice);
    CHECK(c->recv_buf.data() == recv_slice && c->send_buf.data() == send_slice);
    CHECK_EQ(c->recv_buf.capacity(), SlicePool::kSliceSize);
    CHECK_EQ(c->send_buf.capacity(), SlicePool::kSliceSize);

    // At most once per idle period: many more idle ticks change nothing.
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 1u);
    CHECK_EQ(r.loop->idle_trim_madvise, 2u);

    // The trimmed connection serves the next request byte-exactly.
    std::string again;
    REQUIRE(r.exchange(cli, kReqA, again));
    CHECK(again == first);
    std::string b;
    REQUIRE(r.exchange(cli, kReqB, b));
    CHECK(b.compare(0, 12, "HTTP/1.1 204") == 0);
    REQUIRE(r.wait_idle());

    // A new idle period after that activity is trimmed again (once).
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 2u);
    CHECK_EQ(r.loop->idle_trim_madvise, 4u);
    ::close(cli);
}

TEST(iouring_idle_trim, connection_active_every_tick_is_never_trimmed) {
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    const i32 cli = r.connect_client();
    REQUIRE_GE(cli, 0);
    std::string resp;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < 4 * kMinIdleTicks; ++i) {
        REQUIRE(r.exchange(cli, kReqA, resp));
        REQUIRE(r.wait_idle());
        r.tick();
    }
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    CHECK_EQ(r.loop->idle_trim_madvise, 0u);
    ::close(cli);
}

TEST(iouring_idle_trim, partial_request_bytes_are_never_trimmed) {
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    const i32 cli = r.connect_client();
    REQUIRE_GE(cli, 0);
    std::string baseline;
    REQUIRE(r.exchange(cli, kReqA, baseline));
    REQUIRE(r.wait_idle());

    const char part1[] = "GET /a HTTP/1.1\r\nHo";
    const u32 part1_len = sizeof(part1) - 1;
    REQUIRE(send_all(cli, part1, part1_len));
    Connection* c = r.live_conn();
    REQUIRE(c != nullptr);
    REQUIRE(r.pump([&] { return c->recv_buf.len() == part1_len; }));
    CHECK(!r.loop->idle_trim_eligible(*c));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    CHECK_EQ(c->recv_buf.len(), part1_len);
    CHECK_EQ(memcmp(c->recv_buf.data(), part1, part1_len), 0);  // bytes intact

    std::string resp;
    const char part2[] = "st: x\r\n\r\n";
    REQUIRE(send_all(cli, part2, sizeof(part2) - 1));
    REQUIRE(r.pump([&] {
        drain_client(cli, resp);
        return complete_responses(resp, 1, nullptr);
    }));
    CHECK(resp == baseline);  // the split request parsed exactly
    ::close(cli);
}

TEST(iouring_idle_trim, slow_reader_with_pipelined_request_is_not_trimmed_until_drained) {
    TrimRig r;
    // Tiny send/receive buffers: the 1 MiB body cannot leave in one go, so the send
    // stays in flight (and the pipelined second request stays buffered) while the
    // client does not read.
    if (!r.init(8, true, 4096)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    const i32 cli = r.connect_client(4096);
    REQUIRE_GE(cli, 0);
    std::string both;
    both += kReqBig;
    both += kReqA;
    REQUIRE(send_all(cli, both.c_str(), static_cast<u32>(both.size())));
    Connection* c = nullptr;
    REQUIRE(r.pump([&] {
        c = r.live_conn();
        return c != nullptr && g_big_body_calls > 0 && c->send_armed;
    }));
    const u64 calls_before = g_big_body_calls;
    CHECK(!r.loop->idle_trim_eligible(*c));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    CHECK(c->send_armed || c->local_body_remaining != 0 || c->state == ConnState::Sending);
    CHECK_EQ(g_big_body_calls, calls_before);

    // Drain: both responses arrive complete and in order.
    std::string resp;
    REQUIRE(r.pump([&] {
        drain_client(cli, resp);
        return complete_responses(resp, 2, nullptr);
    }));
    size_t first_len = 0;
    REQUIRE(complete_responses(resp, 1, &first_len));
    const size_t first_header = resp.find("\r\n\r\n");
    REQUIRE(first_header != std::string::npos);
    const size_t first_body = test::checked_test_sum<size_t>(first_header, 4u);
    REQUIRE_EQ(first_len, test::checked_test_sum<size_t>(first_body, kBigBodyLen));
    CHECK_EQ(memcmp(resp.data() + first_body, g_big_body, kBigBodyLen), 0);
    CHECK(resp.compare(first_len, 15, "HTTP/1.1 200 OK") == 0);

    // Once fully drained the connection is at rest and then does get trimmed.
    REQUIRE(r.wait_idle());
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<12>::constant<12>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 1u);
    ::close(cli);
}

TEST(iouring_idle_trim, connection_parked_in_wait_handler_is_not_trimmed) {
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    const i32 cli = r.connect_client();
    REQUIRE_GE(cli, 0);
    REQUIRE(send_all(cli, kReqWait, sizeof(kReqWait) - 1));
    Connection* c = nullptr;
    REQUIRE(r.pump([&] {
        c = r.live_conn();
        return c != nullptr && c->pending_handler_fn != nullptr;
    }));
    CHECK(!r.loop->idle_trim_eligible(*c));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    std::string resp;
    REQUIRE(r.pump([&] {
        drain_client(cli, resp);
        return complete_responses(resp, 1, nullptr);
    }));
    CHECK(resp.compare(0, 12, "HTTP/1.1 204") == 0);
    ::close(cli);
}

// ---------------------------------------------------------------------------
// Synthetic connections: wheel-driven budgets, exactly-once, eligibility table
// ---------------------------------------------------------------------------

namespace {

// Stage a slot as a plain idle keep-alive connection with dirty slice pages, armed
// in the wheel the way accept / the last response event arms it.
Connection* stage_idle(TrimRig& r, i32 fake_fd) {
    Connection* c = r.loop->alloc_conn();
    if (c == nullptr) return nullptr;
    c->fd = fake_fd;  // >= 100000: never a real descriptor, never closed
    c->state = ConnState::ReadingHeader;
    c->on_recv = &on_header_received<IoUringEventLoop>;
    c->recv_armed = true;
    c->pending_ops = 1;  // the multishot recv: all an idle connection has outstanding
    c->recv_slice.data()[0] = 1;
    c->send_slice.data()[0] = 1;
    r.loop->timer.add(c, r.loop->keepalive_timeout);
    return c;
}

// Sweep counters before/after one injected tick.
struct TickDelta {
    u64 examined;
    u64 trimmed;
    u64 madvise;
};

TickDelta tick_delta(TrimRig& r, i32 n = 1) {
    const u64 e = r.loop->idle_trim_examined;
    const u64 t = r.loop->idle_trim_conns;
    const u64 m = r.loop->idle_trim_madvise;
    r.tick(n);
    return {test::checked_test_difference<u64>(r.loop->idle_trim_examined, e),
            test::checked_test_difference<u64>(r.loop->idle_trim_conns, t),
            test::checked_test_difference<u64>(r.loop->idle_trim_madvise, m)};
}

}  // namespace

TEST(iouring_idle_trim, burst_larger_than_budget_is_trimmed_exactly_once_over_later_ticks) {
    constexpr u32 kLive = 3000;
    static_assert(kLive > IoUringEventLoop::kIdleTrimMaxTrims);
    static_assert(kLive > IoUringEventLoop::kIdleTrimMaxExamined);
    const u32 expected_resident_pages = slice_page_count();
    if (expected_resident_pages == 0) SKIP("host pages exceed or do not divide SlicePool slices");
    TrimRig r;
    if (!r.init(kLive + 8, false)) SKIP("io_uring or process_madvise unavailable");
    r.loop->idle_trim_budget_ns = ~0ull >> 1;  // only the count caps apply
    Connection* sample = nullptr;
    for (::safecpp::range_int<0, __int128_t{kLive} + 1> i; i < kLive; ++i) {
        Connection* c = stage_idle(r, test::checked_test_sum(100000, i.to<unsigned>()));
        REQUIRE(c != nullptr);
        if (i.to<unsigned>() == 0) sample = c;
    }
    // Fault in every host page of both slices. mincore reports all pages that
    // back the range (including any huge-page-backed pages), not only byte zero.
    range_int<1, SlicePool::kSliceSize + 1> resident_pages_checked;
    REQUIRE(resident_pages_checked.try_set(expected_resident_pages));
    decltype(slice_page_count()) page_size = 0;
    REQUIRE(safecpp::try_unsigned_divide(
        SlicePool::kSliceSize, resident_pages_checked.to_u64(), &page_size));
    touch_slice_pages(sample->recv_slice.data(), page_size);
    touch_slice_pages(sample->send_slice.data(), page_size);
    const auto recv_resident_pages =
        resident_pages(sample->recv_slice.data(), SlicePool::kSliceSize);
    const auto send_resident_pages =
        resident_pages(sample->send_slice.data(), SlicePool::kSliceSize);
    if (recv_resident_pages != expected_resident_pages ||
        send_resident_pages != expected_resident_pages) {
        std::cerr << "idle-trim baseline residency: page_size=" << page_size
                  << " expected=" << expected_resident_pages << " recv=" << recv_resident_pages
                  << " send=" << send_resident_pages
                  << " recv_ptr=" << reinterpret_cast<const void*>(sample->recv_slice.data())
                  << " send_ptr=" << reinterpret_cast<const void*>(sample->send_slice.data())
                  << '\n';
    }
    CHECK_EQ(recv_resident_pages, expected_resident_pages);
    CHECK_EQ(send_resident_pages, expected_resident_pages);

    u64 max_examined = 0;
    u64 max_trimmed = 0;
    u32 first_trim_tick = 0;
    u32 last_trim_tick = 0;
    for (::safecpp::range_int<1, 32> t; t <= 30; ++t) {
        const TickDelta d = tick_delta(r);
        if (d.examined > max_examined) max_examined = d.examined;
        if (d.trimmed > max_trimmed) max_trimmed = d.trimmed;
        if (d.trimmed != 0) {
            if (first_trim_tick == 0) first_trim_tick = t.to<unsigned>();
            last_trim_tick = t.to<unsigned>();
        }
        // Nothing is examined before the minimum idle age.
        if (t < kMinIdleTicks) CHECK_EQ(d.examined, 0u);
    }
    CHECK_EQ(first_trim_tick, kMinIdleTicks);
    CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kLive));
    CHECK_EQ(r.loop->idle_trim_madvise, 2ull * kLive);
    // Each connection was examined exactly once, under both caps every tick.
    CHECK_EQ(r.loop->idle_trim_examined, static_cast<u64>(kLive));
    CHECK_EQ(max_trimmed, static_cast<u64>(IoUringEventLoop::kIdleTrimMaxTrims));
    CHECK_LE(max_examined, static_cast<u64>(IoUringEventLoop::kIdleTrimMaxExamined));
    CHECK_EQ(last_trim_tick,
             kMinIdleTicks +
                 (kLive + IoUringEventLoop::kIdleTrimMaxTrims - 1) /
                     IoUringEventLoop::kIdleTrimMaxTrims -
                 1);
    CHECK_EQ(resident_pages(sample->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(sample->send_slice.data(), SlicePool::kSliceSize), 0u);
    // Further ticks (well before the 60 s expiry) examine nothing at all.
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<20>::constant<20>())
        CHECK_EQ(tick_delta(r).examined, 0u);
}

TEST(iouring_idle_trim,
     time_budget_bounds_each_tick_and_a_burst_beyond_the_window_is_partly_trimmed) {
    // A wall-clock budget already spent after the first node: every tick still makes
    // progress (one node) but no more, so a burst larger than window * rate is only
    // partly trimmed in this idle period — the documented limit — and never over.
    constexpr u32 kLive = 100;
    TrimRig r;
    if (!r.init(kLive + 8, false)) SKIP("io_uring or process_madvise unavailable");
    r.loop->idle_trim_budget_ns = 1;
    for (::safecpp::range_int<0, __int128_t{kLive} + 1> i; i < kLive; ++i)
        REQUIRE(stage_idle(r, test::checked_test_sum(100000, i.to_u64())) != nullptr);
    for (::safecpp::range_int<1, 57> t; t <= 55; ++t) {
        const TickDelta d = tick_delta(r);
        CHECK_EQ(d.examined,
                 t < kMinIdleTicks || t >= kMinIdleTicks + IoUringEventLoop::kIdleTrimAgeWindow
                     ? 0u
                     : 1u);
        CHECK_LE(d.trimmed, 1u);
    }
    CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(IoUringEventLoop::kIdleTrimAgeWindow));
}

TEST(iouring_idle_trim, capacity_does_not_change_when_or_what_the_sweep_touches) {
    constexpr u32 kBigCap = 100000;
    constexpr u32 kSmallCap = 64;
    constexpr u32 kLive = 10;
    u32 trim_tick[2] = {0, 0};
    const u32 caps[2] = {kSmallCap, kBigCap};
    for (const auto v : ::safecpp::checked_index_range<2>::constant<2>()) {
        TrimRig r;
        if (!r.init(caps[v.index()], false)) SKIP("io_uring or process_madvise unavailable");
        for (::safecpp::range_int<0, __int128_t{kLive} + 1> i; i < kLive; ++i)
            REQUIRE(stage_idle(r, test::checked_test_sum(100000, i.to_u64())));
        // Bytes of never-allocated slots must be neither read (counted) nor written.
        const u32 kWatch = 32;
        // alloc_conn hands out ids in ascending order, so the slots past the
        // initialised prefix stay untouched.
        Connection* watch = &r.loop->conns[r.loop->slots_initialized];
        const u8 zeros[kWatch * sizeof(Connection)]{};
        REQUIRE_EQ(memcmp(zeros, watch, sizeof(zeros)), 0);
        for (::safecpp::range_int<1, 32> t; t <= 30; ++t) {
            r.tick();
            if (trim_tick[v.index()] == 0 && r.loop->idle_trim_conns == kLive)
                trim_tick[v.index()] = t.to<unsigned>();
        }
        CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kLive));
        // Only the live aged connections were ever examined.
        CHECK_EQ(r.loop->idle_trim_examined, static_cast<u64>(kLive));
        CHECK_EQ(memcmp(zeros, watch, sizeof(zeros)), 0);
    }
    CHECK_EQ(trim_tick[0], kMinIdleTicks);
    CHECK_EQ(trim_tick[1], trim_tick[0]);
}

TEST(iouring_idle_trim, rearm_gives_a_busy_connection_a_fresh_examination) {
    // Ineligible when its list is visited (a send still in flight), then idle: the
    // examination is not repeated under the same arming, but the completion that
    // ends the send re-arms the timer, and the new arming is examined at its own
    // age 5 — well inside the window.
    TrimRig r;
    if (!r.init(8, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    c->send_armed = true;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<8>::constant<8>())
        r.tick();  // ages 1..8: examined (busy) at age 5
    CHECK_EQ(r.loop->idle_trim_examined, 1u);
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    c->send_armed = false;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        r.tick();  // same arming: not examined again
    CHECK_EQ(r.loop->idle_trim_examined, 1u);
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    r.loop->timer.refresh(c, r.loop->keepalive_timeout);  // the completion event
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMinIdleTicks - 1; ++i) r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 0u);
    r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 1u);
    CHECK_EQ(r.loop->idle_trim_examined, 2u);
}

TEST(iouring_idle_trim, stalled_loop_ticking_several_times_at_once_still_trims) {
    TrimRig r;
    if (!r.init(8, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* a = stage_idle(r, 100000);  // armed now
    REQUIRE(a != nullptr);
    r.tick(3);  // a is 3 ticks old: too young
    CHECK_EQ(r.loop->idle_trim_examined, 0u);
    Connection* b = stage_idle(r, 100001);  // armed 3 ticks later than a
    REQUIRE(b != nullptr);
    r.tick(9);  // stall: a is 12, b is 9 old — both inside the window in one go
    CHECK_EQ(r.loop->idle_trim_conns, 2u);
    CHECK_EQ(resident_pages(a->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(b->send_slice.data(), SlicePool::kSliceSize), 0u);
    r.tick(20);
    CHECK_EQ(r.loop->idle_trim_examined, 2u);
}

TEST(iouring_idle_trim, wheel_cursor_wraps_and_each_idle_period_trims_once) {
    TrimRig r;
    if (!r.init(8, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    for (::safecpp::range_int<1, 8> period; period <= 6;
         ++period) {  // 6 x 40 ticks: several wheel laps
        for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<40>::constant<40>())
            r.tick();
        CHECK_EQ(r.loop->idle_trim_conns,
                 ::rut::test::checked_test_integer<u64>(period.to<unsigned>()));
        CHECK_EQ(
            r.loop->idle_trim_madvise,
            ::rut::test::checked_test_product<unsigned long long>(2ull, period.to<unsigned>()));
        c->recv_slice.data()[0] = 1;  // dirty again, as a served request would
        c->send_slice.data()[0] = 1;
        r.loop->timer.refresh(c, r.loop->keepalive_timeout);  // ...and re-arm
    }
    CHECK_GT(r.loop->timer.cursor, TimerWheel::Tick{2 * TimerWheel::kSlots});
}

TEST(iouring_idle_trim, clipped_window_scans_oldest_first_across_cursor_wrap) {
    IoUringEventLoop loop{};
    loop.timer.init();
    loop.keepalive_timeout = kMinIdleTicks + 3;
    // Enable the sweep with a sentinel. Closed connections are examined but
    // never queue pages, so neither a live ring nor a pidfd syscall is needed.
    loop.idle_trim_pidfd = 12345;
    loop.idle_trim_budget_ns = 0;  // Stop after the first unexamined node.
    constexpr u32 kNow = 0xfffffffeu;
    Connection owners[5]{};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        owners[i.index()].fd = -1;
        owners[i.index()].timer_node.init();
        // Expiries at now + [0,4]: already due, three eligible, too young.
        const auto rewind = test::checked_test_difference(loop.keepalive_timeout, i.to<unsigned>());
        loop.timer.cursor = TimerWheel::Tick{test::checked_test_difference(kNow, rewind)};
        loop.timer.add(&owners[i.index()], loop.keepalive_timeout);
    }
    loop.timer.cursor = TimerWheel::Tick{kNow};
    for (::safecpp::range_int<1, 6> sweep; sweep <= 4; ++sweep) {
        loop.sweep_idle_trim();
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
            CHECK_EQ(owners[i.index()].idle_trim_examined,
                     i.to<unsigned>() >= 1 && i.to<unsigned>() <= 3 && i.to<unsigned>() <= sweep);
    }
    CHECK_EQ(loop.idle_trim_examined, 3u);
    CHECK_EQ(loop.idle_trim_batches, 0u);
    loop.idle_trim_pidfd = -1;
}

TEST(iouring_idle_trim, unusable_timeouts_make_the_sweep_a_no_op_and_small_ones_clip_the_ages) {
    TrimRig r;
    if (!r.init(8, false)) SKIP("io_uring or process_madvise unavailable");
    auto& loop = *r.loop;
    // Timeouts that leave no age >= the minimum (or would wrap the wheel): no work,
    // and nothing may be examined or trimmed.
    const u32 unusable[] = {0, 1, kMinIdleTicks, TimerWheel::kSlots, 1000};
    for (u32 v : unusable) {
        loop.keepalive_timeout = v;
        loop.upstream_timeout = v;
        Connection* c = stage_idle(r, 100000);
        REQUIRE(c != nullptr);
        for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<8>::constant<8>())
            loop.sweep_idle_trim();
        CHECK_EQ(loop.idle_trim_examined, 0u);
        loop.timer.remove(c);
        c->fd = -1;
        loop.free_conn(*c);
    }
    // A timeout only a little above the minimum: the one usable age is honoured.
    loop.keepalive_timeout = kMinIdleTicks + 2;
    loop.upstream_timeout = loop.keepalive_timeout;
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < kMinIdleTicks + 1; ++t) r.tick();
    CHECK_EQ(loop.idle_trim_conns, 1u);
    loop.timer.remove(c);
    c->fd = -1;
    loop.free_conn(*c);
}

TEST(iouring_idle_trim, discard_failure_does_not_mark_or_count_the_connection) {
    TrimRig r;
    if (!r.init(4, false)) SKIP("io_uring or process_madvise unavailable");
    auto& loop = *r.loop;
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    // Rebind both buffers to memory the pool does not own: eligible (the binding is
    // consistent) but discard_bound() refuses every slice.
    alignas(4096) static u8 foreign[2][SlicePool::kSliceSize];
    u8* const real_recv = c->recv_slice.data();
    u8* const real_send = c->send_slice.data();
    ReceiveSliceFixture::slot(c->recv_slice) =
        SliceSlot::from_raw(foreign[0], SlicePool::kSliceSize);
    c->send_slice = SliceSlot::from_raw(foreign[1], SlicePool::kSliceSize);
    c->recv_buf.bind(foreign[0], SlicePool::kSliceSize);
    c->send_buf.bind(foreign[1], SlicePool::kSliceSize);
    REQUIRE(loop.idle_trim_eligible(*c));
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<8>::constant<8>()) r.tick();
    CHECK_EQ(loop.idle_trim_examined, 1u);
    CHECK_EQ(loop.idle_trim_madvise, 0u);
    CHECK_EQ(loop.idle_trim_conns, 0u);  // not counted as trimmed
    ReceiveSliceFixture::slot(c->recv_slice) =
        SliceSlot::from_raw(real_recv, SlicePool::kSliceSize);
    c->send_slice = SliceSlot::from_raw(real_send, SlicePool::kSliceSize);
    c->recv_buf.bind(real_recv, SlicePool::kSliceSize);
    c->send_buf.bind(real_send, SlicePool::kSliceSize);
}

TEST(iouring_idle_trim, rotation_keeps_expiry_refresh_and_remove_working) {
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    i32 cli[4];
    std::string resp;
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
        cli[i.index()] = r.connect_client();
        REQUIRE_GE(cli[i.index()], 0);
        REQUIRE(r.exchange(cli[i.index()], kReqA, resp));
    }
    auto live = [&] {
        u32 n = 0;
        for (::safecpp::range_int<0> i; i < r.loop->slots_initialized; ++i)
            if (r.loop->conns.data()[i.index()].fd >= 0) test::add_test_count(n);
        return n;
    };
    // All four were armed at the same cursor, so they share one wheel list.
    REQUIRE_EQ(live(), 4u);
    const auto c0 = r.loop->timer.cursor;
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<8>::constant<8>())
        r.tick();  // rotates and trims all four
    CHECK_EQ(r.loop->idle_trim_conns, 4u);

    // Client 0 sends a request on its rotated node (timer.refresh), client 2 hangs
    // up (timer.remove through close_conn); 1 and 3 keep their original deadline.
    REQUIRE(r.exchange(cli[0], kReqA, resp));
    const auto c0_refresh = r.loop->timer.cursor;
    ::close(cli[2]);
    REQUIRE(r.pump([&] { return live() == 3u; }));
    // 60 s keep-alive: alive through tick c0+59, expired by the tick that pops c0+60.
    while (TimerWheel::elapsed_ticks(c0, r.loop->timer.cursor) < r.loop->keepalive_timeout) {
        r.tick();
        CHECK_EQ(live(), 3u);
    }
    r.tick();  // pops list c0 + 60
    REQUIRE(r.pump([&] { return live() == 1u; }));
    // The refreshed connection expires on its own, later deadline, not before.
    while (TimerWheel::elapsed_ticks(c0_refresh, r.loop->timer.cursor) <
           r.loop->keepalive_timeout) {
        r.tick();
        CHECK_EQ(live(), 1u);
    }
    r.tick();
    REQUIRE(r.pump([&] { return live() == 0u; }));
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) ::close(cli[i.index()]);
}

TEST(iouring_idle_trim, every_non_whitelisted_state_is_ineligible) {
    TrimRig r;
    if (!r.init(4, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    auto& loop = *r.loop;
    CHECK(loop.idle_trim_eligible(*c));
    static const u8 kByte = 0;

    struct Case {
        const char* name;
        void (*apply)(IoUringEventLoop&, Connection&);
        void (*undo)(IoUringEventLoop&, Connection&);
    };
    const Case cases[] = {
        {"closed", [](auto&, auto& c) { c.fd = -1; }, [](auto&, auto& c) { c.fd = 100000; }},
        {"proxying",
         [](auto&, auto& c) { c.state = ConnState::Proxying; },
         [](auto&, auto& c) { c.state = ConnState::ReadingHeader; }},
        {"sending",
         [](auto&, auto& c) { c.state = ConnState::Sending; },
         [](auto&, auto& c) { c.state = ConnState::ReadingHeader; }},
        {"recv cb other",
         [](auto&, auto& c) { c.on_recv = nullptr; },
         [](auto&, auto& c) { c.on_recv = &on_header_received<IoUringEventLoop>; }},
        {"send cb",
         [](auto&, auto& c) { c.on_send = &on_response_sent<IoUringEventLoop>; },
         [](auto&, auto& c) { c.on_send = nullptr; }},
        {"h2",
         [](auto&, auto& c) { c.protocol = ConnProtocol::Http2; },
         [](auto&, auto& c) { c.protocol = ConnProtocol::Http11; }},
        {"tls",
         [](auto&, auto& c) { c.tls_active = true; },
         [](auto&, auto& c) { c.tls_active = false; }},
        {"tls mid-handshake",
         [](auto&, auto& c) {
             c.tls_in_slice = SliceSlot::from_raw(const_cast<u8*>(&kByte), SlicePool::kSliceSize);
         },
         [](auto&, auto& c) { c.tls_in_slice = {}; }},
        {"ws tunnel",
         [](auto&, auto& c) { c.is_ws_tunnel = true; },
         [](auto&, auto& c) { c.is_ws_tunnel = false; }},
        {"ws terminate",
         [](auto&, auto& c) { c.is_ws_terminate = true; },
         [](auto&, auto& c) { c.is_ws_terminate = false; }},
        {"partial request",
         [](auto&, auto& c) { c.recv_buf.write(&kByte, 1); },
         [](auto&, auto& c) { c.recv_buf.reset(); }},
        {"pipeline stash",
         [](auto&, auto& c) { c.pipeline_stash_len = 5; },
         [](auto&, auto& c) { c.pipeline_stash_len = 0; }},
        {"retry snapshot",
         [](auto&, auto& c) { c.retry_req_send_len = 5; },
         [](auto&, auto& c) { c.retry_req_send_len = 0; }},
        {"pipeline depth",
         [](auto&, auto& c) { c.pipeline_depth = 1; },
         [](auto&, auto& c) { c.pipeline_depth = 0; }},
        {"send in flight",
         [](auto&, auto& c) { c.send_armed = true; },
         [](auto&, auto& c) { c.send_armed = false; }},
        {"backend send pending",
         [](auto& l, auto& c) { l.backend.send_state[c.id].remaining = 9; },
         [](auto& l, auto& c) { l.backend.send_state[c.id].remaining = 0; }},
        {"local body",
         [](auto&, auto& c) { c.local_body_remaining = 9; },
         [](auto&, auto& c) { c.local_body_remaining = 0; }},
        {"recv not armed",
         [](auto&, auto& c) { c.recv_armed = false; },
         [](auto&, auto& c) { c.recv_armed = true; }},
        {"recv paused",
         [](auto&, auto& c) { c.recv_paused_for_send = true; },
         [](auto&, auto& c) { c.recv_paused_for_send = false; }},
        {"request in flight",
         [](auto&, auto& c) { c.req_start_us = 1; },
         [](auto&, auto& c) { c.req_start_us = 0; }},
        {"epoch held",
         [](auto&, auto& c) { c.epoch_held = true; },
         [](auto&, auto& c) { c.epoch_held = false; }},
        {"pending handler",
         [](auto&, auto& c) { c.pending_handler_fn = &waiting_handler; },
         [](auto&, auto& c) { c.pending_handler_fn = nullptr; }},
        {"yield armed",
         [](auto&, auto& c) { c.yield_armed = true; },
         [](auto&, auto& c) { c.yield_armed = false; }},
        {"throttled",
         [](auto&, auto& c) { c.throttle_paused = true; },
         [](auto&, auto& c) { c.throttle_paused = false; }},
        {"upstream fd",
         [](auto&, auto& c) { c.upstream_fd = 7; },
         [](auto&, auto& c) { c.upstream_fd = -1; }},
        {"upstream recv armed",
         [](auto&, auto& c) { c.upstream_recv_armed = true; },
         [](auto&, auto& c) { c.upstream_recv_armed = false; }},
        {"upstream send armed",
         [](auto&, auto& c) { c.upstream_send_armed = true; },
         [](auto&, auto& c) { c.upstream_send_armed = false; }},
        {"upstream recv paused",
         [](auto&, auto& c) { c.upstream_recv_paused_for_send = true; },
         [](auto&, auto& c) { c.upstream_recv_paused_for_send = false; }},
        {"upstream direct recv",
         [](auto&, auto& c) { c.upstream_recv_direct_armed = true; },
         [](auto&, auto& c) { c.upstream_recv_direct_armed = false; }},
        {"idle-return fd",
         [](auto&, auto& c) { c.idle_return_fd = 7; },
         [](auto&, auto& c) { c.idle_return_fd = -1; }},
        // Neutrality checks shared with submit_staged_local_response_impl: an upstream
        // send can outlive upstream_send_armed, so its ledgers must veto the trim.
        {"upstream send in backend",
         [](auto& l, auto& c) { l.backend.upstream_send_state[c.id].remaining = 9; },
         [](auto& l, auto& c) { l.backend.upstream_send_state[c.id].remaining = 0; }},
        {"unaccounted in-flight op",
         [](auto&, auto& c) { c.pending_ops = 2; },
         [](auto&, auto& c) { c.pending_ops = 1; }},
        {"upstream request incomplete",
         [](auto&, auto& c) { c.upstream_request_incomplete = true; },
         [](auto&, auto& c) { c.upstream_request_incomplete = false; }},
        {"response mutations snapshotted",
         [](auto&, auto& c) { c.response_mutations_snapshotted = true; },
         [](auto&, auto& c) { c.response_mutations_snapshotted = false; }},
        {"response-read deadline owner",
         [](auto&, auto& c) { c.response_read_deadline_send_close_generation = 1; },
         [](auto&, auto& c) { c.response_read_deadline_send_close_generation = 0; }},
        {"backend failed",
         [](auto& l, auto&) { l.backend.fatal_error.store(EPROTO); },
         [](auto& l, auto&) { l.backend.fatal_error.store(0); }},
    };
    for (const Case& k : cases) {
        k.apply(loop, *c);
        if (loop.idle_trim_eligible(*c)) {
            std::cerr << "eligible despite: " << k.name << "\n";
            CHECK(false);
        }
        k.undo(loop, *c);
        CHECK(loop.idle_trim_eligible(*c));
    }

    {
        auto view = c->recv_buf.release();  // a parsed-request view is live
        CHECK(!loop.idle_trim_eligible(*c));
    }
    CHECK(loop.idle_trim_eligible(*c));
}

TEST(iouring_idle_trim, upstream_recv_slice_is_trimmed_only_when_quiet) {
    TrimRig r;
    if (!r.init(4, false)) SKIP("io_uring or process_madvise unavailable");
    auto& loop = *r.loop;
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    u8* up = loop.pool.alloc();
    REQUIRE(up != nullptr);
    ReceiveSliceFixture::slot(c->upstream_recv_slice) =
        SliceSlot::from_raw(up, SlicePool::kSliceSize);
    c->upstream_recv_buf.bind(up, SlicePool::kSliceSize);
    up[0] = 1;
    static const u8 kByte = 0;
    // One idle period: re-arm (as the last request event would), then age past 5.
    auto run_period = [&] {
        loop.timer.refresh(c, loop.keepalive_timeout);
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<8>::constant<8>())
            r.tick();
    };

    // Buffered upstream bytes: client slices still trim, the upstream slice is left alone.
    REQUIRE_EQ(c->upstream_recv_buf.write(&kByte, 1), 1u);
    run_period();
    CHECK_EQ(loop.idle_trim_conns, 1u);
    CHECK_EQ(loop.idle_trim_madvise, 2u);
    CHECK_EQ(resident_pages(up, SlicePool::kSliceSize), 1u);

    // Quiet upstream side: a later idle period trims it too.
    c->upstream_recv_buf.reset();
    run_period();
    CHECK_EQ(loop.idle_trim_conns, 2u);
    CHECK_EQ(loop.idle_trim_madvise, 5u);  // 2 + (recv, send, upstream)
    CHECK_EQ(resident_pages(up, SlicePool::kSliceSize), 0u);

    // upstream_send_len (a client send sourced from the upstream slice) is left
    // stale after proxied responses: it must not stop the client slices from being
    // trimmed, but it does keep the upstream slice itself.
    up[0] = 1;
    c->upstream_send_len = 266;
    run_period();
    CHECK_EQ(loop.idle_trim_conns, 3u);
    CHECK_EQ(loop.idle_trim_madvise, 7u);  // + (recv, send)
    CHECK_EQ(resident_pages(up, SlicePool::kSliceSize), 1u);
    c->upstream_send_len = 0;

    // An outstanding direct upstream recv (kernel writes the slice) blocks everything.
    up[0] = 1;
    c->upstream_recv_direct_armed = true;
    run_period();
    CHECK_EQ(loop.idle_trim_conns, 3u);
    CHECK_EQ(resident_pages(up, SlicePool::kSliceSize), 1u);
    c->upstream_recv_direct_armed = false;
    c->upstream_recv_buf.bind(nullptr, 0);
    ReceiveSliceFixture::slot(c->upstream_recv_slice) = {};
    loop.pool.free(up);
}

TEST(iouring_idle_trim, non_empty_send_buffer_keeps_its_slice_untouched) {
    // A proxied request on a reused upstream socket leaves its retry-snapshot bytes in
    // send_buf (length kept, retry_req_send_len cleared) after completing. Those bytes
    // are never read again, but the trim does not assume that: it leaves that slice
    // alone and still returns the receive slice.
    TrimRig r;
    if (!r.init(4, false)) SKIP("io_uring or process_madvise unavailable");
    auto& loop = *r.loop;
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    static const u8 kStale[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(c->send_buf.write(kStale, sizeof(kStale) - 1), sizeof(kStale) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<12>::constant<12>())
        r.tick();
    CHECK_EQ(loop.idle_trim_conns, 1u);
    CHECK_EQ(loop.idle_trim_madvise, 1u);  // recv slice only
    CHECK_EQ(resident_pages(c->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(c->send_slice.data(), SlicePool::kSliceSize), 1u);
    CHECK_EQ(memcmp(c->send_buf.data(), kStale, sizeof(kStale) - 1), 0);
}

// ---------------------------------------------------------------------------
// Arming, batching, fallback, capability probe
// ---------------------------------------------------------------------------

namespace {

// stage_idle plus a bound upstream receive slice, so the connection contributes
// three ranges to the batch. The slice is owned by the loop's pool (released with it).
Connection* stage_idle_with_upstream(TrimRig& r, i32 fake_fd) {
    Connection* c = stage_idle(r, fake_fd);
    if (c == nullptr) return nullptr;
    u8* up = r.loop->pool.alloc();
    if (up == nullptr) return nullptr;
    ReceiveSliceFixture::slot(c->upstream_recv_slice) =
        SliceSlot::from_raw(up, SlicePool::kSliceSize);
    c->upstream_recv_buf.bind(up, SlicePool::kSliceSize);
    up[0] = 1;
    return c;
}

// Ticks until the first trimming tick has happened (idle age 5), returning how many
// connections that single tick trimmed.
u64 tick_to_first_trim(TrimRig& r) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < kMinIdleTicks + 2; ++t) {
        const TickDelta d = tick_delta(r);
        if (d.examined != 0) return d.trimmed;
    }
    return 0;
}

}  // namespace

TEST(iouring_idle_trim, every_arm_clears_the_examined_mark_and_connection_stays_same_size) {
    TrimRig r;
    if (!r.init(4, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c = stage_idle(r, 100000);
    REQUIRE(c != nullptr);
    CHECK(!c->idle_trim_examined);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMinIdleTicks + 1; ++i) r.tick();
    CHECK(c->idle_trim_examined);  // examined once it aged
    r.loop->timer.refresh(c, 30);  // a re-arm with a different timeout
    CHECK(!c->idle_trim_examined);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMinIdleTicks + 1; ++i) r.tick();
    CHECK(c->idle_trim_examined);
    r.loop->timer.remove(c);
    r.loop->timer.add(c, r.loop->keepalive_timeout);  // a bare add
    CHECK(!c->idle_trim_examined);
    // RelayOwner, BufferedSendVector, and the four WebSocket inspection slices
    // are part of the hot connection slot. Fixed-text rewriting and close reasons
    // each add one route view on the connection and one view per direction. Branch
    // close policies add bounded table views and the selected echo reason. Branch
    // text replacements add one table view on the connection and each inspector.
    // Affix recipes retain a suffix view and dynamic-source tag. JSON source paths increase
    // WsTextRewrite from 40 to 56 bytes in three connection-owned recipes (+48 bytes total).
    // The opening-handshake owner adds 16 bytes: the slice pointer, offers length,
    // phase, and alignment padding. Keep the bounded layout explicit so future owner
    // fields cannot grow it unnoticed; admission tests cover the handshake lifetime.
    // Required subprotocol negotiation pins one additional route-owned Str (+16 bytes).
    // Verified inbound mTLS identity accounts for 64 bytes; struct padding absorbs its
    // valid flag. The optional HTTP/1 TLS-upstream owner and transport links account for
    // two pointers plus 8 bytes of generation/state/queued metadata after
    // reordering. The bounded TLS server-name and route-host views add 512 bytes
    // total. The active-health configuration identity adds 8 bytes plus 8 bytes
    // of alignment padding. The passive response/timeout episode markers add
    // another 8 bytes. The 64-bit completed-request count and its alignment add
    // 8 bytes. The bounded request-body override carries two flags plus one Str
    // view and alignment padding (+24 bytes). The parked connect-retry identity
    // state adds one bounded 64-byte owner block, bringing the pre-widening 64-bit layout to
    // 6384 bytes with or without WebSocket. The live DNS endpoint is connection-owned
    // so asynchronous connect submission retains a stable sockaddr. The upstream write-idle owner
    // fits existing padding after reordering the receive-slice capacity field.
    // Persistent timer/wait scalar locals reserve 16 additional eight-byte slots.
    // Six i64-backed checked slice buffers add 48 bytes, two chunk parsers add 24,
    // the relay owner adds 8, nine deadline ledgers add 36, six logical counters
    // add 24, and alignment/padding adds 12: 152 bytes in either build.
    // BufferedSendVector's two i64 lengths add 8 bytes to the connection slot.
    // The four WebSocket send/consume lengths add 16 bytes, and the response
    // chain's aggregate length adds 8 bytes including alignment.
    // TlsEngine's four ciphertext lengths/cursors widened from u32 to i64,
    // increasing its size from 56 to 72 bytes and the connection slot by 16.
    // The relay segment length and progress add another 8 bytes.
    // Replacing the raw H1 TLS upstream/transport and jit_ready prev/next
    // pointers with three 16-byte ConnHandles and one 16-byte SliceSlot adds
    // 32 bytes in either build without adding alignment padding.
    // Replacing the raw Http2Conn* pointer with a 16-byte SlabSlot<Http2Conn>
    // adds 8 bytes in either build without adding alignment padding.
    // Replacing TlsEngine's raw ciphertext in/out pointers with checked View
    // and Buffer slots increases TlsEngine from 72 to 88 bytes (+16 bytes).
    // Replacing the remaining raw ConnectionBase RCU config (4 PinnedConfigSlot,
    // +32), borrowed byte-slice (5 View::Borrowed, +40), and slice ownership
    // (12 SliceSlot, +96) pointers adds 168 bytes in either build without
    // adding alignment padding.
    // Removing persistent aliases from the connection and its nested state
    // saves 120 bytes in both WebSocket build configurations.
    // Two codec slots, a shared route index and removal of the duplicate
    // direct-receive node pointer save a further 8 bytes. The H1 routing
    // SliceSlot adds 16 bytes.
    // Per-request @compress policy (16-byte RouteCompressConfig) adds 16 bytes;
    // negotiated_encoding and negotiated_identity_acceptable fit existing
    // alignment padding after upstream_slot_uid.
    // Bounded ChunkedParser extension/trailer tracking widens each parser from
    // 24 to 40 bytes (+32 bytes across request and response parsers);
    // interim_resp_count fits existing padding after resp_body_mode.
    // Gauge concurrency leases reserve 8 40-byte GaugeLeaseTokens plus an
    // 8-byte gauge_lease_count (+328 bytes, no extra padding).
    // The two bounded chunked i64 metadata fields account for 16 bytes; the
    // receive-loss bool marker fits existing padding.
    // SlicePoolBackend adds a sensitive bool (8 bytes with alignment padding).
    // Pinned dynamic endpoint storage (sockaddr_storage + i64 len) adds 128 + 8
    // bytes plus 8 bytes of alignment padding (4 before sockaddr_storage and 4
    // between upstream_recv_pause_generation and upstream_start_us): +144 bytes.
    static_assert(sizeof(SliceSlot) == 16u);
    CHECK_EQ(sizeof(Connection), 7344u + sizeof(SliceSlot) + 16u);
}

TEST(iouring_idle_trim,
     rearm_with_a_different_timeout_onto_the_same_expiry_does_not_hide_later_nodes) {
    // A connection examined under keep-alive (60 s) and then re-armed with a 30 s
    // timeout 30 ticks later lands in the same wheel list again (same absolute
    // expiry) at its head. It must not stop later walks of that list from reaching
    // the nodes behind it that were never examined.
    constexpr u32 kLive = 100;
    TrimRig r;
    if (!r.init(kLive + 8, false)) SKIP("io_uring or process_madvise unavailable");
    r.loop->idle_trim_budget_ns = 1;  // one node per tick
    for (::safecpp::range_int<0, __int128_t{kLive} + 1> i; i < kLive; ++i)
        REQUIRE(stage_idle(r, test::checked_test_sum(100000, i.to_u64())) != nullptr);
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<30>::constant<30>())
        r.tick();
    const u64 before = r.loop->idle_trim_examined;
    CHECK_EQ(before, 30u - kMinIdleTicks + 1);  // ticks 5..30, one node each
    Connection* examined = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < r.loop->slots_initialized && examined == nullptr;
         ++i)
        if (r.loop->conns.data()[i.index()].fd >= 0 &&
            r.loop->conns.data()[i.index()].idle_trim_examined)
            examined = &r.loop->conns.data()[i.index()];
    REQUIRE(examined != nullptr);
    r.loop->timer.refresh(examined, 30);  // expiry = cursor + 30 = the same list
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<20>::constant<20>())
        r.tick();
    // The walk kept examining: window ages 5..44, one node per tick.
    CHECK_EQ(r.loop->idle_trim_examined, 40u);
    CHECK(examined->idle_trim_examined);  // and the re-armed node itself was re-examined
}

TEST(iouring_idle_trim, batched_tick_advises_everything_in_one_call_up_to_the_chunk_limit) {
    static_assert(IoUringEventLoop::kIdleTrimMaxRanges > IoUringEventLoop::kIdleTrimIovChunk,
                  "the cap must be able to exceed one process_madvise call");
    constexpr u32 kChunk = IoUringEventLoop::kIdleTrimIovChunk;
    // Exactly one chunk: kChunk / 2 connections with two ranges each.
    {
        constexpr u32 kConns = kChunk / 2;
        static_assert(kConns <= IoUringEventLoop::kIdleTrimMaxTrims);
        TrimRig r;
        if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
        r.loop->idle_trim_budget_ns = ~0ull >> 1;
        Connection* first = nullptr;
        Connection* lastc = nullptr;
        for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
            lastc = stage_idle(r, test::checked_test_sum(100000, i.to<unsigned>()));
            REQUIRE(lastc != nullptr);
            if (first == nullptr) first = lastc;
        }
        CHECK_EQ(tick_to_first_trim(r), static_cast<u64>(kConns));
        CHECK_EQ(r.loop->idle_trim_batches, 1u);
        CHECK_EQ(r.loop->idle_trim_fallback, 0u);
        CHECK_EQ(r.loop->idle_trim_madvise, static_cast<u64>(kChunk));
        CHECK_EQ(resident_pages(first->recv_slice.data(), SlicePool::kSliceSize), 0u);
        CHECK_EQ(resident_pages(lastc->send_slice.data(), SlicePool::kSliceSize), 0u);
    }
    // The cap: every connection contributes three ranges, so the largest batch is
    // kIdleTrimMaxRanges = one full chunk plus a remainder, in two calls.
    {
        constexpr u32 kConns = IoUringEventLoop::kIdleTrimMaxTrims + 100;
        TrimRig r;
        if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
        r.loop->idle_trim_budget_ns = ~0ull >> 1;
        Connection* c0 = nullptr;
        Connection* clast = nullptr;
        for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
            Connection* c =
                stage_idle_with_upstream(r, test::checked_test_sum(100000, i.to<unsigned>()));
            REQUIRE(c != nullptr);
            if (c0 == nullptr) c0 = c;
            clast = c;
        }
        CHECK_EQ(tick_to_first_trim(r), static_cast<u64>(IoUringEventLoop::kIdleTrimMaxTrims));
        CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(IoUringEventLoop::kIdleTrimMaxTrims));
        CHECK_EQ(r.loop->idle_trim_madvise, static_cast<u64>(IoUringEventLoop::kIdleTrimMaxRanges));
        CHECK_EQ(r.loop->idle_trim_batches,
                 (IoUringEventLoop::kIdleTrimMaxRanges + kChunk - 1) / kChunk);
        CHECK_EQ(r.loop->idle_trim_fallback, 0u);
        // Examined-but-not-trimmed nodes beyond the cap wait for the next tick, where
        // the remainder is trimmed too.
        r.tick();
        CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kConns));
        // Pages of both ends of the array (first and last chunk) are really gone.
        CHECK_EQ(resident_pages(c0->recv_slice.data(), SlicePool::kSliceSize), 0u);
        CHECK_EQ(resident_pages(c0->upstream_recv_slice.data(), SlicePool::kSliceSize), 0u);
        CHECK_EQ(resident_pages(clast->send_slice.data(), SlicePool::kSliceSize), 0u);
        CHECK_EQ(resident_pages(clast->upstream_recv_slice.data(), SlicePool::kSliceSize), 0u);
    }
}

TEST(iouring_idle_trim, short_batch_return_falls_back_to_per_slice_for_the_remainder) {
    InjectGuard guard;
    constexpr u32 kConns = 300;                        // 600 ranges: one chunk
    for (i64 allowed : {i64{100}, i64{1}, i64{-2}}) {  // short at 100, after 1, soft failure
        TrimRig r;
        if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
        r.loop->idle_trim_budget_ns = ~0ull >> 1;
        Connection* first = nullptr;
        Connection* lastc = nullptr;
        for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
            lastc = stage_idle(r, test::checked_test_sum(100000, i.to<unsigned>()));
            REQUIRE(lastc != nullptr);
            if (first == nullptr) first = lastc;
        }
        g_batch_allowed = allowed;
        CHECK_EQ(tick_to_first_trim(r), static_cast<u64>(kConns));
        // Everything was advised, the tail per slice; every connection counted once.
        CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kConns));
        CHECK_EQ(r.loop->idle_trim_madvise, 2ull * kConns);
        CHECK_EQ(r.loop->idle_trim_fallback,
                 test::checked_test_difference<u64>(2ull * kConns, allowed < 0 ? 0 : allowed));
        CHECK_EQ(r.loop->idle_trim_batches, 1u);  // attempted calls, injected or real
        CHECK(r.loop->idle_trim_pidfd >= 0);      // a soft failure keeps the feature on
        CHECK_EQ(resident_pages(first->recv_slice.data(), SlicePool::kSliceSize), 0u);
        CHECK_EQ(resident_pages(lastc->send_slice.data(), SlicePool::kSliceSize), 0u);
        g_batch_allowed = -1;
    }
}

TEST(iouring_idle_trim, short_return_inside_the_second_chunk_advises_the_tail_per_slice) {
    InjectGuard guard;
    constexpr u32 kConns = IoUringEventLoop::kIdleTrimMaxTrims;
    constexpr u32 kChunk = IoUringEventLoop::kIdleTrimIovChunk;
    constexpr u32 kTotal = kConns * IoUringEventLoop::kIdleTrimSlicesPerConn;
    static_assert(kTotal > kChunk + 10);
    TrimRig r;
    if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
    r.loop->idle_trim_budget_ns = ~0ull >> 1;
    Connection* c0 = nullptr;
    Connection* clast = nullptr;
    for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
        clast = stage_idle_with_upstream(r, test::checked_test_sum(100000, i.to<unsigned>()));
        REQUIRE(clast != nullptr);
        if (c0 == nullptr) c0 = clast;
    }
    // Only 10 ranges of every chunk are accepted: the first chunk is short too, and
    // the second chunk's remainder starts at range kChunk + 10.
    g_batch_allowed = 10;
    CHECK_EQ(tick_to_first_trim(r), static_cast<u64>(kConns));
    CHECK_EQ(r.loop->idle_trim_batches, 2u);
    CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kConns));
    CHECK_EQ(r.loop->idle_trim_madvise, static_cast<u64>(kTotal));
    CHECK_EQ(r.loop->idle_trim_fallback, static_cast<u64>(kTotal - 20));
    // The last connection's ranges are in the second chunk's per-slice remainder.
    CHECK_EQ(resident_pages(clast->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(clast->send_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(clast->upstream_recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(c0->recv_slice.data(), SlicePool::kSliceSize), 0u);
}

TEST(iouring_idle_trim, hard_batch_failure_finishes_the_tick_then_turns_the_feature_off) {
    InjectGuard guard;
    TrimRig r;
    constexpr u32 kConns = 8;
    if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
    auto& loop = *r.loop;
    Connection* c[kConns];
    for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
        c[i.index()] = stage_idle(r, test::checked_test_sum(100000, i.to<unsigned>()));
        REQUIRE(c[i.index()] != nullptr);
    }
    g_batch_allowed = 0;  // process_madvise fails hard (EPERM)
    tick_to_first_trim(r);
    // That tick's queue was still released, per slice...
    CHECK_EQ(loop.idle_trim_conns, static_cast<u64>(kConns));
    CHECK_EQ(loop.idle_trim_madvise, 2ull * kConns);
    CHECK_EQ(loop.idle_trim_fallback, 2ull * kConns);
    CHECK_EQ(resident_pages(c[3]->recv_slice.data(), SlicePool::kSliceSize), 0u);
    // ...and the feature is now off for good: nothing is examined or written again.
    CHECK_EQ(loop.idle_trim_pidfd, -1);
    g_batch_allowed = -1;
    const u64 batches = loop.idle_trim_batches;
    const u64 examined = loop.idle_trim_examined;
    loop.timer.refresh(c[0], loop.keepalive_timeout);
    c[0]->recv_slice.data()[0] = 1;
    for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<12>::constant<12>())
        r.tick();
    CHECK_EQ(loop.idle_trim_examined, examined);
    CHECK_EQ(loop.idle_trim_batches, batches);
    CHECK(!c[0]->idle_trim_examined);
    CHECK_EQ(resident_pages(c[0]->recv_slice.data(), SlicePool::kSliceSize), 1u);
    // A transient failure (EAGAIN) is retried on the next tick instead.
    TrimRig r2;
    if (!r2.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* d = stage_idle(r2, 100000);
    REQUIRE(d != nullptr);
    g_batch_allowed = -2;
    tick_to_first_trim(r2);
    CHECK(r2.loop->idle_trim_pidfd >= 0);
    g_batch_allowed = -1;
    r2.loop->timer.refresh(d, r2.loop->keepalive_timeout);
    d->recv_slice.data()[0] = 1;
    const u64 b2 = r2.loop->idle_trim_batches;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < kMinIdleTicks + 1; ++t) r2.tick();
    CHECK_EQ(r2.loop->idle_trim_batches, test::checked_test_sum<u64>(b2, 1u));
    CHECK_EQ(resident_pages(d->recv_slice.data(), SlicePool::kSliceSize), 0u);
}

TEST(iouring_idle_trim, connection_counts_only_if_a_slice_was_really_advised) {
    InjectGuard guard;
    TrimRig r;
    constexpr u32 kConns = 6;
    if (!r.init(kConns + 8, false)) SKIP("io_uring or process_madvise unavailable");
    Connection* c[kConns];
    for (::safecpp::range_int<0, __int128_t{kConns} + 1> i; i < kConns; ++i) {
        c[i.index()] = stage_idle(r, test::checked_test_sum(100000, i.to<unsigned>()));
        REQUIRE(c[i.index()] != nullptr);
    }
    // The batch fails softly; connection 1 loses both slices to a failing per-slice
    // madvise (not counted, its pages stay), connection 4 only its send slice (still
    // counted: one of its slices was advised).
    g_batch_allowed = -2;
    g_fail_slice_a = c[1]->recv_slice.data();
    g_fail_slice_b = c[1]->send_slice.data();
    tick_to_first_trim(r);
    CHECK_EQ(r.loop->idle_trim_conns, static_cast<u64>(kConns - 1));
    CHECK_EQ(r.loop->idle_trim_madvise, 2ull * (kConns - 1));
    CHECK_EQ(resident_pages(c[1]->recv_slice.data(), SlicePool::kSliceSize), 1u);
    CHECK_EQ(resident_pages(c[1]->send_slice.data(), SlicePool::kSliceSize), 1u);
    CHECK_EQ(resident_pages(c[0]->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(c[5]->send_slice.data(), SlicePool::kSliceSize), 0u);
    g_fail_slice_a = c[4]->send_slice.data();
    g_fail_slice_b = nullptr;
    r.loop->timer.refresh(c[4], r.loop->keepalive_timeout);  // a fresh idle period
    c[4]->recv_slice.data()[0] = 1;
    c[4]->send_slice.data()[0] = 1;
    const u64 conns_before = r.loop->idle_trim_conns;
    const u64 madvise_before = r.loop->idle_trim_madvise;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < kMinIdleTicks + 1; ++t) r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, test::checked_test_sum<u64>(conns_before, 1u));
    CHECK_EQ(r.loop->idle_trim_madvise, test::checked_test_sum<u64>(madvise_before, 1u));
    CHECK_EQ(resident_pages(c[4]->recv_slice.data(), SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(c[4]->send_slice.data(), SlicePool::kSliceSize), 1u);
}

TEST(iouring_idle_trim, probe_failure_turns_the_feature_off_entirely) {
    InjectGuard guard;
    for (i64 point : {i64{detail::IdleTrimPidfdOpen}, i64{detail::IdleTrimProbeAdvise}}) {
        TrimRig r;
        r.need_trim = false;
        if (!r.init(16, false)) SKIP("io_uring unavailable");
        auto& loop = *r.loop;
        g_fail_point = point;
        CHECK(!loop.probe_idle_trim());
        CHECK_EQ(loop.idle_trim_pidfd, -1);  // no fd left open either
        Connection* c = stage_idle(r, 100000);
        REQUIRE(c != nullptr);
        const auto start_tick = loop.timer.cursor;
        for ([[maybe_unused]] const auto t : ::safecpp::checked_index_range<30>::constant<30>())
            r.tick();
        CHECK_EQ(TimerWheel::elapsed_ticks(start_tick, loop.timer.cursor), 30u);  // ticks still run
        CHECK_EQ(loop.idle_trim_examined, 0u);
        CHECK_EQ(loop.idle_trim_conns, 0u);
        CHECK_EQ(loop.idle_trim_madvise, 0u);
        CHECK_EQ(loop.idle_trim_batches, 0u);
        CHECK(!c->idle_trim_examined);  // no connection field was written
        CHECK_EQ(resident_pages(c->recv_slice.data(), SlicePool::kSliceSize), 1u);
        CHECK_EQ(resident_pages(c->send_slice.data(), SlicePool::kSliceSize), 1u);
        // The probe can succeed later (capability restored): the feature comes back.
        g_fail_point = -1;
        const bool can = loop.probe_idle_trim();
        CHECK_EQ(can, loop.idle_trim_pidfd >= 0);
        if (can) {
            loop.timer.refresh(c, loop.keepalive_timeout);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < kMinIdleTicks + 1; ++t) r.tick();
            CHECK_EQ(loop.idle_trim_conns, 1u);
        }
    }
}

TEST(iouring_idle_trim, init_probes_once_and_shutdown_closes_the_pidfd) {
    TrimRig r;
    r.need_trim = false;
    if (!r.init(8, false)) SKIP("io_uring unavailable");
    if (r.loop->idle_trim_pidfd < 0) SKIP("process_madvise unavailable");
    const i32 fd = r.loop->idle_trim_pidfd;
    CHECK_GE(fcntl(fd, F_GETFD), 0);
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    CHECK(r.loop->probe_idle_trim());  // re-probing replaces the descriptor, no leak
    CHECK_GE(r.loop->idle_trim_pidfd, 0);
    const i32 fd2 = r.loop->idle_trim_pidfd;
    r.loop->shutdown();
    r.up = false;
    CHECK_EQ(r.loop->idle_trim_pidfd, -1);
    CHECK_EQ(fcntl(fd2, F_GETFD), -1);
    CHECK_EQ(errno, EBADF);
}

namespace {

constexpr char kUpstreamBody[] = "proxied-body-0123456789-abcdefghijklmnopqrstuvwxyz";

// Minimal keep-alive HTTP upstream on its own thread: answers every request with a
// fixed body and counts the requests it saw.
struct TestUpstream {
    i32 lfd = -1;
    u16 port = 0;
    u32 requests = 0;
    bool stop = false;
    std::string request_buffers[8];
    pthread_t thread{};
    bool started = false;

    static void* run(void* arg) {
        auto* u = static_cast<TestUpstream*>(arg);
        i32 conns[8];
        u32 n = 0;
        static const char kResp[] =
            "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: keep-alive\r\n\r\n";
        static_assert(sizeof(kUpstreamBody) - 1 == 50);
        while (!__atomic_load_n(&u->stop, __ATOMIC_ACQUIRE)) {
            pollfd pfds[9];
            pfds[0] = {u->lfd, POLLIN, 0};
            for (::safecpp::range_int<0> i; i < n; ++i)
                pfds[test::checked_test_sum(1u, i.to_u64())] = {conns[i.index()], POLLIN, 0};
            const u32 polled = n;
            if (poll(pfds, test::checked_test_sum<nfds_t>(1u, polled), 50) <= 0) continue;
            // Service the connections that were polled (their revents are valid),
            // newest index first so dropping one does not shift an unserviced one.
            for (auto i = range_int{polled}; i != 0;) {
                --i;
                bool drop = false;
                if ((pfds[test::checked_test_sum(1u, i.to<unsigned>())].revents &
                     (POLLIN | POLLHUP)) != 0) {
                    char buf[4096];
                    const ssize_t got = recv(conns[i.index()], buf, sizeof(buf), MSG_DONTWAIT);
                    if (got <= 0) {
                        drop = true;
                    } else {
                        u->request_buffers[i.index()].append(
                            buf, ::rut::test::checked_test_integer<size_t>(got));
                        for (;;) {
                            const size_t end = u->request_buffers[i.index()].find("\r\n\r\n");
                            if (end == std::string::npos) break;
                            u->request_buffers[i.index()].erase(
                                0, test::checked_test_sum<size_t>(end, 4u));
                            __atomic_add_fetch(&u->requests, 1u, __ATOMIC_SEQ_CST);
                            send(conns[i.index()], kResp, sizeof(kResp) - 1, MSG_NOSIGNAL);
                            send(conns[i.index()],
                                 kUpstreamBody,
                                 sizeof(kUpstreamBody) - 1,
                                 MSG_NOSIGNAL);
                        }
                    }
                }
                if (drop) {
                    ::close(conns[i.index()]);
                    if (!try_subtract_from(&n, 1u)) test::test_arithmetic_failure();
                    const auto last = n;
                    conns[i.index()] = conns[last];
                    u->request_buffers[i.index()].swap(u->request_buffers[last]);
                    u->request_buffers[last].clear();
                }
            }
            if ((pfds[0].revents & POLLIN) != 0 && n < 8) {
                const i32 c = accept(u->lfd, nullptr, nullptr);
                if (c >= 0) {
                    u->request_buffers[n].clear();
                    test::append_test_byte(conns, n) = c;
                }
            }
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) ::close(conns[i.index()]);
        return nullptr;
    }

    bool start() {
        auto l = create_listen_socket(0);
        if (!l.has_value()) return false;
        lfd = l.value();
        port = get_port(lfd);
        started = pthread_create(&thread, nullptr, &run, this) == 0;
        return started;
    }

    ~TestUpstream() {
        __atomic_store_n(&stop, true, __ATOMIC_RELEASE);
        if (started) pthread_join(thread, nullptr);
        if (lfd >= 0) ::close(lfd);
    }
};

}  // namespace

TEST(iouring_idle_trim, proxied_connection_is_trimmed_and_serves_the_next_proxied_request) {
    TestUpstream up;
    REQUIRE(up.start());
    TrimRig r;
    if (!r.init(8, true)) SKIP("io_uring or process_madvise unavailable");
    REQUIRE(add_routes(r));
    auto id = r.cfg.add_upstream("b", 0x7F000001, up.port);
    REQUIRE(id.has_value());
    REQUIRE(r.cfg.add_proxy("/p", 0, id.value()));
    const char kReqProxy[] = "GET /p HTTP/1.1\r\nHost: x\r\n\r\n";
    const i32 cli = r.connect_client();
    REQUIRE_GE(cli, 0);
    std::string first;
    REQUIRE(r.exchange(cli, kReqProxy, first));
    CHECK(first.compare(0, 12, "HTTP/1.1 200") == 0);
    CHECK_EQ(first.substr(
                 test::checked_test_difference<size_t>(first.size(), sizeof(kUpstreamBody) - 1)),
             std::string(kUpstreamBody));
    CHECK_EQ(__atomic_load_n(&up.requests, __ATOMIC_ACQUIRE), 1u);
    REQUIRE(r.wait_idle());
    Connection* c = r.live_conn();
    REQUIRE(c != nullptr);
    u8* const recv_slice = c->recv_slice.data();
    u8* const send_slice = c->send_slice.data();
    CHECK_GE(resident_pages(recv_slice, SlicePool::kSliceSize), 1u);
    for (::safecpp::range_int<0, 13> t; t < 12 && r.loop->idle_trim_conns == 0; ++t) r.tick();
    CHECK_EQ(r.loop->idle_trim_conns, 1u);
    CHECK_EQ(resident_pages(recv_slice, SlicePool::kSliceSize), 0u);
    CHECK_EQ(resident_pages(send_slice, SlicePool::kSliceSize), 0u);
    CHECK(c->recv_slice.data() == recv_slice && c->send_slice.data() == send_slice);  // still bound
    // The next proxied request on the same connection is served byte-exact, and the
    // upstream saw exactly one more request.
    std::string second;
    REQUIRE(r.exchange(cli, kReqProxy, second));
    CHECK(second == first);
    CHECK_EQ(__atomic_load_n(&up.requests, __ATOMIC_ACQUIRE), 2u);
    ::close(cli);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
