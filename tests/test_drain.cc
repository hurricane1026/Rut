// Graceful shutdown + connection draining tests.
#include "rut/runtime/drain.h"
#include "rut/runtime/event_loop.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include "test_helpers.h"

// ============================================================
// Helpers
// ============================================================

// Search for a substring in a Buffer's data.
static bool buf_contains(const SliceBuffer& buf, const char* needle) {
    if (!needle || !*needle) return false;
    return ::buf_contains(reinterpret_cast<const char*>(buf.data()),
                          buf.len(),
                          needle,
                          rut::test::checked_test_integer<rut::i64>(__builtin_strlen(needle)));
}

// Write an HTTP response string into conn's upstream_recv_buf and dispatch
// the UpstreamRecv event. Unlike inject_upstream_response() in test_helpers.h,
// this takes an arbitrary response string (for testing header rewriting).
// Returns false if the response doesn't fit in the buffer.
static bool inject_custom_upstream_resp(SmallLoop& loop, Connection& c, const char* resp) {
    c.upstream_recv_buf.reset();
    rut::u32 resp_len = 0;
    while (resp[resp_len]) rut::test::add_test_count(resp_len);
    if (resp_len > c.upstream_recv_buf.write_avail()) return false;
    rut::u8* dst = c.upstream_recv_buf.write_ptr();
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < resp_len; ++i)
        dst[i.index()] = ::rut::byte_value(resp[i.index()]);
    c.upstream_recv_buf.commit(resp_len);

    IoEvent ev = make_ev(c.id, IoEventType::UpstreamRecv, static_cast<rut::i32>(resp_len));
    loop.backend.inject(ev);
    IoEvent events[8];
    rut::u32 n = loop.backend.wait(events, 8);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) loop.dispatch(events[i.index()]);
    return true;
}

static bool dispatch_complete_test_request(SmallLoop& loop, Connection& c) {
    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    if (c.recv_buf.write(reinterpret_cast<const rut::u8*>(kRequest), sizeof(kRequest) - 1u) !=
        sizeof(kRequest) - 1u)
        return false;
    loop.dispatch(make_ev(c.id, IoEventType::Recv, static_cast<rut::i32>(sizeof(kRequest) - 1u)));
    return true;
}

// ============================================================
// Fixture: SmallLoop wired for drain + proxy
// ============================================================

// Covers: accept → recv → proxy wire → connect → forward request.
struct DrainProxyF {
    SmallLoop loop;
    Connection* c = nullptr;
    rut::u32 cid = 0;

    void SetUp() {
        loop.setup();
        loop.draining = true;
    }
    void TearDown() {}

    // Wire the proxy path. Returns false if accept/recv failed.
    bool wire_proxy() {
        loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
        c = loop.find_fd(42);
        if (!c) return false;
        cid = c->id;
        if (!dispatch_complete_test_request(loop, *c)) return false;
        c->upstream_fd = 99;
        c->on_upstream_send = &on_upstream_connected<SmallLoop>;
        loop.inject_and_dispatch(make_ev(cid, IoEventType::UpstreamConnect, 0));
        if (c->on_upstream_send != &on_upstream_request_sent<SmallLoop>) return false;
        rut::u32 req_len = c->recv_buf.len();
        loop.inject_and_dispatch(
            make_ev(cid, IoEventType::UpstreamSend, static_cast<rut::i32>(req_len)));
        return c->state == ConnState::Proxying &&
               c->on_upstream_recv == &on_upstream_response<SmallLoop>;
    }
};

// === DrainConfig defaults ===

TEST(drain_config, defaults) {
    rut::DrainConfig cfg;
    CHECK_EQ(cfg.period_secs, 30);
}

// === should_drain_close ===

TEST(drain_prob, always_true_at_deadline) {
    // At elapsed == period, every connection should close.
    for (const auto id : ::safecpp::checked_index_range<100>::constant<100>()) {
        CHECK(rut::should_drain_close(id.to<unsigned>(), 1000, 1030, 30));
    }
}

TEST(drain_prob, always_true_past_deadline) {
    for (const auto id : ::safecpp::checked_index_range<100>::constant<100>()) {
        CHECK(rut::should_drain_close(id.to<unsigned>(), 1000, 1100, 30));
    }
}

TEST(drain_prob, always_true_zero_period) {
    for (const auto id : ::safecpp::checked_index_range<100>::constant<100>()) {
        CHECK(rut::should_drain_close(id.to<unsigned>(), 1000, 1000, 0));
    }
}

TEST(drain_prob, clock_before_drain_start_closes) {
    CHECK(should_drain_close(1, UINT64_MAX, 0, 30));
}

TEST(drain_prob, none_at_start) {
    // At elapsed == 0, threshold < 0 is never true → no closes.
    rut::u32 closed = 0;
    for (const auto id : ::safecpp::checked_index_range<1000>::constant<1000>()) {
        if (rut::should_drain_close(id.to<unsigned>(), 1000, 1000, 30))
            rut::test::add_test_count(closed);
    }
    CHECK_EQ(closed, 0u);
}

TEST(drain_prob, increases_over_time) {
    // At 10% through, ~10% should close. At 50%, ~50%.
    // Use large sample for statistical stability.
    auto count_closes = [](rut::u64 elapsed, rut::u32 period) {
        rut::u32 closed = 0;
        for (const auto id : ::safecpp::checked_index_range<10000>::constant<10000>()) {
            if (rut::should_drain_close(id.to<unsigned>(), 0, elapsed, period))
                rut::test::add_test_count(closed);
        }
        return closed;
    };

    rut::u32 at_10pct = count_closes(3, 30);   // 10%
    rut::u32 at_50pct = count_closes(15, 30);  // 50%
    rut::u32 at_90pct = count_closes(27, 30);  // 90%

    // Allow ±15% tolerance due to hash distribution.
    CHECK(at_10pct > 0);
    CHECK(at_10pct < 2500);  // < 25%
    CHECK(at_50pct > 3500);  // > 35%
    CHECK(at_50pct < 6500);  // < 65%
    CHECK(at_90pct > 7500);  // > 75%
}

// === monotonic_secs ===

TEST(monotonic, returns_nonzero) {
    rut::u64 t = rut::monotonic_secs();
    CHECK(t > 0);
}

TEST(monotonic, non_decreasing) {
    rut::u64 a = rut::monotonic_secs();
    rut::u64 b = rut::monotonic_secs();
    CHECK(b >= a);
}

// === EventLoop drain mode ===

TEST(event_loop_drain, initial_state_not_draining) {
    SmallLoop loop;
    loop.setup();
    CHECK(!loop.is_draining());
}

TEST(event_loop_drain, active_count_empty) {
    using rut::EventLoop;
    // Use SmallLoop which tracks free_top
    SmallLoop loop;
    loop.setup();
    CHECK_EQ(loop.free_top, SmallLoop::kMaxConns);
}

// === Drain accepts: served gracefully, not RST'd ===

TEST(drain_accept, accepts_during_drain_get_response) {
    SmallLoop loop;
    loop.setup();
    loop.draining = true;

    // Accept during drain — should still be processed, not closed.
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    // Connection is accepted and keep_alive should be false.
    CHECK(!c->keep_alive);
    CHECK_EQ(c->state, ConnState::ReadingHeader);
}

TEST(drain_accept, drain_accept_full_cycle) {
    SmallLoop loop;
    loop.setup();
    loop.draining = true;
    ShardMetrics m;
    m.init();
    loop.metrics = &m;

    // Accept → recv → send → closed
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    rut::u32 cid = c->id;

    REQUIRE(dispatch_complete_test_request(loop, *c));
    rut::u32 send_len = c->send_buf.len();
    loop.inject_and_dispatch(make_ev(cid, IoEventType::Send, static_cast<rut::i32>(send_len)));

    // After response with Connection: close, connection should be freed.
    CHECK_EQ(loop.conns[cid].fd, -1);
    CHECK_EQ(m.requests_total, 1u);
    CHECK_EQ(m.requests_active, 0u);
}

// === Callbacks respect drain ===

TEST(drain_callback, response_has_connection_close) {
    SmallLoop loop;
    loop.setup();
    loop.draining = true;

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    loop.backend.clear_ops();

    REQUIRE(dispatch_complete_test_request(loop, *c));

    CHECK(!c->keep_alive);
    CHECK_EQ(c->state, ConnState::Sending);
    CHECK(buf_contains(c->send_buf, "close"));
}

TEST(drain_callback, non_drain_response_has_keep_alive) {
    SmallLoop loop;
    loop.setup();

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    loop.backend.clear_ops();

    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1));

    CHECK(c->keep_alive);
    CHECK(buf_contains(c->send_buf, "keep-alive"));
}

TEST(drain_callback, close_after_drain_response_sent) {
    SmallLoop loop;
    loop.setup();
    loop.draining = true;

    // Accept + recv
    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    rut::u32 cid = c->id;
    REQUIRE(dispatch_complete_test_request(loop, *c));

    // Send response — since keep_alive=false, connection should be closed after send
    rut::u32 send_len = c->send_buf.len();
    loop.inject_and_dispatch(make_ev(cid, IoEventType::Send, static_cast<rut::i32>(send_len)));

    // Connection should have been freed (fd == -1 after close_conn)
    CHECK_EQ(loop.conns[cid].fd, -1);
}

// === Proxy drain: upstream response rewrite ===

TEST_F(DrainProxyF, upstream_response_rewrites_connection_header) {
    REQUIRE(self.wire_proxy());
    REQUIRE(inject_custom_upstream_resp(
        self.loop,
        *self.c,
        "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK"));
    CHECK(buf_contains(self.c->upstream_recv_buf, "Connection: close"));
}

TEST_F(DrainProxyF, upstream_response_rewrites_lowercase_connection_header) {
    REQUIRE(self.wire_proxy());
    REQUIRE(inject_custom_upstream_resp(
        self.loop,
        *self.c,
        "HTTP/1.1 200 OK\r\nconnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK"));
    CHECK(buf_contains(self.c->upstream_recv_buf, "connection: close"));
}

TEST_F(DrainProxyF, upstream_response_injects_close_when_missing) {
    REQUIRE(self.wire_proxy());
    REQUIRE(inject_custom_upstream_resp(
        self.loop, *self.c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"));
    CHECK(!self.c->keep_alive);
}

TEST(drain_proxy, upstream_status_parsed) {
    // Non-draining proxy — tests status code parsing only.
    SmallLoop loop;
    loop.setup();

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    rut::u32 cid = c->id;
    REQUIRE(dispatch_complete_test_request(loop, *c));

    c->upstream_fd = 99;
    c->on_upstream_send = &on_upstream_connected<SmallLoop>;
    loop.inject_and_dispatch(make_ev(cid, IoEventType::UpstreamConnect, 0));
    rut::u32 req_len = c->recv_buf.len();
    loop.inject_and_dispatch(
        make_ev(cid, IoEventType::UpstreamSend, static_cast<rut::i32>(req_len)));

    REQUIRE(inject_custom_upstream_resp(
        loop, *c, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found"));
    CHECK_EQ(c->resp_status, static_cast<rut::u16>(404));
}

// === Drain: slice pool state ===

TEST(drain_pool, all_slices_returned_after_drain) {
    SmallLoop loop;
    loop.setup();
    loop.draining = true;

    // Accept 5 connections, complete their request cycles
    rut::u32 cids[5];
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        loop.inject_and_dispatch(make_ev(
            0, IoEventType::Accept, rut::test::checked_test_sum<int>(100, i.to<unsigned>())));
        auto* c = loop.find_fd(rut::test::checked_test_sum<int>(100, i.to<unsigned>()));
        REQUIRE(c != nullptr);
        cids[i.index()] = c->id;
        REQUIRE(dispatch_complete_test_request(loop, *c));
        auto send_len = loop.conns[cids[i.index()]].send_buf.len();
        loop.inject_and_dispatch(make_ev(
            cids[i.index()], IoEventType::Send, ::rut::test::checked_test_integer<int>(send_len)));
        // Connection closed by drain (keep_alive=false)
        CHECK_EQ(loop.conns[cids[i.index()]].fd, -1);
    }

    // Sync backend: all connections freed immediately during dispatch.
    CHECK_EQ(loop.free_top, SmallLoop::kMaxConns);
    // Slice pointers cleared by reset.
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        CHECK_EQ(loop.conns[cids[i.index()]].recv_slice.data(), nullptr);
        CHECK_EQ(loop.conns[cids[i.index()]].send_slice.data(), nullptr);
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(drain_prob, wide_period_does_not_narrow_elapsed) {
    constexpr rut::i64 period = (rut::i64{1} << 32) + 10;
    CHECK(!rut::should_drain_close(1, 0, 0, period));
    CHECK(!rut::should_drain_close(1, 0, 2, period));
    CHECK(rut::should_drain_close(
        1, 0, rut::range_int{period}.max(rut::range_constant<0>()).to_u64(), period));
    CHECK(rut::should_drain_close(1, 0, 0, -1));
    CHECK(rut::should_drain_close(-1, 0, 0, period));
}

TEST(drain_prob, wide_period_does_not_close_every_connection_early) {
    constexpr rut::i64 period = rut::i64{1} << 50;
    CHECK_FALSE(rut::should_drain_close(1, 0, rut::u64{1} << 32, period));
}
