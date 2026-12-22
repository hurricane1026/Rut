// Per-shard metrics tests: counters, histograms, aggregation, callback integration.
#include "rut/runtime/metrics.h"
#include "rut/runtime/prometheus.h"
#include "rut/runtime/structured_log.h"
#include "test.h"
#include "test_helpers.h"

#include <string.h>

using namespace rut;

namespace {
bool prom_contains(const char* hay, u32 hlen, const char* needle) {
    const u32 nlen = static_cast<u32>(strlen(needle));
    if (nlen > hlen) return false;
    for (u32 i = 0; i + nlen <= hlen; i++)
        if (memcmp(hay + i, needle, nlen) == 0) return true;
    return false;
}
}  // namespace

// === LatencyHistogram: bucket selection ===

TEST(histogram, bucket_0_under_100us) {
    CHECK_EQ(LatencyHistogram::find_bucket(0), 0u);
    CHECK_EQ(LatencyHistogram::find_bucket(50), 0u);
    CHECK_EQ(LatencyHistogram::find_bucket(99), 0u);
}

TEST(histogram, bucket_1_100_to_500us) {
    CHECK_EQ(LatencyHistogram::find_bucket(100), 1u);
    CHECK_EQ(LatencyHistogram::find_bucket(499), 1u);
}

TEST(histogram, bucket_2_500_to_1ms) {
    CHECK_EQ(LatencyHistogram::find_bucket(500), 2u);
    CHECK_EQ(LatencyHistogram::find_bucket(999), 2u);
}

TEST(histogram, bucket_3_1ms_to_5ms) {
    CHECK_EQ(LatencyHistogram::find_bucket(1000), 3u);
    CHECK_EQ(LatencyHistogram::find_bucket(4999), 3u);
}

TEST(histogram, bucket_4_5ms_to_10ms) {
    CHECK_EQ(LatencyHistogram::find_bucket(5000), 4u);
    CHECK_EQ(LatencyHistogram::find_bucket(9999), 4u);
}

TEST(histogram, bucket_5_to_9_high_latency) {
    CHECK_EQ(LatencyHistogram::find_bucket(10000), 5u);
    CHECK_EQ(LatencyHistogram::find_bucket(50000), 6u);
    CHECK_EQ(LatencyHistogram::find_bucket(100000), 7u);
    CHECK_EQ(LatencyHistogram::find_bucket(500000), 8u);
    CHECK_EQ(LatencyHistogram::find_bucket(1000000), 9u);
}

TEST(histogram, bucket_10_overflow) {
    CHECK_EQ(LatencyHistogram::find_bucket(5000000), 10u);
    CHECK_EQ(LatencyHistogram::find_bucket(0xFFFFFFFF), 10u);
}

// === LatencyHistogram: recording ===

TEST(histogram, record_single) {
    LatencyHistogram h;
    h.init();
    h.record(150);  // bucket 1 (100-500μs)
    CHECK_EQ(h.buckets[1], 1u);
    CHECK_EQ(h.sum_us, 150u);
    CHECK_EQ(h.count, 1u);
}

TEST(histogram, record_multiple_buckets) {
    LatencyHistogram h;
    h.init();
    h.record(50);     // bucket 0
    h.record(200);    // bucket 1
    h.record(1500);   // bucket 3
    h.record(50000);  // bucket 6

    CHECK_EQ(h.buckets[0], 1u);
    CHECK_EQ(h.buckets[1], 1u);
    CHECK_EQ(h.buckets[3], 1u);
    CHECK_EQ(h.buckets[6], 1u);
    CHECK_EQ(h.count, 4u);
    CHECK_EQ(h.sum_us, static_cast<u64>(50 + 200 + 1500 + 50000));
}

TEST(histogram, record_same_bucket_accumulates) {
    LatencyHistogram h;
    h.init();
    for (u32 i = 0; i < 100; i++) h.record(50);
    CHECK_EQ(h.buckets[0], 100u);
    CHECK_EQ(h.count, 100u);
    CHECK_EQ(h.sum_us, 5000u);
}

// === ShardMetrics: basic operations ===

TEST(shard_metrics, init_zeros) {
    ShardMetrics m;
    m.init();
    CHECK_EQ(m.requests_total, 0u);
    CHECK_EQ(m.requests_active, 0u);
    CHECK_EQ(m.connections_total, 0u);
    CHECK_EQ(m.connections_active, 0u);
    CHECK_EQ(m.connections_closed, 0u);
    CHECK_EQ(m.rate_limit_attempts_total, 0u);
    CHECK_EQ(m.rate_limit_rejected_total, 0u);
    for (u32 i = 0; i < ShardMetrics::kRateLimitReasonCount; i++)
        CHECK_EQ(m.rate_limit_rejected_by_reason[i], 0u);
}

TEST(shard_metrics, rate_limit_rejection_has_one_stable_reason) {
    ShardMetrics m;
    m.init();
    RateLimitDecision accepted{};
    accepted.rules_evaluated_by_scope[0] = 1;
    accepted.rules_evaluated_by_scope[1] = 1;
    m.on_rate_limit(accepted);
    RateLimitDecision rejected{};
    rejected.allowed = false;
    rejected.reject_reason = RateLimitRejectReason::ShardCollision;
    rejected.rules_evaluated_by_scope[0] = 1;
    rejected.rules_rejected_by_scope_reason[0][1] = 1;
    m.on_rate_limit(rejected);
    CHECK_EQ(m.rate_limit_attempts_total, 2u);
    CHECK_EQ(m.rate_limit_rejected_total, 1u);
    CHECK_EQ(m.rate_limit_rejected_by_reason[1], 1u);
    CHECK_EQ(m.rate_limit_rejected_by_reason[0] + m.rate_limit_rejected_by_reason[1] +
                 m.rate_limit_rejected_by_reason[2] + m.rate_limit_rejected_by_reason[3] +
                 m.rate_limit_rejected_by_reason[4],
             m.rate_limit_rejected_total);
    CHECK_EQ(m.rate_limit_rules_evaluated_by_scope[0], 2u);
    CHECK_EQ(m.rate_limit_rules_evaluated_by_scope[1], 1u);
    CHECK_EQ(m.rate_limit_rules_rejected_by_scope_reason[0][1], 1u);
}

TEST(shard_metrics, on_accept) {
    ShardMetrics m;
    m.init();
    m.on_accept();
    CHECK_EQ(m.connections_total, 1u);
    CHECK_EQ(m.connections_active, 1u);
    m.on_accept();
    CHECK_EQ(m.connections_total, 2u);
    CHECK_EQ(m.connections_active, 2u);
}

TEST(shard_metrics, on_close) {
    ShardMetrics m;
    m.init();
    m.on_accept();
    m.on_accept();
    m.on_close();
    CHECK_EQ(m.connections_active, 1u);
    CHECK_EQ(m.connections_closed, 1u);
}

TEST(shard_metrics, on_close_floor_at_zero) {
    ShardMetrics m;
    m.init();
    m.on_close();  // should not underflow
    CHECK_EQ(m.connections_active, 0u);
    CHECK_EQ(m.connections_closed, 1u);
}

TEST(shard_metrics, request_lifecycle) {
    ShardMetrics m;
    m.init();
    m.on_request_start();
    CHECK_EQ(m.requests_active, 1u);
    m.on_request_complete(250);
    CHECK_EQ(m.requests_active, 0u);
    CHECK_EQ(m.requests_total, 1u);
    CHECK_EQ(m.request_latency.count, 1u);
    CHECK_EQ(m.request_latency.sum_us, 250u);
    CHECK_EQ(m.request_latency.buckets[1], 1u);  // 250μs → bucket 1 (100-499μs)
}

// === Aggregation ===

TEST(aggregate, two_shards) {
    ShardMetrics s1, s2;
    s1.init();
    s2.init();

    s1.on_accept();
    s1.on_accept();
    s1.on_request_start();
    s1.on_request_complete(100);  // bucket 1

    s2.on_accept();
    s2.on_request_start();
    s2.on_request_complete(2000);  // bucket 3
    RateLimitDecision s1_reject{};
    s1_reject.allowed = false;
    s1_reject.reject_reason = RateLimitRejectReason::Budget;
    s1_reject.rules_evaluated_by_scope[0] = 1;
    s1_reject.rules_rejected_by_scope_reason[0][0] = 1;
    s1.on_rate_limit(s1_reject);
    RateLimitDecision s2_reject{};
    s2_reject.allowed = false;
    s2_reject.reject_reason = RateLimitRejectReason::Budget;
    s2_reject.rules_evaluated_by_scope[1] = 1;
    s2_reject.rules_rejected_by_scope_reason[1][0] = 1;
    s2.on_rate_limit(s2_reject);

    ShardMetrics* ptrs[] = {&s1, &s2};
    auto agg = aggregate_metrics(ptrs, 2);

    CHECK_EQ(agg.connections_total, 3u);
    CHECK_EQ(agg.connections_active, 3u);
    CHECK_EQ(agg.requests_total, 2u);
    CHECK_EQ(agg.request_latency.count, 2u);
    CHECK_EQ(agg.request_latency.sum_us, 2100u);
    CHECK_EQ(agg.request_latency.buckets[1], 1u);
    CHECK_EQ(agg.request_latency.buckets[3], 1u);
    CHECK_EQ(agg.rate_limit_attempts_total, 2u);
    CHECK_EQ(agg.rate_limit_rejected_total, 2u);
    CHECK_EQ(agg.rate_limit_rejected_by_reason[0], 2u);
    CHECK_EQ(agg.rate_limit_rules_evaluated_by_scope[0], 1u);
    CHECK_EQ(agg.rate_limit_rules_evaluated_by_scope[1], 1u);
    CHECK_EQ(agg.rate_limit_rules_rejected_by_scope_reason[0][0], 1u);
    CHECK_EQ(agg.rate_limit_rules_rejected_by_scope_reason[1][0], 1u);
}

TEST(aggregate, empty) {
    auto agg = aggregate_metrics(nullptr, 0);
    CHECK_EQ(agg.requests_total, 0u);
    CHECK_EQ(agg.connections_total, 0u);
}

// === Callback + proxy integration ===

// Fixture: SmallLoop with ShardMetrics wired. Provides helpers for
// proxy setup at various stages.
struct MetricsLoopF {
    SmallLoop loop;
    ShardMetrics m;
    Connection* c = nullptr;
    u32 cid = 0;

    void SetUp() {
        loop.setup();
        m.init();
        loop.metrics = &m;
    }
    void TearDown() {}

    // Accept fd=42, recv header → connection ready for response or proxy.
    bool accept_and_recv() {
        loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
        c = loop.find_fd(42);
        if (!c) return false;
        cid = c->id;
        static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        if (c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1) !=
            sizeof(kRequest) - 1)
            return false;
        loop.dispatch(make_ev(cid, IoEventType::Recv, sizeof(kRequest) - 1));
        return true;
    }

    // accept_and_recv + wire proxy + upstream connect.
    bool wire_proxy() {
        if (!accept_and_recv()) return false;
        c->upstream_fd = 99;
        c->on_upstream_send = &on_upstream_connected<SmallLoop>;
        return true;
    }

    // wire_proxy + upstream connect success + forward request → ready for upstream response.
    bool advance_to_upstream_response() {
        if (!wire_proxy()) return false;
        loop.inject_and_dispatch(make_ev(cid, IoEventType::UpstreamConnect, 0));
        u32 req_len = c->recv_buf.len();
        loop.inject_and_dispatch(
            make_ev(cid, IoEventType::UpstreamSend, static_cast<i32>(req_len)));
        return true;
    }

    // Complete a direct (non-proxy) request cycle: accept → recv → send.
    bool complete_direct_request() {
        if (!accept_and_recv()) return false;
        u32 send_len = c->send_buf.len();
        loop.inject_and_dispatch(make_ev(cid, IoEventType::Send, static_cast<i32>(send_len)));
        return true;
    }
};

TEST_F(MetricsLoopF, records_on_response) {
    REQUIRE(self.complete_direct_request());
    CHECK_EQ(self.m.requests_total, 1u);
    CHECK_EQ(self.m.request_latency.count, 1u);
    CHECK(self.m.request_latency.sum_us < 1000000u);
}

TEST_F(MetricsLoopF, rate_limit_retry_after_h1_wire) {
    REQUIRE(self.accept_and_recv());
    self.c->send_buf.reset();
    static constexpr char kRetry[] = "60";
    static constexpr char kReason[] = "Too Many Requests";
    const ResponseHeaderKV header{"Retry-After", 11, kRetry, sizeof(kRetry) - 1};
    REQUIRE(format_response_with_body_and_headers(*self.c,
                                                  429,
                                                  kReason,
                                                  sizeof(kReason) - 1,
                                                  &header,
                                                  1,
                                                  false,
                                                  true,
                                                  true,
                                                  false,
                                                  false,
                                                  HttpVersion::Http11));
    CHECK(prom_contains(reinterpret_cast<const char*>(self.c->send_buf.data()),
                        self.c->send_buf.len(),
                        "Retry-After: 60\r\n"));
}

TEST_F(MetricsLoopF, headers_only_content_length_handles_unsigned_boundaries) {
    REQUIRE(self.accept_and_recv());
    auto check_length = [&](decltype(RouteConfig::ResponseBody::len) length, const char* expected) {
        self.c->send_buf.reset();
        REQUIRE(format_response_with_body_and_headers(*self.c,
                                                      200,
                                                      nullptr,
                                                      length,
                                                      nullptr,
                                                      0,
                                                      false,
                                                      false,
                                                      false,
                                                      true,
                                                      false,
                                                      HttpVersion::Http11));
        CHECK(prom_contains(reinterpret_cast<const char*>(self.c->send_buf.data()),
                            self.c->send_buf.len(),
                            expected));
    };
    check_length(0, "Content-Length: 0\r\n");
    check_length(9, "Content-Length: 9\r\n");
    check_length(10, "Content-Length: 10\r\n");
    check_length(99, "Content-Length: 99\r\n");
    check_length(100, "Content-Length: 100\r\n");
    check_length(UINT32_MAX, "Content-Length: 4294967295\r\n");
}

TEST(callback_metrics, no_crash_without_metrics) {
    SmallLoop loop;
    loop.setup();
    // metrics = nullptr (default)

    loop.inject_and_dispatch(make_ev(0, IoEventType::Accept, 42));
    auto* c = loop.find_fd(42);
    REQUIRE(c != nullptr);
    static constexpr char kRequest[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    REQUIRE_EQ(c->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1u),
               sizeof(kRequest) - 1u);
    loop.dispatch(make_ev(c->id, IoEventType::Recv, sizeof(kRequest) - 1u));
    u32 send_len = c->send_buf.len();
    REQUIRE_GT(send_len, 0u);
    CHECK_EQ(c->resp_status, 200u);
    loop.inject_and_dispatch(make_ev(c->id, IoEventType::Send, static_cast<i32>(send_len)));
    CHECK_EQ(c->state, ConnState::ReadingHeader);
    CHECK_EQ(c->fd, 42);
}

TEST_F(MetricsLoopF, requests_active_decremented_on_send_error) {
    REQUIRE(self.accept_and_recv());
    CHECK_EQ(self.m.requests_active, 1u);
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, -1));
    CHECK_EQ(self.m.requests_active, 0u);
}

TEST_F(MetricsLoopF, requests_active_decremented_after_partial_send_completes) {
    REQUIRE(self.accept_and_recv());
    CHECK_EQ(self.m.requests_active, 1u);
    const u32 send_len = self.c->send_buf.len();
    REQUIRE(send_len > 1u);
    const u32 partial_len = 1u;
    self.loop.inject_and_dispatch(
        make_ev(self.cid, IoEventType::Send, static_cast<i32>(partial_len)));
    CHECK_EQ(self.m.requests_active, 1u);
    self.loop.inject_and_dispatch(
        make_ev(self.cid, IoEventType::Send, static_cast<i32>(send_len - partial_len)));
    CHECK_EQ(self.m.requests_active, 0u);
}

TEST_F(MetricsLoopF, requests_active_unchanged_on_wrong_event) {
    REQUIRE(self.accept_and_recv());
    CHECK_EQ(self.m.requests_active, 1u);
    // UpstreamConnect → on_upstream_send (null) → ignored, conn stays alive.
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    CHECK_EQ(self.m.requests_active, 1u);
}

// === Proxy callback tests ===

TEST_F(MetricsLoopF, upstream_connect_success) {
    REQUIRE(self.wire_proxy());
    u32 sends_before = self.loop.backend.count_ops(MockOp::Send);
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    CHECK_EQ(self.c->state, ConnState::Proxying);
    CHECK(self.loop.backend.count_ops(MockOp::Send) > sends_before);
}

TEST_F(MetricsLoopF, upstream_connect_fail_502) {
    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, -1));
    CHECK_EQ(self.c->resp_status, static_cast<u16>(502));
    CHECK(!self.c->keep_alive);
}

TEST_F(MetricsLoopF, upstream_connect_wrong_event_ignored) {
    REQUIRE(self.wire_proxy());
    // Recv EOF → handle_unhandled_recv → tolerate
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Recv, 0));
    CHECK(self.loop.conns[self.cid].fd >= 0);
}

TEST_F(MetricsLoopF, upstream_request_sent_success) {
    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    u32 recvs_before = self.loop.backend.count_ops(MockOp::Recv);
    u32 req_len = self.c->recv_buf.len();
    self.loop.inject_and_dispatch(
        make_ev(self.cid, IoEventType::UpstreamSend, static_cast<i32>(req_len)));
    CHECK(self.loop.backend.count_ops(MockOp::Recv) > recvs_before);
}

TEST_F(MetricsLoopF, upstream_request_sent_error) {
    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamSend, -1));
    CHECK_EQ(self.loop.conns[self.cid].fd, -1);
}

TEST_F(MetricsLoopF, upstream_request_sent_any_positive_succeeds) {
    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamSend, 1));
    CHECK(self.loop.conns[self.cid].fd >= 0);
}

TEST_F(MetricsLoopF, upstream_request_sent_wrong_event) {
    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, 0));
    // Recv → on_recv (null) → handle_unhandled_recv → tolerate
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Recv, 1));
    CHECK(self.loop.conns[self.cid].fd >= 0);
}

TEST_F(MetricsLoopF, upstream_response_success) {
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    CHECK_EQ(self.c->state, ConnState::Sending);
}

TEST_F(MetricsLoopF, upstream_response_error) {
    REQUIRE(self.advance_to_upstream_response());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamRecv, -1));
    CHECK_EQ(self.loop.conns[self.cid].fd, -1);
}

TEST_F(MetricsLoopF, upstream_response_wrong_event) {
    REQUIRE(self.advance_to_upstream_response());
    // Send → on_send (null) → ignored
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, 1));
    CHECK(self.loop.conns[self.cid].fd >= 0);
}

TEST_F(MetricsLoopF, proxy_response_sent_success) {
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    u32 resp_len = self.c->upstream_recv_buf.len();
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, static_cast<i32>(resp_len)));
    CHECK_EQ(self.m.requests_total, 1u);
    CHECK_EQ(self.c->state, ConnState::ReadingHeader);
}

TEST_F(MetricsLoopF, proxy_response_sent_error) {
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, -1));
    CHECK_EQ(self.loop.conns[self.cid].fd, -1);
}

TEST_F(MetricsLoopF, proxy_response_sent_any_positive_succeeds) {
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, 1));
    CHECK_EQ(self.loop.conns[self.cid].state, ConnState::ReadingHeader);
}

TEST_F(MetricsLoopF, proxy_response_sent_wrong_event) {
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    // Recv → on_recv (null) → handle_unhandled_recv → tolerate
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Recv, 1));
    CHECK(self.loop.conns[self.cid].fd >= 0);
}

TEST_F(MetricsLoopF, proxy_response_sent_draining_closes) {
    self.loop.draining = true;
    REQUIRE(self.advance_to_upstream_response());
    inject_upstream_response(self.loop, *self.c);
    // During drain, on_upstream_response rebuilds response in send_buf with
    // "Connection: close" injected.
    u32 resp_len = self.c->send_buf.len();
    CHECK_GT(resp_len, 0u);
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, static_cast<i32>(resp_len)));
    CHECK_EQ(self.loop.conns[self.cid].fd, -1);
    CHECK_EQ(self.m.requests_total, 1u);
}

TEST_F(MetricsLoopF, 502_response_records_correct_status) {
    AccessLogRing ring;
    ring.init();
    self.loop.access_log = &ring;

    REQUIRE(self.wire_proxy());
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::UpstreamConnect, -1));
    u32 send_len = self.c->send_buf.len();
    self.loop.inject_and_dispatch(make_ev(self.cid, IoEventType::Send, static_cast<i32>(send_len)));

    CHECK_EQ(self.m.requests_total, 1u);
    AccessLogEntry entry{};
    CHECK(ring.pop(entry));
    CHECK_EQ(entry.status, static_cast<u16>(502));
}

// === Prometheus text-format serializer ===

TEST(prometheus, member_length_rejects_the_public_result_endpoint_before_writing) {
    char output[] = {'a', 'b'};
    prom_detail::Writer writer{output, 0};
    writer.len = range_constant<UINT32_MAX - 1>();
    writer.ch('x');
    CHECK_FALSE(writer.ok);
    CHECK_EQ(writer.len, UINT32_MAX);
    writer.ch('y');
    CHECK_EQ(writer.len, UINT32_MAX);
    CHECK_EQ(output[0], 'a');
    CHECK_EQ(output[1], 'b');
    prom_detail::Writer null_writer{nullptr, 0};
    null_writer.len = range_constant<UINT32_MAX>();
    null_writer.ch('x');
    CHECK_FALSE(null_writer.ok);
    CHECK_EQ(null_writer.len, UINT32_MAX);
}

TEST(prometheus, decimal_scratch_boundaries_and_fraction_padding) {
    struct DecimalHolder {
        char before;
        char bytes[20];
        char after;
    } holder{'L', {}, 'R'};
    memset(holder.bytes, 0x5a, sizeof(holder.bytes));
    prom_detail::Writer short_writer{holder.bytes, 19};
    short_writer.u64v(UINT64_MAX);
    CHECK_FALSE(short_writer.ok);
    CHECK_EQ(short_writer.len, 20u);
    CHECK_EQ(memcmp(holder.bytes, "1844674407370955161", 19), 0);
    CHECK_EQ(holder.bytes[19], 0x5a);
    CHECK_EQ(holder.before, 'L');
    CHECK_EQ(holder.after, 'R');
    memset(holder.bytes, 0x5a, sizeof(holder.bytes));
    prom_detail::Writer exact_writer{holder.bytes, 20};
    exact_writer.u64v(UINT64_MAX);
    REQUIRE(exact_writer.ok);
    CHECK_EQ(exact_writer.len, 20u);
    CHECK_EQ(memcmp(holder.bytes, "18446744073709551615", 20), 0);
    CHECK_EQ(holder.before, 'L');
    CHECK_EQ(holder.after, 'R');

    char output[128]{};
    prom_detail::Writer writer{output, sizeof(output)};
    writer.u64v(0);
    writer.ch(' ');
    writer.u64v(UINT64_MAX);
    writer.ch(' ');
    writer.seconds_from_us(1);
    writer.ch(' ');
    writer.seconds_from_us(999999);
    writer.ch(' ');
    writer.seconds_from_us(1000000);
    writer.ch(' ');
    writer.seconds_from_us(UINT64_MAX);
    REQUIRE(writer.ok);
    CHECK((Str{output, writer.len})
              .eq(lit_str(
                  "0 18446744073709551615 0.000001 0.999999 1.000000 18446744073709.551615")));
}

TEST(prometheus, counters_and_histogram) {
    ShardMetrics m;
    m.init();
    m.requests_total = UINT64_MAX;
    m.connections_active = 3;
    m.rate_limit_attempts_total = 8;
    m.rate_limit_rejected_total = 2;
    m.rate_limit_rejected_by_reason[0] = 1;
    m.rate_limit_rejected_by_reason[1] = 1;
    m.rate_limit_rules_evaluated_by_scope[0] = 3;
    m.rate_limit_rules_evaluated_by_scope[1] = 2;
    m.rate_limit_rules_rejected_by_scope_reason[0][1] = 1;
    m.request_latency.record(50);    // bucket 0 (<100us)
    m.request_latency.record(50);    // bucket 0
    m.request_latency.record(2000);  // bucket 3 (<5ms) — 2000us
    // sum_us = 2100, count = 3

    char buf[8192];
    const u32 n = format_prometheus(m, buf, sizeof(buf));
    REQUIRE(n > 0);
    CHECK(prom_contains(buf, n, "# TYPE rut_requests_total counter\n"));
    CHECK(prom_contains(buf, n, "rut_requests_total 18446744073709551615\n"));
    CHECK(prom_contains(buf, n, "rut_rate_limit_attempts_total 8\n"));
    CHECK(prom_contains(buf, n, "rut_rate_limit_rejected_reason_total{reason=\"budget\"} 1\n"));
    CHECK(prom_contains(buf, n, "rut_rate_limit_rules_evaluated_total{scope=\"shard\"} 3\n"));
    CHECK(prom_contains(
        buf,
        n,
        "rut_rate_limit_rules_rejected_total{scope=\"shard\",reason=\"shard_collision\"} 1\n"));
    CHECK(prom_contains(buf, n, "# TYPE rut_connections_active gauge\n"));
    CHECK(prom_contains(buf, n, "rut_connections_active 3\n"));
    CHECK(prom_contains(buf, n, "# TYPE rut_request_duration_seconds histogram\n"));
    // Cumulative buckets: two 50us samples in le=0.0001; the 2000us sample lands
    // by le=0.005, so that bucket holds all 3.
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"0.0001\"} 2\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"0.005\"} 3\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"+Inf\"} 3\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_count 3\n"));
    // 2100us == 0.002100s
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_sum 0.002100\n"));
}

TEST(prometheus, cumulative_buckets_monotonic) {
    ShardMetrics m;
    m.init();
    m.request_latency.record(50);       // le 0.0001
    m.request_latency.record(300);      // le 0.0005
    m.request_latency.record(7000000);  // >= 5s → only the +Inf bucket
    char buf[8192];
    const u32 n = format_prometheus(m, buf, sizeof(buf));
    REQUIRE(n > 0);
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"0.0001\"} 1\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"0.0005\"} 2\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"5\"} 2\n"));
    CHECK(prom_contains(buf, n, "rut_request_duration_seconds_bucket{le=\"+Inf\"} 3\n"));
}

TEST(prometheus, buffer_too_small_returns_zero) {
    ShardMetrics m;
    m.init();
    char buf[16];  // far too small for the full exposition
    CHECK_EQ(format_prometheus(m, buf, sizeof(buf)), 0u);
}

TEST(prometheus, serializes_aggregated_metrics) {
    ShardMetrics a;
    a.init();
    a.requests_total = 10;
    ShardMetrics b;
    b.init();
    b.requests_total = 7;
    ShardMetrics* shards[] = {&a, &b};
    ShardMetrics agg = aggregate_metrics(shards, 2);
    char buf[8192];
    const u32 n = format_prometheus(agg, buf, sizeof(buf));
    REQUIRE(n > 0);
    CHECK(prom_contains(buf, n, "rut_requests_total 17\n"));
}

TEST(prometheus, aggregates_background_timer_events) {
    ShardMetrics scheduler, worker;
    scheduler.init();
    worker.init();
    scheduler.on_background_timer(BackgroundTimerEvent::Started);
    scheduler.on_background_timer(BackgroundTimerEvent::Coalesced);
    scheduler.on_background_timer(BackgroundTimerEvent::QueueFull);
    worker.on_background_timer(BackgroundTimerEvent::Started);
    worker.on_background_timer(BackgroundTimerEvent::LateStart);
    worker.on_background_timer(BackgroundTimerEvent::Stale);
    worker.on_background_timer(BackgroundTimerEvent::Expired);
    ShardMetrics* const shards[] = {&scheduler, &worker};
    const auto total = aggregate_metrics(shards, 2);
    char buf[8192];
    const u32 len = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(len > 0);
    CHECK(prom_contains(buf, len, "# TYPE rut_background_timer_triggers_total counter\n"));
    CHECK(prom_contains(buf, len, "rut_background_timer_triggers_total{outcome=\"started\"} 2\n"));
    CHECK(
        prom_contains(buf, len, "rut_background_timer_triggers_total{outcome=\"coalesced\"} 1\n"));
    CHECK(
        prom_contains(buf, len, "rut_background_timer_triggers_total{outcome=\"queue_full\"} 1\n"));
    CHECK(prom_contains(buf, len, "rut_background_timer_triggers_total{outcome=\"stale\"} 1\n"));
    CHECK(prom_contains(buf, len, "rut_background_timer_triggers_total{outcome=\"expired\"} 1\n"));
    CHECK(prom_contains(buf, len, "rut_background_timer_late_starts_total 1\n"));
}

TEST(grpc_metrics, aggregation_and_exposition) {
    ShardMetrics a, b;
    a.init();
    b.init();
    a.on_grpc_start();
    a.on_grpc_start();
    a.on_grpc_complete(0, 125);
    b.on_grpc_start();
    b.on_grpc_complete(4, 5000000000ull);  // long stream: no 32-bit wrap
    ShardMetrics* const shards[] = {&a, &b};
    const auto total = aggregate_metrics(shards, 2);
    CHECK_EQ(total.grpc_started, 3u);
    CHECK_EQ(total.grpc_active, 1u);
    CHECK_EQ(total.grpc_completed[0], 1u);
    CHECK_EQ(total.grpc_completed[4], 1u);
    CHECK_EQ(total.grpc_latency.sum_us, 5000000125ull);
    CHECK_EQ(total.grpc_latency.buckets[10], 1u);
    char buf[8192];
    const u32 kLength = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(kLength > 0);
    CHECK(prom_contains(buf, kLength, "rut_grpc_started_total 3\n"));
    CHECK(prom_contains(buf, kLength, "rut_grpc_active 1\n"));
    CHECK(prom_contains(buf, kLength, "rut_grpc_completed_total{grpc_status=\"4\"} 1\n"));
    CHECK(prom_contains(buf, kLength, "rut_grpc_duration_seconds_sum 5000.000125\n"));
    CHECK(prom_contains(buf, kLength, "rut_grpc_duration_seconds_count 2\n"));
    CHECK_EQ(format_prometheus(total, buf, 32), 0u);
}

TEST(custom_metrics, reserved_names_and_histogram_suffix_collisions) {
    ShardMetrics s;
    s.init();
    s.attach_custom(0);

    // Built-in rut_custom_logs_* names are reserved.
    CHECK_FALSE(s.inc_custom_counter("logs_emitted_total", 18, 1));
    CHECK_FALSE(s.inc_custom_counter("logs_dropped_total", 18, 1));
    CHECK_FALSE(s.set_custom_gauge("logs_emitted_total", 18, 5));
    CHECK_FALSE(s.observe_custom_histogram("logs_dropped_total", 18, 10));

    // Order 1: histogram first, then _sum / _count / _bucket must fail.
    CHECK(s.observe_custom_histogram("req_lat", 7, 100));
    CHECK_FALSE(s.inc_custom_counter("req_lat_sum", 11, 1));
    CHECK_FALSE(s.inc_custom_counter("req_lat_count", 13, 1));
    CHECK_FALSE(s.inc_custom_counter("req_lat_bucket", 14, 1));
    CHECK_FALSE(s.set_custom_gauge("req_lat_sum", 11, 1));
    CHECK_FALSE(s.observe_custom_histogram("req_lat_bucket", 14, 1));

    // Order 2: _sum / _count / _bucket first, then histogram must fail.
    CHECK(s.inc_custom_counter("db_a_sum", 8, 1));
    CHECK_FALSE(s.observe_custom_histogram("db_a", 4, 50));
    CHECK(s.set_custom_gauge("db_b_count", 10, 2));
    CHECK_FALSE(s.observe_custom_histogram("db_b", 4, 50));
    CHECK(s.inc_custom_counter("db_c_bucket", 11, 3));
    CHECK_FALSE(s.observe_custom_histogram("db_c", 4, 50));

    // Non-histogram names with _sum/_count/_bucket do not collide with each other.
    CHECK(s.inc_custom_counter("plain", 5, 1));
    CHECK(s.inc_custom_counter("plain_sum", 9, 2));
}

TEST(custom_metrics, gauge_aggregation_saturates_both_overflow_and_underflow) {
    ShardMetrics s0, s1;
    s0.init();
    s1.init();
    s0.attach_custom(0);
    s1.attach_custom(1);

    CHECK(s0.set_custom_gauge("underflow_g", 11, INT64_MIN));
    CHECK(s1.set_custom_gauge("underflow_g", 11, -1));
    CHECK(s0.set_custom_gauge("overflow_g", 10, INT64_MAX));
    CHECK(s1.set_custom_gauge("overflow_g", 10, 1));
    CHECK(s0.set_custom_gauge("normal_g", 8, -10));
    CHECK(s1.set_custom_gauge("normal_g", 8, 3));

    ShardMetrics* const shards[] = {&s0, &s1};
    CustomMetricsTable agg_custom;
    const auto total = aggregate_metrics(shards, 2, &agg_custom);

    static char buf[16384];
    const i64 len = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(len > 0);
    CHECK(prom_contains(buf, len, "rut_custom_underflow_g -9223372036854775808\n"));
    CHECK(prom_contains(buf, len, "rut_custom_overflow_g 9223372036854775807\n"));
    CHECK(prom_contains(buf, len, "rut_custom_normal_g -7\n"));
}

TEST(custom_metrics, cross_shard_aggregation_preserves_32_series_and_exceeds_16kib) {
    ShardMetrics s0, s1;
    s0.init();
    s1.init();
    s0.attach_custom(0);
    s1.attach_custom(1);

    static constexpr char kDigits[] = "0123456789";
    // Shard 0 observes 20 distinct histograms; Shard 1 observes 12 distinct histograms (total 32).
    for (range_int<0, 21> idx{}; idx.value() < 20;) {
        char name[] = "s0_hist_00_xx";
        name[8] = kDigits[idx.divided_by<10>().index()];
        name[9] = kDigits[bounded_remainder<10>(idx.to_u64()).index()];
        CHECK(s0.observe_custom_histogram(name, 13, 1234));
        if (!idx.try_set((idx + range_constant<1>()).value())) break;
    }
    for (range_int<0, 13> idx{}; idx.value() < 12;) {
        char name[] = "s1_hist_00_xx";
        name[8] = kDigits[idx.divided_by<10>().index()];
        name[9] = kDigits[bounded_remainder<10>(idx.to_u64()).index()];
        CHECK(s1.observe_custom_histogram(name, 13, 5678));
        if (!idx.try_set((idx + range_constant<1>()).value())) break;
    }
    // Existing metric observed on shard 0 can also be observed on shard 1 and aggregated.
    CHECK(s1.observe_custom_histogram("s0_hist_00_xx", 13, 2000));

    ShardMetrics* const shards[] = {&s0, &s1};
    CustomMetricsTable agg_custom;
    const auto total = aggregate_metrics(shards, 2, &agg_custom);

    // 32 histograms exceed 16 KiB and must format cleanly into the 64 KiB exposition buffer.
    static char buf[65536];
    const i64 len = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(len > 16384);
    CHECK(prom_contains(buf, len, "rut_custom_s0_hist_00_xx_count 2\n"));
    CHECK(prom_contains(buf, len, "rut_custom_s0_hist_19_xx_count 1\n"));
    CHECK(prom_contains(buf, len, "rut_custom_s1_hist_11_xx_count 1\n"));
}

TEST(custom_metrics, reload_resets_catalog_for_new_names_and_kinds) {
    ShardMetrics s;
    s.init();
    s.attach_custom(0);

    static constexpr char kDigits[] = "0123456789";
    CHECK(s.inc_custom_counter("reused_name", 11, 9));
    for (range_int<0, 32> idx{}; idx.value() < 31;) {
        char name[] = "gen1_m_00";
        name[7] = kDigits[idx.divided_by<10>().index()];
        name[8] = kDigits[bounded_remainder<10>(idx.to_u64()).index()];
        CHECK(s.inc_custom_counter(name, 9, 1));
        if (!idx.try_set((idx + range_constant<1>()).value())) break;
    }
    // Table is full and "reused_name" is a counter.
    CHECK_FALSE(s.inc_custom_counter("post_reload_counter", 19, 1));
    CHECK_FALSE(s.set_custom_gauge("reused_name", 11, -17));

    // Hot reload swaps to the alternate clean bank.
    s.reset_custom_for_reload();
    CHECK(s.set_custom_gauge("reused_name", 11, -17));
    CHECK(s.inc_custom_counter("post_reload_counter", 19, 5));

    ShardMetrics* const shards[] = {&s};
    CustomMetricsTable agg_custom;
    const auto total = aggregate_metrics(shards, 1, &agg_custom);
    static char buf[16384];
    const i64 len = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(len > 0);
    CHECK(prom_contains(buf, len, "# TYPE rut_custom_reused_name gauge\n"));
    CHECK(prom_contains(buf, len, "rut_custom_reused_name -17\n"));
    CHECK(prom_contains(buf, len, "rut_custom_post_reload_counter 5\n"));
    CHECK_FALSE(prom_contains(buf, len, "rut_custom_gen1_m_00"));
}

TEST(custom_metrics, reload_skips_reader_pinned_bank_until_released) {
    ShardMetrics s;
    s.init();
    s.attach_custom(0);
    REQUIRE(s.custom != nullptr);
    CHECK(s.inc_custom_counter("pinned_counter", 14, 7));

    CustomMetricsTable* const bank0 = s.custom;
    constexpr i64 kOne = 1;
    __atomic_add_fetch(&bank0->active_readers, kOne, __ATOMIC_ACQ_REL);

    // Multiple reloads while bank0 is pinned must never recycle or clear bank0.
    for (range_int<0, 5> r{}; r.value() < 4;) {
        s.reset_custom_for_reload();
        CHECK(s.custom != bank0);
        CHECK_EQ(bank0->slots[0].counter_val, 7u);
        CHECK(s.inc_custom_counter("other_gen", 9, 1));
        if (!r.try_set((r + range_constant<1>()).value())) break;
    }

    // Releasing the reader allows bank0 to be safely recycled on subsequent reloads.
    __atomic_sub_fetch(&bank0->active_readers, kOne, __ATOMIC_RELEASE);
    bool reused_bank0 = false;
    for (range_int<0, 6> r{}; r.value() < 5;) {
        s.reset_custom_for_reload();
        if (s.custom == bank0) {
            reused_bank0 = true;
            CHECK_EQ(bank0->slots[0].counter_val, 0u);
            break;
        }
        if (!r.try_set((r + range_constant<1>()).value())) break;
    }
    CHECK(reused_bank0);
}

TEST_F(MetricsLoopF, retired_generation_disables_custom_metric_registration) {
    REQUIRE(self.wire_proxy());
    self.m.attach_custom(0);

    auto cfg1 = rut::make_mapped<RouteConfig>();
    auto cfg2 = rut::make_mapped<RouteConfig>();
    PinnedConfigSlot active_slot{};
    active_slot.set_borrowed(cfg1.get());
    self.loop.config_ptr = &active_slot;
    self.c->request_config.set_borrowed(cfg1.get());

    // Matching generation: custom metrics enabled.
    CHECK(conn_custom_metrics_current(&self.loop, self.c));

    // Hot reload swaps active config and resets custom metrics bank.
    active_slot.set_borrowed(cfg2.get());
    self.m.reset_custom_for_reload();

    // Suspended connection pinned to cfg1 is retired: allow_custom is false.
    CHECK_FALSE(conn_custom_metrics_current(&self.loop, self.c));
    {
        ScopedShardMetrics retired_scope(&self.m, conn_custom_metrics_current(&self.loop, self.c));
        CHECK_EQ(current_thread_shard_metrics(), &self.m);
        CHECK_FALSE(current_thread_custom_metrics_enabled());
    }
    CHECK(current_thread_custom_metrics_enabled());
    CHECK(current_thread_shard_metrics() == nullptr);

    // New generation registers "same" as a gauge cleanly without conflict.
    self.c->request_config.set_borrowed(cfg2.get());
    CHECK(conn_custom_metrics_current(&self.loop, self.c));
    CHECK(self.m.set_custom_gauge("same", 4, 2));
}

TEST(custom_metrics, stderr_write_mutex_serializes_concurrent_writers) {
    struct Shared {
        i64 counter = 0;
        [[nodiscard]] static void* entry(void* arg) {
            auto* self = reinterpret_cast<Shared*>(arg);
            for (range_int<0, 2001> i{}; i.value() < 2000;) {
                platform::ScopedStderrLock lock(true);
                self->counter = saturating_add_i64(self->counter, 1);
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            return nullptr;
        }
    } shared{};

    pthread_t t1{};
    pthread_t t2{};
    REQUIRE_EQ(pthread_create(&t1, nullptr, &Shared::entry, &shared), 0);
    REQUIRE_EQ(pthread_create(&t2, nullptr, &Shared::entry, &shared), 0);
    REQUIRE_EQ(pthread_join(t1, nullptr), 0);
    REQUIRE_EQ(pthread_join(t2, nullptr), 0);
    CHECK_EQ(shared.counter, 4000);
}

TEST(custom_metrics, structured_log_queue_drops_without_blocking_on_stalled_pipe) {
    int fds[2]{-1, -1};
    REQUIRE_EQ(::pipe(fds), 0);

    static StructuredLogQueue queue;
    queue.out_fd = fds[1];

    char payload[StructuredLogQueue::kMaxRecordBytes];
    __builtin_memset(payload, 'a', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = '\n';

    // Fill the pipe buffer + 64-slot queue without reading; enqueue() must drop
    // (return false) immediately rather than blocking the caller thread.
    bool saw_drop = false;
    for (range_int<0, 513> i{}; i.value() < 512;) {
        if (!queue.enqueue(payload, sizeof(payload))) {
            saw_drop = true;
            break;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    CHECK(saw_drop);

    // Close read end? Better: drain read end in a helper loop after signaling stop,
    // or close read end? Closing fds[0] causes EPIPE (SIGPIPE) unless ignored;
    // drain from a reader thread so stop() flushes cleanly without SIGPIPE.
    struct PipeDrainer {
        int fd;
        i64 total_bytes = 0;
        [[nodiscard]] static void* entry(void* arg) {
            auto* self = reinterpret_cast<PipeDrainer*>(arg);
            char scratch[4096];
            for (;;) {
                const ssize_t n = ::read(self->fd, scratch, sizeof(scratch));
                if (n <= 0) break;
                range_int<0, 4097> step;
                if (step.try_set(n))
                    self->total_bytes = saturating_add_i64(self->total_bytes, step.value());
            }
            return nullptr;
        }
    } drainer{fds[0], 0};

    pthread_t reader{};
    REQUIRE_EQ(pthread_create(&reader, nullptr, &PipeDrainer::entry, &drainer), 0);
    queue.stop();
    ::close(fds[1]);
    REQUIRE_EQ(pthread_join(reader, nullptr), 0);
    ::close(fds[0]);
    CHECK_GT(drainer.total_bytes, 0);
}

TEST(custom_metrics, structured_log_queue_stop_returns_promptly_on_stalled_pipe) {
    int fds[2]{-1, -1};
    REQUIRE_EQ(::pipe(fds), 0);

    // Fill the blocking pipe to capacity while keeping fds[0] open and unread.
    char filler[512];
    __builtin_memset(filler, 'z', sizeof(filler));
    for (range_int<0, 4097> i{}; i.value() < 4096;) {
        pollfd pfd{fds[1], POLLOUT, 0};
        range_int<0, 0x10000> revents;
        if (::poll(&pfd, 1, 0) <= 0 || !revents.try_set(pfd.revents) ||
            (revents.to_u64() & range_constant<POLLOUT>().to_u64()) == 0u)
            break;
        if (::write(fds[1], filler, sizeof(filler)) <= 0) break;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }

    static StructuredLogQueue stalled_queue;
    stalled_queue.out_fd = fds[1];
    char payload[StructuredLogQueue::kMaxRecordBytes];
    __builtin_memset(payload, 'b', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = '\n';

    REQUIRE(stalled_queue.enqueue(payload, sizeof(payload)));
    REQUIRE(stalled_queue.enqueue(payload, sizeof(payload)));

    timespec t0{};
    timespec t1{};
    REQUIRE_EQ(clock_gettime(CLOCK_MONOTONIC, &t0), 0);
    stalled_queue.stop();
    REQUIRE_EQ(clock_gettime(CLOCK_MONOTONIC, &t1), 0);

    ::close(fds[1]);
    ::close(fds[0]);

    range_int<0, 1'000'000'000'000LL> s0;
    range_int<0, 1'000'000'000'000LL> s1;
    range_int<0, 1'000'000'000> ns0;
    range_int<0, 1'000'000'000> ns1;
    REQUIRE(s0.try_set(t0.tv_sec) && s1.try_set(t1.tv_sec) && ns0.try_set(t0.tv_nsec) &&
            ns1.try_set(t1.tv_nsec));
    const auto ms0 = s0.scaled_by<1000>() + ns0.divided_by<1'000'000>();
    const auto ms1 = s1.scaled_by<1000>() + ns1.divided_by<1'000'000>();
    CHECK_LT((ms1 - ms0).value(), 1000);
}

TEST(custom_metrics, structured_log_queue_per_shard_spsc_rings_are_independent) {
    int fds[2]{-1, -1};
    REQUIRE_EQ(::pipe(fds), 0);

    // Fill the blocking pipe so the background worker stalls on writes.
    char filler[512];
    __builtin_memset(filler, 'p', sizeof(filler));
    for (range_int<0, 4097> i{}; i.value() < 4096;) {
        pollfd pfd{fds[1], POLLOUT, 0};
        range_int<0, 0x10000> revents;
        if (::poll(&pfd, 1, 0) <= 0 || !revents.try_set(pfd.revents) ||
            (revents.to_u64() & range_constant<POLLOUT>().to_u64()) == 0u)
            break;
        if (::write(fds[1], filler, sizeof(filler)) <= 0) break;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }

    static StructuredLogQueue multi_shard_queue;
    multi_shard_queue.out_fd = fds[1];
    char payload[StructuredLogQueue::kMaxRecordBytes];
    __builtin_memset(payload, 'm', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = '\n';

    // Fill shard 0's ring until it drops.
    bool shard0_dropped = false;
    for (range_int<0, 65> i{}; i.value() < 64;) {
        if (!multi_shard_queue.enqueue(payload, sizeof(payload), 0)) {
            shard0_dropped = true;
            break;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    CHECK(shard0_dropped);

    // Shard 1 has its own independent SPSC ring and still accepts enqueues.
    CHECK(multi_shard_queue.enqueue(payload, sizeof(payload), 1));
    CHECK(multi_shard_queue.enqueue(payload, sizeof(payload), 1));

    multi_shard_queue.stop();
    ::close(fds[1]);
    ::close(fds[0]);
}

TEST_F(MetricsLoopF, ws_open_and_close_callbacks_bind_shard_metrics) {
    REQUIRE(self.wire_proxy());
    self.m.attach_custom(0);

    auto open_cb = [](void*, WsOpcode, const u8*, u64, bool) -> WsFrameAction {
        auto* m = current_thread_shard_metrics();
        if (!m || !m->inc_custom_counter("ws_open_total", 13, 1)) return WsFrameAction::Close;
        return WsFrameAction::Forward;
    };
    auto close_cb = [](void*, WsOpcode, const u8*, u64, bool) -> WsFrameAction {
        auto* m = current_thread_shard_metrics();
        if (!m || !m->inc_custom_counter("ws_close_total", 14, 1)) return WsFrameAction::Close;
        return WsFrameAction::Forward;
    };

    self.c->recv_buf.reset();
    self.c->upstream_recv_buf.reset();
    self.c->is_ws_terminate = true;
    self.c->ws_session_started = false;
    self.c->ws_open_handler = open_cb;
    self.c->ws_close_handler = close_cb;

    // Trigger on_ws_101_sent -> invokes ws_open_handler with ScopedShardMetrics
    // and keeps the connection live until explicit close_conn().
    REQUIRE_EQ(self.c->send_buf.write(
                   reinterpret_cast<const u8*>("HTTP/1.1 101 Switching Protocols\r\n\r\n"), 36),
               36u);
    on_ws_101_sent<decltype(self.loop)>(
        &self.loop, *self.c, make_ev(self.cid, IoEventType::Send, 36));
    CHECK(current_thread_shard_metrics() == nullptr);
    REQUIRE_GE(self.c->fd, 0);
    REQUIRE_EQ(self.loop.free_top, 63u);

    // Trigger close_conn -> invokes ws_close_handler with ScopedShardMetrics.
    self.loop.close_conn(*self.c);
    CHECK(current_thread_shard_metrics() == nullptr);
    CHECK_EQ(self.loop.free_top, 64u);

    ShardMetrics* const shards[] = {&self.m};
    CustomMetricsTable agg_custom;
    const auto total = aggregate_metrics(shards, 1, &agg_custom);
    static char buf[16384];
    const i64 len = format_prometheus(total, buf, sizeof(buf));
    REQUIRE(len > 0);
    CHECK(prom_contains(buf, len, "rut_custom_ws_open_total 1\n"));
    CHECK(prom_contains(buf, len, "rut_custom_ws_close_total 1\n"));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
