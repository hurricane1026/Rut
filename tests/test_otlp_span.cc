#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/range_int.h"
#include "rut/runtime/json.h"
#include "rut/runtime/otlp_span.h"
#include "test.h"

using namespace rut;

namespace {

template <i64 Cap>
void copy_field(const char* src, i64 len, char (&dst)[Cap], i64* out_len) noexcept {
    checked_index_range<Cap> range;
    if (!checked_index_range<Cap>::try_make(len, &range)) {
        *out_len = 0;
        return;
    }
    for (const auto i : range) {
        i.at(dst) = src[i.index()];
    }
    *out_len = len;
}

template <size_t N, i64 Cap>
    requires(N > 0 && N - 1 <= Cap)
void copy_lit(const char (&lit)[N], char (&dst)[Cap], i64* out_len) noexcept {
    const Str s = lit_str(lit);
    copy_field(s.ptr, s.len.value(), dst, out_len);
}

[[nodiscard]] OtlpSpanRecord make_valid_span(u8 id_seed) noexcept {
    OtlpSpanRecord span{};
    const u8 nonzero_seed = id_seed == 0 ? u8{1} : id_seed;
    for (const auto i : checked_index_range<kOtlpTraceIdBytes>::constant<kOtlpTraceIdBytes>()) {
        i.at(span.trace_id) =
            bounded_remainder<256>((range_int{nonzero_seed} + i).to_u64()).to<u8>();
    }
    for (const auto i : checked_index_range<kOtlpSpanIdBytes>::constant<kOtlpSpanIdBytes>()) {
        i.at(span.span_id) =
            bounded_remainder<256>((range_int{nonzero_seed} + i + range_constant<16>()).to_u64())
                .to<u8>();
    }
    span.has_parent = false;
    span.kind = OtlpSpanKind::Server;
    span.status = OtlpStatusCode::Ok;
    span.start_time_unix_ns = 1700000000000000000ULL;
    span.end_time_unix_ns = 1700000000005000000ULL;
    span.http_status_code = 200;
    copy_lit("GET /api/v1/orders", span.name, &span.name_len);
    copy_lit("GET", span.http_method, &span.http_method_len);
    copy_lit("orders-svc", span.upstream_name, &span.upstream_name_len);
    return span;
}

[[nodiscard]] bool bytes_match(const char* actual, i64 actual_len, Str expected) noexcept {
    if (actual_len != expected.len.value()) return false;
    checked_index_range<INT64_MAX> range;
    if (!checked_index_range<INT64_MAX>::try_make(actual_len, &range)) return false;
    for (const auto i : range) {
        if (actual[i.index()] != expected.ptr[i.index()]) return false;
    }
    return true;
}

}  // namespace

TEST(otlp_span, record_validation_positive_and_negative) {
    // Valid root span (all-zero parent_span_id allowed when !has_parent)
    OtlpSpanRecord root = make_valid_span(1);
    root.has_parent = false;
    root.http_status_code = 0;
    CHECK(root.valid());

    // Valid child span with start == end and boundary status codes
    OtlpSpanRecord child = make_valid_span(2);
    child.has_parent = true;
    child.parent_span_id[0] = 0xab;
    child.end_time_unix_ns = child.start_time_unix_ns;
    child.http_status_code = 100;
    child.kind = OtlpSpanKind::Client;
    child.status = OtlpStatusCode::Error;
    CHECK(child.valid());

    child.http_status_code = 599;
    child.kind = OtlpSpanKind::Internal;
    child.status = OtlpStatusCode::Unset;
    CHECK(child.valid());

    // All-zero trace_id rejected
    OtlpSpanRecord bad_trace = make_valid_span(1);
    for (const auto i : checked_index_range<kOtlpTraceIdBytes>::constant<kOtlpTraceIdBytes>()) {
        i.at(bad_trace.trace_id) = 0;
    }
    CHECK(!bad_trace.valid());

    // All-zero span_id rejected
    OtlpSpanRecord bad_span_id = make_valid_span(1);
    for (const auto i : checked_index_range<kOtlpSpanIdBytes>::constant<kOtlpSpanIdBytes>()) {
        i.at(bad_span_id.span_id) = 0;
    }
    CHECK(!bad_span_id.valid());

    // has_parent == true with all-zero parent_span_id rejected
    OtlpSpanRecord bad_parent = make_valid_span(1);
    bad_parent.has_parent = true;
    CHECK(!bad_parent.valid());

    // end < start rejected
    OtlpSpanRecord bad_time = make_valid_span(1);
    bad_time.start_time_unix_ns = 1000;
    bad_time.end_time_unix_ns = 999;
    CHECK(!bad_time.valid());

    // Out-of-range http_status_code rejected
    OtlpSpanRecord bad_http = make_valid_span(1);
    bad_http.http_status_code = 99;
    CHECK(!bad_http.valid());
    bad_http.http_status_code = 600;
    CHECK(!bad_http.valid());
    bad_http.http_status_code = -1;
    CHECK(!bad_http.valid());

    // Out-of-bounds lengths rejected
    OtlpSpanRecord bad_len = make_valid_span(1);
    bad_len.name_len = -1;
    CHECK(!bad_len.valid());
    bad_len.name_len = kOtlpSpanNameCap + 1;
    CHECK(!bad_len.valid());

    bad_len = make_valid_span(1);
    bad_len.http_method_len = -1;
    CHECK(!bad_len.valid());
    bad_len.http_method_len = kOtlpHttpMethodCap + 1;
    CHECK(!bad_len.valid());

    bad_len = make_valid_span(1);
    bad_len.upstream_name_len = -1;
    CHECK(!bad_len.valid());
    bad_len.upstream_name_len = kOtlpUpstreamNameCap + 1;
    CHECK(!bad_len.valid());

    // Invalid enum values rejected
    OtlpSpanRecord bad_kind = make_valid_span(1);
    const u8 raw_bad_kind = 9;
    __builtin_memcpy(&bad_kind.kind, &raw_bad_kind, 1);
    CHECK(!bad_kind.valid());

    OtlpSpanRecord bad_status = make_valid_span(1);
    const u8 raw_bad_status = 7;
    __builtin_memcpy(&bad_status.status, &raw_bad_status, 1);
    CHECK(!bad_status.valid());
}

TEST(otlp_span, ring_fifo_wraparound_and_backpressure) {
    auto ring = make_mapped<OtlpSpanRing>();
    REQUIRE(ring.get() != nullptr);
    CHECK(ring->empty());
    CHECK(!ring->full());
    CHECK_EQ(ring->size(), 0);

    // Invalid span increments invalid_dropped_total and does not enqueue
    const OtlpSpanRecord invalid{};
    CHECK(!ring->push(invalid));
    CHECK_EQ(ring->invalid_dropped_total(), 1);
    CHECK_EQ(ring->accepted_total(), 0);
    CHECK(ring->empty());

    // Fill to capacity (256)
    for (const auto i : checked_index_range<OtlpSpanRing::kMaxBufferedSpans>::constant<
             OtlpSpanRing::kMaxBufferedSpans>()) {
        OtlpSpanRecord span = make_valid_span(1);
        span.start_time_unix_ns = i.to_u64();
        span.end_time_unix_ns = i.to_u64();
        CHECK(ring->push(span));
    }
    CHECK(ring->full());
    CHECK_EQ(ring->size(), OtlpSpanRing::kMaxBufferedSpans);
    CHECK_EQ(ring->accepted_total(), OtlpSpanRing::kMaxBufferedSpans);

    // Backpressure: extra pushes fail without blocking and increment backpressure_dropped_total
    for ([[maybe_unused]] const auto i : checked_index_range<10>::constant<10>()) {
        CHECK(!ring->push(make_valid_span(99)));
    }
    CHECK_EQ(ring->backpressure_dropped_total(), 10);
    CHECK_EQ(ring->size(), OtlpSpanRing::kMaxBufferedSpans);

    // Pop 100 spans and verify FIFO order
    for (const auto i : checked_index_range<100>::constant<100>()) {
        OtlpSpanRecord out{};
        REQUIRE(ring->pop(&out));
        CHECK_EQ(out.start_time_unix_ns, i.to_u64());
    }
    CHECK_EQ(ring->size(), 156);
    CHECK(!ring->full());

    // Push 100 more spans to exercise wraparound past slot 255 -> 0..99
    for (const auto i : checked_index_range<100>::constant<100>()) {
        OtlpSpanRecord span = make_valid_span(2);
        const auto seq = range_constant<1000>() + i;
        span.start_time_unix_ns = seq.to_u64();
        span.end_time_unix_ns = seq.to_u64();
        CHECK(ring->push(span));
    }
    CHECK(ring->full());
    CHECK_EQ(ring->size(), OtlpSpanRing::kMaxBufferedSpans);

    // Drain remaining 156 from first wave
    for (const auto i : checked_index_range<156>::constant<156>()) {
        OtlpSpanRecord out{};
        REQUIRE(ring->pop(&out));
        const auto expected = range_constant<100>() + i;
        CHECK_EQ(out.start_time_unix_ns, expected.to_u64());
    }

    // Drain 100 from wrapped wave
    for (const auto i : checked_index_range<100>::constant<100>()) {
        OtlpSpanRecord out{};
        REQUIRE(ring->pop(&out));
        const auto expected = range_constant<1000>() + i;
        CHECK_EQ(out.start_time_unix_ns, expected.to_u64());
    }

    CHECK(ring->empty());
    CHECK_EQ(ring->size(), 0);
    OtlpSpanRecord empty_out{};
    CHECK(!ring->pop(&empty_out));
    CHECK(!ring->pop(nullptr));
}

TEST(otlp_span, encode_json_exact_format_and_parent_omission) {
    OtlpSpanRecord child{};
    const u8 trace_id[kOtlpTraceIdBytes] = {
        0x4b,
        0xf9,
        0x2f,
        0x35,
        0x77,
        0xb3,
        0x4d,
        0xa6,
        0xa3,
        0xce,
        0x92,
        0x9d,
        0x0e,
        0x0e,
        0x47,
        0x36,
    };
    const u8 span_id[kOtlpSpanIdBytes] = {
        0x00,
        0xf0,
        0x67,
        0xaa,
        0x0b,
        0xa9,
        0x02,
        0xb7,
    };
    const u8 parent_id[kOtlpSpanIdBytes] = {
        0xb7,
        0xad,
        0x6b,
        0x71,
        0x69,
        0x20,
        0x33,
        0x31,
    };
    for (const auto i : checked_index_range<kOtlpTraceIdBytes>::constant<kOtlpTraceIdBytes>()) {
        i.at(child.trace_id) = i.at(trace_id);
    }
    for (const auto i : checked_index_range<kOtlpSpanIdBytes>::constant<kOtlpSpanIdBytes>()) {
        i.at(child.span_id) = i.at(span_id);
        i.at(child.parent_span_id) = i.at(parent_id);
    }
    child.has_parent = true;
    child.kind = OtlpSpanKind::Server;
    child.status = OtlpStatusCode::Ok;
    child.start_time_unix_ns = 1700000000123456789ULL;
    child.end_time_unix_ns = 1700000000987654321ULL;
    child.http_status_code = 200;
    copy_lit("GET /api/v1/orders", child.name, &child.name_len);
    copy_lit("GET", child.http_method, &child.http_method_len);
    copy_lit("orders-svc", child.upstream_name, &child.upstream_name_len);

    char out[2048]{};
    const Str svc = lit_str("rut-gateway");
    const i64 n = encode_otlp_traces_json(svc.ptr, svc.len.value(), &child, 1, out, 2048);
    REQUIRE(n > 0);

    const Str expected_child = lit_str(
        "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{"
        "\"stringValue\":\"rut-gateway\"}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"rut\"},"
        "\"spans\":[{\"traceId\":\"4bf92f3577b34da6a3ce929d0e0e4736\","
        "\"spanId\":\"00f067aa0ba902b7\",\"parentSpanId\":\"b7ad6b7169203331\","
        "\"name\":\"GET /api/v1/orders\",\"kind\":2,"
        "\"startTimeUnixNano\":\"1700000000123456789\","
        "\"endTimeUnixNano\":\"1700000000987654321\","
        "\"attributes\":[{\"key\":\"http.request.method\",\"value\":{\"stringValue\":\"GET\"}},"
        "{\"key\":\"http.response.status_code\",\"value\":{\"intValue\":\"200\"}},"
        "{\"key\":\"rut.upstream\",\"value\":{\"stringValue\":\"orders-svc\"}}],"
        "\"status\":{\"code\":1}}]}]}]}");
    CHECK(bytes_match(out, n, expected_child));

    // Verify valid JSON with runtime JSON parser
    auto doc = make_mapped<json::Document>();
    REQUIRE(doc.get() != nullptr);
    Str parsed_input{};
    REQUIRE(Str::try_make(out, n, &parsed_input));
    CHECK(doc->parse(parsed_input));

    // Root span omits parentSpanId and optional attributes when empty/unset
    OtlpSpanRecord root = child;
    root.has_parent = false;
    root.kind = OtlpSpanKind::Internal;
    root.status = OtlpStatusCode::Unset;
    root.http_status_code = 0;
    root.http_method_len = 0;
    root.upstream_name_len = 0;
    copy_lit("healthcheck", root.name, &root.name_len);

    const i64 n_root = encode_otlp_traces_json(svc.ptr, svc.len.value(), &root, 1, out, 2048);
    REQUIRE(n_root > 0);
    const Str expected_root = lit_str(
        "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{"
        "\"stringValue\":\"rut-gateway\"}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"rut\"},"
        "\"spans\":[{\"traceId\":\"4bf92f3577b34da6a3ce929d0e0e4736\","
        "\"spanId\":\"00f067aa0ba902b7\","
        "\"name\":\"healthcheck\",\"kind\":1,"
        "\"startTimeUnixNano\":\"1700000000123456789\","
        "\"endTimeUnixNano\":\"1700000000987654321\","
        "\"attributes\":[],"
        "\"status\":{\"code\":0}}]}]}]}");
    CHECK(bytes_match(out, n_root, expected_root));
}

TEST(otlp_span, encode_json_escaping_and_bounds_safety) {
    OtlpSpanRecord span = make_valid_span(3);
    const char hostile_name[] = {'/', 'a', '"', '\\', '\n', '\r', '\t', '\x00', '\x1f', 'z'};
    copy_field(hostile_name, 10, span.name, &span.name_len);

    const char hostile_svc[] = {'g', 'w', '"', '\\', '\x01'};

    char out[2048]{};
    const i64 n = encode_otlp_traces_json(hostile_svc, 5, &span, 1, out, 2048);
    REQUIRE(n > 0);

    // Must parse as valid JSON without injection
    auto doc = make_mapped<json::Document>();
    REQUIRE(doc.get() != nullptr);
    Str parsed_input{};
    REQUIRE(Str::try_make(out, n, &parsed_input));
    CHECK(doc->parse(parsed_input));

    // Verify escaped substrings exist in output
    range_int<0, 2048> end_idx;
    REQUIRE(end_idx.try_set(n));
    end_idx.at(out) = '\0';
    CHECK(rut::test::str_contains(out, "\"stringValue\":\"gw\\\"\\\\\\u0001\""));
    CHECK(rut::test::str_contains(out,
                                  "\"name\":\"/a\\\"\\\\\\u000a\\u000d\\u0009\\u0000\\u001fz\""));

    // Buffer-too-small fail-closed check with canary bytes after cap
    constexpr i64 kGuardSize = 16;
    char guarded[2048]{};

    // Check every cap from 1 up to n - 1 returns 0 and never writes past cap
    checked_index_range<2048> small_caps;
    REQUIRE(checked_index_range<2048>::try_make(n, &small_caps));
    for (const auto cap : small_caps) {
        for (const auto j : checked_index_range<kGuardSize>::constant<kGuardSize>()) {
            const auto pos = cap + j;
            if (pos.value() < 2048) {
                range_int<0, 2048> idx;
                REQUIRE(idx.try_set(pos.value()));
                idx.at(guarded) = 'Z';
            }
        }
        const i64 res = encode_otlp_traces_json(hostile_svc, 5, &span, 1, guarded, cap.value());
        CHECK_EQ(res, 0);
        for (const auto j : checked_index_range<kGuardSize>::constant<kGuardSize>()) {
            const auto pos = cap + j;
            if (pos.value() < 2048) {
                range_int<0, 2048> idx;
                REQUIRE(idx.try_set(pos.value()));
                CHECK_EQ(idx.at(guarded), 'Z');
            }
        }
    }

    // Invalid inputs fail closed
    CHECK_EQ(encode_otlp_traces_json("svc", 3, &span, 1, nullptr, 1024), 0);
    CHECK_EQ(encode_otlp_traces_json("svc", 3, &span, 1, out, 0), 0);
    CHECK_EQ(encode_otlp_traces_json("svc", 3, &span, 1, out, -5), 0);
    CHECK_EQ(encode_otlp_traces_json(nullptr, 3, &span, 1, out, 1024), 0);
    CHECK_EQ(encode_otlp_traces_json("svc", -1, &span, 1, out, 1024), 0);
    CHECK_EQ(encode_otlp_traces_json("svc", 3, nullptr, 1, out, 1024), 0);
    CHECK_EQ(encode_otlp_traces_json("svc", 3, &span, -1, out, 1024), 0);
    const OtlpSpanRecord invalid{};
    CHECK_EQ(encode_otlp_traces_json("svc", 3, &invalid, 1, out, 1024), 0);
}

TEST(otlp_span, drain_batch_json_and_preserve_ring_on_small_buffer) {
    auto ring = make_mapped<OtlpSpanRing>();
    REQUIRE(ring.get() != nullptr);

    for (const auto i : checked_index_range<5>::constant<5>()) {
        OtlpSpanRecord span = make_valid_span((i + range_constant<1>()).to<u8>());
        const auto ts = range_constant<10000>() + i;
        span.start_time_unix_ns = ts.to_u64();
        span.end_time_unix_ns = ts.to_u64();
        REQUIRE(ring->push(span));
    }
    CHECK_EQ(ring->size(), 5);

    const Str svc = lit_str("rut-edge");
    char out[4096]{};
    i64 drained = -1;

    // Buffer too small for even 1 span -> returns 0, drained == 0, ring untouched!
    CHECK_EQ(drain_otlp_batch_json(ring.get(), svc.ptr, svc.len.value(), 5, out, 128, &drained), 0);
    CHECK_EQ(drained, 0);
    CHECK_EQ(ring->size(), 5);

    // Drain batch of 2 spans
    const i64 n1 =
        drain_otlp_batch_json(ring.get(), svc.ptr, svc.len.value(), 2, out, 4096, &drained);
    REQUIRE(n1 > 0);
    CHECK_EQ(drained, 2);
    CHECK_EQ(ring->size(), 3);

    auto doc = make_mapped<json::Document>();
    REQUIRE(doc.get() != nullptr);
    Str batch1{};
    REQUIRE(Str::try_make(out, n1, &batch1));
    CHECK(doc->parse(batch1));

    // Measure exact size of 1 span batch vs 2 span batch to test partial-fit drain
    OtlpSpanRecord peek0{};
    REQUIRE(ring->peek_at(0, &peek0));
    CHECK_EQ(peek0.start_time_unix_ns, 10002ULL);
    const i64 one_span_bytes =
        encode_otlp_traces_json(svc.ptr, svc.len.value(), &peek0, 1, out, 4096);
    REQUIRE(one_span_bytes > 0);

    // Provide exact capacity for 1 span while requesting max_spans = 3 -> drains 1, keeps 2
    const i64 n2 = drain_otlp_batch_json(
        ring.get(), svc.ptr, svc.len.value(), 3, out, one_span_bytes, &drained);
    CHECK_EQ(n2, one_span_bytes);
    CHECK_EQ(drained, 1);
    CHECK_EQ(ring->size(), 2);

    // Drain remaining 2 spans
    const i64 n3 =
        drain_otlp_batch_json(ring.get(), svc.ptr, svc.len.value(), 10, out, 4096, &drained);
    REQUIRE(n3 > 0);
    CHECK_EQ(drained, 2);
    CHECK(ring->empty());

    // Draining empty ring returns 0
    CHECK_EQ(drain_otlp_batch_json(ring.get(), svc.ptr, svc.len.value(), 10, out, 4096, &drained),
             0);
    CHECK_EQ(drained, 0);
}

TEST(otlp_span, utf8_validation_accepts_valid_and_rejects_malformed) {
    // Valid 2-byte (é: C3 A9), 3-byte (中: E4 B8 AD), and 4-byte (🚀: F0 9F 9A 80) UTF-8
    const char valid_utf8[] = {
        '/',
        'c',
        'a',
        'f',
        '\xc3',
        '\xa9',
        '/',
        '\xe4',
        '\xb8',
        '\xad',
        '/',
        '\xf0',
        '\x9f',
        '\x9a',
        '\x80',
    };
    OtlpSpanRecord utf8_span = make_valid_span(7);
    copy_field(valid_utf8, 15, utf8_span.name, &utf8_span.name_len);
    CHECK(utf8_span.valid());

    char out[2048]{};
    const char valid_svc[] = {'g', 'w', '-', '\xc3', '\xa9', '\xe4', '\xb8', '\xad'};
    const i64 n = encode_otlp_traces_json(valid_svc, 8, &utf8_span, 1, out, 2048);
    REQUIRE(n > 0);

    auto doc = make_mapped<json::Document>();
    REQUIRE(doc.get() != nullptr);
    Str parsed_input{};
    REQUIRE(Str::try_make(out, n, &parsed_input));
    CHECK(doc->parse(parsed_input));

    // Malformed UTF-8 sequences in span.name rejected by valid() and OtlpSpanRing::push()
    auto ring = make_mapped<OtlpSpanRing>();
    REQUIRE(ring.get() != nullptr);

    // 1. Lone 0xc3 lead byte
    OtlpSpanRecord lone_lead = make_valid_span(8);
    const char bad_lone[] = {'/', '\xc3'};
    copy_field(bad_lone, 2, lone_lead.name, &lone_lead.name_len);
    CHECK(!lone_lead.valid());
    CHECK(!ring->push(lone_lead));

    // 2. Overlong 2-byte encoding of '/' (0xc0 0xaf)
    OtlpSpanRecord overlong = make_valid_span(9);
    const char bad_overlong[] = {'\xc0', '\xaf'};
    copy_field(bad_overlong, 2, overlong.name, &overlong.name_len);
    CHECK(!overlong.valid());
    CHECK(!ring->push(overlong));

    // 3. UTF-16 surrogate U+D800 (0xed 0xa0 0x80)
    OtlpSpanRecord surrogate = make_valid_span(10);
    const char bad_surrogate[] = {'\xed', '\xa0', '\x80'};
    copy_field(bad_surrogate, 3, surrogate.name, &surrogate.name_len);
    CHECK(!surrogate.valid());
    CHECK(!ring->push(surrogate));

    // 4. Truncated 3-byte sequence (0xe4 0xb8)
    OtlpSpanRecord truncated = make_valid_span(11);
    const char bad_truncated[] = {'\xe4', '\xb8'};
    copy_field(bad_truncated, 2, truncated.name, &truncated.name_len);
    CHECK(!truncated.valid());
    CHECK(!ring->push(truncated));

    // 5. Lone continuation byte (0x80) and codepoint > U+10FFFF (0xf4 0x90 0x80 0x80)
    OtlpSpanRecord bad_cont = make_valid_span(12);
    const char lone_cont[] = {'\x80'};
    copy_field(lone_cont, 1, bad_cont.upstream_name, &bad_cont.upstream_name_len);
    CHECK(!bad_cont.valid());
    CHECK(!ring->push(bad_cont));

    OtlpSpanRecord over_max = make_valid_span(13);
    const char bad_over_max[] = {'\xf4', '\x90', '\x80', '\x80'};
    copy_field(bad_over_max, 4, over_max.http_method, &over_max.http_method_len);
    CHECK(!over_max.valid());
    CHECK(!ring->push(over_max));

    CHECK_EQ(ring->invalid_dropped_total(), 6);
    CHECK(ring->empty());

    // Malformed UTF-8 in service_name fails closed in encode and drain without losing spans
    REQUIRE(ring->push(utf8_span));
    CHECK_EQ(ring->size(), 1);

    CHECK_EQ(encode_otlp_traces_json(bad_lone, 2, &utf8_span, 1, out, 2048), 0);
    CHECK_EQ(encode_otlp_traces_json(bad_surrogate, 3, &utf8_span, 1, out, 2048), 0);

    i64 drained = -1;
    CHECK_EQ(drain_otlp_batch_json(ring.get(), bad_lone, 2, 1, out, 2048, &drained), 0);
    CHECK_EQ(drained, 0);
    CHECK_EQ(ring->size(), 1);

    // Buffered span is still intact and drains cleanly with a valid service_name
    const i64 ok_bytes = drain_otlp_batch_json(ring.get(), valid_svc, 8, 1, out, 2048, &drained);
    CHECK(ok_bytes > 0);
    CHECK_EQ(drained, 1);
    CHECK(ring->empty());
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
