#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/trace_context.h"
#include "test.h"

using namespace rut;

namespace {

template <i64 N>
bool bytes_eq(const u8 (&a)[N], const u8 (&b)[N]) {
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        if (i.at(a) != i.at(b)) return false;
    }
    return true;
}

template <i64 N>
bool bytes_all_zero(const u8 (&a)[N]) {
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        if (i.at(a) != 0) return false;
    }
    return true;
}

template <size_t N>
    requires(N > 0 && N - 1 <= size_t{INT64_MAX})
bool parse_lit(const char (&lit)[N], TraceParent& out) {
    return parse_traceparent(lit, lit_str(lit).len.value(), out);
}

template <size_t N>
    requires(N > 0 && N - 1 <= size_t{INT64_MAX})
bool validate_ts_lit(const char (&lit)[N]) {
    return validate_tracestate(lit, lit_str(lit).len.value());
}

template <size_t N>
    requires(N <= size_t{INT64_MAX})
bool validate_ts_bytes(const char (&bytes)[N]) {
    constexpr auto length = range_int<0, kI64ExclusiveEnd>::template constant<N>();
    return validate_tracestate(bytes, length.value());
}

}  // namespace

TEST(trace_context, parse_and_format_v0_round_trip) {
    constexpr char kHeader[] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    TraceParent tp{};
    CHECK(parse_lit(kHeader, tp));
    CHECK_EQ(tp.version, u8{0x00});
    CHECK_EQ(tp.trace_flags, u8{0x01});
    CHECK(tp.sampled());

    const u8 expected_trace_id[kTraceIdBytes] = {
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
    const u8 expected_parent_id[kParentIdBytes] = {
        0x00,
        0xf0,
        0x67,
        0xaa,
        0x0b,
        0xa9,
        0x02,
        0xb7,
    };
    CHECK(bytes_eq(tp.trace_id, expected_trace_id));
    CHECK(bytes_eq(tp.parent_id, expected_parent_id));

    char formatted[kTraceParentBufferSize]{};
    CHECK_EQ(format_traceparent(tp, formatted), kTraceParentLength);
    CHECK(rut::test::str_eq(formatted, kHeader));

    // Unsampled v0 traceparent
    constexpr char kUnsampled[] = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
    TraceParent tp2{};
    CHECK(parse_lit(kUnsampled, tp2));
    CHECK(!tp2.sampled());
    CHECK_EQ(tp2.trace_flags, u8{0x00});
    CHECK_EQ(format_traceparent(tp2, formatted), kTraceParentLength);
    CHECK(rut::test::str_eq(formatted, kUnsampled));
}

TEST(trace_context, reject_malformed_traceparent) {
    TraceParent sentinel{};
    sentinel.version = 0x00;
    sentinel.trace_id[0] = 0xaa;
    sentinel.parent_id[0] = 0xbb;
    sentinel.trace_flags = 0x01;

    TraceParent out = sentinel;

    // Null / empty / short / long for v0
    CHECK(!parse_traceparent(nullptr, 55, out));
    CHECK(!parse_traceparent("", 0, out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", out));

    // Uppercase hex is strictly forbidden by W3C spec
    CHECK(!parse_lit("00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067aa0ba902b7-01", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A", out));
    CHECK(!parse_lit("0A-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", out));

    // Non-hex characters
    CHECK(!parse_lit("00-4gf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", out));

    // Missing or misplaced dashes
    CHECK(!parse_lit("00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01", out));
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01", out));

    // All-zero trace-id
    CHECK(!parse_lit("00-00000000000000000000000000000000-00f067aa0ba902b7-01", out));

    // All-zero parent-id
    CHECK(!parse_lit("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", out));

    // Version ff is always invalid
    CHECK(!parse_lit("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", out));
    CHECK(!parse_lit("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", out));

    // Output must remain unmodified on failure
    CHECK_EQ(out.version, sentinel.version);
    CHECK(bytes_eq(out.trace_id, sentinel.trace_id));
    CHECK(bytes_eq(out.parent_id, sentinel.parent_id));
    CHECK_EQ(out.trace_flags, sentinel.trace_flags);
}

TEST(trace_context, future_version_forward_compatibility) {
    TraceParent tp{};

    // Version 01 with exact 55 bytes
    CHECK(parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", tp));
    CHECK_EQ(tp.version, u8{0x01});
    CHECK(tp.sampled());

    // Version 01 with "-extra" suffix
    TraceParent tp_ext{};
    CHECK(
        parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-future-field", tp_ext));
    CHECK_EQ(tp_ext.version, u8{0x01});
    CHECK(!tp_ext.sampled());
    CHECK(bytes_eq(tp_ext.trace_id, tp.trace_id));
    CHECK(bytes_eq(tp_ext.parent_id, tp.parent_id));

    // Version fe with "-x"
    TraceParent tp_fe{};
    CHECK(parse_lit("fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x", tp_fe));
    CHECK_EQ(tp_fe.version, u8{0xfe});

    // Version 01 with 56 chars not starting with '-' MUST be rejected
    TraceParent rejected{};
    CHECK(!parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x", rejected));
    CHECK(!parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01_extra", rejected));
}

TEST(trace_context, format_rejects_invalid_struct) {
    char buf[kTraceParentBufferSize]{};
    TraceParent tp{};
    tp.version = 0x00;
    tp.trace_id[0] = 0x01;
    tp.parent_id[0] = 0x01;
    CHECK_EQ(format_traceparent(tp, nullptr), 0);

    TraceParent zero_trace = tp;
    zero_trace.trace_id[0] = 0x00;
    CHECK_EQ(format_traceparent(zero_trace, buf), 0);

    TraceParent zero_parent = tp;
    zero_parent.parent_id[0] = 0x00;
    CHECK_EQ(format_traceparent(zero_parent, buf), 0);

    TraceParent bad_ver = tp;
    bad_ver.version = 0xff;
    CHECK_EQ(format_traceparent(bad_ver, buf), 0);
}

TEST(trace_context, generate_root_traceparent) {
    TraceParent sampled_tp{};
    CHECK(generate_root_traceparent(true, sampled_tp));
    CHECK_EQ(sampled_tp.version, kTraceVersionV0);
    CHECK(sampled_tp.sampled());
    CHECK_EQ(sampled_tp.trace_flags, kTraceFlagSampled);
    CHECK(!bytes_all_zero(sampled_tp.trace_id));
    CHECK(!bytes_all_zero(sampled_tp.parent_id));

    char formatted[kTraceParentBufferSize]{};
    CHECK_EQ(format_traceparent(sampled_tp, formatted), kTraceParentLength);
    TraceParent reparsed{};
    CHECK(parse_traceparent(formatted, kTraceParentLength, reparsed));
    CHECK(bytes_eq(reparsed.trace_id, sampled_tp.trace_id));
    CHECK(bytes_eq(reparsed.parent_id, sampled_tp.parent_id));
    CHECK_EQ(reparsed.trace_flags, sampled_tp.trace_flags);

    TraceParent unsampled_tp{};
    CHECK(generate_root_traceparent(false, unsampled_tp));
    CHECK_EQ(unsampled_tp.version, kTraceVersionV0);
    CHECK(!unsampled_tp.sampled());
    CHECK_EQ(unsampled_tp.trace_flags, u8{0x00});
    CHECK(!bytes_all_zero(unsampled_tp.trace_id));
    CHECK(!bytes_all_zero(unsampled_tp.parent_id));
    CHECK(!bytes_eq(sampled_tp.trace_id, unsampled_tp.trace_id));
}

TEST(trace_context, derive_child_traceparent) {
    TraceParent incoming{};
    CHECK(parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext", incoming));

    TraceParent child{};
    CHECK(derive_child_traceparent(incoming, child));
    CHECK_EQ(child.version, kTraceVersionV0);
    CHECK(bytes_eq(child.trace_id, incoming.trace_id));
    CHECK_EQ(child.trace_flags, incoming.trace_flags);
    CHECK(!bytes_all_zero(child.parent_id));
    CHECK(!bytes_eq(child.parent_id, incoming.parent_id));

    // In-place aliasing (&incoming == &out) must also work cleanly
    const u8 orig_parent[kParentIdBytes] = {
        child.parent_id[0],
        child.parent_id[1],
        child.parent_id[2],
        child.parent_id[3],
        child.parent_id[4],
        child.parent_id[5],
        child.parent_id[6],
        child.parent_id[7],
    };
    CHECK(derive_child_traceparent(child, child));
    CHECK(bytes_eq(child.trace_id, incoming.trace_id));
    CHECK(!bytes_all_zero(child.parent_id));
    CHECK(!bytes_eq(child.parent_id, orig_parent));

    // Reject invalid incoming struct
    const TraceParent kInvalid{};
    CHECK(!derive_child_traceparent(kInvalid, child));

    // Unsupported/reserved flag bits from future versions are cleared when emitting v00
    TraceParent future_sampled{};
    CHECK(parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03-ext", future_sampled));
    CHECK_EQ(future_sampled.trace_flags, u8{0x03});
    TraceParent child_sampled{};
    CHECK(derive_child_traceparent(future_sampled, child_sampled));
    CHECK_EQ(child_sampled.version, kTraceVersionV0);
    CHECK_EQ(child_sampled.trace_flags, kTraceFlagSampled);
    CHECK(child_sampled.sampled());

    TraceParent future_unsampled{};
    CHECK(
        parse_lit("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02-ext", future_unsampled));
    CHECK_EQ(future_unsampled.trace_flags, u8{0x02});
    TraceParent child_unsampled{};
    CHECK(derive_child_traceparent(future_unsampled, child_unsampled));
    CHECK_EQ(child_unsampled.version, kTraceVersionV0);
    CHECK_EQ(child_unsampled.trace_flags, u8{0x00});
    CHECK(!child_unsampled.sampled());
}

TEST(trace_context, propagate_or_generate_traceparent) {
    constexpr char kValid[] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    TraceParent parsed{};
    CHECK(parse_lit(kValid, parsed));

    TraceParent propagated{};
    CHECK(propagate_or_generate_traceparent(kValid, kTraceParentLength, false, propagated));
    CHECK_EQ(propagated.version, kTraceVersionV0);
    CHECK(bytes_eq(propagated.trace_id, parsed.trace_id));
    CHECK_EQ(propagated.trace_flags, parsed.trace_flags);
    CHECK(!bytes_eq(propagated.parent_id, parsed.parent_id));

    // Missing header -> fresh root with default_sampled=true
    TraceParent root_missing{};
    CHECK(propagate_or_generate_traceparent(nullptr, 0, true, root_missing));
    CHECK_EQ(root_missing.version, kTraceVersionV0);
    CHECK(root_missing.sampled());
    CHECK(!bytes_all_zero(root_missing.trace_id));
    CHECK(!bytes_all_zero(root_missing.parent_id));

    // Malformed header -> fresh root with default_sampled=false
    constexpr char kBad[] = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
    TraceParent root_bad{};
    CHECK(propagate_or_generate_traceparent(kBad, kTraceParentLength, false, root_bad));
    CHECK_EQ(root_bad.version, kTraceVersionV0);
    CHECK(!root_bad.sampled());
    CHECK(!bytes_all_zero(root_bad.trace_id));
    CHECK(!bytes_all_zero(root_bad.parent_id));
}

TEST(trace_context, validate_tracestate_valid_cases) {
    // Empty and OWS-only
    CHECK(validate_tracestate("", 0));
    CHECK(validate_tracestate(nullptr, 0));
    CHECK(validate_ts_lit("   \t  "));

    // Single and multiple members with OWS around commas
    CHECK(validate_ts_lit("rojo=00f067aa0ba902b7"));
    CHECK(validate_ts_lit("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"));
    CHECK(validate_ts_lit("  rojo=00f067aa0ba902b7 , \t congo=t61rcWkgMzE  "));

    // Empty list-members ignored per W3C spec
    CHECK(validate_ts_lit(",rojo=1,,congo=2,"));

    // Multi-tenant keys (tenant may start with digit or lcalpha, system starts with lcalpha)
    CHECK(validate_ts_lit("tenant@vendor=val_123"));
    CHECK(validate_ts_lit("123tenant_a-b*c/d@sys_1-2*3/4=value with spaces!~"));

    // Exactly 32 members
    char buf[kMaxTraceStateBytes]{};
    range_int<0, kMaxTraceStateBytes + 1> pos{};
    for (const auto i :
         checked_index_range<kMaxTraceStateMembers>::constant<kMaxTraceStateMembers>()) {
        if (i.value() > 0) {
            range_int<0, kMaxTraceStateBytes> idx;
            REQUIRE(idx.try_set(pos.value()));
            idx.at(buf) = ',';
            REQUIRE(pos.try_set((pos + range_constant<1>()).value()));
        }
        const auto tens = i.divided_by<10>();
        const auto ones = bounded_remainder<10>(i.to_u64());
        const char entry[5] = {
            'k',
            (range_constant<'0'>() + tens).to<char>(),
            (range_constant<'0'>() + ones).to<char>(),
            '=',
            'v',
        };
        for (const auto j : checked_index_range<5>::constant<5>()) {
            range_int<0, kMaxTraceStateBytes> idx;
            REQUIRE(idx.try_set(pos.value()));
            idx.at(buf) = j.at(entry);
            REQUIRE(pos.try_set((pos + range_constant<1>()).value()));
        }
    }
    CHECK(validate_tracestate(buf, pos.value()));
}

TEST(trace_context, validate_tracestate_reject_invalid_cases) {
    // Null with non-zero length, negative length
    CHECK(!validate_tracestate(nullptr, 5));
    CHECK(!validate_tracestate("a=1", -1));

    // > 512 bytes
    char over_limit[kMaxTraceStateBytes + 1]{};
    over_limit[0] = 'a';
    over_limit[1] = '=';
    for (const auto i :
         checked_index_range<kMaxTraceStateBytes - 1>::constant<kMaxTraceStateBytes - 1>()) {
        const auto idx = i + range_constant<2>();
        over_limit[idx.index()] = 'x';
    }
    CHECK(!validate_tracestate(over_limit, kMaxTraceStateBytes + 1));

    // Duplicate keys
    CHECK(!validate_ts_lit("rojo=1,congo=2,rojo=3"));
    CHECK(!validate_ts_lit("t@v=1,t@v=2"));

    // > 32 members (33 members)
    char too_many[kMaxTraceStateBytes]{};
    range_int<0, kMaxTraceStateBytes + 1> pos{};
    for (const auto i : checked_index_range<33>::constant<33>()) {
        if (i.value() > 0) {
            range_int<0, kMaxTraceStateBytes> idx;
            REQUIRE(idx.try_set(pos.value()));
            idx.at(too_many) = ',';
            REQUIRE(pos.try_set((pos + range_constant<1>()).value()));
        }
        const auto tens = i.divided_by<10>();
        const auto ones = bounded_remainder<10>(i.to_u64());
        const char entry[5] = {
            'k',
            (range_constant<'0'>() + tens).to<char>(),
            (range_constant<'0'>() + ones).to<char>(),
            '=',
            '1',
        };
        for (const auto j : checked_index_range<5>::constant<5>()) {
            range_int<0, kMaxTraceStateBytes> idx;
            REQUIRE(idx.try_set(pos.value()));
            idx.at(too_many) = j.at(entry);
            REQUIRE(pos.try_set((pos + range_constant<1>()).value()));
        }
    }
    CHECK(!validate_tracestate(too_many, pos.value()));

    // Missing '=', empty key, empty value, extra '=' in value
    CHECK(!validate_ts_lit("novalue"));
    CHECK(!validate_ts_lit("=val"));
    CHECK(!validate_ts_lit("key="));
    CHECK(!validate_ts_lit("key=   "));
    CHECK(!validate_ts_lit("key=a=b"));

    // Invalid key characters (uppercase, leading digit on simple key, leading digit on system-id,
    // multiple '@')
    CHECK(!validate_ts_lit("Key=1"));
    CHECK(!validate_ts_lit("1key=1"));
    CHECK(!validate_ts_lit("tenant@1vendor=1"));
    CHECK(!validate_ts_lit("a@b@c=1"));
    CHECK(!validate_ts_lit("@vendor=1"));
    CHECK(!validate_ts_lit("tenant@=1"));
    CHECK(!validate_ts_lit("key =1"));

    // System-id > 14 chars
    CHECK(!validate_ts_lit("t@abcdefghijklmno=1"));
    // System-id == 14 chars is valid
    CHECK(validate_ts_lit("t@abcdefghijklmn=1"));

    // Invalid value characters (control chars, DEL 0x7f, non-ASCII 0x80, tab inside value)
    const char ctrl_val[] = {'a', '=', 'x', '\x1f', 'y'};
    CHECK(!validate_ts_bytes(ctrl_val));
    const char del_val[] = {'a', '=', 'x', '\x7f', 'y'};
    CHECK(!validate_ts_bytes(del_val));
    const char hi_val[] = {'a', '=', '\x80'};
    CHECK(!validate_ts_bytes(hi_val));
    const char tab_val[] = {'a', '=', 'x', '\t', 'y'};
    CHECK(!validate_ts_bytes(tab_val));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
