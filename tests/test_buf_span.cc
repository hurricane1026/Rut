#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/buf_span.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/slice_lease.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

#include <stdint.h>
#include <string.h>

using namespace rut;

namespace {
struct RecvTag {};
}  // namespace

TEST(buf_span, capture_resolve_and_epoch_invalidation) {
    u8 backing[64]{};
    static constexpr char kSample[] = "GET /items/42 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    constexpr i64 kSampleLen = 45;
    memcpy(backing, kSample, kSampleLen);

    BufferEpoch epoch{};
    CHECK_EQ(epoch.current(), 1);

    const Str kTarget{reinterpret_cast<const char*>(backing + 4), 9};
    BufSpan<RecvTag> span = BufSpan<RecvTag>::invalid();
    CHECK_FALSE(span.valid());
    REQUIRE(BufSpan<RecvTag>::try_capture(backing, kSampleLen, epoch.current(), kTarget, &span));
    CHECK(span.valid());
    CHECK_EQ(span.offset, 4);
    CHECK_EQ(span.len, 9);
    CHECK_EQ(span.epoch, 1);

    // Valid resolve at matching epoch.
    Str resolved{};
    REQUIRE(span.resolve(backing, kSampleLen, epoch.current(), &resolved));
    CHECK_EQ(resolved.len.value(), 9);
    CHECK_EQ(memcmp(resolved.ptr, "/items/42", 9), 0);

    // Shrinking the buffer below offset + len fails closed.
    CHECK_FALSE(span.resolve(backing, 12, epoch.current(), &resolved));
    CHECK(resolved.ptr == nullptr);
    CHECK_EQ(resolved.len.value(), 0);

    // Advancing the buffer epoch invalidates all prior spans.
    REQUIRE(epoch.advance());
    CHECK_EQ(epoch.current(), 2);
    CHECK_FALSE(span.resolve(backing, kSampleLen, epoch.current(), &resolved));
    CHECK(resolved.ptr == nullptr);
    const Str kEmpty = span.view_or_empty(backing, kSampleLen, epoch.current());
    CHECK(kEmpty.ptr == nullptr);
    CHECK_EQ(kEmpty.len.value(), 0);

    // Unrelated external literal cannot be captured into backing.
    static constexpr char kExternal[] = "/static/literal";
    const Str kExt{kExternal, 15};
    BufSpan<RecvTag> rejected{};
    CHECK_FALSE(
        BufSpan<RecvTag>::try_capture(backing, kSampleLen, epoch.current(), kExt, &rejected));
    CHECK_FALSE(rejected.valid());
}

TEST(buf_span, buffer_epoch_exhaustion_fails_closed) {
    BufferEpoch epoch{INT64_MAX};
    CHECK_FALSE(epoch.advance());
    CHECK_EQ(epoch.current(), 0);

    u8 backing[16]{};
    const Str kView{reinterpret_cast<const char*>(backing), 4};
    BufSpan<RecvTag> span{};
    CHECK_FALSE(BufSpan<RecvTag>::try_capture(backing, 16, epoch.current(), kView, &span));
    CHECK_FALSE(span.valid());
}

TEST(buf_span, reanchor_str_within_preserves_literals_and_fails_closed_on_truncation) {
    u8 old_buf[32]{};
    u8 new_buf[32]{};
    static constexpr char kOldBytes[] = "header-value-from-old-buf";
    static constexpr char kNewBytes[] = "header-value-from-new-buf";
    memcpy(old_buf, kOldBytes, sizeof(kOldBytes));
    memcpy(new_buf, kNewBytes, sizeof(kNewBytes));

    // View inside old_buf is safely re-anchored into new_buf.
    Str in_buf{reinterpret_cast<const char*>(old_buf + 7), 5};
    CHECK(reanchor_str_within(old_buf, 25, new_buf, 25, &in_buf));
    CHECK_EQ(in_buf.ptr, reinterpret_cast<const char*>(new_buf + 7));
    CHECK_EQ(memcmp(in_buf.ptr, "value", 5), 0);

    // External literal is untouched (no UB pointer comparison).
    static constexpr char kLiteral[] = "static-literal";
    Str external{kLiteral, 14};
    CHECK(reanchor_str_within(old_buf, 25, new_buf, 25, &external));
    CHECK_EQ(external.ptr, kLiteral);
    CHECK_EQ(external.len.value(), 14);

    // Truncated destination fails closed and clears the dangling view.
    Str truncated{reinterpret_cast<const char*>(old_buf + 10), 10};
    CHECK_FALSE(reanchor_str_within(old_buf, 25, new_buf, 15, &truncated));
    CHECK(truncated.ptr == nullptr);
    CHECK_EQ(truncated.len.value(), 0);

    // Null destination fails closed when view was inside old_buf.
    Str null_dst{reinterpret_cast<const char*>(old_buf + 2), 4};
    CHECK_FALSE(reanchor_str_within(old_buf, 25, nullptr, 25, &null_dst));
    CHECK(null_dst.ptr == nullptr);
    CHECK_EQ(null_dst.len.value(), 0);
}

TEST(buf_span, connection_reanchor_overrides_and_mutations_fail_closed) {
    Connection conn{};
    conn.reset();

    u8 old_buf[64]{};
    u8 new_buf[64]{};
    static constexpr char kWire[] = "/v2/ordersX-Traceabc123";
    memcpy(old_buf, kWire, sizeof(kWire));
    memcpy(new_buf, kWire, sizeof(kWire));

    static constexpr char kStaticName[] = "X-Static";
    static constexpr char kStaticVal[] = "pinned";

    conn.req_path_override = Str{reinterpret_cast<const char*>(old_buf), 10};
    conn.req_header_overrides[0].name = Str{reinterpret_cast<const char*>(old_buf + 10), 7};
    conn.req_header_overrides[0].value = Str{reinterpret_cast<const char*>(old_buf + 17), 6};
    conn.req_header_overrides[1].name = Str{kStaticName, 8};
    conn.req_header_overrides[1].value = Str{kStaticVal, 6};
    conn.req_header_override_count = 2;

    conn.resp_header_mutations[0].name = Str{kStaticName, 8};
    conn.resp_header_mutations[0].value = Str{reinterpret_cast<const char*>(old_buf + 17), 6};
    conn.resp_header_mutations[0].mode = ConnectionBase::RespHeaderMutationMode::Set;
    conn.resp_header_mutations[1].name = Str{reinterpret_cast<const char*>(old_buf + 10), 7};
    conn.resp_header_mutations[1].value = Str{reinterpret_cast<const char*>(old_buf + 17), 6};
    conn.resp_header_mutations[1].mode = ConnectionBase::RespHeaderMutationMode::Add;
    conn.resp_header_mutation_count = 2;

    conn.reanchor_request_overrides(old_buf, 23, new_buf);
    conn.reanchor_response_mutations(old_buf, 23, new_buf);

    CHECK_FALSE(conn.req_header_override_overflow);
    CHECK_FALSE(conn.resp_header_mutation_overflow);
    CHECK_EQ(conn.req_path_override.ptr, reinterpret_cast<const char*>(new_buf));
    CHECK_EQ(conn.req_path_override.len.value(), 10);
    CHECK_EQ(conn.req_header_overrides[0].name.ptr, reinterpret_cast<const char*>(new_buf + 10));
    CHECK_EQ(conn.req_header_overrides[0].name.len.value(), 7);
    CHECK_EQ(conn.req_header_overrides[0].value.ptr, reinterpret_cast<const char*>(new_buf + 17));
    CHECK_EQ(conn.req_header_overrides[0].value.len.value(), 6);
    CHECK_EQ(conn.req_header_overrides[1].name.ptr, kStaticName);
    CHECK_EQ(conn.req_header_overrides[1].name.len.value(), 8);
    CHECK_EQ(conn.req_header_overrides[1].value.ptr, kStaticVal);
    CHECK_EQ(conn.req_header_overrides[1].value.len.value(), 6);
    CHECK_EQ(conn.resp_header_mutations[0].name.ptr, kStaticName);
    CHECK_EQ(conn.resp_header_mutations[0].name.len.value(), 8);
    CHECK_EQ(conn.resp_header_mutations[0].value.ptr, reinterpret_cast<const char*>(new_buf + 17));
    CHECK_EQ(conn.resp_header_mutations[0].value.len.value(), 6);
    CHECK_EQ(conn.resp_header_mutations[1].name.ptr, reinterpret_cast<const char*>(new_buf + 10));
    CHECK_EQ(conn.resp_header_mutations[1].name.len.value(), 7);
    CHECK_EQ(conn.resp_header_mutations[1].value.ptr, reinterpret_cast<const char*>(new_buf + 17));
    CHECK_EQ(conn.resp_header_mutations[1].value.len.value(), 6);

    // Null destination must fail closed via overflow flags and clear pointers.
    conn.reanchor_request_overrides(new_buf, 23, nullptr);
    conn.reanchor_response_mutations(new_buf, 23, nullptr);
    CHECK(conn.req_header_override_overflow);
    CHECK(conn.resp_header_mutation_overflow);
    CHECK(conn.req_path_override.ptr == nullptr);
    CHECK_EQ(conn.req_path_override.len.value(), 0);
    CHECK(conn.req_header_overrides[0].name.ptr == nullptr);
    CHECK_EQ(conn.req_header_overrides[0].name.len.value(), 0);
    CHECK(conn.req_header_overrides[0].value.ptr == nullptr);
    CHECK_EQ(conn.req_header_overrides[0].value.len.value(), 0);
    CHECK_EQ(conn.req_header_overrides[1].name.ptr, kStaticName);
    CHECK_EQ(conn.req_header_overrides[1].name.len.value(), 8);
    CHECK_EQ(conn.req_header_overrides[1].value.ptr, kStaticVal);
    CHECK_EQ(conn.req_header_overrides[1].value.len.value(), 6);
    CHECK_EQ(conn.resp_header_mutations[0].name.ptr, kStaticName);
    CHECK_EQ(conn.resp_header_mutations[0].name.len.value(), 8);
    CHECK(conn.resp_header_mutations[0].value.ptr == nullptr);
    CHECK_EQ(conn.resp_header_mutations[0].value.len.value(), 0);
    CHECK(conn.resp_header_mutations[1].name.ptr == nullptr);
    CHECK_EQ(conn.resp_header_mutations[1].name.len.value(), 0);
    CHECK(conn.resp_header_mutations[1].value.ptr == nullptr);
    CHECK_EQ(conn.resp_header_mutations[1].value.len.value(), 0);
}

TEST(buf_span, http2_conn_slice_slots_release_cleanly) {
    SlicePool pool{};
    REQUIRE(pool.init(4).has_value());
    Http2Conn h2{};
    h2.init();

    SliceLease first = pool.alloc_lease();
    if (!first) {
        FAIL("expected first slice lease");
        pool.destroy();
        return;
    }
    SliceLease second = pool.alloc_lease();
    if (!second) {
        first.release(pool);
        FAIL("expected second slice lease");
        pool.destroy();
        return;
    }
    CHECK_EQ(range_int{pool.in_use()}.value(), 2);

    h2.jit_outbound_slice.store_into_empty(first.transfer());
    h2.jit_outbound_pool = &pool;
    h2.jit_queued_slice.store_into_empty(second.transfer());
    h2.jit_queued_pool = &pool;

    CHECK_FALSE(h2.jit_outbound_slice.empty());
    CHECK_FALSE(h2.jit_queued_slice.empty());

    h2_clear_outbound(h2);
    CHECK(h2.jit_outbound_slice.empty());
    CHECK(h2.jit_queued_slice.empty());
    CHECK_EQ(range_int{pool.in_use()}.value(), 0);
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
