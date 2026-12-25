#include "rut/common/mapped_unique.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "test_buffer.h"

using namespace rut;

TEST(h1_routing_path, bounded_owned_storage_and_pool_exhaustion) {
    SlicePool pool;
    REQUIRE(pool.init(1, 0).has_value());
    auto conn = rut::make_mapped<Connection>();
    conn->reset();
    u8 input[512]{};
    conn->recv_buf.bind(input, sizeof(input));
    static constexpr char kLong[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    constexpr auto kLength = sizeof(kLong) - 1;
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kLong), kLength), kLength);
    __builtin_memcpy(conn->req_path, kLong, 62);
    conn->req_path_canon = {conn->req_path, 62};
    const Str canonical{reinterpret_cast<const char*>(input), kLength};
    SliceLease held = pool.alloc_lease();
    REQUIRE(held);
    CHECK_FALSE(retain_h1_routing_path(*conn, canonical, &pool));
    CHECK(conn->h1_routing_path.empty());
    held.release(pool);
    REQUIRE(retain_h1_routing_path(*conn, canonical, &pool));
    CHECK(conn->h1_routing_path);
    CHECK(conn->req_path_canon.eq(canonical));
    __builtin_memset(input, 'x', kLength);
    CHECK(conn->req_path_canon.eq(lit_str(kLong)));
    conn->req_path_canon = {};
    conn->h1_routing_path.release(pool);
    SliceLease recovered = pool.alloc_lease();
    REQUIRE(recovered);
    recovered.release(pool);

    // A long query with a short path keeps the embedded snapshot and needs no
    // pool slice, even while every slice is already borrowed.
    conn->recv_buf.reset();
    static constexpr char kShort[] = "short?long-query";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kShort), sizeof(kShort) - 1),
               sizeof(kShort) - 1);
    __builtin_memcpy(conn->req_path, "short", 5);
    conn->req_path_canon = {conn->req_path, 5};
    SliceLease exhausted = pool.alloc_lease();
    REQUIRE(exhausted);
    CHECK(retain_h1_routing_path(*conn, {reinterpret_cast<const char*>(input), 5}, &pool));
    CHECK(conn->h1_routing_path.empty());
    exhausted.release(pool);
    CHECK_FALSE(retain_h1_routing_path(*conn, {kLong, kLength}, &pool));
    CHECK(conn->h1_routing_path.empty());

    conn->req_path_canon = {};
    CHECK(retain_h1_routing_path(*conn, {}, nullptr));
    CHECK_FALSE(retain_h1_routing_path(*conn, {"", 0}, nullptr));
    conn->req_path_canon = {conn->req_path, 0};
    CHECK(retain_h1_routing_path(*conn, {"", 0}, nullptr));
    conn->req_path_canon = {};
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
