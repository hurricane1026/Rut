// Tests for runtime/gauge_table.h: the Gauge exact indexed per-shard concurrency
// counter (eBPF BPF_MAP_TYPE_ARRAY model).
#include "rut/runtime/gauge_table.h"
#include "test.h"

using namespace rut;

TEST(gauge_table, init_bounds_and_acquire_release_semantics) {
    GaugeTable g{};
    CHECK_FALSE(g.init(0));
    CHECK_FALSE(g.init(-1));
    CHECK_FALSE(g.init(GaugeTable::kMaxCapacity + 1));

    REQUIRE(g.init(4));
    i64 v = -1;
    REQUIRE(g.get(0, &v));
    CHECK_EQ(v, 0);
    CHECK_FALSE(g.get(-1, &v));
    CHECK_FALSE(g.get(4, &v));

    CHECK(g.try_acquire(1, 2));
    CHECK(g.try_acquire(1, 2));
    CHECK_FALSE(g.try_acquire(1, 2));  // at limit
    CHECK_FALSE(g.try_acquire(1, 0));  // invalid limit
    CHECK_FALSE(g.try_acquire(4, 2));  // out of range
    REQUIRE(g.get(1, &v));
    CHECK_EQ(v, 2);

    g.release(1);
    REQUIRE(g.get(1, &v));
    CHECK_EQ(v, 1);
    CHECK(g.try_acquire(1, 2));
    g.release(1);
    g.release(1);
    g.release(1);  // clamped at 0, never negative
    REQUIRE(g.get(1, &v));
    CHECK_EQ(v, 0);
    g.destroy();
}

TEST(gauge_table, registry_publish_and_owner_withdrawal) {
    const i64 caps1[2] = {16, 32};
    const u64 ids1[2] = {gauge_instance_identity("up", 2), gauge_instance_identity("rt", 2)};
    const int owner = 1;
    gauge_registry_publish(caps1, ids1, 2, &owner);
    auto& reg = gauge_registry();
    const u64 b0 = reg.birth_generations[0].load(std::memory_order_acquire);
    const u64 b1 = reg.birth_generations[1].load(std::memory_order_acquire);
    CHECK(b0 != 0);
    CHECK(b1 != 0);

    const i64 caps2[2] = {16, 64};
    gauge_registry_publish(caps2, ids1, 2, &owner);
    CHECK_EQ(reg.birth_generations[0].load(std::memory_order_acquire), b0);
    CHECK(reg.birth_generations[1].load(std::memory_order_acquire) != b1);

    const int other = 2;
    CHECK_FALSE(gauge_registry_unpublish_if_owner(&other));
    CHECK(gauge_registry_unpublish_if_owner(&owner));
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
