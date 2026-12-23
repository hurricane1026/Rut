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

TEST(gauge_table, registry_birth_follows_identity_and_capacity) {
    const u64 id_a = gauge_instance_identity("gauge-a", 7);
    const u64 id_b = gauge_instance_identity("gauge-b", 7);
    const u64 id_c = gauge_instance_identity("gauge-c", 7);
    const int owner = 3;
    const i64 initial_caps[] = {4, 8};
    const u64 initial_ids[] = {id_a, id_b};
    gauge_registry_publish(initial_caps, initial_ids, 2, &owner);
    auto& reg = gauge_registry();
    const u64 birth_a = reg.birth_generations[0].load(std::memory_order_acquire);
    const u64 birth_b = reg.birth_generations[1].load(std::memory_order_acquire);

    const i64 reordered_caps[] = {8, 16, 4};
    const u64 reordered_ids[] = {id_b, id_c, id_a};
    gauge_registry_publish(reordered_caps, reordered_ids, 3, &owner);
    const u64 birth_b_reordered = reg.birth_generations[0].load(std::memory_order_acquire);
    const u64 birth_c = reg.birth_generations[1].load(std::memory_order_acquire);
    const u64 birth_a_reordered = reg.birth_generations[2].load(std::memory_order_acquire);
    CHECK_EQ(birth_b_reordered, birth_b);
    CHECK_EQ(birth_a_reordered, birth_a);
    CHECK(birth_c != 0);
    CHECK(birth_c != birth_a);
    CHECK(birth_c != birth_b);

    const i64 resized_caps[] = {8, 16, 5};
    gauge_registry_publish(resized_caps, reordered_ids, 3, &owner);
    const u64 birth_a_resized = reg.birth_generations[2].load(std::memory_order_acquire);
    CHECK(birth_a_resized != birth_a);

    const i64 only_b_caps[] = {8};
    const u64 only_b_ids[] = {id_b};
    gauge_registry_publish(only_b_caps, only_b_ids, 1, &owner);
    const i64 readded_caps[] = {8, 4};
    const u64 readded_ids[] = {id_b, id_a};
    gauge_registry_publish(readded_caps, readded_ids, 2, &owner);
    CHECK(reg.birth_generations[1].load(std::memory_order_acquire) != birth_a);
    CHECK(gauge_registry_unpublish_if_owner(&owner));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
