// Tests for runtime/cache_table.h: the Cache<K, i64> per-shard slot table
// (docs/language-card.md, Cache section) — 4-way set-associative, min-value victim,
// seeded mix, mmap'd fixed capacity.
#include "rut/runtime/cache_table.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <atomic>
#include <thread>

using namespace rut;

// A stored hash identifies a key. Only the mixing implementation does arithmetic.
template <typename T>
constexpr bool supports_hash_arithmetic =
    requires(T h) { ++h; } || requires(T h) { h++; } || requires(T h) { --h; } ||
    requires(T h) { h--; } || requires(T h) { h + 1; } || requires(T h) { h - 1; } ||
    requires(T h) { h + h; } || requires(T h) { h - h; };
static_assert(!supports_hash_arithmetic<decltype(CacheTable::Slot::key_hash)>);

static_assert(CacheTable::round_capacity(1u << 31) == (1u << 31));
static_assert(CacheTable::round_capacity((1u << 31) + 1u).value() == (1LL << 32));
static_assert(CacheTable::round_capacity(UINT32_MAX).value() == (1LL << 32));
static_assert(CacheTable::round_capacity(-1) == 0);
static_assert(CacheTable::round_capacity(CacheTable::kMappedSlotEnd) == 0);

TEST(cache_table, capacity_rounds_up_to_pow2_min_4) {
    CHECK_EQ(CacheTable::round_capacity(1).value(), 4u);
    CHECK_EQ(CacheTable::round_capacity(4).value(), 4u);
    CHECK_EQ(CacheTable::round_capacity(5).value(), 8u);
    CHECK_EQ(CacheTable::round_capacity(1024).value(), 1024u);
    CHECK_EQ(CacheTable::round_capacity(100000).value(), 131072u);
}

TEST(cache_table, unrepresentable_rounded_capacity_is_rejected) {
    CacheTable table{};
    REQUIRE(table.init(4, 1));
    CHECK_FALSE(table.init(UINT32_MAX, 1));
    CHECK_EQ(table.slots, nullptr);
    CHECK_EQ(table.slot_count.value(), 0);
    CHECK_EQ(table.set_count.value(), 0);
}

TEST(cache_table, miss_then_set_get_roundtrip_and_update) {
    CacheTable t{};
    REQUIRE(t.init(1024, 0x1234u));
    i64 v = 0;
    CHECK(!t.get(0x0a000001u, &v));
    t.set(0x0a000001u, 42);
    REQUIRE(t.get(0x0a000001u, &v));
    CHECK_EQ(v, 42);
    t.set(0x0a000001u, -7);  // update in place
    REQUIRE(t.get(0x0a000001u, &v));
    CHECK_EQ(v, -7);
    t.destroy();
}

TEST(cache_table, four_way_evicts_min_value_slot) {
    // capacity 4 → exactly one set: every key lands in it.
    CacheTable t{};
    REQUIRE(t.init(4, 0x9999u));
    CHECK_EQ(t.set_count.value(), 1);
    t.set(1, 50);
    t.set(2, 10);  // the min-value entry
    t.set(3, 70);
    t.set(4, 60);
    t.set(5, 80);  // full set → evicts key 2 (value 10)
    i64 v = 0;
    CHECK(!t.get(2, &v));
    REQUIRE(t.get(1, &v));
    CHECK_EQ(v, 50);
    REQUIRE(t.get(3, &v));
    CHECK_EQ(v, 70);
    REQUIRE(t.get(4, &v));
    CHECK_EQ(v, 60);
    REQUIRE(t.get(5, &v));
    CHECK_EQ(v, 80);
    t.destroy();
}

TEST(cache_table, distinct_keys_keep_their_upper_bits) {
    CacheTable table{};
    REQUIRE(table.init(4, 7));
    constexpr u64 low = UINT32_MAX;
    constexpr u64 high = UINT64_MAX;
    table.set(low, 11);
    table.set(high, 22);
    i64 value = 0;
    REQUIRE(table.get(low, &value));
    CHECK_EQ(value, 11);
    REQUIRE(table.get(high, &value));
    CHECK_EQ(value, 22);
    table.destroy();
}

TEST(cache_table, seed_changes_slot_assignment) {
    // The seeded mix must actually depend on the seed (hash-flood defense):
    // some key out of a small sample must map to a different set under a
    // different seed.
    CacheTable a{};
    CacheTable b{};
    REQUIRE(a.init(1024, 0x1111u));
    REQUIRE(b.init(1024, 0x2222u));
    bool any_differs = false;
    for (::safecpp::range_int<1, 66> key; key <= 64 && !any_differs; ++key) {
        const i64 ha = a.set_index(a.hash_key(key.to<unsigned>())).index();
        const i64 hb = b.set_index(b.hash_key(key.to<unsigned>())).index();
        any_differs = ha != hb;
    }
    CHECK(any_differs);
    a.destroy();
    b.destroy();
}

TEST(cache_table, large_set_mask_preserves_low_hash_bits) {
    CacheTable table{};
    const CacheTable::KeyHash most_bits_set{UINT64_MAX};
    CHECK_EQ(table.set_index(most_bits_set).index(), UINT32_MAX);
    REQUIRE(table.set_count.try_set(i64{1} << 29));
    CHECK_EQ(table.set_index(most_bits_set).index(), (1LL << 29) - 1);
    CHECK_EQ(table.set_index({u64{1} << 29}).index(), 0);
}

TEST(cache_table, reinit_resets_state) {
    CacheTable t{};
    REQUIRE(t.init(64, 7));
    t.set(9, 123);
    REQUIRE(t.init(128, 7));  // capacity change → fresh table
    i64 v = 0;
    CHECK(!t.get(9, &v));
    CHECK_EQ(t.slot_count.value(), 128);
    t.destroy();
}

TEST(cache_table, registry_publish_seeds_once) {
    cache_registry_set_seed(0xDEADBEEFu);
    const i64 caps[2] = {64, 128};
    const u64 idents[2] = {cache_instance_identity("a", 1), cache_instance_identity("b", 1)};
    cache_registry_publish(caps, idents, 2);
    auto& reg = cache_registry();
    CHECK_EQ(reg.count.load(std::memory_order_relaxed), 2u);
    CHECK_EQ(reg.capacities[0].load(std::memory_order_relaxed), 64u);
    CHECK_EQ(reg.capacities[1].load(std::memory_order_relaxed), 128u);
    CHECK_EQ(reg.seed.load(std::memory_order_relaxed), 0xDEADBEEFull);
}

TEST(cache_table, owned_publication_only_unpublishes_matching_owner) {
    const i64 caps[1] = {64};
    const u64 identities[1] = {cache_instance_identity("owned", 5)};
    int first_owner = 0;
    int second_owner = 0;

    cache_registry_publish(caps, identities, 1, &first_owner);
    cache_registry_publish(caps, identities, 1, &second_owner);
    CHECK_FALSE(cache_registry_unpublish_if_owner(&first_owner));
    CHECK_EQ(cache_registry().count.load(std::memory_order_acquire), 1u);
    CHECK(cache_registry().owner.load(std::memory_order_acquire) ==
          reinterpret_cast<uintptr_t>(&second_owner));
    CHECK(cache_registry_unpublish_if_owner(&second_owner));
    CHECK_EQ(cache_registry().count.load(std::memory_order_acquire), 0u);
    CHECK_EQ(cache_registry().owner.load(std::memory_order_acquire), uintptr_t{0});
}

TEST(cache_table, malformed_registry_inputs_leave_publication_intact) {
    const i64 caps[] = {64};
    const u64 identities[] = {cache_instance_identity("owned", 5)};
    int owner = 0;
    cache_registry_publish(caps, identities, 1, &owner);
    auto& reg = cache_registry();
    const auto generation = reg.generation.load(std::memory_order_acquire);
    cache_registry_publish(caps, identities, -1);
    cache_registry_publish(nullptr, identities, 1);
    cache_registry_publish(caps, nullptr, 1);
    CHECK_EQ(reg.generation.load(std::memory_order_acquire), generation);
    CHECK_EQ(reg.count.load(std::memory_order_relaxed), 1);
    CHECK_EQ(reg.capacities[0].load(std::memory_order_relaxed), caps[0]);
    CHECK_EQ(reg.owner.load(std::memory_order_relaxed), reinterpret_cast<uintptr_t>(&owner));
    REQUIRE(cache_registry_unpublish_if_owner(&owner));
}

TEST(cache_table, owner_withdrawal_revalidates_under_writer_lock) {
    const i64 caps[1] = {64};
    const u64 identities[1] = {cache_instance_identity("owned", 5)};
    int old_owner = 0;
    int new_owner = 0;
    cache_registry_publish(caps, identities, 1, &old_owner);

    auto& reg = cache_registry();
    cache_registry_lock_writer(reg);
    std::atomic<bool> withdrawal_started{false};
    bool withdrew = true;
    std::thread withdrawal([&] {
        withdrawal_started.store(true, std::memory_order_release);
        withdrew = cache_registry_unpublish_if_owner(&old_owner);
    });
    while (!withdrawal_started.load(std::memory_order_acquire)) {
    }
    cache_registry_publish_locked(reg, caps, identities, 1, &new_owner);
    cache_registry_unlock_writer(reg);
    withdrawal.join();

    CHECK_FALSE(withdrew);
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 1u);
    CHECK(reg.owner.load(std::memory_order_acquire) == reinterpret_cast<uintptr_t>(&new_owner));
    CHECK(cache_registry_unpublish_if_owner(&new_owner));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
