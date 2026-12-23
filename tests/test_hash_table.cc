// Tests for runtime/hash_table.h: the Hash<K, i64> strict non-evicting per-shard
// fixed-capacity table (eBPF BPF_MAP_TYPE_HASH model).
#include "rut/runtime/hash_table.h"
#include "test.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

using namespace rut;

static_assert(HashTable::compute_slot_count(1).value() == 4);
static_assert(HashTable::compute_slot_count(2).value() == 4);
static_assert(HashTable::compute_slot_count(3).value() == 8);
static_assert(HashTable::compute_slot_count(4).value() == 8);
static_assert(HashTable::compute_slot_count(5).value() == 16);
static_assert(HashTable::compute_slot_count(0).value() == 0);
static_assert(HashTable::compute_slot_count(-1).value() == 0);
static_assert(HashTable::compute_slot_count(HashTable::kMaxCapacity + 1).value() == 0);

static_assert(HashTable::compute_stride(HashKeyKind::IP, 0).value() == 24);
static_assert(HashTable::compute_stride(HashKeyKind::I64, 0).value() == 24);
static_assert(HashTable::compute_stride(HashKeyKind::Str, 1).value() == 32);
static_assert(HashTable::compute_stride(HashKeyKind::Str, 8).value() == 32);
static_assert(HashTable::compute_stride(HashKeyKind::Str, 9).value() == 40);
static_assert(HashTable::compute_stride(HashKeyKind::Str, 256).value() == 280);
static_assert(HashTable::compute_stride(HashKeyKind::Str, 0).value() == 0);
static_assert(
    HashTable::compute_stride(HashKeyKind::Str, HashTable::kMaxKeyBytesLimit + 1).value() == 0);

TEST(hash_table, oversized_mmap_request_is_rejected) {
    HashTable t{};
    // 2M entries * 4096B key bytes exceeds 256 MiB per-instance cap.
    CHECK_FALSE(t.init(HashKeyKind::Str, HashTable::kMaxCapacity, 4096, 0x1234u));
    CHECK_EQ(t.storage, nullptr);
    CHECK_EQ(t.count(), 0);
}

TEST(hash_table, int_keys_strict_capacity_no_eviction) {
    HashTable t{};
    REQUIRE(t.init(HashKeyKind::I64, 4, 0, 0x1234u));
    CHECK_EQ(t.slot_count.value(), 8);

    CHECK(t.set_int(10, 100));
    CHECK(t.set_int(20, 200));
    CHECK(t.set_int(30, 300));
    CHECK(t.set_int(40, 400));
    CHECK_EQ(t.count(), 4);

    // Full: new key MUST fail visibly without evicting any existing entry.
    CHECK_FALSE(t.set_int(50, 500));
    CHECK_EQ(t.count(), 4);

    // Updating an existing key at full capacity MUST still succeed.
    CHECK(t.set_int(20, 222));
    CHECK_EQ(t.count(), 4);

    i64 val = 0;
    REQUIRE(t.get_int(10, &val));
    CHECK_EQ(val, 100);
    REQUIRE(t.get_int(20, &val));
    CHECK_EQ(val, 222);
    REQUIRE(t.get_int(30, &val));
    CHECK_EQ(val, 300);
    REQUIRE(t.get_int(40, &val));
    CHECK_EQ(val, 400);
    CHECK_FALSE(t.get_int(50, &val));

    // Delete frees a slot; new key now succeeds.
    CHECK(t.del_int(20));
    CHECK_FALSE(t.del_int(20));
    CHECK_EQ(t.count(), 3);
    CHECK_FALSE(t.get_int(20, &val));

    CHECK(t.set_int(50, 500));
    CHECK_EQ(t.count(), 4);
    REQUIRE(t.get_int(50, &val));
    CHECK_EQ(val, 500);
    t.destroy();
}

TEST(hash_table, str_keys_exact_match_empty_and_length_bounds) {
    HashTable t{};
    REQUIRE(t.init(HashKeyKind::Str, 8, 16, 0xbeefcafeull));

    // Empty string key works cleanly.
    CHECK(t.set_str("", 0, 7));
    i64 val = 0;
    REQUIRE(t.get_str("", 0, &val));
    CHECK_EQ(val, 7);

    // Exact max_key_bytes (16) succeeds; 17 fails visibly without truncating.
    const char k16[17] = "0123456789abcdef";
    const char k17[18] = "0123456789abcdefX";
    CHECK(t.set_str(k16, 16, 160));
    CHECK_FALSE(t.set_str(k17, 17, 170));
    CHECK_FALSE(t.get_str(k17, 17, &val));
    CHECK_FALSE(t.del_str(k17, 17));
    CHECK_FALSE(t.set_str(nullptr, 1, 1));
    CHECK_FALSE(t.set_str(k16, -1, 1));

    // Ensure k16 was NOT overwritten by the rejected k17 attempt.
    REQUIRE(t.get_str(k16, 16, &val));
    CHECK_EQ(val, 160);

    // Keys differing only by length or last byte do not alias.
    CHECK(t.set_str("tenant-a", 8, 1));
    CHECK(t.set_str("tenant-b", 8, 2));
    CHECK(t.set_str("tenant-a\0", 9, 3));
    REQUIRE(t.get_str("tenant-a", 8, &val));
    CHECK_EQ(val, 1);
    REQUIRE(t.get_str("tenant-b", 8, &val));
    CHECK_EQ(val, 2);
    REQUIRE(t.get_str("tenant-a\0", 9, &val));
    CHECK_EQ(val, 3);
    CHECK_EQ(t.count(), 5);
    t.destroy();
}

TEST(hash_table, backward_shift_delete_preserves_clusters_over_churn) {
    HashTable t{};
    // Small table (cap=32, slots=64) to exercise frequent probe clusters & wrap-around.
    REQUIRE(t.init(HashKeyKind::Str, 32, 32, 0x42424242ull));

    // Churn 2,000 insert/delete cycles at near-full capacity.
    for (range_int<0, 65> round; round < 64;) {
        range_int<0, 64> round_index;
        REQUIRE(round_index.try_set(round.value()));
        char buf[32];
        for (range_int<0, 33> slot; slot < 32;) {
            range_int<0, 32> slot_index;
            REQUIRE(slot_index.try_set(slot.value()));
            const auto id = round_index.scaled_by<32>() + slot_index;
            const int n = ::snprintf(buf, sizeof(buf), "k:%" PRId64, id.value());
            REQUIRE(n > 0);
            REQUIRE(range_int{n} < range_constant<sizeof(buf)>().value());
            REQUIRE(t.set_str(buf, n, id.scaled_by<3>().value()));
            REQUIRE(slot.try_set((slot + range_constant<1>()).value()));
        }
        CHECK_EQ(t.count(), 32);

        // Delete odd keys first, verify all even keys remain intact.
        for (range_int<0, 17> half; half < 16;) {
            range_int<0, 16> half_index;
            REQUIRE(half_index.try_set(half.value()));
            const auto id =
                round_index.scaled_by<32>() + half_index.scaled_by<2>() + range_constant<1>();
            const int n = ::snprintf(buf, sizeof(buf), "k:%" PRId64, id.value());
            REQUIRE(n > 0);
            REQUIRE(range_int{n} < range_constant<sizeof(buf)>().value());
            REQUIRE(t.del_str(buf, n));
            REQUIRE(half.try_set((half + range_constant<1>()).value()));
        }
        CHECK_EQ(t.count(), 16);
        for (range_int<0, 17> half; half < 16;) {
            range_int<0, 16> half_index;
            REQUIRE(half_index.try_set(half.value()));
            const auto id = round_index.scaled_by<32>() + half_index.scaled_by<2>();
            const int n = ::snprintf(buf, sizeof(buf), "k:%" PRId64, id.value());
            REQUIRE(n > 0);
            REQUIRE(range_int{n} < range_constant<sizeof(buf)>().value());
            i64 val = 0;
            REQUIRE(t.get_str(buf, n, &val));
            CHECK_EQ(val, id.scaled_by<3>().value());
            REQUIRE(half.try_set((half + range_constant<1>()).value()));
        }

        // Delete remaining even keys; table must return to count == 0.
        for (range_int<0, 17> half; half < 16;) {
            range_int<0, 16> half_index;
            REQUIRE(half_index.try_set(half.value()));
            const auto id = round_index.scaled_by<32>() + half_index.scaled_by<2>();
            const int n = ::snprintf(buf, sizeof(buf), "k:%" PRId64, id.value());
            REQUIRE(n > 0);
            REQUIRE(range_int{n} < range_constant<sizeof(buf)>().value());
            REQUIRE(t.del_str(buf, n));
            REQUIRE(half.try_set((half + range_constant<1>()).value()));
        }
        CHECK_EQ(t.count(), 0);
        REQUIRE(round.try_set((round + range_constant<1>()).value()));
    }
    t.destroy();
}

TEST(hash_table, instance_identity_binds_key_kind) {
    const u64 id_i64 = hash_instance_identity("k", 1, HashKeyKind::I64);
    const u64 id_ip = hash_instance_identity("k", 1, HashKeyKind::IP);
    const u64 id_str = hash_instance_identity("k", 1, HashKeyKind::Str);
    CHECK(id_i64 != id_ip);
    CHECK(id_ip != id_str);
    CHECK(id_i64 != id_str);
    CHECK_EQ(id_i64, hash_instance_identity("k", 1, HashKeyKind::I64));
}

TEST(hash_table, registry_publish_and_reload_birth_generations) {
    hash_registry_set_seed(0x1122334455667788ull);
    const i64 caps1[2] = {64, 128};
    const u64 ids1[2] = {hash_instance_identity("a", 1, HashKeyKind::Str),
                         hash_instance_identity("b", 1, HashKeyKind::IP)};
    const HashKeyKind kinds1[2] = {HashKeyKind::Str, HashKeyKind::IP};
    const i64 maxkb1[2] = {256, 0};
    const int owner_token = 1;

    hash_registry_publish(caps1, ids1, kinds1, maxkb1, 2, &owner_token);
    auto& reg = hash_registry();
    const u64 birth_a_1 = reg.birth_generations[0].load(std::memory_order_acquire);
    const u64 birth_b_1 = reg.birth_generations[1].load(std::memory_order_acquire);
    CHECK(birth_a_1 != 0);
    CHECK(birth_b_1 != 0);

    // Republish with identical slot 0 and resized max_key_bytes on slot 1 ->
    // slot 0 preserves birth, slot 1 gets a new birth.
    const i64 caps2[2] = {64, 256};
    hash_registry_publish(caps2, ids1, kinds1, maxkb1, 2, &owner_token);
    CHECK_EQ(reg.birth_generations[0].load(std::memory_order_acquire), birth_a_1);
    CHECK(reg.birth_generations[1].load(std::memory_order_acquire) != birth_b_1);

    const int wrong_owner = 2;
    CHECK_FALSE(hash_registry_unpublish_if_owner(&wrong_owner));
    CHECK(hash_registry_unpublish_if_owner(&owner_token));
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
