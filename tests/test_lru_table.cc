#include "rut/runtime/lru_table.h"
#include "test.h"

using namespace rut;

TEST(lru_table, expired_mru_displaced_before_live_lru) {
    LruTable t;
    REQUIRE(t.init(2, 1, 1, 10, 42));
    REQUIRE(t.set("A", 1, "a", 1, 0));
    REQUIRE(t.set("B", 1, "b", 1, 5));
    char out = 0;
    i64 len = 0;
    REQUIRE(t.get("A", 1, 9, &out, 1, &len));
    REQUIRE(t.set("C", 1, "c", 1, 10));
    CHECK_FALSE(t.get("A", 1, 10, &out, 1, &len));
    REQUIRE(t.get("B", 1, 10, &out, 1, &len));
    CHECK_EQ(out, 'b');
    CHECK_EQ(t.resident_count(), 2);
}

TEST(lru_table, promote_without_extending_and_renew_on_overwrite) {
    LruTable t;
    REQUIRE(t.init(2, 1, 1, 10, 99));
    REQUIRE(t.set("A", 1, "a", 1, 0));
    REQUIRE(t.set("B", 1, "b", 1, 1));
    char out = 0;
    i64 len = 0;
    REQUIRE(t.get("A", 1, 2, &out, 1, &len));
    REQUIRE(t.set("C", 1, "c", 1, 3));
    CHECK_EQ(t.value_size("B", 1, 3), -1);
    REQUIRE(t.set("A", 1, "x", 1, 5));
    REQUIRE(t.get("A", 1, 10, &out, 1, &len));
    CHECK_EQ(out, 'x');
    CHECK_EQ(t.resident_count(), 2);
    CHECK_FALSE(t.remove("C", 1, 13));
    CHECK_EQ(t.resident_count(), 1);
    CHECK_EQ(t.value_size("A", 1, 14), 1);
    CHECK_FALSE(t.get("A", 1, 15, &out, 1, &len));
    CHECK_EQ(t.resident_count(), 0);
}

TEST(lru_table, capacity_one_empty_keys_and_reuse) {
    LruTable t;
    REQUIRE(t.init(1, 1, 1, 1, 7));
    REQUIRE(t.set(nullptr, 0, nullptr, 0, 0));
    i64 len = -1;
    REQUIRE(t.get(nullptr, 0, 0, nullptr, 0, &len));
    CHECK_EQ(len, 0);
    REQUIRE(t.set("A", 1, "x", 1, 0));
    CHECK_EQ(t.value_size(nullptr, 0, 0), -1);
    CHECK(t.remove("A", 1, 0));
    CHECK_FALSE(t.remove("A", 1, 0));
    REQUIRE(t.set("B", 1, "y", 1, 1));
    CHECK_EQ(t.value_size("B", 1, 2), -1);
    CHECK_EQ(t.resident_count(), 0);
    REQUIRE(t.set("C", 1, "z", 1, 2));
    CHECK_EQ(t.resident_count(), 1);
}

TEST(lru_table, owned_binary_keys_and_values_at_maximum_size) {
    LruTable t;
    REQUIRE(t.init(2, 4096, 16384, 10, 19));
    char key[4096]{};
    char value[16384]{};
    key[4095] = 'K';
    value[16383] = 'V';
    REQUIRE(t.set(key, sizeof(key), value, sizeof(value), 0));
    key[4095] = 'L';
    value[16383] = 'W';
    REQUIRE(t.set(key, sizeof(key), value, sizeof(value), 1));
    key[4095] = 'K';
    REQUIRE_EQ(t.value_size(key, sizeof(key), 2), 16384);
    i64 len = 0;
    REQUIRE(t.get(key, sizeof(key), 2, value, sizeof(value), &len));
    CHECK_EQ(len, 16384);
    CHECK_EQ(value[16383], 'V');
    CHECK_EQ(value[0], 0);
    value[16383] = 'Z';
    REQUIRE(t.get(key, sizeof(key), 2, value, sizeof(value), &len));
    CHECK_EQ(value[16383], 'V');
    key[4095] = 'L';
    REQUIRE(t.get(key, sizeof(key), 2, value, sizeof(value), &len));
    CHECK_EQ(value[16383], 'W');
}

TEST(lru_table, rejected_operations_preserve_data_and_recency) {
    LruTable t;
    REQUIRE(t.init(2, 1, 2, 10, 42));
    REQUIRE(t.set("A", 1, "aa", 2, 3));
    REQUIRE(t.set("B", 1, "bb", 2, 4));
    i64 len = 33;
    char out[2] = {'x', 'y'};
    CHECK_FALSE(t.set("A", 1, "a", 1, 3));
    CHECK_FALSE(t.set("A", 1, "aaa", 3, 4));
    CHECK_FALSE(t.set("A", 1, nullptr, 1, 4));
    CHECK_FALSE(t.set("C", 1, "z", -1, 4));
    CHECK_FALSE(t.set(nullptr, 1, "z", 1, 4));
    CHECK_FALSE(t.set("CC", 2, "z", 1, 4));
    CHECK_FALSE(t.set("C", -1, "z", 1, 4));
    CHECK_FALSE(t.set("C", 1, "z", 1, INT64_MAX));
    CHECK_FALSE(t.get("A", 1, 3, out, 2, &len));
    CHECK_FALSE(t.remove("B", 1, 2));
    CHECK_FALSE(t.get("A", 1, 4, out, 1, &len));
    CHECK_FALSE(t.get("A", 1, 4, nullptr, 2, &len));
    CHECK_FALSE(t.get("A", 1, 4, out, -1, &len));
    CHECK_FALSE(t.get("A", 1, 4, out, 2, nullptr));
    CHECK_EQ(len, 33);
    CHECK_EQ(out[0], 'x');
    CHECK_EQ(out[1], 'y');
    CHECK_EQ(t.value_size("A", 1, 4), 2);
    REQUIRE(t.set("C", 1, "z", 1, 4));
    CHECK_EQ(t.value_size("A", 1, 4), -1);
    REQUIRE(t.get("B", 1, 4, out, 2, &len));
    CHECK_EQ(len, 2);
    CHECK_EQ(out[0], 'b');
    CHECK_EQ(out[1], 'b');
}

TEST(lru_table, mapping_limits_lifetime_and_clock_boundaries) {
    LruTable t;
    CHECK_FALSE(t.set("", 0, "", 0, 0));
    CHECK_FALSE(t.init(0, 1, 1, 1, 42));
    CHECK_FALSE(t.init(1, 0, 1, 1, 42));
    CHECK_FALSE(t.init(1, 1, 0, 1, 42));
    CHECK_FALSE(t.init(1, 4097, 1, 1, 42));
    CHECK_FALSE(t.init(1, 1, 16385, 1, 42));
    CHECK_FALSE(t.init(1, 1, 1, 0, 42));
    CHECK_FALSE(t.init(1, 1, 1, -1, 42));
    // Both mappings individually fit the budget, their sum does not.
    CHECK_FALSE(t.init(16384, 1, 16300, 1, 42));
    REQUIRE(t.init(1, 1, 1, INT64_MAX, 42));
    CHECK_FALSE(t.set("A", 1, "x", 1, -1));
    REQUIRE(t.set("A", 1, "x", 1, 0));
    CHECK_FALSE(t.init(2, 2, 2, 3, 99));
    CHECK_FALSE(t.set("B", 1, "y", 1, 1));
    CHECK_EQ(t.value_size("A", 1, INT64_MAX - 1), 1);
    CHECK_EQ(t.value_size("A", 1, INT64_MAX), -1);
    t.destroy();
    t.destroy();
    CHECK_FALSE(t.remove("A", 1, 0));
    REQUIRE(t.init(2, 1, 1, 1, 99));
    CHECK(t.set("A", 1, "x", 1, 0));
}

// Scan a small reference set instead of relying on hash slots or list links.
// Each action gets a distinct timestamp, so all expiry and access ties are avoided.
TEST(lru_table, churn_matches_reference) {
    LruTable t;
    REQUIRE(t.init(7, 1, 1, 23, 123));
    struct Record {
        bool present = false;
        i64 used = 0;
        i64 expires = 0;
        char value = 0;
    } records[19]{};
    range_int<0, 20> count;
    for (range_int<1, 20002> step; step <= 20000; ++step) {
        const u64 bits = HashTable::mix_u64(step.to_u64(), 17);
        const auto index = bounded_remainder<19>(bits);
        const char key = index.to<char>();
        auto& record = index.at(records);
        const i64 now = step.value();
        const auto action = bounded_remainder<5>(shift_right_bits<8u>(bits));
        if (action < 3) {
            if (!record.present && count == 7) {
                Record* oldest = nullptr;
                Record* expired = nullptr;
                for (auto& candidate : records) {
                    if (!candidate.present) continue;
                    if (!oldest || candidate.used < oldest->used) oldest = &candidate;
                    if (candidate.expires <= now &&
                        (!expired || candidate.expires < expired->expires))
                        expired = &candidate;
                }
                REQUIRE(oldest != nullptr);
                (expired ? expired : oldest)->present = false;
            }
            const char value = bounded_remainder<128>(shift_right_bits<16u>(bits)).to<char>();
            REQUIRE(t.set(&key, 1, &value, 1, now));
            record = {true, now, (step + range_constant<23>()).value(), value};
        } else {
            const bool hit = record.present && record.expires > now;
            if (action == 3) {
                char out = 0;
                i64 length = -1;
                REQUIRE_EQ(t.get(&key, 1, now, &out, 1, &length), hit);
                if (hit) {
                    REQUIRE_EQ(out, record.value);
                    REQUIRE_EQ(length, 1);
                    record.used = now;
                } else
                    record.present = false;
            } else {
                REQUIRE_EQ(t.remove(&key, 1, now), hit);
                record.present = false;
            }
        }
        count = {};
        for (const auto& item : records) {
            if (item.present) REQUIRE(count.try_increment());
        }
        REQUIRE_EQ(t.resident_count(), count.value());
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
