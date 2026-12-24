#include "rut/runtime/rate_limit.h"
#include "rut/runtime/route_table.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

using namespace rut;

// These distinct keys collide in the current 8192-slot table. Keeping the
// regression inputs fixed makes a change to collision behavior observable.
static constexpr u64 kFirst = 1;
static constexpr u64 kCollision = 131;

TEST(rate_limit_table, colliding_key_cannot_reset_an_active_bucket) {
    RateLimiter limiter{};
    REQUIRE(limiter.allow_key(kFirst, 10, 20, 1000));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<16>::constant<16>()) {
        CHECK(!limiter.allow_key(kCollision, 10, 20, 1000));
    }
    // Exactly two tokens from the original burst remain.
    CHECK(limiter.allow_key(kFirst, 10, 20, 1000));
    CHECK(limiter.allow_key(kFirst, 10, 20, 1000));
    CHECK(!limiter.allow_key(kFirst, 10, 20, 1000));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<16>::constant<16>()) {
        CHECK(!limiter.allow_key(kCollision, 10, 20, 1000));
        CHECK(!limiter.allow_key(kFirst, 10, 20, 1000));
    }
}

TEST(rate_limit_table, colliding_slot_reusable_only_after_full_recovery) {
    RateLimiter limiter{};
    REQUIRE(limiter.allow_key(kFirst, 10, 20, 1000));
    REQUIRE(limiter.allow_key(kFirst, 10, 20, 1000));
    REQUIRE(limiter.allow_key(kFirst, 10, 20, 1000));
    CHECK(!limiter.allow_key(kCollision, 10, 20, 1029));
    CHECK(limiter.allow_key(kCollision, 10, 20, 1030));
    CHECK(limiter.allow_key(kCollision, 10, 20, 1030));
    CHECK(limiter.allow_key(kCollision, 10, 20, 1030));
    CHECK(!limiter.allow_key(kCollision, 10, 20, 1030));
    CHECK(!limiter.allow_key(kFirst, 10, 20, 1030));
}

TEST(rate_limit_table, disabled_rule_does_not_replace_bucket_and_reset_releases_it) {
    RateLimiter limiter{};
    REQUIRE(limiter.allow_key(kFirst, 10, 0, 1000));
    CHECK(limiter.allow_key(kCollision, 0, 0, 1000));
    CHECK(!limiter.allow_key(kFirst, 10, 0, 1000));
    limiter.reset();
    CHECK(limiter.allow_key(kCollision, 10, 0, 1000));
    CHECK(!limiter.allow_key(kCollision, 10, 0, 1000));
}

TEST(rate_limit_table, wide_rule_id_is_domain_separated_from_truncated_values) {
    RouteEntry route{};
    route.path[0] = '/';
    route.path_len = 1;
    const u64 route_id = rate_limit_route_id(route);
    RateLimitRule small{};
    small.max = 7;
    small.window_sec = 11;
    small.burst = 13;
    small.emit_interval_us = rate_limit_emit_interval_us(7, 11);
    small.tau_us = test::checked_test_product<size_t>(12, small.emit_interval_us);
    RateLimitRule wide = small;
    constexpr i64 kWide = 4294967296;
    wide.max = kWide;
    wide.window_sec = kWide;
    wide.burst = kWide;
    wide.emit_interval_us = rate_limit_emit_interval_us(wide.max, wide.window_sec);
    range_int<0, __int128_t{INT64_MAX} + 1> wide_intervals;
    REQUIRE(wide_intervals.try_set(test::checked_test_difference<i64>(wide.burst, 1)));
    wide.tau_us =
        test::checked_test_product<size_t>(wide_intervals.to_u64(), wide.emit_interval_us);
    CHECK_EQ(rate_limit_rule_id(route_id, small, 0), 16933613909111333229ull);
    CHECK(rate_limit_rule_id(route_id, small, 0) != rate_limit_rule_id(route_id, wide, 0));
    RateLimitRule low = wide;
    low.max = 0;
    low.window_sec = 0;
    low.burst = 0;
    CHECK(rate_limit_rule_id(route_id, wide, 0) != rate_limit_rule_id(route_id, low, 0));
}

TEST(rate_limit_table, negative_rule_append_is_rejected_without_mutation) {
    RateLimitRuleSet rules{};
    REQUIRE(rules.add_rule(7, 11, 13) == 0);
    const RateLimitRule before = rules.rules[0];
    CHECK(rules.add_rule(-1, 11, 13) < 0);
    CHECK_EQ(rules.count, 1u);
    CHECK(rate_limit_rule_identity_equal(before, rules.rules[0]));
}

TEST(rate_limit_table, header_name_identity_folds_only_ascii_uppercase) {
    for (const auto value : ::safecpp::checked_index_range<256>::constant<256>()) {
        range_int<0, 256> byte;
        REQUIRE(byte.try_set(value.value()));
        const i64 expected = value.value() >= 'A' && value.value() <= 'Z'
                                 ? test::checked_test_sum<i64>(value.value(), ('a' - 'A'))
                                 : value.value();
        CHECK_EQ(rate_limit_header_name_lower(byte.to<u8>()), expected);
    }

    RateLimitRule upper{};
    RateLimitRule lower{};
    REQUIRE(upper.key.add(RateLimitKeyKind::Header, "X-\x80", 3));
    REQUIRE(lower.key.add(RateLimitKeyKind::Header, "x-\x80", 3));
    CHECK(rate_limit_rule_identity_equal(upper, lower));
    CHECK_EQ(rate_limit_rule_id(123, upper, 0), rate_limit_rule_id(123, lower, 0));
    upper.key.comps[0].kind = RateLimitKeyKind::Query;
    lower.key.comps[0].kind = RateLimitKeyKind::Query;
    CHECK_FALSE(rate_limit_rule_identity_equal(upper, lower));
    CHECK(rate_limit_rule_id(123, upper, 0) != rate_limit_rule_id(123, lower, 0));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
