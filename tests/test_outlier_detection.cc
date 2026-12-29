#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/types.h"
#include "rut/runtime/outlier_detection.h"
#include "test.h"

using namespace rut;

namespace {

TEST(outlier_detection, policy_validation_fail_closed) {
    const OutlierPolicy kValid{};
    CHECK(kValid.valid());

    {
        OutlierPolicy p = kValid;
        p.consecutive_5xx = 0;
        CHECK_FALSE(p.valid());
        p.consecutive_5xx = -1;
        CHECK_FALSE(p.valid());
        p.consecutive_5xx = kMaxOutlierConsecutive + 1;
        CHECK_FALSE(p.valid());
    }
    {
        OutlierPolicy p = kValid;
        p.consecutive_gateway_failure = 0;
        CHECK_FALSE(p.valid());
        p.consecutive_gateway_failure = kMaxOutlierConsecutive + 1;
        CHECK_FALSE(p.valid());
    }
    {
        OutlierPolicy p = kValid;
        p.base_ejection_time_ms = 0;
        CHECK_FALSE(p.valid());
        p.base_ejection_time_ms = kMaxOutlierEjectionTimeMs + 1;
        CHECK_FALSE(p.valid());
    }
    {
        OutlierPolicy p = kValid;
        p.base_ejection_time_ms = 30000;
        p.max_ejection_time_ms = 29999;
        CHECK_FALSE(p.valid());
        p.max_ejection_time_ms = kMaxOutlierEjectionTimeMs + 1;
        CHECK_FALSE(p.valid());
    }
    {
        OutlierPolicy p = kValid;
        p.max_ejection_percent = -1;
        CHECK_FALSE(p.valid());
        p.max_ejection_percent = kMaxOutlierEjectionPercent + 1;
        CHECK_FALSE(p.valid());
        p.max_ejection_percent = 0;
        CHECK(p.valid());
        p.max_ejection_percent = 100;
        CHECK(p.valid());
    }

    OutlierPool pool{};
    CHECK_FALSE(pool.initialized());
    CHECK_FALSE(pool.init(kValid, 0));
    CHECK_FALSE(pool.init(kValid, -5));
    CHECK_FALSE(pool.init(kValid, kMaxOutlierHosts + 1));

    OutlierPolicy invalid = kValid;
    invalid.consecutive_5xx = 0;
    CHECK_FALSE(pool.init(invalid, 4));
    CHECK_FALSE(pool.initialized());
    CHECK_FALSE(pool.record_success(0, 1000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1000));
    CHECK_FALSE(pool.is_ejected(0, 1000));
    CHECK_EQ(pool.ejected_count(1000), i64{0});
    CHECK_EQ(pool.healthy_count(1000), i64{0});
    CHECK(pool.host_state(0) == nullptr);
}

TEST(outlier_detection, consecutive_5xx_backoff_unejection_and_recovery) {
    OutlierPolicy policy{};
    policy.consecutive_5xx = 3;
    policy.consecutive_gateway_failure = 5;
    policy.base_ejection_time_ms = 10000;
    policy.max_ejection_time_ms = 25000;
    policy.max_ejection_percent = 50;

    OutlierPool pool{};
    REQUIRE(pool.init(policy, 4));
    CHECK_EQ(pool.host_count(), i64{4});
    CHECK_EQ(pool.healthy_count(1000), i64{4});

    // Two 5xx errors do not eject; a success resets the streak.
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1010));
    REQUIRE(pool.record_success(0, 1020));
    const OutlierHostState* st = pool.host_state(0);
    REQUIRE(st != nullptr);
    CHECK_EQ(st->consecutive_5xx_count, i64{0});
    CHECK_FALSE(pool.is_ejected(0, 1020));

    // Three consecutive 5xx errors trigger 1st ejection: duration = base * 1 = 10000ms.
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 2000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 2010));
    CHECK(pool.record_error(0, OutlierErrorKind::Http5xx, 2020));
    CHECK(pool.is_ejected(0, 2020));
    CHECK(pool.is_ejected(0, 12019));
    CHECK_FALSE(pool.is_ejected(0, 12020));
    CHECK_EQ(pool.ejected_count(12019), i64{1});
    CHECK_EQ(pool.healthy_count(12019), i64{3});
    CHECK_EQ(pool.ejected_count(12020), i64{0});
    CHECK_EQ(pool.healthy_count(12020), i64{4});
    CHECK_EQ(st->ejection_multiplier, i64{1});
    CHECK_EQ(st->ejected_until_ms, i64{12020});

    // Sweep transitions expired host cleanly without resetting multiplier.
    CHECK_EQ(pool.sweep_expired(12020), i64{1});
    CHECK_FALSE(st->ejected);
    CHECK_EQ(st->ejection_multiplier, i64{1});

    // Immediate re-failure triggers 2nd ejection: duration = base * 2 = 20000ms.
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 13000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 13010));
    CHECK(pool.record_error(0, OutlierErrorKind::Http5xx, 13020));
    CHECK_EQ(st->ejection_multiplier, i64{2});
    CHECK_EQ(st->ejected_until_ms, i64{33020});
    CHECK(pool.is_ejected(0, 33019));
    CHECK_FALSE(pool.is_ejected(0, 33020));

    // 3rd ejection: base * 3 = 30000ms, capped at max_ejection_time_ms = 25000ms.
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 34000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 34010));
    CHECK(pool.record_error(0, OutlierErrorKind::Http5xx, 34020));
    CHECK_EQ(st->ejection_multiplier, i64{3});
    CHECK_EQ(st->ejected_until_ms, i64{59020});

    // Healthy recovery after unejection decays multiplier back to 0.
    REQUIRE(pool.record_success(0, 60000));
    CHECK_FALSE(st->ejected);
    CHECK_EQ(st->ejection_multiplier, i64{2});
    REQUIRE(pool.record_success(0, 60010));
    CHECK_EQ(st->ejection_multiplier, i64{1});
    REQUIRE(pool.record_success(0, 60020));
    CHECK_EQ(st->ejection_multiplier, i64{0});
    // Additional successes never underflow multiplier.
    REQUIRE(pool.record_success(0, 60030));
    CHECK_EQ(st->ejection_multiplier, i64{0});
}

TEST(outlier_detection, gateway_failure_and_split_origin_errors) {
    OutlierPolicy combined{};
    combined.consecutive_5xx = 5;
    combined.consecutive_gateway_failure = 2;
    combined.base_ejection_time_ms = 5000;
    combined.max_ejection_time_ms = 50000;
    combined.max_ejection_percent = 50;
    combined.split_external_local_origin_errors = false;

    OutlierPool pool{};
    REQUIRE(pool.init(combined, 4));

    // Two consecutive gateway failures eject host 1 via consecutive_gateway_failure.
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::GatewayFailure, 1000));
    CHECK(pool.record_error(1, OutlierErrorKind::GatewayFailure, 1010));
    CHECK(pool.is_ejected(1, 1010));

    // A regular 5xx breaks a gateway failure streak, while combined mode still counts
    // local-origin failures toward consecutive_5xx.
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1000));
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1010));
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1020));
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1030));
    CHECK(pool.record_error(2, OutlierErrorKind::LocalOriginFailure, 1040));
    CHECK(pool.is_ejected(2, 1040));

    // With split_external_local_origin_errors = true:
    // - External GatewayFailure (502/503/504) still increments consecutive_5xx_count.
    // - LocalOriginFailure (connect/timeout/reset) does NOT increment consecutive_5xx_count.
    OutlierPolicy split{};
    split.consecutive_5xx = 3;
    split.consecutive_gateway_failure = 5;
    split.base_ejection_time_ms = 5000;
    split.max_ejection_time_ms = 50000;
    split.max_ejection_percent = 50;
    split.split_external_local_origin_errors = true;
    REQUIRE(pool.init(split, 4));

    // 3 external GatewayFailure responses eject host 0 via consecutive_5xx (3 < 5).
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::GatewayFailure, 1000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::GatewayFailure, 1010));
    CHECK(pool.record_error(0, OutlierErrorKind::GatewayFailure, 1020));
    CHECK(pool.is_ejected(0, 1020));

    // 3 LocalOriginFailure errors do NOT increment consecutive_5xx_count and do NOT eject.
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::LocalOriginFailure, 1000));
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::LocalOriginFailure, 1010));
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::LocalOriginFailure, 1020));
    const OutlierHostState* local_st = pool.host_state(1);
    REQUIRE(local_st != nullptr);
    CHECK_EQ(local_st->consecutive_5xx_count, i64{0});
    CHECK_EQ(local_st->consecutive_gateway_count, i64{3});
    CHECK_FALSE(pool.is_ejected(1, 1020));

    // 4th and 5th LocalOriginFailure eject host 1 via consecutive_gateway_failure (5).
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::LocalOriginFailure, 1030));
    CHECK(pool.record_error(1, OutlierErrorKind::LocalOriginFailure, 1040));
    CHECK(pool.is_ejected(1, 1040));
}

TEST(outlier_detection, max_ejection_percent_cap_and_envoy_minimum_rule) {
    // 10 hosts with 20% cap -> at most 2 simultaneously ejected.
    OutlierPolicy policy{};
    policy.consecutive_5xx = 2;
    policy.base_ejection_time_ms = 10000;
    policy.max_ejection_time_ms = 60000;
    policy.max_ejection_percent = 20;

    OutlierPool pool{};
    REQUIRE(pool.init(policy, 10));
    CHECK_EQ(pool.max_ejection_limit(), i64{2});

    // Eject host 0 and host 1.
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1000));
    CHECK(pool.record_error(0, OutlierErrorKind::Http5xx, 1001));
    CHECK_FALSE(pool.record_error(1, OutlierErrorKind::Http5xx, 1002));
    CHECK(pool.record_error(1, OutlierErrorKind::Http5xx, 1003));
    CHECK_EQ(pool.ejected_count(1003), i64{2});
    CHECK_EQ(pool.healthy_count(1003), i64{8});

    // Host 2 fails consecutively, but cap (2) prevents ejection.
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1004));
    CHECK_FALSE(pool.record_error(2, OutlierErrorKind::Http5xx, 1005));
    CHECK_FALSE(pool.is_ejected(2, 1005));
    CHECK_EQ(pool.ejected_count(1005), i64{2});

    // Once host 0's ejection expires at 11001, host 2 can be ejected on its next error.
    CHECK(pool.record_error(2, OutlierErrorKind::Http5xx, 11001));
    CHECK_FALSE(pool.is_ejected(0, 11001));
    CHECK(pool.is_ejected(1, 11001));
    CHECK(pool.is_ejected(2, 11001));
    CHECK_EQ(pool.ejected_count(11001), i64{2});

    // 0% cap -> never ejects any host.
    OutlierPolicy zero_cap = policy;
    zero_cap.max_ejection_percent = 0;
    REQUIRE(pool.init(zero_cap, 10));
    CHECK_EQ(pool.max_ejection_limit(), i64{0});
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1000));
    CHECK_FALSE(pool.record_error(0, OutlierErrorKind::Http5xx, 1001));
    CHECK_FALSE(pool.is_ejected(0, 1001));

    // Envoy minimum-1 rule: 5 hosts at 10% -> floor(0.5) == 0, raised to 1 for >= 2 hosts.
    OutlierPolicy small_pool = policy;
    small_pool.max_ejection_percent = 10;
    REQUIRE(pool.init(small_pool, 5));
    CHECK_EQ(pool.max_ejection_limit(), i64{1});
    // Single-host pool at 10% -> 0 (never ejects sole host unless percent == 100).
    REQUIRE(pool.init(small_pool, 1));
    CHECK_EQ(pool.max_ejection_limit(), i64{0});
    small_pool.max_ejection_percent = 100;
    REQUIRE(pool.init(small_pool, 1));
    CHECK_EQ(pool.max_ejection_limit(), i64{1});
}

TEST(outlier_detection, full_256_host_pool_scale) {
    OutlierPolicy policy{};
    policy.consecutive_5xx = 2;
    policy.base_ejection_time_ms = 5000;
    policy.max_ejection_time_ms = 30000;
    policy.max_ejection_percent = 10;  // floor(256 * 10 / 100) = 25

    OutlierPool pool{};
    REQUIRE(pool.init(policy, kMaxOutlierHosts));
    CHECK_EQ(pool.host_count(), kMaxOutlierHosts);
    CHECK_EQ(pool.max_ejection_limit(), i64{25});

    // Trigger 2 errors on every host; only the first 25 should be ejected.
    i64 newly_ejected = 0;
    for (const auto kIdx : checked_index_range<kMaxOutlierHosts>::constant<kMaxOutlierHosts>()) {
        CHECK_FALSE(pool.record_error(kIdx.value(), OutlierErrorKind::Http5xx, 1000));
        if (pool.record_error(kIdx.value(), OutlierErrorKind::Http5xx, 1001)) {
            i64 next = 0;
            REQUIRE(try_sum(newly_ejected, i64{1}, &next));
            newly_ejected = next;
        }
    }

    CHECK_EQ(newly_ejected, i64{25});
    CHECK_EQ(pool.ejected_count(1001), i64{25});
    CHECK_EQ(pool.healthy_count(1001), i64{231});

    // Verify first 25 are ejected and remaining 231 remain healthy.
    for (const auto kIdx : checked_index_range<kMaxOutlierHosts>::constant<kMaxOutlierHosts>()) {
        if (kIdx.value() < 25) {
            CHECK(pool.is_ejected(kIdx.value(), 1001));
        } else {
            CHECK_FALSE(pool.is_ejected(kIdx.value(), 1001));
        }
    }

    // After 5000ms all 25 expire cleanly.
    CHECK_EQ(pool.sweep_expired(6001), i64{25});
    CHECK_EQ(pool.ejected_count(6001), i64{0});
    CHECK_EQ(pool.healthy_count(6001), kMaxOutlierHosts);
}

TEST(outlier_detection, retry_budget_validation_and_storm_protection) {
    const RetryBudgetPolicy kValid{};
    CHECK(kValid.valid());

    {
        RetryBudgetPolicy p = kValid;
        p.budget_percent = -1;
        CHECK_FALSE(p.valid());
        p.budget_percent = kMaxRetryBudgetPercent + 1;
        CHECK_FALSE(p.valid());
    }
    {
        RetryBudgetPolicy p = kValid;
        p.min_retry_concurrency = -1;
        CHECK_FALSE(p.valid());
        p.min_retry_concurrency = kMaxMinRetryConcurrency + 1;
        CHECK_FALSE(p.valid());
    }
    {
        RetryBudgetPolicy p = kValid;
        p.max_retries_per_request = -1;
        CHECK_FALSE(p.valid());
        p.max_retries_per_request = kMaxRetriesPerRequestLimit + 1;
        CHECK_FALSE(p.valid());
    }
    {
        RetryBudgetPolicy p = kValid;
        p.per_try_timeout_ms = 0;
        CHECK_FALSE(p.valid());
        p.per_try_timeout_ms = kMaxPerTryTimeoutMs + 1;
        CHECK_FALSE(p.valid());
    }

    RetryBudget budget{};
    CHECK_FALSE(budget.initialized());
    CHECK_FALSE(budget.try_acquire_retry());

    RetryBudgetPolicy policy{};
    policy.budget_percent = 20;
    policy.min_retry_concurrency = 3;
    policy.max_retries_per_request = 2;
    policy.per_try_timeout_ms = 1000;
    REQUIRE(budget.init(policy));

    // Underflow guards when already at zero.
    budget.end_request();
    budget.release_retry();
    CHECK_EQ(budget.stats().active_requests, i64{0});
    CHECK_EQ(budget.stats().active_retries, i64{0});

    // Low traffic: min_retry_concurrency = 3 allows 3 concurrent retries even with 1 request.
    budget.begin_request();
    CHECK(budget.try_acquire_retry());
    CHECK(budget.try_acquire_retry());
    CHECK(budget.try_acquire_retry());
    CHECK_FALSE(budget.try_acquire_retry());
    CHECK_EQ(budget.stats().active_retries, i64{3});
    CHECK_EQ(budget.stats().retries_allowed_total, i64{3});
    CHECK_EQ(budget.stats().retries_rejected_total, i64{1});

    // Release restores capacity.
    budget.release_retry();
    CHECK(budget.try_acquire_retry());
    CHECK_FALSE(budget.try_acquire_retry());

    // Release all retries and request.
    for (const auto kStep : checked_index_range<4>::constant<4>()) {
        (void)kStep;
        budget.release_retry();
    }
    budget.end_request();
    budget.end_request();  // Extra end_request must not underflow.
    CHECK_EQ(budget.stats().active_requests, i64{0});
    CHECK_EQ(budget.stats().active_retries, i64{0});

    // High traffic: 100 active requests at 20% budget allows 20 concurrent retries.
    for (const auto kReq : checked_index_range<100>::constant<100>()) {
        (void)kReq;
        budget.begin_request();
    }
    CHECK_EQ(budget.stats().active_requests, i64{100});

    for (const auto kRetry : checked_index_range<20>::constant<20>()) {
        (void)kRetry;
        CHECK(budget.try_acquire_retry());
    }
    // 21st concurrent retry exceeds 20% ceiling and is rejected.
    CHECK_FALSE(budget.try_acquire_retry());
    CHECK_EQ(budget.stats().active_retries, i64{20});

    // Releasing one retry allows exactly one more.
    budget.release_retry();
    CHECK(budget.try_acquire_retry());
    CHECK_FALSE(budget.try_acquire_retry());

    // Zero budget and zero min concurrency rejects all retries.
    RetryBudgetPolicy strict{};
    strict.budget_percent = 0;
    strict.min_retry_concurrency = 0;
    REQUIRE(budget.init(strict));
    budget.begin_request();
    CHECK_FALSE(budget.try_acquire_retry());
    CHECK_EQ(budget.stats().retries_allowed_total, i64{0});
    CHECK_EQ(budget.stats().retries_rejected_total, i64{1});
}

}  // namespace

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
