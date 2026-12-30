// Unit tests for Peak EWMA + Power-of-Two-Choices (P2C) load balancer.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/peak_ewma.h"
#include "test.h"

namespace {

struct SplitMixSeqTag {};

// Deterministic SplitMix64 PRNG for reproducible P2C traffic simulations.
rut::u64 next_rng(rut::u64& state) {
    rut::WrapSeq<SplitMixSeqTag, rut::u64> seq{state};
    seq.advance(0x9e3779b97f4a7c15ULL);
    state = seq.raw();
    rut::ModularBits<rut::u64> z{state};
    z = (z ^ z.shift_right<30u>()) * rut::ModularBits<rut::u64>{0xbf58476d1ce4e5b9ULL};
    z = (z ^ z.shift_right<27u>()) * rut::ModularBits<rut::u64>{0x94d049bb133111ebULL};
    return (z ^ z.shift_right<31u>()).bits();
}

}  // namespace

// === Config validation (fail-closed) ===

TEST(peak_ewma, config_validation_fail_closed) {
    rut::PeakEwmaPool pool;
    CHECK(!pool.initialized());
    CHECK_EQ(pool.host_count(), 0);
    CHECK_EQ(pool.select_p2c(0, 1, 2), -1);
    CHECK_EQ(pool.ewma_rtt_us(0), 0);
    CHECK_EQ(pool.inflight(0), 0);
    CHECK_EQ(pool.load_cost(0, 0), 0);

    // Invalid decay windows.
    rut::PeakEwmaConfig bad_decay_low{};
    bad_decay_low.decay_window_us = rut::kMinPeakEwmaDecayWindowUs - 1;
    CHECK(!pool.init(bad_decay_low, 4));
    CHECK(!pool.initialized());

    rut::PeakEwmaConfig bad_decay_zero{};
    bad_decay_zero.decay_window_us = 0;
    CHECK(!pool.init(bad_decay_zero, 4));

    rut::PeakEwmaConfig bad_decay_neg{};
    bad_decay_neg.decay_window_us = -5'000;
    CHECK(!pool.init(bad_decay_neg, 4));

    rut::PeakEwmaConfig bad_decay_high{};
    bad_decay_high.decay_window_us = rut::kMaxPeakEwmaDecayWindowUs + 1;
    CHECK(!pool.init(bad_decay_high, 4));

    // Invalid default RTT.
    rut::PeakEwmaConfig bad_rtt_zero{};
    bad_rtt_zero.default_rtt_us = 0;
    CHECK(!pool.init(bad_rtt_zero, 4));

    rut::PeakEwmaConfig bad_rtt_high{};
    bad_rtt_high.default_rtt_us = rut::kMaxPeakEwmaRttUs + 1;
    CHECK(!pool.init(bad_rtt_high, 4));

    // Invalid host counts.
    rut::PeakEwmaConfig good{};
    CHECK(!pool.init(good, 0));
    CHECK(!pool.init(good, -1));
    CHECK(!pool.init(good, rut::kMaxPeakEwmaHosts + 1));

    // Valid init succeeds.
    CHECK(pool.init(good, 4));
    CHECK(pool.initialized());
    CHECK_EQ(pool.host_count(), 4);

    // Re-init with invalid config fails closed and clears initialized state.
    CHECK(!pool.init(bad_decay_low, 4));
    CHECK(!pool.initialized());
    CHECK_EQ(pool.select_p2c(0, 1, 2), -1);
}

// === Pure-integer decay weight properties ===

TEST(peak_ewma, decay_weight_monotonic_and_accurate) {
    constexpr rut::i64 kTau = 10'000'000;  // 10s
    CHECK_EQ(rut::peak_ewma_decay_weight(0, kTau), rut::kPeakEwmaWeightScale);
    CHECK_EQ(rut::peak_ewma_decay_weight(-1'000, kTau), rut::kPeakEwmaWeightScale);
    CHECK_EQ(rut::peak_ewma_decay_weight(kTau * 16, kTau), 0);
    CHECK_EQ(rut::peak_ewma_decay_weight(INT64_MAX, kTau), 0);

    // Invalid decay window returns 0.
    CHECK_EQ(rut::peak_ewma_decay_weight(1'000, 0), 0);
    CHECK_EQ(rut::peak_ewma_decay_weight(1'000, rut::kMaxPeakEwmaDecayWindowUs + 1), 0);

    // At dt == tau, exp(-1) * 65536 ~= 24109.
    const rut::i64 w_tau = rut::peak_ewma_decay_weight(kTau, kTau);
    CHECK(w_tau >= 24'000 && w_tau <= 24'250);

    // At dt == 2 * tau, exp(-2) * 65536 ~= 8869.
    const rut::i64 w_2tau = rut::peak_ewma_decay_weight(kTau * 2, kTau);
    CHECK(w_2tau >= 8'800 && w_2tau <= 8'950);

    // Monotonically non-increasing across [0, 16 * tau].
    rut::i64 prev = rut::kPeakEwmaWeightScale;
    for (const auto step : ::safecpp::checked_index_range<1601>::constant<1601>()) {
        const auto dt = step.scaled_by<kTau / 100>();
        const rut::i64 w = rut::peak_ewma_decay_weight(dt.value(), kTau);
        CHECK(w >= 0 && w <= rut::kPeakEwmaWeightScale);
        CHECK(w <= prev);
        prev = w;
    }
    CHECK_EQ(prev, 0);
}

// === Peak EWMA spike & smooth decay ===

TEST(peak_ewma, peak_jump_and_smooth_decay) {
    rut::PeakEwmaConfig cfg{};
    cfg.decay_window_us = 10'000'000;  // 10s
    cfg.default_rtt_us = 10'000;       // 10ms

    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 2));

    // Unobserved host reports default_rtt_us.
    CHECK_EQ(pool.ewma_rtt_us(0), 10'000);
    CHECK_EQ(pool.load_cost(0, 0), 10'000);

    // First observation replaces default RTT directly.
    pool.on_request_start(0);
    pool.on_request_complete(0, 5'000, 1'000'000);
    CHECK_EQ(pool.ewma_rtt_us(0), 5'000);
    CHECK_EQ(pool.inflight(0), 0);

    // Sudden latency spike immediately jumps EWMA to the peak (100ms).
    pool.on_request_start(0);
    pool.on_request_complete(0, 100'000, 1'100'000);
    CHECK_EQ(pool.ewma_rtt_us(0), 100'000);

    // Subsequent low RTT decays smoothly over decay_window_us.
    // After 1 * tau (10s) with sample 5'000:
    //   expected ~= 0.3679 * 100'000 + 0.6321 * 5'000 ~= 39'948.
    pool.on_request_start(0);
    pool.on_request_complete(0, 5'000, 11'100'000);
    const rut::i64 after_one_tau = pool.ewma_rtt_us(0);
    CHECK(after_one_tau >= 39'500 && after_one_tau <= 40'500);

    // Continued low RTT samples decay monotonically toward 5'000.
    rut::i64 prev_rtt = after_one_tau;
    for (const auto step : ::safecpp::checked_index_range<10>::constant<10>()) {
        const auto now = rut::range_constant<11'100'000>() +
                         (step + rut::range_constant<1>()).scaled_by<5'000'000>();
        pool.on_request_start(0);
        pool.on_request_complete(0, 5'000, now.value());
        const rut::i64 cur = pool.ewma_rtt_us(0);
        CHECK(cur <= prev_rtt);
        CHECK(cur >= 5'000);
        prev_rtt = cur;
    }
    CHECK(prev_rtt < 6'000);
}

// === High-throughput sub-resolution completion intervals preserve decay ===

TEST(peak_ewma, high_throughput_sub_resolution_decay) {
    rut::PeakEwmaConfig cfg{};
    cfg.decay_window_us = 10'000'000;  // 10s
    cfg.default_rtt_us = 10'000;

    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 1));

    // Initial 100ms spike at t = 0.
    pool.on_request_start(0);
    pool.on_request_complete(0, 100'000, 0);
    CHECK_EQ(pool.ewma_rtt_us(0), 100'000);

    // 100,000 low-latency completions (5ms) spaced 100us apart (total 10s == 1 decay window).
    // Expected: 100'000 * exp(-1) + 5'000 * (1 - exp(-1)) ~= 39'948us.
    for (const auto step : ::safecpp::checked_index_range<100'000>::constant<100'000>()) {
        const auto now = (step + rut::range_constant<1>()).scaled_by<100>();
        pool.on_request_start(0);
        pool.on_request_complete(0, 5'000, now.value());
    }
    const rut::i64 decayed = pool.ewma_rtt_us(0);
    CHECK(decayed >= 35'000 && decayed <= 45'000);
}

// === Idle decay vs active inflight cost ===

TEST(peak_ewma, idle_decay_and_active_inflight_cost) {
    constexpr rut::i64 kDecayWindowUs = 10'000'000;
    constexpr rut::i64 kHorizonNowUs = 1'000'000 + 16 * kDecayWindowUs;
    rut::PeakEwmaConfig cfg{};
    cfg.decay_window_us = kDecayWindowUs;
    cfg.default_rtt_us = 10'000;

    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 1));

    pool.on_request_start(0);
    pool.on_request_complete(0, 50'000, 1'000'000);
    CHECK_EQ(pool.load_cost(0, 1'000'000), 50'000);

    // When idle (inflight == 0), load_cost decays toward 1us over time.
    const rut::i64 cost_1tau = pool.load_cost(0, 11'000'000);
    CHECK(cost_1tau >= 18'000 && cost_1tau <= 19'000);
    const rut::i64 cost_horizon = pool.load_cost(0, kHorizonNowUs);
    CHECK_EQ(cost_horizon, rut::kMinPeakEwmaRttUs);

    // When inflight > 0, RTT does NOT decay toward 1us and cost multiplies by (inflight + 1).
    pool.on_request_start(0);
    pool.on_request_start(0);
    CHECK_EQ(pool.inflight(0), 2);
    CHECK_EQ(pool.load_cost(0, kHorizonNowUs), 150'000);
}

// === Inflight accounting & underflow guard ===

TEST(peak_ewma, inflight_accounting_and_cancel) {
    rut::PeakEwmaConfig cfg{};
    cfg.default_rtt_us = 12'000;
    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 2));

    // Underflow guard at 0.
    pool.on_request_cancel(0);
    CHECK_EQ(pool.inflight(0), 0);
    pool.on_request_complete(0, 4'000, 100'000);
    CHECK_EQ(pool.inflight(0), 0);
    CHECK_EQ(pool.ewma_rtt_us(0), 4'000);

    // Start + cancel decrements inflight without polluting RTT or observed state.
    pool.on_request_start(1);
    pool.on_request_start(1);
    CHECK_EQ(pool.inflight(1), 2);
    pool.on_request_cancel(1);
    CHECK_EQ(pool.inflight(1), 1);
    pool.on_request_cancel(1);
    CHECK_EQ(pool.inflight(1), 0);
    pool.on_request_cancel(1);  // saturates at 0
    CHECK_EQ(pool.inflight(1), 0);
    // Host 1 remains unobserved with default RTT.
    CHECK_EQ(pool.ewma_rtt_us(1), 12'000);
    CHECK_EQ(pool.load_cost(1, 999'000'000), 12'000);

    // Out-of-bounds indices are safe no-ops.
    pool.on_request_start(-1);
    pool.on_request_start(2);
    pool.on_request_complete(-1, 1'000, 1'000);
    pool.on_request_complete(2, 1'000, 1'000);
    pool.on_request_cancel(-1);
    pool.on_request_cancel(2);
    CHECK_EQ(pool.inflight(-1), 0);
    CHECK_EQ(pool.inflight(2), 0);
    CHECK_EQ(pool.ewma_rtt_us(-1), 0);
    CHECK_EQ(pool.ewma_rtt_us(2), 0);
    CHECK_EQ(pool.load_cost(-1, 0), 0);
    CHECK_EQ(pool.load_cost(2, 0), 0);
}

// === P2C selection: edge cases (0 and 1 eligible), eligible mask, weights ===

TEST(peak_ewma, p2c_eligibility_and_weights) {
    rut::PeakEwmaConfig cfg{};
    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 4));

    // 0 eligible hosts -> -1.
    const bool none_eligible[4] = {false, false, false, false};
    CHECK_EQ(pool.select_p2c(0, 1, 2, none_eligible, nullptr), -1);

    // All non-positive weights -> -1.
    const rut::i64 zero_weights[4] = {0, -5, 0, 0};
    CHECK_EQ(pool.select_p2c(0, 1, 2, nullptr, zero_weights), -1);

    // 1 eligible host -> always returns that host.
    const bool only_host_2[4] = {false, false, true, false};
    for (const auto step : ::safecpp::checked_index_range<32>::constant<32>()) {
        const auto ra = step.scaled_by<17>() + rut::range_constant<3>();
        const auto rb = step.scaled_by<31>() + rut::range_constant<7>();
        CHECK_EQ(pool.select_p2c(0, ra.to_u64(), rb.to_u64(), only_host_2, nullptr), 2);
    }

    // Eligible mask skips unhealthy/ejected hosts completely.
    const bool mask_0_3[4] = {true, false, false, true};
    // Make host 1 super fast, but it is ineligible.
    pool.on_request_complete(1, 100, 1'000);
    pool.on_request_complete(0, 5'000, 1'000);
    pool.on_request_complete(3, 20'000, 1'000);
    for (const auto step : ::safecpp::checked_index_range<32>::constant<32>()) {
        const auto next_step = step + rut::range_constant<1>();
        const rut::i64 picked =
            pool.select_p2c(1'000, step.to_u64(), next_step.to_u64(), mask_0_3, nullptr);
        CHECK_EQ(picked, 0);
    }

    // Weights: higher weight lowers effective cost (cost / weight).
    rut::PeakEwmaPool weighted_pool;
    REQUIRE(weighted_pool.init(cfg, 2));
    weighted_pool.on_request_complete(0, 10'000, 1'000);
    weighted_pool.on_request_complete(1, 20'000, 1'000);
    // Without weights, host 0 (10ms) beats host 1 (20ms).
    CHECK_EQ(weighted_pool.select_p2c(1'000, 0, 0, nullptr, nullptr), 0);
    // With weight[1] = 4 and weight[0] = 1:
    //   host 0 effective cost = 10'000 / 1 = 10'000
    //   host 1 effective cost = 20'000 / 4 = 5'000 -> host 1 wins!
    const rut::i64 weights[2] = {1, 4};
    CHECK_EQ(weighted_pool.select_p2c(1'000, 0, 0, nullptr, weights), 1);
    CHECK_EQ(weighted_pool.select_p2c(1'000, 1, 0, nullptr, weights), 1);

    // Deterministic tie-breaking: equal effective cost picks the first sampled host (rand_a),
    // preventing systematic bias toward lower host indices under uniform load.
    const rut::i64 tie_weights[2] = {1, 2};  // 10'000/1 == 20'000/2
    CHECK_EQ(weighted_pool.select_p2c(1'000, 0, 0, nullptr, tie_weights), 0);
    CHECK_EQ(weighted_pool.select_p2c(1'000, 1, 0, nullptr, tie_weights), 1);
}

// === P2C selection prefers faster / less-loaded backend under traffic ===

TEST(peak_ewma, p2c_prefers_fast_and_uncongested_backends) {
    rut::PeakEwmaConfig cfg{};
    cfg.decay_window_us = 10'000'000;
    cfg.default_rtt_us = 10'000;

    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, 4));

    // Warm up hosts: host 0 is fast (2ms), hosts 1..3 are slow (50ms).
    constexpr rut::i64 kTrafficIterations = 1'000;
    const rut::range_int<2'000, 50'001> base_rtts[4] = {
        rut::range_constant<2'000>(),
        rut::range_constant<50'000>(),
        rut::range_constant<50'000>(),
        rut::range_constant<50'000>(),
    };
    for (const auto h : ::safecpp::checked_index_range<4>::constant<4>()) {
        pool.on_request_start(h.value());
        pool.on_request_complete(h.value(), h.at(base_rtts).value(), 1'000'000);
    }

    rut::range_int<0, kTrafficIterations + 1> picks[4]{};
    rut::u64 rng = 0x123456789abcdef0ULL;
    for (const auto step :
         ::safecpp::checked_index_range<kTrafficIterations>::constant<kTrafficIterations>()) {
        const auto now =
            rut::range_constant<1'000'000>() + (step + rut::range_constant<1>()).scaled_by<1'000>();
        const rut::u64 ra = next_rng(rng);
        const rut::u64 rb = next_rng(rng);
        const rut::i64 chosen = pool.select_p2c(now.value(), ra, rb);
        ::safecpp::range_int<0, 4> slot;
        REQUIRE(slot.try_set(chosen));
        auto& pick_count = slot.at(picks);
        REQUIRE(pick_count.try_set((pick_count + rut::range_constant<1>()).value()));
        pool.on_request_start(chosen);
        const auto sample_rtt = slot.at(base_rtts);
        const auto complete_at = now + sample_rtt;
        pool.on_request_complete(chosen, sample_rtt.value(), complete_at.value());
    }

    // With P2C on 4 hosts, host 0 is in a random pair 50% of the time and always wins
    // against any slow host (expected ~500 picks vs ~166 each for slow hosts).
    CHECK(picks[0].value() > 400);
    CHECK(picks[0].value() > picks[1].scaled_by<2>().value());
    CHECK(picks[0].value() > picks[2].scaled_by<2>().value());
    CHECK(picks[0].value() > picks[3].scaled_by<2>().value());

    // Congestion test: equal RTT, but host 0 has 10 inflight requests while host 1 has 0.
    rut::PeakEwmaPool congested;
    REQUIRE(congested.init(cfg, 2));
    congested.on_request_complete(0, 5'000, 1'000);
    congested.on_request_complete(1, 5'000, 1'000);
    for ([[maybe_unused]] const auto k : ::safecpp::checked_index_range<10>::constant<10>()) {
        congested.on_request_start(0);
    }
    CHECK_EQ(congested.select_p2c(1'000, 0, 0), 1);
    CHECK_EQ(congested.select_p2c(1'000, 1, 0), 1);
}

// === 256-host scale test ===

TEST(peak_ewma, max_256_host_pool_scale) {
    rut::PeakEwmaConfig cfg{};
    cfg.decay_window_us = 10'000'000;
    cfg.default_rtt_us = 10'000;

    rut::PeakEwmaPool pool;
    REQUIRE(pool.init(cfg, rut::kMaxPeakEwmaHosts));
    CHECK_EQ(pool.host_count(), 256);

    bool eligible[rut::kMaxPeakEwmaHosts];
    rut::i64 weights[rut::kMaxPeakEwmaHosts];

    // Half the hosts (0..127) are fast (1ms), half (128..255) are slow (40ms).
    // Mark every 8th host ineligible to verify mask handling at full scale.
    for (const auto h : ::safecpp::checked_index_range<rut::kMaxPeakEwmaHosts>::constant<
             rut::kMaxPeakEwmaHosts>()) {
        h.at(eligible) = (rut::bounded_remainder<8>(h.to_u64()).value() != 0);
        h.at(weights) = 1;
        pool.on_request_start(h.value());
        const rut::i64 rtt = (h.value() < 128) ? 1'000 : 40'000;
        pool.on_request_complete(h.value(), rtt, 1'000'000);
    }

    constexpr rut::i64 kScaleIterations = 2'000;
    rut::range_int<0, kScaleIterations + 1> fast_picks{};
    rut::range_int<0, kScaleIterations + 1> slow_picks{};
    rut::u64 rng = 0xfedcba9876543210ULL;
    for ([[maybe_unused]] const auto step :
         ::safecpp::checked_index_range<kScaleIterations>::constant<kScaleIterations>()) {
        const rut::u64 ra = next_rng(rng);
        const rut::u64 rb = next_rng(rng);
        const rut::i64 chosen = pool.select_p2c(1'000'000, ra, rb, eligible, weights);
        ::safecpp::range_int<0, rut::kMaxPeakEwmaHosts> slot;
        REQUIRE(slot.try_set(chosen));
        CHECK(slot.at(eligible));
        if (chosen < 128) {
            REQUIRE(fast_picks.try_set((fast_picks + rut::range_constant<1>()).value()));
        } else {
            REQUIRE(slow_picks.try_set((slow_picks + rut::range_constant<1>()).value()));
        }
    }

    // With 50% fast hosts, P2C picks a fast host ~75% of the time (1 - 0.5^2 = 0.75).
    CHECK(fast_picks.value() > 1'350);
    CHECK(fast_picks.value() > slow_picks.scaled_by<2>().value());
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
