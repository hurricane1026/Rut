#include "rut/runtime/peak_ewma.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

namespace rut {

namespace {

constexpr i64 kDecayHorizonMultiple = 16;
// Internal 30-bit fixed-point scale for exponential decay weights (2^30).
// High precision ensures sub-millisecond completion intervals accumulate decay
// accurately without quantization drift.
constexpr i64 kInternalWeightScale = 1'073'741'824LL;
constexpr i64 kInternalToPublicDivisor = kInternalWeightScale / kPeakEwmaWeightScale;
// Sub-microsecond fixed-point scale for stored EWMA RTT (1/65536 us).
constexpr i64 kRttSubScale = kPeakEwmaWeightScale;
constexpr i64 kMinRttFp = kMinPeakEwmaRttUs * kRttSubScale;
constexpr i64 kMaxRttFp = kMaxPeakEwmaRttUs * kRttSubScale;

// Fixed-point constants scaled by kInternalWeightScale (2^30):
//   1 / ln(2) * 2^30 = 1549082004.96...
//   ln(2)     * 2^30 = 744261117.95...
constexpr i64 kInvLn2Fixed30 = 1'549'082'005LL;
constexpr i64 kLn2Fixed30 = 744'261'118LL;

constexpr i64 kPow2Table[24] = {
    1,      2,       4,       8,       16,        32,        64,        128,
    256,    512,     1'024,   2'048,   4'096,     8'192,     16'384,    32'768,
    65'536, 131'072, 262'144, 524'288, 1'048'576, 2'097'152, 4'194'304, 8'388'608,
};

[[nodiscard]] constexpr i64 clamp_rtt_us(i64 rtt_us) {
    if (rtt_us < kMinPeakEwmaRttUs) return kMinPeakEwmaRttUs;
    if (rtt_us > kMaxPeakEwmaRttUs) return kMaxPeakEwmaRttUs;
    return rtt_us;
}

[[nodiscard]] constexpr i64 clamp_rtt_fp(i64 rtt_fp) {
    if (rtt_fp < kMinRttFp) return kMinRttFp;
    if (rtt_fp > kMaxRttFp) return kMaxRttFp;
    return rtt_fp;
}

[[nodiscard]] constexpr i64 rtt_fp_to_us(i64 rtt_fp) {
    return clamp_rtt_us((rtt_fp + kRttSubScale / 2) / kRttSubScale);
}

[[nodiscard]] constexpr i64 elapsed_us_clamped(i64 now_us, i64 last_update_us, i64 max_dt_us) {
    if (now_us <= last_update_us) return 0;
    i64 dt_us = 0;
    if (!try_difference(now_us, last_update_us, &dt_us) || dt_us > max_dt_us) return max_dt_us;
    return dt_us;
}

[[nodiscard]] i64 decay_weight_fp30(i64 dt_us, i64 decay_window_us) {
    if (decay_window_us < kMinPeakEwmaDecayWindowUs || decay_window_us > kMaxPeakEwmaDecayWindowUs)
        return 0;
    if (dt_us <= 0) return kInternalWeightScale;
    const i64 horizon_us = decay_window_us * kDecayHorizonMultiple;
    if (dt_us >= horizon_us) return 0;

    // exp(-dt / tau) = 2^(-y), where y = (dt / tau) / ln(2).
    const __int128_t y_fixed =
        (static_cast<__int128_t>(dt_us) * static_cast<__int128_t>(kInvLn2Fixed30)) /
        static_cast<__int128_t>(decay_window_us);
    const i64 whole = static_cast<i64>(y_fixed / kInternalWeightScale);
    range_int<0, 24> whole_idx;
    if (!whole_idx.try_set(whole)) return 0;

    const __int128_t frac = y_fixed % kInternalWeightScale;
    const __int128_t u_fp = (frac * kLn2Fixed30) / kInternalWeightScale;

    // [2/2] Pade approximation of exp(-u) on u in [0, ln(2)]:
    //   R(u) = (12 - 6u + u^2) / (12 + 6u + u^2)
    // Strictly decreasing on [0, ln(2)], R(0) = 1, R(ln(2)) ~= 0.500114 >= 0.5,
    // so dividing by 2^whole preserves monotonicity across integer boundaries.
    constexpr __int128_t kScale = kInternalWeightScale;
    constexpr __int128_t kTwelveScaleSq = 12 * kScale * kScale;
    const __int128_t six_s_u = 6 * kScale * u_fp;
    const __int128_t u_sq = u_fp * u_fp;
    const __int128_t num = kTwelveScaleSq - six_s_u + u_sq;
    const __int128_t den = kTwelveScaleSq + six_s_u + u_sq;
    const i64 frac_weight = static_cast<i64>((num * kScale) / den);
    return frac_weight / whole_idx.at(kPow2Table);
}

}  // namespace

i64 peak_ewma_decay_weight(i64 dt_us, i64 decay_window_us) {
    return decay_weight_fp30(dt_us, decay_window_us) / kInternalToPublicDivisor;
}

bool PeakEwmaPool::init(const PeakEwmaConfig& cfg, i64 host_count) {
    initialized_ = false;
    host_count_ = 0;

    if (cfg.decay_window_us < kMinPeakEwmaDecayWindowUs ||
        cfg.decay_window_us > kMaxPeakEwmaDecayWindowUs) {
        return false;
    }
    if (cfg.default_rtt_us < kMinPeakEwmaRttUs || cfg.default_rtt_us > kMaxPeakEwmaRttUs) {
        return false;
    }
    if (host_count < 1 || host_count > kMaxPeakEwmaHosts) return false;

    checked_index_range<kMaxPeakEwmaHosts> slots;
    if (!checked_index_range<kMaxPeakEwmaHosts>::try_make(host_count, &slots)) return false;

    cfg_ = cfg;
    host_count_ = host_count;
    const i64 default_fp = cfg.default_rtt_us * kRttSubScale;
    for (const auto slot : slots) {
        auto& state = slot.at(hosts_);
        state.rtt_fp = default_fp;
        state.last_update_us = 0;
        state.inflight = 0;
        state.observed = false;
    }
    initialized_ = true;
    return true;
}

i64 PeakEwmaPool::decayed_rtt_us(const HostState& state, i64 now_us) const {
    if (!state.observed) return cfg_.default_rtt_us;
    if (state.inflight > 0) return rtt_fp_to_us(state.rtt_fp);

    const i64 horizon_us = cfg_.decay_window_us * kDecayHorizonMultiple;
    const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
    const i64 weight = decay_weight_fp30(dt_us, cfg_.decay_window_us);
    const __int128_t blended =
        (static_cast<__int128_t>(weight) * static_cast<__int128_t>(state.rtt_fp) +
         static_cast<__int128_t>(kInternalWeightScale - weight) *
             static_cast<__int128_t>(kMinRttFp) +
         static_cast<__int128_t>(kInternalWeightScale / 2)) /
        static_cast<__int128_t>(kInternalWeightScale);
    return rtt_fp_to_us(clamp_rtt_fp(static_cast<i64>(blended)));
}

i64 PeakEwmaPool::select_p2c(
    i64 now_us, u64 rand_a, u64 rand_b, const bool* eligible, const i64* weights) const {
    if (!initialized_ || host_count_ <= 0) return -1;

    checked_index_range<kMaxPeakEwmaHosts> slots;
    if (!checked_index_range<kMaxPeakEwmaHosts>::try_make(host_count_, &slots)) return -1;

    range_int<0, kMaxPeakEwmaHosts> eligible_hosts[kMaxPeakEwmaHosts];
    range_int<0, kMaxPeakEwmaHosts + 1> eligible_count;

    for (const auto slot : slots) {
        if (eligible != nullptr && !eligible[slot.index()]) continue;
        if (weights != nullptr && weights[slot.index()] <= 0) continue;
        range_int<0, kMaxPeakEwmaHosts> out_slot;
        if (!out_slot.try_set(eligible_count.value())) break;
        out_slot.at(eligible_hosts) = slot;
        ++eligible_count;
    }

    if (eligible_count.value() == 0) return -1;
    if (eligible_count.value() == 1) return eligible_hosts[0].value();

    range_int<2, kMaxPeakEwmaHosts + 1> count_ge2;
    if (!count_ge2.try_set(eligible_count.value())) return -1;
    const u64 count_u64 = count_ge2.to_u64();
    const u64 count_minus_1_u64 = (count_ge2 - range_constant<1>()).to_u64();

    range_int<0, kMaxPeakEwmaHosts> pos_a;
    range_int<0, kMaxPeakEwmaHosts> offset_minus_1;
    if (!pos_a.try_set(rand_a % count_u64) || !offset_minus_1.try_set(rand_b % count_minus_1_u64))
        return -1;

    const auto sum = pos_a + offset_minus_1 + range_constant<1>();
    range_int<0, kMaxPeakEwmaHosts> pos_b;
    if (sum.value() >= count_ge2.value()) {
        if (!pos_b.try_set((sum - count_ge2).value())) return -1;
    } else {
        if (!pos_b.try_set(sum.value())) return -1;
    }

    const auto host_a = pos_a.at(eligible_hosts);
    const auto host_b = pos_b.at(eligible_hosts);

    const i64 cost_a = load_cost(host_a.value(), now_us);
    const i64 cost_b = load_cost(host_b.value(), now_us);
    const i64 weight_a = (weights != nullptr) ? weights[host_a.index()] : 1;
    const i64 weight_b = (weights != nullptr) ? weights[host_b.index()] : 1;

    const __int128_t lhs = static_cast<__int128_t>(cost_a) * static_cast<__int128_t>(weight_b);
    const __int128_t rhs = static_cast<__int128_t>(cost_b) * static_cast<__int128_t>(weight_a);
    return (lhs <= rhs) ? host_a.value() : host_b.value();
}

void PeakEwmaPool::on_request_start(i64 host_idx) {
    if (!initialized_) return;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return;
    auto& state = idx.at(hosts_);
    if (state.inflight < kMaxPeakEwmaInflight) ++state.inflight;
}

void PeakEwmaPool::on_request_complete(i64 host_idx, i64 rtt_us, i64 now_us) {
    if (!initialized_) return;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return;

    auto& state = idx.at(hosts_);
    if (state.inflight > 0) --state.inflight;

    const i64 sample_fp = clamp_rtt_us(rtt_us) * kRttSubScale;
    if (!state.observed) {
        state.rtt_fp = sample_fp;
        state.last_update_us = now_us;
        state.observed = true;
        return;
    }

    if (sample_fp >= state.rtt_fp) {
        // Peak EWMA: immediately jump to capture latency spikes.
        state.rtt_fp = sample_fp;
        if (now_us > state.last_update_us) state.last_update_us = now_us;
        return;
    }

    const i64 horizon_us = cfg_.decay_window_us * kDecayHorizonMultiple;
    const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
    const i64 weight = decay_weight_fp30(dt_us, cfg_.decay_window_us);
    if (weight < kInternalWeightScale) {
        const __int128_t blended =
            (static_cast<__int128_t>(weight) * static_cast<__int128_t>(state.rtt_fp) +
             static_cast<__int128_t>(kInternalWeightScale - weight) *
                 static_cast<__int128_t>(sample_fp) +
             static_cast<__int128_t>(kInternalWeightScale / 2)) /
            static_cast<__int128_t>(kInternalWeightScale);
        const i64 next_fp = clamp_rtt_fp(static_cast<i64>(blended));
        // Only advance last_update_us when EWMA actually changes so sub-resolution
        // completion intervals accumulate elapsed time instead of stalling decay.
        if (next_fp < state.rtt_fp) {
            state.rtt_fp = next_fp;
            if (now_us > state.last_update_us) state.last_update_us = now_us;
        }
    }
}

void PeakEwmaPool::on_request_cancel(i64 host_idx) {
    if (!initialized_) return;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return;
    auto& state = idx.at(hosts_);
    if (state.inflight > 0) --state.inflight;
}

i64 PeakEwmaPool::ewma_rtt_us(i64 host_idx) const {
    if (!initialized_) return 0;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return 0;
    return rtt_fp_to_us(idx.at(hosts_).rtt_fp);
}

i64 PeakEwmaPool::inflight(i64 host_idx) const {
    if (!initialized_) return 0;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return 0;
    return idx.at(hosts_).inflight;
}

i64 PeakEwmaPool::load_cost(i64 host_idx, i64 now_us) const {
    if (!initialized_) return 0;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return 0;

    const auto& state = idx.at(hosts_);
    const i64 est_rtt = decayed_rtt_us(state, now_us);
    i64 cost = 0;
    if (!try_product(est_rtt, state.inflight + 1, &cost)) return INT64_MAX;
    return cost;
}

}  // namespace rut
