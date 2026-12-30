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
constexpr i64 kMaxDecayDtUs = kMaxPeakEwmaDecayWindowUs * kDecayHorizonMultiple;
constexpr i64 kMaxYFixed = kDecayHorizonMultiple * kInvLn2Fixed30;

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
    range_int<kMinRttFp, kMaxRttFp + 1> clamped;
    if (!clamped.try_set(clamp_rtt_fp(rtt_fp))) return kMinPeakEwmaRttUs;
    return (clamped + range_constant<kRttSubScale / 2>()).divided_by<kRttSubScale>().value();
}

[[nodiscard]] constexpr i64 blend_rtt_fp(i64 current_fp, i64 target_fp, i64 weight) {
    range_int<0, kInternalWeightScale + 1> w;
    range_int<kMinRttFp, kMaxRttFp + 1> cur;
    range_int<kMinRttFp, kMaxRttFp + 1> dst;
    if (!w.try_set(weight) || !cur.try_set(current_fp) || !dst.try_set(target_fp)) {
        return clamp_rtt_fp(current_fp);
    }
    const auto inv_w = range_constant<kInternalWeightScale>() - w;
    const __int128_t w_wide = w.value();
    const __int128_t inv_w_wide = inv_w.value();
    const __int128_t cur_wide = cur.value();
    const __int128_t dst_wide = dst.value();
    constexpr __int128_t kScale = kInternalWeightScale;
    constexpr __int128_t kHalfScale = kInternalWeightScale / 2;
    constexpr __int128_t kZero = 0;
    __int128_t cur_term = 0;
    __int128_t dst_term = 0;
    __int128_t sum_terms = 0;
    __int128_t rounded = 0;
    __int128_t blended = 0;
    i64 blended_i64 = 0;
    if (!try_product(w_wide, cur_wide, &cur_term) ||
        !try_product(inv_w_wide, dst_wide, &dst_term) || !try_sum(cur_term, dst_term, &sum_terms) ||
        !try_sum(sum_terms, kHalfScale, &rounded) ||
        !try_signed_divide(rounded, kScale, &blended) || !try_sum(blended, kZero, &blended_i64)) {
        return clamp_rtt_fp(current_fp);
    }
    return clamp_rtt_fp(blended_i64);
}

[[nodiscard]] constexpr i64 elapsed_us_clamped(i64 now_us, i64 last_update_us, i64 max_dt_us) {
    if (now_us <= last_update_us) return 0;
    i64 dt_us = 0;
    if (!try_difference(now_us, last_update_us, &dt_us) || dt_us > max_dt_us) return max_dt_us;
    return dt_us;
}

[[nodiscard]] i64 decay_weight_fp30(i64 dt_us, i64 decay_window_us) {
    range_int<kMinPeakEwmaDecayWindowUs, kMaxPeakEwmaDecayWindowUs + 1> window;
    if (!window.try_set(decay_window_us)) return 0;
    if (dt_us <= 0) return kInternalWeightScale;
    const auto horizon = window.scaled_by<kDecayHorizonMultiple>();
    if (dt_us >= horizon.value()) return 0;

    constexpr __int128_t kZero = 0;
    range_int<1, kMaxDecayDtUs> dt;
    if (!dt.try_set(dt_us)) return 0;

    // exp(-dt / tau) = 2^(-y), where y = (dt / tau) / ln(2).
    const auto y_num = dt.scaled_by<kInvLn2Fixed30>();
    const __int128_t y_num_wide = y_num.value();
    const __int128_t window_wide = window.value();
    __int128_t y_fixed_wide = 0;
    i64 y_fixed_raw = 0;
    if (!try_signed_divide(y_num_wide, window_wide, &y_fixed_wide) ||
        !try_sum(y_fixed_wide, kZero, &y_fixed_raw)) {
        return 0;
    }
    range_int<0, kMaxYFixed> y_fixed;
    if (!y_fixed.try_set(y_fixed_raw)) return 0;

    const auto whole_val = y_fixed.divided_by<kInternalWeightScale>();
    range_int<0, 24> whole_idx;
    if (!whole_idx.try_set(whole_val.value())) return 0;

    range_int<0, kInternalWeightScale> frac;
    if (!frac.try_set(remainder_const<kInternalWeightScale>(y_fixed.value()))) return 0;
    const auto u_fp = frac.scaled_by<kLn2Fixed30>().divided_by<kInternalWeightScale>();

    // [2/2] Pade approximation of exp(-u) on u in [0, ln(2)]:
    //   R(u) = (12 - 6u + u^2) / (12 + 6u + u^2)
    // Strictly decreasing on [0, ln(2)], R(0) = 1, R(ln(2)) ~= 0.500114 >= 0.5,
    // so dividing by 2^whole preserves monotonicity across integer boundaries.
    constexpr __int128_t kScale = kInternalWeightScale;
    constexpr __int128_t kSixScale = 6 * kScale;
    constexpr __int128_t kTwelveScaleSq = 12 * kScale * kScale;
    const __int128_t u_wide = u_fp.value();
    const __int128_t pow2_wide = whole_idx.at(kPow2Table);
    __int128_t six_s_u = 0;
    __int128_t u_sq = 0;
    __int128_t num_partial = 0;
    __int128_t num = 0;
    __int128_t den_partial = 0;
    __int128_t den = 0;
    __int128_t scaled_num = 0;
    __int128_t ratio = 0;
    __int128_t weight_wide = 0;
    i64 weight_out = 0;
    if (!try_product(kSixScale, u_wide, &six_s_u) || !try_product(u_wide, u_wide, &u_sq) ||
        !try_difference(kTwelveScaleSq, six_s_u, &num_partial) ||
        !try_sum(num_partial, u_sq, &num) || !try_sum(kTwelveScaleSq, six_s_u, &den_partial) ||
        !try_sum(den_partial, u_sq, &den) || !try_product(num, kScale, &scaled_num) ||
        !try_signed_divide(scaled_num, den, &ratio) ||
        !try_signed_divide(ratio, pow2_wide, &weight_wide) ||
        !try_sum(weight_wide, kZero, &weight_out)) {
        return 0;
    }
    return weight_out;
}

}  // namespace

i64 peak_ewma_decay_weight(i64 dt_us, i64 decay_window_us) {
    return divide_const<kInternalToPublicDivisor>(decay_weight_fp30(dt_us, decay_window_us));
}

bool PeakEwmaPool::init(const PeakEwmaConfig& cfg, i64 host_count) {
    initialized_ = false;
    host_count_ = 0;

    if (cfg.decay_window_us < kMinPeakEwmaDecayWindowUs ||
        cfg.decay_window_us > kMaxPeakEwmaDecayWindowUs) {
        return false;
    }
    range_int<kMinPeakEwmaRttUs, kMaxPeakEwmaRttUs + 1> default_rtt;
    if (!default_rtt.try_set(cfg.default_rtt_us)) return false;
    if (host_count < 1 || host_count > kMaxPeakEwmaHosts) return false;

    checked_index_range<kMaxPeakEwmaHosts> slots;
    if (!checked_index_range<kMaxPeakEwmaHosts>::try_make(host_count, &slots)) return false;

    cfg_ = cfg;
    host_count_ = host_count;
    const i64 default_fp = default_rtt.scaled_by<kRttSubScale>().value();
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

    range_int<kMinPeakEwmaDecayWindowUs, kMaxPeakEwmaDecayWindowUs + 1> window;
    if (!window.try_set(cfg_.decay_window_us)) return rtt_fp_to_us(state.rtt_fp);
    const i64 horizon_us = window.scaled_by<kDecayHorizonMultiple>().value();
    const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
    const i64 weight = decay_weight_fp30(dt_us, window.value());
    return rtt_fp_to_us(blend_rtt_fp(state.rtt_fp, kMinRttFp, weight));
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
    const range_int<1, kMaxPeakEwmaHosts + 1> count_divisor{count_ge2};
    const auto pos_a = ::safecpp::bounded_remainder(rand_a, count_divisor);
    const auto offset_minus_1 =
        ::safecpp::bounded_remainder(rand_b, count_ge2 - range_constant<1>());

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

    const __int128_t cost_a_wide = cost_a;
    const __int128_t weight_b_wide = weight_b;
    const __int128_t cost_b_wide = cost_b;
    const __int128_t weight_a_wide = weight_a;
    __int128_t lhs = 0;
    __int128_t rhs = 0;
    if (!try_product(cost_a_wide, weight_b_wide, &lhs) ||
        !try_product(cost_b_wide, weight_a_wide, &rhs)) {
        return host_a.value();
    }
    return (lhs <= rhs) ? host_a.value() : host_b.value();
}

void PeakEwmaPool::on_request_start(i64 host_idx) {
    if (!initialized_) return;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return;
    auto& state = idx.at(hosts_);
    if (state.inflight < kMaxPeakEwmaInflight) {
        i64 next_inflight = 0;
        if (try_sum(state.inflight, 1LL, &next_inflight)) state.inflight = next_inflight;
    }
}

void PeakEwmaPool::on_request_complete(i64 host_idx, i64 rtt_us, i64 now_us) {
    if (!initialized_) return;
    range_int<0, kMaxPeakEwmaHosts> idx;
    if (!idx.try_set(host_idx) || idx.value() >= host_count_) return;

    auto& state = idx.at(hosts_);
    if (state.inflight > 0) {
        i64 next_inflight = 0;
        if (try_difference(state.inflight, 1LL, &next_inflight)) state.inflight = next_inflight;
    }

    range_int<kMinPeakEwmaRttUs, kMaxPeakEwmaRttUs + 1> clamped_sample;
    if (!clamped_sample.try_set(clamp_rtt_us(rtt_us))) return;
    const i64 sample_fp = clamped_sample.scaled_by<kRttSubScale>().value();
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

    range_int<kMinPeakEwmaDecayWindowUs, kMaxPeakEwmaDecayWindowUs + 1> window;
    if (!window.try_set(cfg_.decay_window_us)) return;
    const i64 horizon_us = window.scaled_by<kDecayHorizonMultiple>().value();
    const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
    const i64 weight = decay_weight_fp30(dt_us, window.value());
    if (weight < kInternalWeightScale) {
        const i64 next_fp = blend_rtt_fp(state.rtt_fp, sample_fp, weight);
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
    if (state.inflight > 0) {
        i64 next_inflight = 0;
        if (try_difference(state.inflight, 1LL, &next_inflight)) state.inflight = next_inflight;
    }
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
    i64 inflight_factor = 0;
    i64 cost = 0;
    if (!try_sum(state.inflight, 1LL, &inflight_factor) ||
        !try_product(est_rtt, inflight_factor, &cost)) {
        return INT64_MAX;
    }
    return cost;
}

}  // namespace rut
