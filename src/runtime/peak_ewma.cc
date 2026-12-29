#include "rut/runtime/peak_ewma.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

namespace rut {

namespace {

constexpr i64 kDecayHorizonMultiple = 16;
// Fixed-point constants scaled by kPeakEwmaWeightScale (65536):
//   1 / ln(2) * 65536 = 94548.4648...
//   ln(2)     * 65536 = 45426.0937...
constexpr i64 kInvLn2Fixed = 94'548;
constexpr i64 kLn2Fixed = 45'426;

constexpr i64 kPow2Table[17] = {
    1,
    2,
    4,
    8,
    16,
    32,
    64,
    128,
    256,
    512,
    1'024,
    2'048,
    4'096,
    8'192,
    16'384,
    32'768,
    65'536,
};

[[nodiscard]] constexpr i64 clamp_rtt_us(i64 rtt_us) {
    if (rtt_us < kMinPeakEwmaRttUs) return kMinPeakEwmaRttUs;
    if (rtt_us > kMaxPeakEwmaRttUs) return kMaxPeakEwmaRttUs;
    return rtt_us;
}

[[nodiscard]] constexpr i64 elapsed_us_clamped(i64 now_us, i64 last_update_us, i64 max_dt_us) {
    if (now_us <= last_update_us) return 0;
    i64 dt_us = 0;
    if (!try_difference(now_us, last_update_us, &dt_us) || dt_us > max_dt_us) return max_dt_us;
    return dt_us;
}

}  // namespace

i64 peak_ewma_decay_weight(i64 dt_us, i64 decay_window_us) {
    if (decay_window_us < kMinPeakEwmaDecayWindowUs || decay_window_us > kMaxPeakEwmaDecayWindowUs)
        return 0;
    if (dt_us <= 0) return kPeakEwmaWeightScale;
    const i64 horizon_us = decay_window_us * kDecayHorizonMultiple;
    if (dt_us >= horizon_us) return 0;

    // exp(-dt / tau) = 2^(-y), where y = (dt / tau) / ln(2).
    // Since dt_us < 16 * 300'000'000 = 4.8e9, dt_us * kInvLn2Fixed < 4.54e14 << INT64_MAX.
    const i64 y_fixed = (dt_us * kInvLn2Fixed) / decay_window_us;
    const i64 whole = y_fixed / kPeakEwmaWeightScale;
    range_int<0, 17> whole_idx;
    if (!whole_idx.try_set(whole)) return 0;

    const i64 frac = y_fixed % kPeakEwmaWeightScale;
    const i64 u_fp = (frac * kLn2Fixed) / kPeakEwmaWeightScale;

    // [2/2] Pade approximation of exp(-u) on u in [0, ln(2)]:
    //   R(u) = (12 - 6u + u^2) / (12 + 6u + u^2)
    // Strictly decreasing on [0, ln(2)], R(0) = 1, R(ln(2)) ~= 0.500114 >= 0.5,
    // so dividing by 2^whole preserves monotonicity across integer boundaries.
    constexpr i64 kScale = kPeakEwmaWeightScale;
    constexpr i64 kTwelveScaleSq = 12 * kScale * kScale;
    const i64 six_s_u = 6 * kScale * u_fp;
    const i64 u_sq = u_fp * u_fp;
    const i64 num = kTwelveScaleSq - six_s_u + u_sq;
    const i64 den = kTwelveScaleSq + six_s_u + u_sq;
    const i64 frac_weight = (num * kScale) / den;
    return frac_weight / whole_idx.at(kPow2Table);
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
    for (const auto slot : slots) {
        auto& state = slot.at(hosts_);
        state.rtt_us = cfg.default_rtt_us;
        state.last_update_us = 0;
        state.inflight = 0;
        state.observed = false;
    }
    initialized_ = true;
    return true;
}

i64 PeakEwmaPool::decayed_rtt_us(const HostState& state, i64 now_us) const {
    if (!state.observed) return cfg_.default_rtt_us;
    if (state.inflight > 0) return state.rtt_us;

    const i64 horizon_us = cfg_.decay_window_us * kDecayHorizonMultiple;
    const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
    const i64 weight = peak_ewma_decay_weight(dt_us, cfg_.decay_window_us);
    const i64 blended =
        (weight * state.rtt_us + (kPeakEwmaWeightScale - weight) * kMinPeakEwmaRttUs) /
        kPeakEwmaWeightScale;
    return clamp_rtt_us(blended);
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

    const u64 pos_a_u64 = rand_a % count_u64;
    const u64 offset_u64 = (rand_b % count_minus_1_u64) + 1u;
    const u64 pos_b_u64 = (pos_a_u64 + offset_u64) % count_u64;

    range_int<0, kMaxPeakEwmaHosts> pos_a;
    range_int<0, kMaxPeakEwmaHosts> pos_b;
    if (!pos_a.try_set(pos_a_u64) || !pos_b.try_set(pos_b_u64)) return -1;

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

    const i64 sample_rtt = clamp_rtt_us(rtt_us);
    if (!state.observed) {
        state.rtt_us = sample_rtt;
        state.last_update_us = now_us;
        state.observed = true;
        return;
    }

    if (sample_rtt > state.rtt_us) {
        // Peak EWMA: immediately jump to capture latency spikes.
        state.rtt_us = sample_rtt;
    } else {
        const i64 horizon_us = cfg_.decay_window_us * kDecayHorizonMultiple;
        const i64 dt_us = elapsed_us_clamped(now_us, state.last_update_us, horizon_us);
        const i64 weight = peak_ewma_decay_weight(dt_us, cfg_.decay_window_us);
        const i64 blended = (weight * state.rtt_us + (kPeakEwmaWeightScale - weight) * sample_rtt) /
                            kPeakEwmaWeightScale;
        state.rtt_us = clamp_rtt_us(blended);
    }

    if (now_us > state.last_update_us) state.last_update_us = now_us;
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
    return idx.at(hosts_).rtt_us;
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
