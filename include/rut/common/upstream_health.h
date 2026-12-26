#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/route_host.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"

namespace rut {

enum class ActiveHealthType : u8 { Http, Tcp };

constexpr bool valid_active_health_timeout(u32 milliseconds) {
    return milliseconds == 0 || (milliseconds >= 1000 && milliseconds <= 60000 &&
                                 remainder_const<1000>(milliseconds) == 0);
}

// Preserve the configured spelling while reusing the existing authority parser.
inline bool active_health_host_valid(Str authority) {
    if (!authority.ptr || authority.len.value() <= 0 || authority.len.value() > 260) return false;
    for (::safecpp::range_int<0> i; i < authority.len.value(); ++i) {
        const auto c = byte_value(authority.ptr[i.index()]);
        if (c <= 0x20 || c == 0x7f || c == ',' || c == '*') return false;
    }
    char normalized[254];
    u16 length = 0;
    return route_host_from_authority(authority, normalized, &length);
}

// Fixed, owned probe-only fields. Each dictionary entry emits one wire field.
struct ActiveHealthHeaders {
    static constexpr u32 kMaxCount = 8;
    static constexpr u32 kMaxName = 63;
    static constexpr u32 kMaxValue = 255;
    struct Entry {
        char name[kMaxName]{};
        char value[kMaxValue]{};
        u16 name_len = 0;
        u16 value_len = 0;
    };
    Entry entries[kMaxCount]{};
    u32 count = 0;

    bool valid() const {
        if (count > kMaxCount) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            const auto& e = entries[i.index()];
            if (e.name_len > kMaxName || e.value_len > kMaxValue ||
                validate_response_header(
                    e.name, range_int{e.name_len}, e.value, range_int{e.value_len}) !=
                    HttpHeaderValidation::Ok ||
                http_header_name_eq_ci(e.name, e.name_len, "Host", 4) ||
                http_header_name_eq_ci(e.name, e.name_len, "User-Agent", 10) ||
                http_header_name_eq_ci(e.name, e.name_len, "Keep-Alive", 10) ||
                http_header_name_eq_ci(e.name, e.name_len, "Trailer", 7) ||
                http_header_name_eq_ci(e.name, e.name_len, "TE", 2) ||
                http_header_name_eq_ci(e.name, e.name_len, "Upgrade", 7) ||
                http_header_name_eq_ci(e.name, e.name_len, "Proxy-Connection", 16))
                return false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < i.to<unsigned>(); ++j)
                if (http_header_name_eq_ci(
                        e.name, e.name_len, entries[j.index()].name, entries[j.index()].name_len))
                    return false;
        }
        return true;
    }
};

struct ActiveHealthThresholds {
    static constexpr u32 kMax = 255;

    u8 failures = 1;
    u8 successes = 1;
    u8 tcp_failures = 0;
    u8 timeouts = 0;
    u8 http_failures = 0;

    constexpr bool classified() const { return failures == 0; }
    constexpr bool valid() const {
        return successes != 0 && (classified() ? (tcp_failures || timeouts || http_failures)
                                               : (!tcp_failures && !timeouts && !http_failures));
    }
};

// Explicit, bounded passive policy. Omission preserves legacy connect-only health.
struct PassiveHealthPolicy {
    static constexpr u32 kWords = 7;  // final HTTP statuses 200..599
    bool enabled = false;
    u8 tcp_failures = 0;
    u8 timeouts = 0;
    u8 http_failures = 0;
    u8 successes = 0;
    u64 healthy_statuses[kWords]{};
    u64 unhealthy_statuses[kWords]{};

    static constexpr bool contains(const u64* statuses, u16 status) {
        range_int<200, 600> code;
        if (!code.try_set(status)) return false;
        const auto offset = code - range_constant<200>();
        const auto word = offset.divided_by<64>();
        const auto bit = bounded_remainder<64>(offset.to_u64());
        return (statuses[word.index()] & bit_mask_at<u64>(bit)) != 0;
    }
    constexpr bool valid() const {
        if (!enabled) return true;
        if (!successes || !(tcp_failures || timeouts || http_failures)) return false;
        bool healthy = false, unhealthy = false;
        for (::safecpp::range_int<0, __int128_t{kWords} + 1> i; i < kWords; ++i) {
            if (healthy_statuses[i.index()] & unhealthy_statuses[i.index()]) return false;
            healthy |= healthy_statuses[i.index()] != 0;
            unhealthy |= unhealthy_statuses[i.index()] != 0;
        }
        // The last word has only sixteen valid bits (HTTP 584..599).
        if (shift_right_bits<16>(healthy_statuses[6] | unhealthy_statuses[6]) != 0) return false;
        return healthy && (!http_failures || unhealthy);
    }
};
struct ActiveHealthStatuses {
    static constexpr u32 kWords = 7;  // final HTTP statuses 200..599
    u64 words[kWords]{};

    constexpr bool contains(u16 status) const {
        range_int<200, 600> code;
        if (!code.try_set(status)) return false;
        const auto offset = code - range_constant<200>();
        const auto word = offset.divided_by<64>();
        const auto bit = bounded_remainder<64>(offset.to_u64());
        return (word.at(words) & bit_mask_at<u64>(bit)) != 0;
    }
    constexpr bool empty() const {
        for (::safecpp::range_int<0, __int128_t{kWords} + 1> i; i < kWords; ++i)
            if (words[i.index()]) return false;
        return true;
    }
    [[nodiscard]] constexpr bool valid() const { return shift_right_bits<16>(words[6]) == 0; }
};
inline bool valid_active_health_check(ActiveHealthType type,
                                      const char* path,
                                      u32 path_len,
                                      u32 interval_ms,
                                      u16 status,
                                      ActiveHealthThresholds thresholds,
                                      u32 timeout_ms,
                                      ActiveHealthStatuses statuses = {},
                                      u32 unhealthy_interval_ms = 0,
                                      bool passive_enabled = false,
                                      bool require_initial_success = false,
                                      ActiveHealthStatuses unhealthy = {}) {
    if ((!interval_ms && (!unhealthy_interval_ms || !passive_enabled || require_initial_success)) ||
        !thresholds.valid() || !valid_active_health_timeout(timeout_ms))
        return false;
    if (!statuses.valid() || !unhealthy.valid()) return false;
    if (type == ActiveHealthType::Tcp)
        return path_len == 0 && status == 0 && statuses.empty() && unhealthy.empty() &&
               !thresholds.http_failures;
    if (thresholds.classified() && statuses.empty() && status < 200) return false;
    if (!unhealthy.empty()) {
        if (statuses.empty() && (status < 200 || unhealthy.contains(status))) return false;
        for (::safecpp::range_int<0, __int128_t{ActiveHealthStatuses::kWords} + 1> i;
             i < ActiveHealthStatuses::kWords;
             ++i)
            if (statuses.words[i.index()] & unhealthy.words[i.index()]) return false;
    }
    if (type != ActiveHealthType::Http || !path || !path_len || path[0] != '/' ||
        (statuses.empty() ? (status < 100 || status > 599) : status != 0))
        return false;
    const i64 path_length = range_int{path_len}.value();
    for (::safecpp::range_int<0> i; i < path_length; ++i) {
        const auto kCh = byte_value(path[i.index()]);
        if (kCh <= 0x20 || kCh == 0x7f) return false;
    }
    return true;
}

}  // namespace rut
