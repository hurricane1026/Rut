#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include <type_traits>
#include <utility>

namespace rut {

inline constexpr u32 kAccessLogSinkPathMax = 255;

enum class AccessLogFormatProfile : u8 {
    None = 0,
    DownstreamRequestBytesLine = 1,
    DownstreamHost = 2,
};

enum class AccessLogPublicationProfile : u8 {
    None = 0,
    LiveEachRecord = 1,
};

static_assert(std::is_same_v<std::underlying_type_t<AccessLogFormatProfile>, u8>);
static_assert(std::is_same_v<std::underlying_type_t<AccessLogPublicationProfile>, u8>);
static_assert(std::to_underlying(AccessLogFormatProfile::None) == 0u);
static_assert(std::to_underlying(AccessLogFormatProfile::DownstreamRequestBytesLine) == 1u);
static_assert(std::to_underlying(AccessLogFormatProfile::DownstreamHost) == 2u);
static_assert(std::to_underlying(AccessLogPublicationProfile::None) == 0u);
static_assert(std::to_underlying(AccessLogPublicationProfile::LiveEachRecord) == 1u);

// Owned process-start metadata. This declaration remains inert until the sink opener and
// reliable publisher are connected by later capability increments.
struct AccessLogSinkSpec {
    bool present = false;
    AccessLogFormatProfile format = AccessLogFormatProfile::None;
    AccessLogPublicationProfile publication = AccessLogPublicationProfile::None;
    u16 path_len = 0;
    static constexpr i64 kMaxPathLength = kAccessLogSinkPathMax;
    char path[kMaxPathLength + 1]{};
};
static_assert(sizeof(AccessLogSinkSpec::path) == 256u);

inline bool access_log_sink_path_valid(Str path) {
    range_int<2, __int128_t{kAccessLogSinkPathMax} + 1> length;
    if (path.ptr == nullptr || !length.try_set(path.len.value()) || path.ptr[0] != '/')
        return false;
    const range_int<1, kAccessLogSinkPathMax> kLast = length - range_int<1, 2>{};
    if (path.ptr[kLast.index()] == '/') return false;
    if (path.eq({"/dev/stderr", 11u})) return false;

    constexpr auto kOne = range_int<1, 2>{};
    range_int<1, __int128_t{kAccessLogSinkPathMax} + 2> segment_start;
    const auto finish_segment = [&](i64 end) {
        range_int<1, __int128_t{kAccessLogSinkPathMax} + 1> position;
        if (!position.try_set(end)) return false;
        const auto kSegmentLength = (position - segment_start).value();
        if (kSegmentLength <= 0 ||
            (kSegmentLength == 1 && path.ptr[segment_start.index()] == '.') ||
            (kSegmentLength == 2 && path.ptr[segment_start.index()] == '.' &&
             path.ptr[(segment_start + kOne).index()] == '.'))
            return false;
        segment_start = position + kOne;
        return true;
    };
    for (::safecpp::range_int<1> i; i < path.len.value(); ++i) {
        const char c = path.ptr[i.index()];
        const bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                             (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/';
        if (!allowed) return false;
        if (c == '/' && !finish_segment(i.value())) return false;
    }
    return finish_segment(path.len.value());
}

inline bool access_log_sink_spec_valid(const AccessLogSinkSpec& spec) {
    if (!spec.present) {
        if (spec.format != AccessLogFormatProfile::None ||
            spec.publication != AccessLogPublicationProfile::None || spec.path_len != 0u)
            return false;
        for (char byte : spec.path)
            if (byte != '\0') return false;
        return true;
    }
    if ((spec.format != AccessLogFormatProfile::DownstreamRequestBytesLine &&
         spec.format != AccessLogFormatProfile::DownstreamHost) ||
        spec.publication != AccessLogPublicationProfile::LiveEachRecord ||
        spec.path_len > kAccessLogSinkPathMax || spec.path[spec.path_len] != '\0')
        return false;
    if (!access_log_sink_path_valid({spec.path, spec.path_len})) return false;
    const auto kTail = range_int(spec.path_len) + range_int<1, 2>{};
    for (auto i = ::rut::checked_loop_start(kTail.value()); i <= AccessLogSinkSpec::kMaxPathLength;
         ++i)
        if (spec.path[i.index()] != '\0') return false;
    return true;
}

}  // namespace rut
