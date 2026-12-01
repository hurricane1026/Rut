#pragma once

#include "rut/common/forward_target.h"
#include "rut/common/types.h"
#include "rut/common/uri_normalize.h"

namespace rut {

// Metadata for bounded forward target transforms.
// IDs are 1-based; zero means no transform. Strings are borrowed by this
// descriptor and must be copied by the owning RIR/config container.
static constexpr u32 kMaxForwardTargetTransforms = 16;
static constexpr u32 kMaxForwardTargetTransformPrefixLen = 128;
static constexpr u32 kForwardTargetTransformBytes = 2048;
static constexpr u16 kInvalidForwardTargetTransformId = 0xffffu;

enum class ForwardTargetTransformMode : u8 { CleanPrefix, RawPrefix, NormalizedPrefix };

struct ForwardTargetTransformSpec {
    Str strip_prefix{};
    Str replace_prefix{};
    ForwardTargetTransformMode mode = ForwardTargetTransformMode::CleanPrefix;
};

inline bool forward_target_transform_clean_prefix(Str value) {
    if (value.ptr == nullptr || value.len.value() == 0 ||
        value.len.value() > kMaxForwardTargetTransformPrefixLen || value.ptr[0] != '/')
        return false;
    range_int<1, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1> length;
    if (!length.try_set(value.len.value())) return false;
    constexpr auto kOne = range_int<1, 2>{};
    if (value.len.value() > 1 && value.ptr[(length - kOne).index()] != '/') return false;
    for (i64 i = 1; i < value.len.value(); i++) {
        const u8 c = byte_value(value.ptr[i]);
        if (c < 0x21 || c == 0x7f || c == '%' || c == '?' || c == '#') return false;
        if (value.ptr[i] == '/') {
            range_int<1, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1> position;
            if (!position.try_set(i) || value.ptr[(position - kOne).index()] == '/') return false;
        }
    }
    i64 segment_start = 1;
    for (i64 i = 1; i <= value.len.value(); i++) {
        if (i != value.len.value() && value.ptr[i] != '/') continue;
        range_int<1, __int128_t{kMaxForwardTargetTransformPrefixLen} + 2> position, start;
        if (!position.try_set(i) || !start.try_set(segment_start)) return false;
        const auto segment_len = position - start;
        if (segment_len == 1 && value.ptr[segment_start] == '.') return false;
        if (segment_len == 2 && value.ptr[segment_start] == '.' &&
            value.ptr[(start + kOne).index()] == '.')
            return false;
        if (!(position + kOne).to(&segment_start)) return false;
    }
    return true;
}

inline bool forward_target_transform_replacement_prefix(Str value) {
    if (forward_target_transform_clean_prefix(value)) return true;
    if (value.ptr == nullptr || value.len.value() < 2 ||
        value.len.value() > kMaxForwardTargetTransformPrefixLen)
        return false;

    i64 query_delimiter = value.len.value();
    for (i64 i = 0; i < value.len.value(); i++) {
        if (value.ptr[i] != '?') continue;
        if (query_delimiter != value.len.value()) return false;
        query_delimiter = i;
    }
    if (query_delimiter == value.len.value() ||
        !forward_target_transform_clean_prefix({value.ptr, query_delimiter}))
        return false;

    range_int<0, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1> delimiter;
    if (!delimiter.try_set(query_delimiter)) return false;
    i64 query_begin = 0;
    if (!(delimiter + range_int<1, 2>{}).to(&query_begin)) return false;
    for (i64 i = query_begin; i < value.len.value(); i++) {
        const u8 c = byte_value(value.ptr[i]);
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool digit = c >= '0' && c <= '9';
        if (!alpha && !digit && c != '.' && c != '_' && c != '~' && c != '-' && c != '=' &&
            c != '&')
            return false;
    }
    return true;
}

inline bool forward_target_transform_spec_valid(const ForwardTargetTransformSpec& spec) {
    if (spec.mode != ForwardTargetTransformMode::CleanPrefix) {
        if (spec.mode != ForwardTargetTransformMode::RawPrefix &&
            spec.mode != ForwardTargetTransformMode::NormalizedPrefix)
            return false;
        if (spec.strip_prefix.len.value() > kMaxForwardTargetTransformPrefixLen ||
            spec.replace_prefix.len.value() > kMaxForwardTargetTransformPrefixLen ||
            !forward_target_valid(spec.strip_prefix) || !forward_target_valid(spec.replace_prefix))
            return false;
        for (i64 i = 0; i < spec.strip_prefix.len.value(); i++)
            if (spec.strip_prefix.ptr[i] == '?') return false;
        if (spec.mode == ForwardTargetTransformMode::NormalizedPrefix) {
            char normalized[kMaxForwardTargetTransformPrefixLen];
            i64 length = 0;
            const Str kValues[] = {spec.strip_prefix, spec.replace_prefix};
            for (const Str kValue : kValues) {
                if (!normalize_forward_target(kValue, normalized, sizeof(normalized), &length) ||
                    !Str{normalized, length}.eq(kValue))
                    return false;
            }
        }
        return true;
    }
    return forward_target_transform_clean_prefix(spec.strip_prefix) &&
           forward_target_transform_replacement_prefix(spec.replace_prefix);
}

inline bool forward_target_transform_id_is_valid(u16 id, u32 count) {
    return id != 0 && id != kInvalidForwardTargetTransformId &&
           count <= kMaxForwardTargetTransforms && id <= count;
}

inline bool forward_target_transform_spec_equal(const ForwardTargetTransformSpec& a,
                                                const ForwardTargetTransformSpec& b) {
    return a.mode == b.mode && a.strip_prefix.eq(b.strip_prefix) &&
           a.replace_prefix.eq(b.replace_prefix);
}

// Validate a complete borrowed table before any owning container copies it.
// The duplicate check is intentional: RIR IDs are positional, so silently
// deduplicating an entry would change every later 1-based ID.
inline bool forward_target_transform_table_valid(const ForwardTargetTransformSpec* specs,
                                                 u32 count) {
    if (count > kMaxForwardTargetTransforms || (count != 0 && specs == nullptr)) return false;
    range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> total;
    for (u32 i = 0; i < count; i++) {
        if (!forward_target_transform_spec_valid(specs[i])) return false;
        range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> strip_len;
        range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> replacement_len;
        if (!strip_len.try_set(specs[i].strip_prefix.len.value()) ||
            !replacement_len.try_set(specs[i].replace_prefix.len.value()))
            return false;
        const auto kAfterStrip = total + strip_len;
        if (!total.try_set(kAfterStrip.to<i64>())) return false;
        const auto kAfterReplacement = total + replacement_len;
        if (!total.try_set(kAfterReplacement.to<i64>())) return false;
        for (u32 j = 0; j < i; j++) {
            if (forward_target_transform_spec_equal(specs[i], specs[j])) return false;
        }
    }
    return true;
}

}  // namespace rut
