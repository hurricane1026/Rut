#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target.h"
#include "rut/common/range_int.h"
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
        value.len.value() > range_constant<kMaxForwardTargetTransformPrefixLen>().value() ||
        value.ptr[0] != '/')
        return false;
    using PrefixLength = range_int<1, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1>;
    PrefixLength length;
    if (!length.try_set(value.len.value())) return false;
    constexpr auto kOne = range_constant<1>();
    if (length > 1 && value.ptr[(length - kOne).index()] != '/') return false;

    const auto* end = value.ptr + length.index();
    const auto* segment_start = value.ptr + 1;
    for (auto* cursor = segment_start; cursor != end; ++cursor) {
        const u8 byte = byte_value(*cursor);
        if (byte < 0x21 || byte == 0x7f || byte == '%' || byte == '?' || byte == '#') return false;
        if (byte != '/') continue;
        range_int<1, kMaxForwardTargetTransformPrefixLen> segment_length;
        if (!segment_length.try_set(cursor - segment_start)) return false;
        if (segment_length == 1 && *segment_start == '.') return false;
        if (segment_length == 2 && *segment_start == '.' && segment_start[1] == '.') return false;
        segment_start = cursor + 1;
    }
    return true;
}

inline bool forward_target_transform_replacement_prefix(Str value) {
    if (forward_target_transform_clean_prefix(value)) return true;
    if (value.ptr == nullptr || value.len.value() < 2 ||
        value.len.value() > range_constant<kMaxForwardTargetTransformPrefixLen>().value())
        return false;

    using PrefixCount = range_int<0, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1>;
    using PrefixIndex = range_int<0, kMaxForwardTargetTransformPrefixLen>;
    range_int<2, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1> length;
    if (!length.try_set(value.len.value())) return false;
    constexpr auto kOne = range_constant<1>();
    PrefixCount query_delimiter = length;
    PrefixCount cursor;
    while (cursor < length.value()) {
        PrefixIndex index;
        if (!index.try_set(cursor.value())) return false;
        if (value.ptr[index.index()] == '?') {
            if (query_delimiter != length.value()) return false;
            query_delimiter = index;
        }
        cursor = index + kOne;
    }
    PrefixIndex delimiter;
    if (query_delimiter == length.value() || !delimiter.try_set(query_delimiter.value()) ||
        !forward_target_transform_clean_prefix({value.ptr, delimiter.value()}))
        return false;

    cursor = delimiter + kOne;
    while (cursor < length.value()) {
        PrefixIndex index;
        if (!index.try_set(cursor.value())) return false;
        const u8 c = byte_value(value.ptr[index.index()]);
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool digit = c >= '0' && c <= '9';
        if (!alpha && !digit && c != '.' && c != '_' && c != '~' && c != '-' && c != '=' &&
            c != '&')
            return false;
        cursor = index + kOne;
    }
    return true;
}

inline bool forward_target_transform_spec_valid(const ForwardTargetTransformSpec& spec) {
    if (spec.mode != ForwardTargetTransformMode::CleanPrefix) {
        if (spec.mode != ForwardTargetTransformMode::RawPrefix &&
            spec.mode != ForwardTargetTransformMode::NormalizedPrefix)
            return false;
        if (spec.strip_prefix.len.value() >
                range_constant<kMaxForwardTargetTransformPrefixLen>().value() ||
            spec.replace_prefix.len.value() >
                range_constant<kMaxForwardTargetTransformPrefixLen>().value() ||
            !forward_target_valid(spec.strip_prefix) || !forward_target_valid(spec.replace_prefix))
            return false;
        const Str prefix = spec.strip_prefix;
        if (__builtin_memchr(prefix.ptr, '?', prefix.len.to_u64())) return false;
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
    if (count != 0 && specs == nullptr) return false;
    using TransformSlots = checked_index_range<kMaxForwardTargetTransforms>;
    TransformSlots entries;
    if (!TransformSlots::try_make(count, &entries)) return false;
    range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> total;
    for (const auto slot : entries) {
        const auto& spec = specs[slot.index()];
        if (!forward_target_transform_spec_valid(spec)) return false;
        range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> strip_len;
        range_int<0, __int128_t{kForwardTargetTransformBytes} + 1> replacement_len;
        if (!strip_len.try_set(spec.strip_prefix.len.value()) ||
            !replacement_len.try_set(spec.replace_prefix.len.value()))
            return false;
        const auto kAfterStrip = total + strip_len;
        if (!total.try_set(kAfterStrip.to<i64>())) return false;
        const auto kAfterReplacement = total + replacement_len;
        if (!total.try_set(kAfterReplacement.to<i64>())) return false;
        TransformSlots previous;
        if (!TransformSlots::try_make(slot.value(), &previous)) return false;
        for (const auto prior : previous) {
            if (forward_target_transform_spec_equal(spec, specs[prior.index()])) return false;
        }
    }
    return true;
}

}  // namespace rut
