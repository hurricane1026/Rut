#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/exact_path_view.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <stddef.h>

namespace rut {

static constexpr u32 kMaxStrictLocalResponsePolicies = 16;
static constexpr u32 kStrictLocalResponseMethodSlots = 10;
static constexpr u8 kStrictLocalResponseAnyMethodSlot = 0;
static constexpr u8 kStrictLocalResponseHeadMethodSlot = 6;
static constexpr u32 kMaxStrictLocalResponseReasonLen = 64;
static constexpr u32 kMaxStrictLocalResponseContentTypeLen = 128;
static constexpr u32 kMaxStrictLocalResponseServerLen = 64;
static constexpr u32 kMaxStrictLocalResponseBodyLen = 4096;
static constexpr u32 kMaxStrictLocalResponsePolicyBytes = 8192;
static constexpr u32 kMaxExactStrictLocalResponseBindings = 16;
static constexpr u32 kMaxExactStrictLocalResponsePathLen = kMaxExactPathViewLen;

// Compiler/runtime hand-off metadata for the bounded exact selector.  Every
// byte is named and validated so forged padding can never hide activation.
// Runtime ownership and selection are deliberately later increments.
struct ExactStrictLocalResponseBinding {
    static constexpr i64 kMaxPathLength = kMaxExactStrictLocalResponsePathLen;
    char path[kMaxPathLength + 1]{};
    u8 path_len = 0;
    u8 method = 0;
    ExactPathView path_view = ExactPathView::Raw;
    u16 policy_id = 0;
    u32 reserved1 = 0;
};

static_assert(sizeof(ExactStrictLocalResponseBinding) == 72);
static_assert(offsetof(ExactStrictLocalResponseBinding, path) == 0);
static_assert(offsetof(ExactStrictLocalResponseBinding, path_len) == 63);
static_assert(offsetof(ExactStrictLocalResponseBinding, method) == 64);
static_assert(offsetof(ExactStrictLocalResponseBinding, path_view) == 65);
static_assert(offsetof(ExactStrictLocalResponseBinding, policy_id) == 66);
static_assert(offsetof(ExactStrictLocalResponseBinding, reserved1) == 68);

inline bool exact_strict_local_response_binding_is_neutral(
    const ExactStrictLocalResponseBinding& binding) {
    static constexpr ExactStrictLocalResponseBinding kNeutral{};
    return __builtin_memcmp(&binding, &kNeutral, sizeof(kNeutral)) == 0;
}

inline bool exact_strict_local_response_path_byte_valid(char value) {
    const u8 byte = byte_value(value);
    return byte >= 0x21 && byte != 0x7f && value != '?' && value != '#' && value != ':' &&
           value != '*' && value != '$' && value != '{' && value != '}' && value != '\\';
}

inline bool exact_strict_local_response_binding_shape_valid(
    const ExactStrictLocalResponseBinding& binding) {
    if (binding.path_len == 0 || binding.path_len > kMaxExactStrictLocalResponsePathLen ||
        binding.path[0] != '/' || binding.method >= kStrictLocalResponseMethodSlots ||
        (binding.path_view != ExactPathView::Raw &&
         binding.path_view != ExactPathView::SlashNormalized) ||
        binding.policy_id == 0 || binding.reserved1 != 0)
        return false;
    const i64 path_len = range_int{binding.path_len}.value();
    for (::safecpp::range_int<0> i; i < path_len; ++i)
        if (!exact_strict_local_response_path_byte_valid(binding.path[i.index()])) return false;
    for (auto i = ::rut::checked_loop_start(path_len);
         i <= ExactStrictLocalResponseBinding::kMaxPathLength;
         ++i)
        if (binding.path[i.index()] != 0) return false;
    if (binding.path_view == ExactPathView::SlashNormalized) {
        if (binding.path_len == 1) return false;
        char normalized[kMaxExactPathViewLen]{};
        u32 normalized_len = 0;
        if (normalize_exact_path_slashes({binding.path, binding.path_len},
                                         normalized,
                                         sizeof(normalized),
                                         &normalized_len) !=
                ExactPathNormalizationResult::Success ||
            normalized_len != binding.path_len)
            return false;
        const i64 normalized_count = range_int{normalized_len}.value();
        for (::safecpp::range_int<0> i; i < normalized_count; ++i)
            if (normalized[i.index()] != binding.path[i.index()]) return false;
    }
    return true;
}

[[nodiscard]] inline bool exact_strict_local_response_binding_range_is_neutral(
    const ExactStrictLocalResponseBinding* bindings, i64 binding_count) {
    if (binding_count == 0) return true;
    if (binding_count < 0 || !bindings) return false;
    range_int<1, __int128_t{kMaxExactStrictLocalResponseBindings} + 1> count;
    if (count.try_set(binding_count)) {
        static constexpr ExactStrictLocalResponseBinding
            kNeutral[kMaxExactStrictLocalResponseBindings]{};
        return __builtin_memcmp(
                   bindings, kNeutral, count.scaled_by<sizeof(*bindings)>().to_u64()) == 0;
    }
    for (::safecpp::range_int<0> i; i < binding_count; ++i)
        if (!exact_strict_local_response_binding_is_neutral(bindings[i.index()])) return false;
    return true;
}

[[nodiscard]] inline bool exact_strict_local_response_inventory_present(
    const ExactStrictLocalResponseBinding* bindings,
    i64 binding_count,
    i64 binding_capacity = kMaxExactStrictLocalResponseBindings) {
    return binding_count != 0 ||
           (bindings != nullptr &&
            !exact_strict_local_response_binding_range_is_neutral(bindings, binding_capacity));
}

enum class StrictLocalResponseVersion : u8 { Invalid = 0, Http11 = 1 };
enum class StrictLocalResponseDate : u8 { Invalid = 0, Current = 1 };
enum class StrictLocalResponseConnection : u8 { Invalid = 0, Request = 1 };
enum class StrictLocalResponseHeadMode : u8 { Reject = 0, SuppressBody = 1, Invalid = 2 };
enum class StrictLocalResponseProfile : u8 {
    Invalid = 0,
    Representation200 = 1,
    LegacyError = 2,
    NoContent204 = 3,
    // Envoy H1 no-route 404: 4xx/5xx, empty body, no content-type, the
    // lowercase `date, server, connection?, content-length: 0` layout.
    EmptyError = 4,
};

// Envoy H1 local-reply layouts (docs/envoy-converter.md; envoy-pr-plan.md PR5).
// `Synthesized` is today's nginx-compatible fixed order and is the only value
// `Representation200`/`NoContent204` ever admit. `DateServerLength` is the
// empty-body no-route shape; `LengthTypeDateServer` is the bodied shape (e.g.
// a 503 connect failure). Both are closed to the LegacyError (4xx/5xx) base
// profile only; see `strict_local_response_policy_profile`.
enum class StrictLocalResponseHeaderOrder : u8 {
    Synthesized = 0,
    DateServerLength = 1,
    LengthTypeDateServer = 2,
};

struct StrictLocalResponsePolicySpec {
    StrictLocalResponseVersion version = StrictLocalResponseVersion::Invalid;
    u8 reserved0 = 0;
    u16 status_code = 0;
    StrictLocalResponseDate date = StrictLocalResponseDate::Invalid;
    StrictLocalResponseConnection connection = StrictLocalResponseConnection::Invalid;
    StrictLocalResponseHeadMode head_mode = StrictLocalResponseHeadMode::Invalid;
    StrictLocalResponseHeaderOrder header_order = StrictLocalResponseHeaderOrder::Synthesized;
    Str reason{};
    Str content_type{};
    Str server{};
    Str body{};
};

static_assert(sizeof(StrictLocalResponsePolicySpec) == 72);
static_assert(offsetof(StrictLocalResponsePolicySpec, version) == 0);
static_assert(offsetof(StrictLocalResponsePolicySpec, reserved0) == 1);
static_assert(offsetof(StrictLocalResponsePolicySpec, status_code) == 2);
static_assert(offsetof(StrictLocalResponsePolicySpec, date) == 4);
static_assert(offsetof(StrictLocalResponsePolicySpec, connection) == 5);
static_assert(offsetof(StrictLocalResponsePolicySpec, head_mode) == 6);
static_assert(offsetof(StrictLocalResponsePolicySpec, header_order) == 7);
static_assert(offsetof(StrictLocalResponsePolicySpec, reason) == 8);
static_assert(offsetof(StrictLocalResponsePolicySpec, content_type) == 24);
static_assert(offsetof(StrictLocalResponsePolicySpec, server) == 40);
static_assert(offsetof(StrictLocalResponsePolicySpec, body) == 56);

[[nodiscard]] inline bool strict_local_response_safe_text(Str value, i64 cap) {
    if (cap < 0 || value.ptr == nullptr || value.len.value() <= 0 || value.len.value() > cap)
        return false;
    for (::safecpp::range_int<0> i; i < value.len.value(); ++i) {
        const u8 c = byte_value(value.ptr[i.index()]);
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

inline bool strict_local_response_body_valid(Str value) {
    return (value.ptr != nullptr || value.len.value() == 0) &&
           value.len.value() <= range_constant<kMaxStrictLocalResponseBodyLen>().value();
}

inline bool strict_local_response_content_type_valid(Str value) {
    return value.ptr != nullptr && value.len.value() >= 1 &&
           value.len.value() <= range_constant<kMaxStrictLocalResponseContentTypeLen>().value() &&
           validate_response_header(
               "Content-Type", StrLength::constant<12>(), value.ptr, value.len) ==
               HttpHeaderValidation::Ok;
}

constexpr StrictLocalResponseProfile strict_local_response_profile(u16 status_code) {
    if (status_code == 200) return StrictLocalResponseProfile::Representation200;
    if (status_code >= 400 && status_code <= 599) return StrictLocalResponseProfile::LegacyError;
    return StrictLocalResponseProfile::Invalid;
}

constexpr bool strict_local_response_status_supported(u16 status_code) {
    return status_code == 204 ||
           strict_local_response_profile(status_code) != StrictLocalResponseProfile::Invalid;
}

// Closed vocabulary derived from the complete semantic tuple. Status 204 is
// never sufficient by itself: every public trust boundary validates the full
// tuple below before admitting the derived no-content profile.
[[nodiscard]] inline StrictLocalResponseProfile strict_local_response_policy_profile(
    const StrictLocalResponsePolicySpec& policy RUT_NOESCAPE) {
    const auto profile = strict_local_response_profile(policy.status_code);
    if (policy.reserved0 != 0 || policy.version != StrictLocalResponseVersion::Http11 ||
        policy.date != StrictLocalResponseDate::Current ||
        policy.connection != StrictLocalResponseConnection::Request ||
        (policy.head_mode != StrictLocalResponseHeadMode::Reject &&
         policy.head_mode != StrictLocalResponseHeadMode::SuppressBody) ||
        !strict_local_response_safe_text(policy.reason, kMaxStrictLocalResponseReasonLen) ||
        !strict_local_response_safe_text(policy.server, kMaxStrictLocalResponseServerLen))
        return StrictLocalResponseProfile::Invalid;
    if (policy.status_code == 204) {
        if (policy.header_order != StrictLocalResponseHeaderOrder::Synthesized ||
            !policy.reason.eq(lit_str("No Content")) ||
            policy.head_mode != StrictLocalResponseHeadMode::SuppressBody ||
            policy.content_type.len.value() != 0 || policy.body.len.value() != 0)
            return StrictLocalResponseProfile::Invalid;
        return StrictLocalResponseProfile::NoContent204;
    }
    if (profile == StrictLocalResponseProfile::Invalid) return StrictLocalResponseProfile::Invalid;
    // Envoy H1 no-route 404: closed to the LegacyError (4xx/5xx) base profile,
    // empty body, no content-type at all.
    if (policy.header_order == StrictLocalResponseHeaderOrder::DateServerLength) {
        if (profile != StrictLocalResponseProfile::LegacyError ||
            policy.content_type.len.value() != 0 || policy.body.len.value() != 0)
            return StrictLocalResponseProfile::Invalid;
        return StrictLocalResponseProfile::EmptyError;
    }
    if (!strict_local_response_content_type_valid(policy.content_type) ||
        !strict_local_response_body_valid(policy.body))
        return StrictLocalResponseProfile::Invalid;
    if (profile == StrictLocalResponseProfile::Representation200) {
        if (policy.header_order != StrictLocalResponseHeaderOrder::Synthesized ||
            !policy.reason.eq(lit_str("OK")) || !policy.content_type.eq(lit_str("text/plain")) ||
            policy.head_mode != StrictLocalResponseHeadMode::SuppressBody ||
            policy.body.len.value() == 0)
            return StrictLocalResponseProfile::Invalid;
        return StrictLocalResponseProfile::Representation200;
    }
    // profile == LegacyError here: header_order Synthesized (today's contract)
    // or LengthTypeDateServer (the bodied Envoy layout) are both admitted; the
    // wire layout is selected by header_order alone at serialization time. Any
    // other (forged/out-of-range) header_order value is never admitted.
    if (policy.header_order != StrictLocalResponseHeaderOrder::Synthesized &&
        policy.header_order != StrictLocalResponseHeaderOrder::LengthTypeDateServer)
        return StrictLocalResponseProfile::Invalid;
    return profile;
}

[[nodiscard]] inline bool strict_local_response_policy_spec_valid(
    const StrictLocalResponsePolicySpec& policy RUT_NOESCAPE) {
    const auto profile = strict_local_response_policy_profile(policy);
    return profile == StrictLocalResponseProfile::Representation200 ||
           profile == StrictLocalResponseProfile::LegacyError ||
           profile == StrictLocalResponseProfile::NoContent204 ||
           profile == StrictLocalResponseProfile::EmptyError;
}

// Retained explicit entry point for the staged compiler/config propagation
// contract. Public validation now accepts the same closed vocabulary, while
// this name remains source-compatible with the reviewed internal pipeline.
[[nodiscard]] inline bool strict_local_response_policy_spec_valid_for_internal_propagation(
    const StrictLocalResponsePolicySpec& policy RUT_NOESCAPE) {
    return strict_local_response_policy_profile(policy) != StrictLocalResponseProfile::Invalid;
}

inline bool strict_local_response_policy_spec_equal(const StrictLocalResponsePolicySpec& a,
                                                    const StrictLocalResponsePolicySpec& b) {
    if (a.reserved0 != 0 || b.reserved0 != 0) return false;
    return a.version == b.version && a.status_code == b.status_code && a.date == b.date &&
           a.connection == b.connection && a.head_mode == b.head_mode &&
           a.header_order == b.header_order && a.reason.eq(b.reason) &&
           a.content_type.eq(b.content_type) && a.server.eq(b.server) && a.body.eq(b.body);
}

namespace detail {

[[nodiscard]] inline bool strict_local_response_policy_table_valid_impl(
    const StrictLocalResponsePolicySpec* policies,
    i64 policy_count,
    const u16* method_policy_ids,
    i64 method_slot_count,
    bool internal_propagation) {
    if (policy_count < 0 ||
        policy_count > range_constant<kMaxStrictLocalResponsePolicies>().value() ||
        method_slot_count != range_constant<kStrictLocalResponseMethodSlots>().value() ||
        policies == nullptr || method_policy_ids == nullptr)
        return false;

    range_int<0, __int128_t{kMaxStrictLocalResponsePolicyBytes} + 1> total_bytes;
    for (::safecpp::range_int<0> i; i < policy_count; ++i) {
        const auto& policy = policies[i.index()];
        if (internal_propagation
                ? !strict_local_response_policy_spec_valid_for_internal_propagation(policy)
                : !strict_local_response_policy_spec_valid(policy))
            return false;
        const Str fields[] = {policy.reason, policy.content_type, policy.server, policy.body};
        for (const Str field : fields) {
            range_int<0, __int128_t{kMaxStrictLocalResponsePolicyBytes} + 1> field_len;
            if (!field_len.try_set(field.len.value())) return false;
            const auto kFieldEnd = total_bytes + field_len;
            if (kFieldEnd > kMaxStrictLocalResponsePolicyBytes) return false;
            if (!total_bytes.try_set(kFieldEnd.value())) return false;
        }
    }

    bool referenced[kMaxStrictLocalResponsePolicies]{};
    range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> reference_count;
    for (::safecpp::range_int<0> slot; slot < method_slot_count; ++slot) {
        const u16 id = method_policy_ids[slot.index()];
        if (id == 0) continue;
        range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_id;
        if (!policy_id.try_set(id) || policy_id.value() > policy_count) return false;
        const auto kIndex = policy_id - range_int<1, 2>{};
        if (kIndex.at(referenced) ||
            !reference_count.try_set((reference_count + range_constant<1>()).value()))
            return false;
        kIndex.at(referenced) = true;
    }
    if (reference_count.value() != policy_count) return false;
    for (::safecpp::range_int<0> i; i < policy_count; ++i)
        if (!referenced[i.index()]) return false;
    return true;
}

}  // namespace detail

[[nodiscard]] inline bool strict_local_response_policy_table_valid(
    const StrictLocalResponsePolicySpec* policies,
    i64 policy_count,
    const u16* method_policy_ids,
    i64 method_slot_count = kStrictLocalResponseMethodSlots) {
    return detail::strict_local_response_policy_table_valid_impl(
        policies, policy_count, method_policy_ids, method_slot_count, false);
}

[[nodiscard]] inline bool strict_local_response_policy_table_valid_for_internal_propagation(
    const StrictLocalResponsePolicySpec* policies,
    i64 policy_count,
    const u16* method_policy_ids,
    i64 method_slot_count = kStrictLocalResponseMethodSlots) {
    return detail::strict_local_response_policy_table_valid_impl(
        policies, policy_count, method_policy_ids, method_slot_count, true);
}

// Compiler-source ownership validator for the combined pre-route + unmatched + exact
// metadata contract.  Source IDs are intentionally single-use; a later
// RouteConfig installer may semantically deduplicate equal policy specs while
// remapping those independent source IDs.
namespace detail {

[[nodiscard]] inline bool strict_local_response_source_table_valid_impl(
    const StrictLocalResponsePolicySpec* policies RUT_NOESCAPE,
    i64 policy_count,
    const u16* pre_route_policy_ids RUT_NOESCAPE,
    const u16* unmatched_policy_ids RUT_NOESCAPE,
    const ExactStrictLocalResponseBinding* exact_bindings RUT_NOESCAPE,
    i64 exact_binding_count,
    i64 exact_binding_capacity,
    bool internal_propagation) {
    range_int<0, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_limit;
    if (!policy_limit.try_set(policy_count) || policies == nullptr ||
        pre_route_policy_ids == nullptr || unmatched_policy_ids == nullptr ||
        exact_bindings == nullptr ||
        exact_binding_capacity != range_constant<kMaxExactStrictLocalResponseBindings>().value() ||
        exact_binding_count < 0 || exact_binding_count > exact_binding_capacity)
        return false;

    range_int<0, __int128_t{kMaxStrictLocalResponsePolicyBytes} + 1> total_bytes;
    for (::safecpp::range_int<0> i; i < policy_count; ++i) {
        const auto& policy = policies[i.index()];
        if (internal_propagation
                ? !strict_local_response_policy_spec_valid_for_internal_propagation(policy)
                : !strict_local_response_policy_spec_valid(policy))
            return false;
        const i64 lengths[] = {policy.reason.len.value(),
                               policy.content_type.len.value(),
                               policy.server.len.value(),
                               policy.body.len.value()};
        for (const i64 length : lengths) {
            range_int<0, __int128_t{kMaxStrictLocalResponsePolicyBytes} + 1> field_len;
            if (!field_len.try_set(length)) return false;
            const auto kFieldEnd = total_bytes + field_len;
            if (kFieldEnd > kMaxStrictLocalResponsePolicyBytes) return false;
            if (!total_bytes.try_set(kFieldEnd.value())) return false;
        }
    }

    bool referenced[kMaxStrictLocalResponsePolicies]{};
    range_int<0, __int128_t{kMaxStrictLocalResponsePolicies} + 1> reference_count;
    auto add_reference = [&](u16 id, range_int<0, kMaxStrictLocalResponsePolicies>* out) {
        range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_id;
        if (!policy_id.try_set(id) || policy_id.value() > policy_count) return false;
        const auto kIndex = policy_id - range_int<1, 2>{};
        if (kIndex.at(referenced)) return false;
        range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> next;
        if (!next.try_set_at_most(reference_count + range_constant<1>(), policy_limit))
            return false;
        kIndex.at(referenced) = true;
        reference_count = next;
        *out = kIndex;
        return true;
    };
    if (pre_route_policy_ids[kStrictLocalResponseAnyMethodSlot] != 0) return false;
    for (::safecpp::range_int<1> slot;
         slot < range_constant<kStrictLocalResponseMethodSlots>().value();
         ++slot) {
        const u16 id = pre_route_policy_ids[slot.index()];
        if (id == 0) continue;
        range_int<0, kMaxStrictLocalResponsePolicies> index;
        if (!add_reference(id, &index)) return false;
        if (slot == range_constant<kStrictLocalResponseHeadMethodSlot>().value() &&
            policies[index.index()].head_mode != StrictLocalResponseHeadMode::SuppressBody)
            return false;
    }
    for (::safecpp::range_int<0> slot;
         slot < range_constant<kStrictLocalResponseMethodSlots>().value();
         ++slot) {
        const u16 id = unmatched_policy_ids[slot.index()];
        if (id == 0) continue;
        range_int<0, kMaxStrictLocalResponsePolicies> index;
        if (!add_reference(id, &index)) return false;
        if ((slot.value() == range_constant<kStrictLocalResponseAnyMethodSlot>().value() ||
             slot.value() == range_constant<kStrictLocalResponseHeadMethodSlot>().value()) &&
            policies[index.index()].head_mode != StrictLocalResponseHeadMode::SuppressBody)
            return false;
    }
    for (::safecpp::range_int<0> i; i < exact_binding_capacity; ++i) {
        const auto binding = exact_bindings[i.index()];
        if (i.value() >= exact_binding_count) {
            if (!exact_strict_local_response_binding_is_neutral(binding)) return false;
            continue;
        }
        range_int<0, kMaxStrictLocalResponsePolicies> index;
        if (!exact_strict_local_response_binding_shape_valid(binding) ||
            !add_reference(binding.policy_id, &index))
            return false;
        if ((binding.method == kStrictLocalResponseAnyMethodSlot ||
             binding.method == kStrictLocalResponseHeadMethodSlot) &&
            policies[index.index()].head_mode != StrictLocalResponseHeadMode::SuppressBody)
            return false;
        for (::safecpp::range_int<0> prior; prior < i.value(); ++prior) {
            const auto& earlier = exact_bindings[prior.index()];
            if (earlier.method != binding.method || earlier.path_view != binding.path_view ||
                earlier.path_len != binding.path_len)
                continue;
            bool equal = true;
            for (::safecpp::range_int<0> byte; byte < range_int{binding.path_len}.value(); ++byte)
                equal &= earlier.path[byte.index()] == binding.path[byte.index()];
            if (equal) return false;
        }
    }
    return reference_count == policy_count;
}

}  // namespace detail

[[nodiscard]] inline bool strict_local_response_source_table_valid(
    const StrictLocalResponsePolicySpec* policies RUT_NOESCAPE,
    i64 policy_count,
    const u16* pre_route_policy_ids RUT_NOESCAPE,
    const u16* unmatched_policy_ids RUT_NOESCAPE,
    const ExactStrictLocalResponseBinding* exact_bindings RUT_NOESCAPE,
    i64 exact_binding_count,
    i64 exact_binding_capacity = kMaxExactStrictLocalResponseBindings) {
    return detail::strict_local_response_source_table_valid_impl(policies,
                                                                 policy_count,
                                                                 pre_route_policy_ids,
                                                                 unmatched_policy_ids,
                                                                 exact_bindings,
                                                                 exact_binding_count,
                                                                 exact_binding_capacity,
                                                                 false);
}

[[nodiscard]] inline bool strict_local_response_source_table_valid_for_internal_propagation(
    const StrictLocalResponsePolicySpec* policies RUT_NOESCAPE,
    i64 policy_count,
    const u16* pre_route_policy_ids RUT_NOESCAPE,
    const u16* unmatched_policy_ids RUT_NOESCAPE,
    const ExactStrictLocalResponseBinding* exact_bindings RUT_NOESCAPE,
    i64 exact_binding_count,
    i64 exact_binding_capacity = kMaxExactStrictLocalResponseBindings) {
    return detail::strict_local_response_source_table_valid_impl(policies,
                                                                 policy_count,
                                                                 pre_route_policy_ids,
                                                                 unmatched_policy_ids,
                                                                 exact_bindings,
                                                                 exact_binding_count,
                                                                 exact_binding_capacity,
                                                                 true);
}

[[nodiscard]] inline bool strict_local_response_source_table_valid_for_internal_propagation(
    const StrictLocalResponsePolicySpec* policies,
    i64 policy_count,
    const u16* unmatched_policy_ids,
    const ExactStrictLocalResponseBinding* exact_bindings,
    i64 exact_binding_count,
    i64 exact_binding_capacity = kMaxExactStrictLocalResponseBindings) {
    const u16 empty_pre_route[kStrictLocalResponseMethodSlots]{};
    return strict_local_response_source_table_valid_for_internal_propagation(
        policies,
        policy_count,
        empty_pre_route,
        unmatched_policy_ids,
        exact_bindings,
        exact_binding_count,
        exact_binding_capacity);
}

// Compatibility overload for compiler/runtime callers that intentionally have
// no pre-route source metadata. New source pipelines use the complete overload
// above so policy references are validated across all three selector classes.
[[nodiscard]] inline bool strict_local_response_source_table_valid(
    const StrictLocalResponsePolicySpec* policies,
    i64 policy_count,
    const u16* unmatched_policy_ids,
    const ExactStrictLocalResponseBinding* exact_bindings,
    i64 exact_binding_count,
    i64 exact_binding_capacity = kMaxExactStrictLocalResponseBindings) {
    const u16 empty_pre_route[kStrictLocalResponseMethodSlots]{};
    return strict_local_response_source_table_valid(policies,
                                                    policy_count,
                                                    empty_pre_route,
                                                    unmatched_policy_ids,
                                                    exact_bindings,
                                                    exact_binding_count,
                                                    exact_binding_capacity);
}

}  // namespace rut
