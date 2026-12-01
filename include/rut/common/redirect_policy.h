#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/types.h"

namespace rut {

// Redirect policies are bounded, caller-supplied metadata for the generic
// Redirect action. They are intentionally not tied to nginx; source and
// converter callers provide the concrete text/body values.
static constexpr u32 kMaxRedirectPolicies = 16;
static constexpr u32 kMaxRedirectReasonLen = 64;
static constexpr u32 kMaxRedirectServerLen = 64;
static constexpr u32 kMaxRedirectContentTypeLen = 128;
static constexpr u32 kMaxRedirectStaticAuthorityLen = 253;
static constexpr u32 kMaxRedirectTargetPathLen = 256;
static constexpr u32 kMaxRedirectBodyLen = 4096;
static constexpr u32 kRedirectPolicyBytes = 16 * 1024;

enum class RedirectPolicyScheme : u8 {
    Invalid = 0,
    Http = 1,
};

enum class RedirectPolicyAuthority : u8 {
    Invalid = 0,
    RequestHost = 1,
    Static = 2,
};

enum class RedirectPolicyPort : u8 {
    Invalid = 0,
    ActualListener = 1,
    Omit = 2,
};

enum class RedirectPolicyPath : u8 {
    Invalid = 0,
    Static = 1,
};

enum class RedirectPolicyQuery : u8 {
    Invalid = 0,
    PreserveRaw = 1,
    Discard = 2,
};

enum class RedirectPolicyDate : u8 {
    Invalid = 0,
    Current = 1,
};

enum class RedirectPolicyConnection : u8 {
    Invalid = 0,
    Close = 1,
};

enum class RedirectPolicyHeaderOrder : u8 {
    Invalid = 0,
    LocationThenConnection = 1,
    ConnectionThenLocation = 2,
};

struct RedirectPolicySpec {
    RedirectPolicyScheme scheme = RedirectPolicyScheme::Invalid;
    RedirectPolicyAuthority authority = RedirectPolicyAuthority::Invalid;
    RedirectPolicyPort port = RedirectPolicyPort::Invalid;
    RedirectPolicyPath path = RedirectPolicyPath::Invalid;
    RedirectPolicyQuery query = RedirectPolicyQuery::Invalid;
    RedirectPolicyDate date = RedirectPolicyDate::Invalid;
    RedirectPolicyConnection connection = RedirectPolicyConnection::Invalid;
    RedirectPolicyHeaderOrder header_order = RedirectPolicyHeaderOrder::Invalid;
    u16 status_code = 0;
    Str reason{};
    Str server{};
    Str content_type{};
    Str static_authority{};
    Str target_path{};
    Str body{};
};

[[nodiscard]] inline bool redirect_policy_safe_text(Str value, i64 cap) {
    if (cap < 0 || value.ptr == nullptr || value.len.value() <= 0 || value.len.value() > cap)
        return false;
    for (i64 i = 0; i < value.len.value(); i++) {
        const u8 c = byte_value(value.ptr[i]);
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

inline bool redirect_policy_safe_target_path(Str value) {
    if (value.ptr == nullptr || value.len.value() <= 0 ||
        value.len.value() > kMaxRedirectTargetPathLen || value.ptr[0] != '/')
        return false;
    for (i64 i = 0; i < value.len.value(); i++) {
        const u8 c = byte_value(value.ptr[i]);
        // Query and fragment are separate policy dimensions.  Keeping them
        // out of this field makes raw-query preservation unambiguous.
        if (c < 0x21 || c == 0x7f || c == '?' || c == '#') return false;
    }
    return true;
}

inline bool redirect_policy_safe_static_authority(Str value) {
    if (value.ptr == nullptr || value.len.value() <= 0 ||
        value.len.value() > kMaxRedirectStaticAuthorityLen)
        return false;
    i64 label_len = 0;
    bool previous_hyphen = false;
    for (i64 i = 0; i < value.len.value(); i++) {
        const u8 c = byte_value(value.ptr[i]);
        if (c == '.') {
            if (label_len == 0 || previous_hyphen) return false;
            label_len = 0;
            previous_hyphen = false;
            continue;
        }
        const bool alphanumeric =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if ((!alphanumeric && c != '-') || (label_len == 0 && !alphanumeric) || label_len == 63)
            return false;
        label_len++;
        previous_hyphen = c == '-';
    }
    return label_len != 0 && !previous_hyphen;
}

inline bool redirect_policy_safe_body(Str value) {
    return (value.ptr != nullptr || value.len.value() == 0) &&
           value.len.value() <= kMaxRedirectBodyLen;
}

inline bool redirect_policy_fixed_status_supported(u16 status_code) {
    return status_code == 301 || status_code == 302;
}

inline bool redirect_policy_spec_valid(const RedirectPolicySpec& policy) {
    const bool legacy_profile =
        policy.authority == RedirectPolicyAuthority::RequestHost &&
        policy.port == RedirectPolicyPort::ActualListener &&
        policy.query == RedirectPolicyQuery::PreserveRaw &&
        policy.header_order == RedirectPolicyHeaderOrder::LocationThenConnection &&
        policy.static_authority.len.value() == 0 && policy.status_code >= 300 &&
        policy.status_code <= 399;
    const bool fixed_profile =
        policy.authority == RedirectPolicyAuthority::Static &&
        policy.port == RedirectPolicyPort::Omit && policy.query == RedirectPolicyQuery::Discard &&
        policy.header_order == RedirectPolicyHeaderOrder::ConnectionThenLocation &&
        redirect_policy_fixed_status_supported(policy.status_code) &&
        redirect_policy_safe_static_authority(policy.static_authority);
    if (policy.scheme != RedirectPolicyScheme::Http || policy.path != RedirectPolicyPath::Static ||
        policy.date != RedirectPolicyDate::Current ||
        policy.connection != RedirectPolicyConnection::Close ||
        (!legacy_profile && !fixed_profile) ||
        !redirect_policy_safe_text(policy.reason, kMaxRedirectReasonLen) ||
        !redirect_policy_safe_text(policy.server, kMaxRedirectServerLen) ||
        !redirect_policy_safe_text(policy.content_type, kMaxRedirectContentTypeLen) ||
        !redirect_policy_safe_target_path(policy.target_path) ||
        !redirect_policy_safe_body(policy.body))
        return false;
    return validate_response_header("Content-Type",
                                    StrLength::constant<12>(),
                                    policy.content_type.ptr,
                                    policy.content_type.len) == HttpHeaderValidation::Ok;
}

inline bool redirect_policy_spec_equal(const RedirectPolicySpec& a, const RedirectPolicySpec& b) {
    return a.scheme == b.scheme && a.authority == b.authority && a.port == b.port &&
           a.path == b.path && a.query == b.query && a.date == b.date &&
           a.connection == b.connection && a.header_order == b.header_order &&
           a.status_code == b.status_code && a.reason.eq(b.reason) && a.server.eq(b.server) &&
           a.content_type.eq(b.content_type) && a.static_authority.eq(b.static_authority) &&
           a.target_path.eq(b.target_path) && a.body.eq(b.body);
}

inline bool redirect_policy_table_valid(const RedirectPolicySpec* specs, u32 count) {
    if (count > kMaxRedirectPolicies || (count != 0 && specs == nullptr)) return false;
    range_int<0, __int128_t{kRedirectPolicyBytes} + 1> total;
    for (u32 i = 0; i < count; i++) {
        if (!redirect_policy_spec_valid(specs[i])) return false;
        const Str fields[] = {specs[i].reason,
                              specs[i].server,
                              specs[i].content_type,
                              specs[i].static_authority,
                              specs[i].target_path,
                              specs[i].body};
        for (const Str field : fields) {
            range_int<0, __int128_t{kRedirectPolicyBytes} + 1> field_len;
            if (!field_len.try_set(field.len.value())) return false;
            const auto kNext = total + field_len;
            if (!total.try_set(kNext.to<i64>())) return false;
        }
        for (u32 j = 0; j < i; j++) {
            if (redirect_policy_spec_equal(specs[i], specs[j])) return false;
        }
    }
    return true;
}

}  // namespace rut
