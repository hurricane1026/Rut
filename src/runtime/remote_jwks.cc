#include "rut/runtime/remote_jwks.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/platform/socket.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"
#include <new>

#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

namespace rut {
namespace {
using AllowedAddressSlots = checked_index_range<RemoteJwks::kMaxDnsAddresses>;

template <size_t Capacity>
[[nodiscard]] Str ctext(const char (&text)[Capacity]) {
    using Length = range_int<0, Capacity>;
    Length length;
    if (!length.try_set(strnlen(text, Capacity))) return {};
    return {text, length.template to<u32>()};
}

template <size_t N>
[[nodiscard]] bool same_cstr_array(const char (&lhs)[N], const char (&rhs)[N]) noexcept {
    safecpp::c_string_view left;
    safecpp::c_string_view right;
    return safecpp::c_string_view::try_from_array(lhs, &left) &&
           safecpp::c_string_view::try_from_array(rhs, &right) && left.equals(right);
}

template <i64 Max, typename T>
[[nodiscard]] bool positive_value(i64 value, T* out) {
    using BoundedValue = range_int<1, Max + 1>;
    BoundedValue checked;
    if (!checked.try_set(value)) return false;
    *out = checked.template to<T>();
    return true;
}

template <i64 Begin, __int128_t End>
[[nodiscard]] bool append_decimal_digit(char byte, range_int<Begin, End>* value) {
    using Digit = range_int<0, 10>;
    Digit digit;
    const auto code = range_int{byte_value(byte)};
    return digit.try_set((code - range_int<'0', '0' + 1>{}).value()) &&
           value->try_set((value->template scaled_by<10>() + digit).value());
}

HttpsEndpoint dns_https_endpoint(const RemoteJwks& policy) {
    HttpsEndpoint endpoint;
    __builtin_memcpy(endpoint.address, policy.dns_address, sizeof(endpoint.address));
    __builtin_memcpy(endpoint.path, policy.dns_https_path, sizeof(endpoint.path));
    endpoint.port = policy.dns_https_port;
    endpoint.tls = policy.dns_tls;
    endpoint.allow_ipv6 = true;
    return endpoint;
}

[[nodiscard]] bool discovery_issuer_valid(Str issuer) {
    const i64 length = issuer.len.value();
    const char* value = issuer.ptr;
    if (!value || length <= 8 || memcmp(value, "https://", 8) != 0) return false;

    using Cursor = range_int<0, kI64ExclusiveEnd>;
    using BodyCursor = range_int<0, INT64_MAX>;
    constexpr auto kOne = range_constant<1>();
    Cursor length_cursor;
    if (!length_cursor.try_set(length)) return false;
    Cursor authority_end;
    if (!authority_end.try_set(8)) return false;
    while (authority_end < length) {
        BodyCursor body;
        if (!body.try_set(authority_end.value())) return false;
        if (value[body.index()] == '/') break;
        if (!authority_end.try_set((body + kOne).value())) return false;
    }

    Cursor host_end;
    if (!host_end.try_set(8)) return false;
    while (host_end.value() < authority_end.value()) {
        BodyCursor body;
        if (!body.try_set(host_end.value())) return false;
        if (value[body.index()] == ':') break;
        if (!host_end.try_set((body + kOne).value())) return false;
    }
    range_int<1, 254> host_length;
    if (!host_length.try_set((host_end - range_constant<8>()).value())) return false;

    range_int<0, 64> label;
    Cursor host_index;
    if (!host_index.try_set(8)) return false;
    while (host_index.value() < host_end.value()) {
        BodyCursor body;
        if (!body.try_set(host_index.value())) return false;
        const char byte = value[body.index()];
        if (byte == '.') {
            if (label.value() == 0) return false;
            BodyCursor previous;
            if (!previous.try_set((body - kOne).value()) || value[previous.index()] == '-')
                return false;
            label = range_constant<0>();
        } else {
            if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                  (byte >= '0' && byte <= '9') || byte == '-') ||
                (label.value() == 0 && byte == '-'))
                return false;
            if (!label.try_set((label + kOne).value())) return false;
        }
        if (!host_index.try_set((body + kOne).value())) return false;
    }
    if (label.value() == 0) return false;
    BodyCursor last_host;
    if (!last_host.try_set((host_end - kOne).value()) || value[last_host.index()] == '-')
        return false;
    if (host_end.value() < authority_end.value()) {
        Cursor port_start = host_end;
        BodyCursor port_begin;
        if (!port_begin.try_set(port_start.value()) ||
            !port_start.try_set((port_begin + kOne).value()) ||
            port_start.value() >= authority_end.value())
            return false;
        range_int<0, 65536> port;
        while (port_start.value() < authority_end.value()) {
            BodyCursor body;
            if (!body.try_set(port_start.value()) ||
                !append_decimal_digit(value[body.index()], &port))
                return false;
            if (!port_start.try_set((body + kOne).value())) return false;
        }
        if (port.value() == 0) return false;
    }
    const auto hex = [](char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f') ||
               (byte >= 'A' && byte <= 'F');
    };
    Cursor path_index = authority_end;
    while (path_index < length) {
        BodyCursor body;
        if (!body.try_set(path_index.value())) return false;
        const char byte = value[body.index()];
        if (byte == '%') {
            if ((length_cursor - path_index).value() < 3) return false;
            using TripletCursor = range_int<0, INT64_MAX - 2>;
            TripletCursor triplet;
            if (!triplet.try_set(body.value())) return false;
            const auto high = triplet + kOne;
            const auto low = high + kOne;
            if (!hex(value[high.index()]) || !hex(value[low.index()])) return false;
            if (!path_index.try_set((low + kOne).value())) return false;
            continue;
        } else if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                     (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' ||
                     byte == '~' || byte == '!' || byte == '$' || byte == '&' || byte == '\'' ||
                     byte == '(' || byte == ')' || byte == '*' || byte == '+' || byte == ',' ||
                     byte == ';' || byte == '=' || byte == ':' || byte == '@' || byte == '/'))
            return false;
        if (!path_index.try_set((body + kOne).value())) return false;
    }
    return true;
}
}  // namespace

[[nodiscard]] bool RemoteJwks::load(json::Document& document, i64 node) {
    *this = {};
    if (!document.valid || node < 0 || node >= document.count) return false;
    RemoteJwks next;
    if (document.nodes[node].kind != json::Kind::Object) return false;
    u32 fields = 0;
    for (auto entry : document.children(node)) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[entry.index()].key, name)) return false;
        const Str kKey{document.scratch, name.len};
        if (kKey.eq(lit_str("allowedAddresses"))) {
            if (document.nodes[entry.index()].kind != json::Kind::Array) return false;
            for (auto n : document.children(entry.index())) {
                AllowedAddressSlots::index_type slot;
                if (!slot.try_set(next.allowed_count)) return false;
                auto& address = slot.at(next.allowed_addresses);
                next.allowed_count =
                    (slot + range_constant<1>()).to<decltype(next.allowed_count)>();
                json::Writer value{address, sizeof(address) - 1};
                range_int<1, sizeof(address)> value_length;
                if (!document.string(n.value(), value) || !value.ok ||
                    !value_length.try_set(value.len))
                    return false;
                address[value_length.index()] = 0;
                size_t actual_length = 0;
                if (!safecpp::bounded_strlen(address, sizeof(address), &actual_length) ||
                    actual_length != value_length.to_u64())
                    return false;
            }
            fields |= 256u;
            continue;
        }
        if (kKey.eq(lit_str("dnsRecordType"))) {
            json::Writer value{document.other};
            if (!document.string(entry.value(), value)) return false;
            const Str type{document.other, value.len};
            next.dns_aaaa = type.eq(lit_str("AAAA"));
            next.dns_dual_stack = type.eq(lit_str("A+AAAA"));
            if (!next.dns_aaaa && !next.dns_dual_stack && !type.eq(lit_str("A"))) return false;
            fields |= 8192u;
            continue;
        }
        if (kKey.eq(lit_str("dnsTransport"))) {
            json::Writer value{document.other};
            if (!document.string(entry.value(), value)) return false;
            const Str transport{document.other, value.len};
            if (transport.eq(lit_str("udp")))
                next.dns_transport = DnsTransport::Udp;
            else if (transport.eq(lit_str("tcp")))
                next.dns_transport = DnsTransport::Tcp;
            else if (transport.eq(lit_str("tls")))
                next.dns_transport = DnsTransport::Tls;
            else if (transport.eq(lit_str("https")))
                next.dns_transport = DnsTransport::Https;
            else
                return false;
            fields |= 262144u;
            continue;
        }
        if (kKey.eq(lit_str("requireNonEmptyKeys"))) {
            if (document.nodes[entry.index()].kind != json::Kind::Boolean) return false;
            next.require_non_empty_keys = document.raw(entry.value()).eq(lit_str("true"));
            continue;
        }
        if (kKey.eq(lit_str("admitNewKids"))) {
            if (document.nodes[entry.index()].kind != json::Kind::Boolean) return false;
            next.admit_new_kids = document.raw(entry.value()).eq(lit_str("true"));
            continue;
        }
        if (kKey.eq(lit_str("conditionalRequests"))) {
            if (document.nodes[entry.index()].kind != json::Kind::Boolean) return false;
            next.conditional_requests = document.raw(entry.value()).eq(lit_str("true"));
            continue;
        }
        if (kKey.eq(lit_str("conditionalDiscovery"))) {
            if (document.nodes[entry.index()].kind != json::Kind::Boolean) return false;
            next.conditional_discovery = document.raw(entry.value()).eq(lit_str("true"));
            continue;
        }
        char* target = nullptr;
        i64 capacity = 0;
        if (kKey.eq(lit_str("address"))) {
            target = next.endpoint.address;
            capacity = sizeof(next.endpoint.address);
            fields |= 1u;
        } else if (kKey.eq(lit_str("serverName"))) {
            target = next.endpoint.tls.server_name;
            capacity = sizeof(next.endpoint.tls.server_name);
            fields |= 2u;
        } else if (kKey.eq(lit_str("ca"))) {
            target = next.endpoint.tls.ca;
            capacity = sizeof(next.endpoint.tls.ca);
            fields |= 4u;
        } else if (kKey.eq(lit_str("path"))) {
            target = next.endpoint.path;
            capacity = sizeof(next.endpoint.path);
            fields |= 8u;
        } else if (kKey.eq(lit_str("dnsAddress"))) {
            target = next.dns_address;
            capacity = sizeof(next.dns_address);
            fields |= 512u;
        } else if (kKey.eq(lit_str("dnsTlsServerName"))) {
            target = next.dns_tls.server_name;
            capacity = sizeof(next.dns_tls.server_name);
            fields |= 524288u;
        } else if (kKey.eq(lit_str("dnsTlsCa"))) {
            target = next.dns_tls.ca;
            capacity = sizeof(next.dns_tls.ca);
            fields |= 1048576u;
        } else if (kKey.eq(lit_str("dnsHttpsPath"))) {
            target = next.dns_https_path;
            capacity = sizeof(next.dns_https_path);
            fields |= 4194304u;
        } else if (kKey.eq(lit_str("discoveryPath"))) {
            target = next.discovery_path;
            capacity = sizeof(next.discovery_path);
            fields |= 1024u;
        } else if (kKey.eq(lit_str("discoveryIssuer"))) {
            target = next.discovery_issuer;
            capacity = sizeof(next.discovery_issuer);
            fields |= 2048u;
        } else if (kKey.eq(lit_str("discoveryAddress"))) {
            target = next.discovery_endpoint.address;
            capacity = sizeof(next.discovery_endpoint.address);
            fields |= 16384u;
        } else if (kKey.eq(lit_str("discoveryServerName"))) {
            target = next.discovery_endpoint.tls.server_name;
            capacity = sizeof(next.discovery_endpoint.tls.server_name);
            fields |= 65536u;
        } else if (kKey.eq(lit_str("discoveryCa"))) {
            target = next.discovery_endpoint.tls.ca;
            capacity = sizeof(next.discovery_endpoint.tls.ca);
            fields |= 131072u;
        }
        if (target) {
            if (capacity <= 0) return false;
            json::Writer value{
                target,
                (range_int{capacity}.max(range_constant<1>()) - range_constant<1>()).value()};
            if (!document.string(entry.value(), value) || !value.ok || !value.len) return false;
            for (::safecpp::range_int<0> i; i < value.len; ++i)
                if (!target[i.index()]) return false;
            target[value.len] = 0;
            continue;
        }
        i64 value = 0;
        if (document.nodes[entry.index()].kind != json::Kind::Number ||
            !json::integer(document.raw(entry.value()), value))
            return false;
        if (kKey.eq(lit_str("port"))) {
            if (!positive_value<UINT16_MAX>(value, &next.endpoint.port)) return false;
            fields |= 16u;
        } else if (kKey.eq(lit_str("dnsPort"))) {
            if (!positive_value<UINT16_MAX>(value, &next.dns_port)) return false;
            fields |= 4096u;
        } else if (kKey.eq(lit_str("dnsTlsPort"))) {
            if (!positive_value<UINT16_MAX>(value, &next.dns_tls_port)) return false;
            fields |= 2097152u;
        } else if (kKey.eq(lit_str("dnsHttpsPort"))) {
            if (!positive_value<UINT16_MAX>(value, &next.dns_https_port)) return false;
            fields |= 8388608u;
        } else if (kKey.eq(lit_str("discoveryPort"))) {
            if (!positive_value<UINT16_MAX>(value, &next.discovery_endpoint.port)) return false;
            fields |= 32768u;
        } else if (kKey.eq(lit_str("dnsTimeoutSeconds"))) {
            if (!positive_value<60>(value, &next.dns_timeout_seconds)) return false;
        } else if (kKey.eq(lit_str("discoveryTimeoutSeconds"))) {
            if (!positive_value<60>(value, &next.discovery_timeout_seconds)) return false;
        } else if (kKey.eq(lit_str("discoveryCacheSeconds"))) {
            if (!positive_value<3600>(value, &next.discovery_cache_seconds)) return false;
        } else if (kKey.eq(lit_str("dnsCacheSeconds"))) {
            if (!positive_value<3600>(value, &next.dns_cache_seconds)) return false;
        } else if (kKey.eq(lit_str("refreshSeconds"))) {
            if (!positive_value<3600>(value, &next.refresh_seconds)) return false;
            fields |= 32u;
        } else if (kKey.eq(lit_str("retrySeconds"))) {
            if (!positive_value<3600>(value, &next.retry_seconds)) return false;
        } else if (kKey.eq(lit_str("maxRetrySeconds"))) {
            if (!positive_value<3600>(value, &next.max_retry_seconds)) return false;
        } else if (kKey.eq(lit_str("maxRetryAfterSeconds"))) {
            if (!positive_value<3600>(value, &next.max_retry_after_seconds)) return false;
        } else if (kKey.eq(lit_str("maxAgeSeconds"))) {
            if (!positive_value<86400>(value, &next.max_age_seconds)) return false;
            fields |= 64u;
        } else if (kKey.eq(lit_str("timeoutSeconds"))) {
            if (!positive_value<60>(value, &next.timeout_seconds)) return false;
            fields |= 128u;
        } else
            return false;
    }
    if (!next.retry_seconds) next.retry_seconds = next.refresh_seconds;
    if (next.max_retry_seconds && next.max_retry_seconds < next.retry_seconds) return false;
    if (next.dns_timeout_seconds > next.timeout_seconds ||
        next.discovery_timeout_seconds > next.timeout_seconds)
        return false;
    next.endpoint.tls.enabled = true;
    next.endpoint.allow_ipv6 = true;
    if ((fields & 255u) != 255u || !next.endpoint.valid() ||
        next.max_age_seconds <= next.refresh_seconds)
        return false;
    constexpr u64 kDiscoveryOriginMask = 16384u | 32768u | 65536u | 131072u;
    if (fields & kDiscoveryOriginMask) {
        constexpr decltype(fields) kRequiredDiscoveryOrigin = 16384u | 65536u | 131072u;
        if ((fields & kRequiredDiscoveryOrigin) != kRequiredDiscoveryOrigin) return false;
        next.discovery_separate = true;
        next.discovery_endpoint.tls.enabled = true;
        next.discovery_endpoint.allow_ipv6 = true;
    } else {
        next.discovery_endpoint = next.endpoint;
    }
    constexpr u64 kDnsTrustMask = 524288u | 1048576u;
    constexpr u64 kDnsHttpsMask = 4194304u | 8388608u;
    if ((fields &
         (256u | 512u | 4096u | 8192u | 262144u | kDnsTrustMask | 2097152u | kDnsHttpsMask)) ||
        next.dns_cache_seconds || next.dns_timeout_seconds) {
        sockaddr_storage resolver{};
        AllowedAddressSlots allowed;
        if (!(fields & 256u) || !(fields & 512u) ||
            !AllowedAddressSlots::try_make(next.allowed_count, &allowed) || allowed.size() == 0 ||
            !platform::ip_socket_address(next.dns_address, next.dns_port, resolver))
            return false;
        bool has_ipv4 = false;
        bool has_ipv6 = false;
        for (const auto slot : allowed) {
            auto& address = slot.at(next.allowed_addresses);
            safecpp::c_string_view address_view;
            if (!safecpp::c_string_view::try_from_array(address, &address_view)) return false;
            // Scope IDs are unsupported throughout endpoint and allowlist parsing.
            if (memchr(address_view.c_str(), '%', address_view.size()) != nullptr) return false;
            if (next.dns_aaaa ||
                (next.dns_dual_stack &&
                 memchr(address_view.c_str(), ':', address_view.size()) != nullptr)) {
                in6_addr ipv6{};
                if (inet_pton(AF_INET6, address, &ipv6) != 1 || IN6_IS_ADDR_V4MAPPED(&ipv6) ||
                    !inet_ntop(AF_INET6, &ipv6, address, sizeof(address)))
                    return false;
                has_ipv6 = true;
            } else {
                in_addr ipv4{};
                if (inet_pton(AF_INET, address, &ipv4) != 1) return false;
                has_ipv4 = true;
            }
            safecpp::c_string_view normalized_address;
            if (!safecpp::c_string_view::try_from_array(address, &normalized_address)) return false;
            for (const auto prior : allowed) {
                if (prior == slot.value()) break;
                safecpp::c_string_view prior_address;
                if (!safecpp::c_string_view::try_from_array(prior.at(next.allowed_addresses),
                                                            &prior_address) ||
                    normalized_address.equals(prior_address))
                    return false;
            }
        }
        if (next.dns_dual_stack && !(has_ipv4 && has_ipv6)) return false;
    }
    const bool kDnsHttps = next.dns_transport == DnsTransport::Https;
    const bool kDnsTls = next.dns_transport == DnsTransport::Tls;
    if (kDnsTls || kDnsHttps) {
        if ((fields & kDnsTrustMask) != kDnsTrustMask || (fields & 4096u)) return false;
        next.dns_tls.enabled = true;
        if (!valid_upstream_tls(next.dns_tls)) return false;
    } else if (fields & kDnsTrustMask) {
        return false;
    }
    if ((!kDnsTls && (fields & 2097152u)) || (!kDnsHttps && (fields & kDnsHttpsMask))) return false;
    if (kDnsHttps && !dns_https_endpoint(next).valid()) return false;
    if (next.discovery_cache_seconds > next.max_age_seconds) return false;
    if ((fields & (1024u | 2048u | kDiscoveryOriginMask)) || next.discovery_timeout_seconds ||
        next.conditional_discovery || next.discovery_cache_seconds) {
        if (!(fields & 1024u) || !(fields & 2048u) ||
            !discovery_issuer_valid(ctext(next.discovery_issuer)))
            return false;
        if (next.discovery_separate) {
            __builtin_memcpy(next.discovery_endpoint.path,
                             next.discovery_path,
                             sizeof(next.discovery_endpoint.path));
            if (!next.discovery_endpoint.valid()) return false;
        } else {
            HttpsEndpoint discovery = next.endpoint;
            __builtin_memcpy(discovery.path, next.discovery_path, sizeof(discovery.path));
            if (!discovery.valid()) return false;
            next.discovery_endpoint = discovery;
        }
    }
    *this = next;
    return true;
}

bool jwks_observe_time(u64& previous_ms, u64 now_ms) {
    const bool kValid = now_ms && now_ms >= previous_ms;
    previous_ms = now_ms;
    return kValid;
}

u64 jwks_refresh_deadline(u64 completed_ms, u32 interval_seconds) {
    const u64 interval_ms = range_int(interval_seconds).scaled_by<1000>().to_u64();
    u64 deadline = 0;
    return add_overflow(completed_ms, interval_ms, &deadline) ? ~u64{0} : deadline;
}

u32 JwksRetry::failure(const RemoteJwks& policy, u32 server_hint) {
    const u32 kCap = policy.max_retry_seconds;
    if (!kCap || !local_seconds_) {
        local_seconds_ = policy.retry_seconds;
    } else {
        range_int<0, 1ull << 31u> half;
        if (local_seconds_ > divide_const<2>(kCap) || !half.try_set(local_seconds_))
            local_seconds_ = kCap;
        else
            local_seconds_ = half.scaled_by<2>().to<decltype(local_seconds_)>();
    }
    return server_hint > local_seconds_ ? server_hint : local_seconds_;
}

void JwksValidator::clear() {
    *this = {};
}
bool JwksValidator::bind(Str entity_tag, Str selected_address) {
    clear();
    if (!strong_etag_valid(entity_tag) || !selected_address.ptr || !selected_address.len.value() ||
        selected_address.len.value() >= range_constant<sizeof(address)>().value())
        return false;
    __builtin_memcpy(address, selected_address.ptr, selected_address.len.to_u64());
    sockaddr_storage parsed{};
    if (ctext(address).len.value() != selected_address.len.value() ||
        !platform::ip_socket_address(address, 0, parsed)) {
        clear();
        return false;
    }
    __builtin_memcpy(tag, entity_tag.ptr, entity_tag.len.to_u64());
    return true;
}
Str JwksValidator::matching(Str selected_address) const {
    const Str selected = ctext(address);
    if (!tag[0] || selected.empty() || !selected.eq(selected_address)) return {};
    return ctext(tag);
}
bool jwks_response_etag(const ParsedResponse& response, Str& entity_tag) {
    entity_tag = {};
    checked_index_range<kMaxHeaders> headers;
    if (!decltype(headers)::try_make(response.header_count, &headers)) return false;
    bool seen = false;
    for (const auto i : headers) {
        const auto& kHeader = i.at(response.headers);
        if (!http_header_name_eq_ci(kHeader.name.ptr, kHeader.name.len.value(), "ETag", 4))
            continue;
        if (seen || !strong_etag_valid(kHeader.value)) return false;
        entity_tag = kHeader.value;
        seen = true;
    }
    return true;
}
u32 jwks_response_retry_after(const ParsedResponse& response, u32 cap_seconds) {
    if (!cap_seconds || (response.status_code != 429 && response.status_code != 503)) return 0;
    checked_index_range<kMaxHeaders> headers;
    if (!decltype(headers)::try_make(response.header_count, &headers)) return 0;
    bool seen = false;
    range_int<0, __int128_t{UINT32_MAX} + 1> delay;
    for (const auto i : headers) {
        const auto& kHeader = i.at(response.headers);
        if (!http_header_name_eq_ci(kHeader.name.ptr, kHeader.name.len.value(), "Retry-After", 11))
            continue;
        const Str kValue = kHeader.value;
        checked_index_range<10> digits;
        if (seen || !kValue.ptr || !decltype(digits)::try_make(kValue.len.value(), &digits) ||
            digits.size() == 0 || (digits.size() > 1 && kValue.ptr[0] == '0'))
            return 0;
        seen = true;
        for (const auto j : digits)
            if (!append_decimal_digit(kValue.ptr[j.index()], &delay)) return 0;
    }
    return delay.value() < range_int{cap_seconds}.value() ? delay.to<decltype(cap_seconds)>()
                                                          : cap_seconds;
}
[[nodiscard]] bool jwks_cache_fresh(u64 now, u64 last_success, u32 max_age_seconds) {
    if (!now || !last_success || now < last_success) return false;
    const u64 max_age_ms = range_int(max_age_seconds).scaled_by<1000>().to_u64();
    u64 age = 0;
    return !sub_overflow(now, last_success, &age) && age < max_age_ms;
}

namespace {
u16 read16(const u8* data) {
    return (range_int{data[0]}.scaled_by<256>() + range_int{data[1]}).to<u16>();
}
// Only previously decoded label boundaries are legal compression targets. This
// cold JWKS profile intentionally rejects arbitrary DNS packet offsets.
[[nodiscard]] bool jwks_dns_name(
    const u8* packet, i64 length, i64* offset, bool (&known)[512], char (&out)[254]) {
    using PacketOffset = range_int<0, 513>;
    using PacketSlot = range_int<0, 512>;
    PacketOffset wire_size, initial;
    if (!wire_size.try_set(length) || !initial.try_set(*offset) || initial.value() >= length)
        return false;
    const u8* cursor = packet + initial.index();
    const u8* const limit = packet + wire_size.index();
    auto* const kOutput = reinterpret_cast<u8*>(out);
    u8* output = kOutput;
    const u8* compressed_end = nullptr;
    range_int<0, 17> jumps;
    for ([[maybe_unused]] const auto labels :
         ::safecpp::checked_index_range<128>::constant<128>()) {
        if (cursor >= limit) return false;
        PacketSlot start;
        if (!start.try_set(cursor - packet)) return false;
        const u8 count = *cursor;
        const u64 count_bits = count;
        cursor += range_constant<1>().index();
        if ((count_bits & 0xc0u) == 0xc0u) {
            if (cursor >= limit || !jumps.try_set((jumps + range_constant<1>()).value()))
                return false;
            const auto pointer = bounded_remainder<64>(count).scaled_by<256>() + range_int{*cursor};
            cursor += range_constant<1>().index();
            range_int<12, 512> target;
            if (!target.try_set(pointer.value()) || target >= start.value() ||
                !known[target.index()])
                return false;
            known[start.index()] = true;
            if (!compressed_end) compressed_end = cursor;
            cursor = packet + target.index();
            continue;
        }
        if (count_bits & 0xc0u) return false;
        if (!count) {
            if (output == kOutput) return false;
            known[start.index()] = true;
            *offset = (compressed_end ? compressed_end : cursor) - packet;
            *output = 0;
            return true;
        }
        range_int<1, 64> label_size;
        range_int<0, 254> used;
        if (!label_size.try_set(count) || !used.try_set(output - kOutput)) return false;
        const auto expanded = used + label_size + range_int{u8{output != kOutput}};
        if (label_size.value() > limit - cursor ||
            expanded.value() >= range_constant<sizeof(out)>().value() || *cursor == '-' ||
            cursor[(label_size - range_constant<1>()).index()] == '-')
            return false;
        if (output != kOutput) {
            *output = '.';
            output += range_constant<1>().index();
        }
        const u8* const label_end = cursor + label_size.index();
        while (cursor < label_end) {
            const u8 byte = *cursor;
            cursor += range_constant<1>().index();
            using Uppercase = range_int<'A', 'Z' + 1>;
            Uppercase upper;
            const u8 value = upper.try_set(byte)
                                 ? (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>()
                                 : byte;
            if ((value < 'a' || value > 'z') && (value < '0' || value > '9') && value != '-')
                return false;
            *output = value;
            output += range_constant<1>().index();
        }
        known[start.index()] = true;
    }
    return false;
}
enum class DnsTransfer : u8 { Blocked, Partial, Complete, Error };

template <bool Write, typename Byte, size_t Capacity>
[[nodiscard]] DnsTransfer dns_transfer(
    int fd, SSL* ssl, Byte (&buffer)[Capacity], i64 target, i64* offset) {
    using Count = range_int<0, Capacity + 1>;
    Count limit, remaining, cursor;
    if (!offset || !limit.try_set(target) || !cursor.try_set(*offset)) return DnsTransfer::Error;
    const i64 remaining_value = (limit - cursor).value();
    if (remaining_value < 0 || remaining_value > limit || !remaining.try_set(remaining_value) ||
        remaining.value() == 0)
        return DnsTransfer::Error;
    Byte* const data = buffer + cursor.index();
    i64 transferred;
    if (ssl) {
        ERR_clear_error();
        const int n = Write ? SSL_write(ssl, data, remaining.template to<i32>())
                            : SSL_read(ssl, data, remaining.template to<i32>());
        if (n <= 0) {
            const int error = SSL_get_error(ssl, n);
            return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE
                       ? DnsTransfer::Blocked
                       : DnsTransfer::Error;
        }
        transferred = range_int{n}.to<i64>();
    } else {
        transferred = Write ? ::send(fd, data, remaining.to_u64(), platform::kSendFlags)
                            : ::recv(fd, data, remaining.to_u64(), 0);
        if (transferred < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return DnsTransfer::Blocked;
    }
    Count bytes, end;
    if (transferred <= 0 || transferred > remaining.value() || !bytes.try_set(transferred))
        return DnsTransfer::Error;
    const i64 end_value = (cursor + bytes).value();
    if (end_value < 0 || end_value > limit || !end.try_set(end_value)) return DnsTransfer::Error;
    *offset = end.value();
    return end.value() == limit.value() ? DnsTransfer::Complete : DnsTransfer::Partial;
}
}  // namespace

bool jwks_discovery_valid(json::Document& document, Str body, const RemoteJwks& configuration) {
    if (!document.parse(body) || document.nodes[0].kind != json::Kind::Object) return false;
    const Str configured_issuer = ctext(configuration.discovery_issuer);
    if (!configured_issuer.ptr) return false;
    safecpp::c_string_view server_name;
    safecpp::c_string_view endpoint_path;
    if (!safecpp::c_string_view::try_from_array(configuration.endpoint.tls.server_name,
                                                &server_name) ||
        !safecpp::c_string_view::try_from_array(configuration.endpoint.path, &endpoint_path))
        return false;
    bool issuer = false, uri = false;
    char expected[1400]{};
    using UriLength = range_int<1, sizeof(expected)>;
    const int size = snprintf(expected,
                              sizeof(expected),
                              "https://%s:%u%s",
                              server_name.c_str(),
                              range_int{configuration.endpoint.port}.to<u32>(),
                              endpoint_path.c_str());
    UriLength expected_length;
    if (!expected_length.try_set(size)) return false;
    for (auto n : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[n.index()].key, key)) return false;
        const Str name{document.scratch, key.len};
        const bool is_issuer = name.eq(lit_str("issuer"));
        const bool is_uri = name.eq(lit_str("jwks_uri"));
        if (!is_issuer && !is_uri) continue;
        json::Writer value{document.other};
        if (!document.string(n.value(), value)) return false;
        const Str text{document.other, value.len};
        if (is_issuer)
            issuer = text.eq(configured_issuer);
        else {
            uri = text.eq({expected, expected_length.to<u32>()});
            if (!uri && configuration.endpoint.port == 443) {
                const int canonical = snprintf(expected,
                                               sizeof(expected),
                                               "https://%s%s",
                                               server_name.c_str(),
                                               endpoint_path.c_str());
                UriLength canonical_length;
                uri = canonical_length.try_set(canonical) &&
                      text.eq({expected, canonical_length.to<u32>()});
            }
        }
    }
    return issuer && uri;
}

bool jwks_dns_answer(Str packet,
                     Str query,
                     const RemoteJwks& configuration,
                     JwksDnsAddresses& addresses) {
    range_int<17, 273> query_size;
    if (!packet.ptr || !query.ptr || !query_size.try_set(query.len.value()) ||
        packet.len.value() > range_constant<kJwksDnsMessageLimit>().value() ||
        packet.len.value() < query.len.value())
        return false;
    range_int<17, __int128_t{kJwksDnsMessageLimit} + 1> packet_size;
    if (!packet_size.try_set(packet.len.value())) return false;
    const auto* bytes = reinterpret_cast<const u8*>(packet.ptr);
    const u64 flags = read16(bytes + 2);
    if (memcmp(packet.ptr, query.ptr, 2) != 0 || (flags & 0xfa4fu) != 0x8000u ||
        read16(bytes + 4) != 1 || read16(bytes + 8) || read16(bytes + 10) ||
        memcmp(packet.ptr + 12, query.ptr + 12, (query_size - range_int<12, 13>{}).to_u64()) != 0)
        return false;
    constexpr i64 kMaxAnswers = 8;
    static_assert(kMaxAnswers <= range_constant<RemoteJwks::kMaxDnsAddresses>().value());
    range_int<1, kMaxAnswers + 1> answers;
    AllowedAddressSlots allowed_addresses;
    if (!answers.try_set(read16(bytes + 6)) ||
        !AllowedAddressSlots::try_make(configuration.allowed_count, &allowed_addresses))
        return false;
    const auto query_tail = query_size - range_int<4, 5>{};
    const u16 kRecordType = read16(bytes + query_tail.index());
    if (kRecordType != 1 && kRecordType != 28) return false;
    const bool kAaaa = kRecordType == 28;
    if (!configuration.dns_dual_stack && kAaaa != configuration.dns_aaaa) return false;
    bool boundaries[512]{};
    char current[254]{};
    i64 question_end = 12;
    if (!jwks_dns_name(bytes, packet_size.value(), &question_end, boundaries, current) ||
        question_end != query_tail.value())
        return false;
    range_int<0, 513> question_offset;
    if (!question_offset.try_set(question_end)) return false;
    const u8* question_tail = bytes + question_offset.index();
    if (read16(question_tail) != kRecordType || read16(question_tail + 2) != 1) return false;
    struct Record {
        char owner[254]{};
        char target[254]{};
        char address[HttpsEndpoint::kAddressCapacity]{};
        u16 type = 0;
        bool used = false;
    };
    Record records[kMaxAnswers]{};
    Record* const record_end = records + answers.index();
    i64 offset = query_size.value();
    u32 min_ttl = ~u32{0};
    const auto wire_size = packet_size;
    for (Record* item = records; item < record_end; item += range_constant<1>().index()) {
        auto& record = *item;
        if (!jwks_dns_name(bytes, packet_size.value(), &offset, boundaries, record.owner))
            return false;
        range_int<0, 513> cursor;
        if (!cursor.try_set(offset)) return false;
        auto record_data = cursor;
        const i64 record_data_value = (cursor + range_int<10, 11>{}).value();
        if (record_data_value < 0 || record_data_value > wire_size ||
            !record_data.try_set(record_data_value))
            return false;
        const u8* fields = bytes + cursor.index();
        record.type = read16(fields);
        const u32 ttl =
            (range_int{read16(fields + 4)}.scaled_by<65536>() + range_int{read16(fields + 6)})
                .to<u32>();
        const auto size = range_int{read16(fields + 8)};
        if (read16(fields + 2) != 1 || !ttl || (ttl & 0x80000000u)) return false;
        if (ttl < min_ttl) min_ttl = ttl;
        offset = record_data.value();
        auto end = record_data;
        const i64 record_end = (record_data + size).value();
        if (record_end < 0 || record_end > wire_size || !end.try_set(record_end)) return false;
        if (record.type == 5) {
            if (!jwks_dns_name(bytes, packet_size.value(), &offset, boundaries, record.target) ||
                offset != end.value())
                return false;
        } else if (record.type == kRecordType) {
            const i64 expected_size = kAaaa ? 16 : 4;
            const int family = kAaaa ? AF_INET6 : AF_INET;
            if (size != expected_size ||
                !inet_ntop(
                    family, bytes + record_data.index(), record.address, sizeof(record.address)))
                return false;
            bool allowed = false;
            for (const auto slot : allowed_addresses)
                allowed |=
                    ctext(record.address).eq(ctext(slot.at(configuration.allowed_addresses)));
            if (!allowed) return false;
            offset = end.value();
        } else {
            return false;
        }
    }
    if (offset != packet.len.value()) return false;
    for (const auto depth : ::safecpp::checked_index_range<5>::constant<5>()) {
        Record* alias = nullptr;
        JwksDnsAddresses selected;
        auto* selected_end = selected.values;
        for (Record* item = records; item < record_end; item += range_constant<1>().index()) {
            auto& record = *item;
            if (!same_cstr_array(record.owner, current)) continue;
            if (record.used) return false;
            record.used = true;
            if (record.type == 5) {
                if (alias) return false;
                alias = item;
            } else {
                bool duplicate = false;
                for (auto* address = selected.values; address < selected_end;
                     address += range_constant<1>().index())
                    duplicate |= same_cstr_array(*address, record.address);
                if (!duplicate) {
                    __builtin_memcpy(*selected_end, record.address, sizeof(record.address));
                    selected_end += range_constant<1>().index();
                }
            }
        }
        if (selected_end != selected.values) {
            range_int<1, kMaxAnswers + 1> selected_count;
            if (alias || !selected_count.try_set(selected_end - selected.values)) return false;
            selected.count = selected_count.to<decltype(selected.count)>();
            for (Record* item = records; item < record_end; item += range_constant<1>().index())
                if (!item->used) return false;
            selected.ttl_seconds = min_ttl;
            addresses = selected;
            return true;
        }
        if (!alias || depth.value() == 4) return false;
        __builtin_memcpy(current, alias->target, sizeof(current));
    }
    return false;
}

JwksFetch::~JwksFetch() {
    cancel();
    if (dns_https_) dns_https_->~HttpsFetch();
    dns_https_arena_.destroy();
    destroy_tls_client_context(dns_tls_context_);
}
bool JwksFetch::init(const RemoteJwks& configuration) {
    if (initialized_ || state_ == State::Busy ||
        !keys_.init(configuration.endpoint, configuration.max_retry_after_seconds != 0))
        return false;
    if (configuration.dns_transport == RemoteJwks::DnsTransport::Tls &&
        !init_tls_client_context(dns_tls_context_, configuration.dns_tls, false, false))
        return false;
    if (configuration.discovery_path[0]) {
        HttpsEndpoint endpoint = configuration.discovery_endpoint;
        if (!configuration.discovery_separate) {
            endpoint = configuration.endpoint;
            __builtin_memcpy(endpoint.path, configuration.discovery_path, sizeof(endpoint.path));
        }
        if (!discovery_.init(endpoint)) return false;
    }
    if (configuration.dns_transport == RemoteJwks::DnsTransport::Https) {
        // Allocate the extra HTTP buffers only for activated DoH policies.
        constexpr auto kArenaSize =
            range_int<sizeof(HttpsFetch), sizeof(HttpsFetch) + 1>{} +
            range_int<MmapArena::Block::kHeaderSize, MmapArena::Block::kHeaderSize + 1>{};
        if (!dns_https_arena_.init(kArenaSize.to_u64())) return false;
        dns_https_ = dns_https_arena_.alloc_t<HttpsFetch>();
        if (!dns_https_ || !dns_https_->init_dns(dns_https_endpoint(configuration))) {
            if (dns_https_) dns_https_->~HttpsFetch();
            dns_https_ = nullptr;
            dns_https_arena_.destroy();
            return false;
        }
    }
    configuration_ = configuration;
    initialized_ = true;
    return true;
}
void JwksFetch::close_dns() {
    if (dns_https_) dns_https_->cancel();
    dns_ssl_.reset();
    if (dns_fd_ >= 0) ::close(dns_fd_);
    dns_fd_ = -1;
    dns_step_ = DnsStep::None;
    dns_out_len_ = 0;
    dns_out_sent_ = 0;
    dns_length_have_ = 0;
    dns_in_len_ = 0;
    dns_in_expected_ = 0;
}
void JwksFetch::finish_attempt() {
    close_dns();
    keys_.cancel();
    discovery_.cancel();
    addresses_ = {};
    address_index_ = 0;
    request_validator_.clear();
    response_validator_.clear();
    sent_validator_ = false;
    sent_discovery_validator_ = false;
    validator_deadline_ = 0;
    retry_after_seconds_ = 0;
    state_ = State::Cancelled;
}
void JwksFetch::clear_dns_cache() {
    cached_addresses_ = {};
    dns_cached_at_ = 0;
    dns_cache_deadline_ = 0;
}
void JwksFetch::cancel() {
    finish_attempt();
    clear_dns_cache();
    discovery_validator_.clear();
    discovery_address_[0] = 0;
    discovery_accepted_at_ = 0;
}
void JwksFetch::mark_failed() {
    finish_attempt();
    state_ = State::Failed;
}
bool JwksFetch::fail() {
    mark_failed();
    return false;
}
bool JwksFetch::begin_http(u64 now) {
    discovering_ = configuration_.discovery_path[0] != 0;
    if (addresses_.count) {
        const Str kAddress = selected_address();
        if (!keys_.set_address(kAddress) || (discovering_ && !configuration_.discovery_separate &&
                                             !discovery_.set_address(kAddress)))
            return fail();
    }
    if (discovering_ && address_index_ == 0 &&
        jwks_cache_fresh(now, discovery_accepted_at_, configuration_.discovery_cache_seconds) &&
        ctext(discovery_address_).eq(discovery_selected_address()))
        discovering_ = false;
    auto& fetch = discovering_ ? discovery_ : keys_;
    return start_http(fetch, now);
}
bool JwksFetch::next_address(const HttpsFetch& fetch, AddressSlot* next) const {
    if ((&fetch == &discovery_ && configuration_.discovery_separate) || !fetch.connect_failed())
        return false;
    AddressCount count;
    AddressSlot current;
    if (!count.try_set(addresses_.count) || !current.try_set(address_index_)) return false;
    const auto candidate = current + range_constant<1>();
    return candidate < count.value() && next->try_set(candidate.value());
}
Str JwksFetch::selected_address() const {
    if (!addresses_.count) return ctext(configuration_.endpoint.address);
    AddressCount count;
    AddressSlot slot;
    if (!count.try_set(addresses_.count) || !slot.try_set(address_index_) || slot >= count.value())
        return {};
    return ctext(slot.at(addresses_.values));
}
Str JwksFetch::discovery_selected_address() const {
    return configuration_.discovery_separate ? ctext(configuration_.discovery_endpoint.address)
                                             : selected_address();
}
bool JwksFetch::start_http(HttpsFetch& fetch, u64 now) {
    if (&fetch == &keys_ && configuration_.conditional_requests) {
        const Str kTag = address_index_ == 0 && now < validator_deadline_
                             ? request_validator_.matching(selected_address())
                             : Str{};
        if (!keys_.set_jwks_condition(kTag)) return fail();
        sent_validator_ = kTag.len.value() != 0;
    } else if (&fetch == &discovery_ && configuration_.conditional_discovery) {
        const Str kTag =
            address_index_ == 0 &&
                    jwks_cache_fresh(now, discovery_accepted_at_, configuration_.max_age_seconds)
                ? discovery_validator_.matching(discovery_selected_address())
                : Str{};
        if (!discovery_.set_jwks_condition(kTag)) return fail();
        sent_discovery_validator_ = kTag.len.value() != 0;
    }
    u64 elapsed = 0;
    u32 stage_timeout;
    if (sub_overflow(now, started_, &elapsed) || sub_overflow(timeout_, elapsed, &stage_timeout) ||
        stage_timeout == 0)
        return fail();
    constexpr auto kMaxTimeout = range_int<UINT32_MAX, UINT32_MAX + 1LL>{};
    const u32 kDiscoveryTimeout = range_int(configuration_.discovery_timeout_seconds)
                                      .scaled_by<1000>()
                                      .min(kMaxTimeout)
                                      .to<u32>();
    if (&fetch == &discovery_ && kDiscoveryTimeout && kDiscoveryTimeout < stage_timeout)
        stage_timeout = kDiscoveryTimeout;
    // A synchronous connect error uses the same next-address path as SO_ERROR.
    AddressSlot next;
    if (fetch.start(now, stage_timeout) || next_address(fetch, &next)) return true;
    if (fetch.connect_failed()) clear_dns_cache();
    return fail();
}
bool JwksFetch::start(u64 now,
                      u32 timeout_ms,
                      const JwksValidator* validator,
                      u64 validator_deadline) {
    if (!initialized_ || state_ == State::Busy || !now || !timeout_ms) return false;
    const JwksValidator kSaved = validator ? *validator : JwksValidator{};
    finish_attempt();
    if (configuration_.conditional_requests && validator) {
        request_validator_ = kSaved;
        validator_deadline_ = validator_deadline;
    }
    started_ = now;
    timeout_ = timeout_ms;
    state_ = State::Busy;
    if (!configuration_.dns_address[0]) return begin_http(now);
    if (cached_addresses_.count && now >= dns_cached_at_ && now < dns_cache_deadline_) {
        addresses_ = cached_addresses_;
        return begin_http(now);
    }
    clear_dns_cache();
    __builtin_memset(query_, 0, sizeof(query_));
    query_[2] = 1;
    query_[5] = 1;
    using HostBytes = checked_index_range<sizeof(configuration_.endpoint.tls.server_name) - 1>;
    const Str host = ctext(configuration_.endpoint.tls.server_name);
    HostBytes host_bytes;
    if (!HostBytes::try_make(host.len.value(), &host_bytes)) return fail();

    using QueryLength = range_int<0, sizeof(query_) + 1>;
    QueryLength query_length = range_constant<12>();
    QueryLength final_length;
    HostBytes::count_type label_begin;
    auto append_label = [&] [[nodiscard]] (HostBytes::count_type label_end) {
        using LabelLength = range_int<1, 64>;
        LabelLength label;
        QueryLength next;
        range_int<0, sizeof(query_)> label_slot;
        if (!label_slot.try_set(query_length.value())) return false;
        range_int<1, sizeof(query_)> label_start;
        HostBytes::body_type source_start;
        if (!label.try_set((label_end - label_begin).value()) ||
            !label_start.try_set((label_slot + range_constant<1>()).value()) ||
            !source_start.try_set(label_begin.value()) ||
            !next.try_set((label_start + label).value()) ||
            !final_length.try_set((next + range_constant<5>()).value()))
            return false;
        label_slot.at(query_) = label.to<u8>();
        __builtin_memcpy(
            query_ + label_start.index(), host.ptr + source_start.index(), label.to_u64());
        query_length = next;
        return true;
    };
    for (const auto offset : host_bytes) {
        if (host.ptr[offset.index()] != '.') continue;
        if (!append_label(offset)) return fail();
        label_begin = offset + range_constant<1>();
    }
    if (!append_label(host_bytes.size())) return fail();
    range_int<0, sizeof(query_) - 4> tail_start;
    if (!tail_start.try_set(query_length.value())) return fail();
    tail_start.at(query_) = 0;
    (tail_start + range_constant<1>()).at(query_) = 0;
    (tail_start + range_constant<2>()).at(query_) = 0;
    (tail_start + range_constant<3>()).at(query_) = 0;
    (tail_start + range_constant<4>()).at(query_) = 1;
    query_length_ = final_length.to<decltype(query_length_)>();
    if (configuration_.dns_transport == RemoteJwks::DnsTransport::Udp) {
        sockaddr_storage resolver{};
        const socklen_t length = platform::ip_socket_address(
            configuration_.dns_address, configuration_.dns_port, resolver);
        if (!length) return fail();
        dns_fd_ = platform::datagram_socket(resolver.ss_family);
        if (dns_fd_ < 0 ||
            ::connect(dns_fd_, reinterpret_cast<const sockaddr*>(&resolver), length) != 0)
            return fail();
    }
    return send_dns_query(configuration_.dns_aaaa || configuration_.dns_dual_stack, now);
}
bool JwksFetch::begin_dns_tls() {
    auto ssl = create_tls_client_ssl(dns_tls_context_, dns_fd_, configuration_.dns_tls.server_name);
    if (!ssl) return false;
    dns_ssl_ = TlsSessionOwner::adopt(ssl.value());
    dns_step_ = DnsStep::TlsHandshake;
    return true;
}
bool JwksFetch::send_dns_query(bool aaaa, u64 now) {
    using QueryLength = range_int<17, sizeof(query_) + 1>;
    QueryLength query_size;
    if (!query_size.try_set(query_length_)) return fail();
    query_[(query_size - range_int<3, 4>{}).index()] = aaaa ? 28 : 1;
    if (dns_https_) {
        const Str kQuery{reinterpret_cast<const char*>(query_), query_size.value()};
        if (!dns_https_->set_dns_query(kQuery) || !dns_https_->start(now, timeout_)) return fail();
        return true;
    }
    if (RAND_bytes(query_, 2) != 1) return fail();
    if (configuration_.dns_transport == RemoteJwks::DnsTransport::Udp) {
        if (::send(dns_fd_, query_, query_size.to_u64(), platform::kSendFlags) !=
            query_size.value())
            return fail();
        return true;
    }
    close_dns();
    sockaddr_storage resolver{};
    const u16 kDnsPort = configuration_.dns_transport == RemoteJwks::DnsTransport::Tls
                             ? configuration_.dns_tls_port
                             : configuration_.dns_port;
    const socklen_t length =
        platform::ip_socket_address(configuration_.dns_address, kDnsPort, resolver);
    if (!length) return fail();
    dns_fd_ = platform::stream_socket(resolver.ss_family);
    if (dns_fd_ < 0) return fail();
    const int kConnected = ::connect(dns_fd_, reinterpret_cast<const sockaddr*>(&resolver), length);
    if (kConnected != 0 && errno != EINPROGRESS) return fail();
    const auto out_length = query_size + range_int<2, 3>{};
    static_assert(sizeof(query_) + 2 == sizeof(dns_out_));
    dns_out_len_ = out_length.value();
    auto* frame = reinterpret_cast<u8*>(dns_out_);
    frame[0] = query_size.divided_by<256>().to<u8>();
    frame[1] = bounded_remainder<256>(query_size.to_u64()).to<u8>();
    __builtin_memcpy(frame + 2, query_, query_size.to_u64());
    dns_out_sent_ = 0;
    if (kConnected != 0) {
        dns_step_ = DnsStep::Connect;
        return true;
    }
    if (configuration_.dns_transport == RemoteJwks::DnsTransport::Tls) return begin_dns_tls();
    dns_step_ = DnsStep::Write;
    return true;
}
bool JwksFetch::advance_dns_datagram(u64 now) {
    char packet[513];
    const auto count = ::recv(dns_fd_, packet, sizeof(packet), 0);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
    JwksDnsAddresses result;
    using PacketLength = range_int<1, sizeof(packet) + 1>;
    PacketLength packet_length;
    if (!packet_length.try_set(count) ||
        !jwks_dns_answer({packet, packet_length.value()},
                         {reinterpret_cast<const char*>(query_), range_int{query_length_}.value()},
                         configuration_,
                         result))
        return false;
    return accept_dns_result(result, now);
}
bool JwksFetch::advance_dns_stream(u64 now) {
    for (::safecpp::range_int<0, 17> i; i < 16 && dns_step_ != DnsStep::None; ++i) {
        if (dns_step_ == DnsStep::Connect) {
            pollfd ready{dns_fd_, POLLOUT, 0};
            const int kReady = poll(&ready, 1, 0);
            if (kReady < 0) {
                if (errno == EINTR) return true;
                return false;
            }
            if (!kReady) return true;
            int error = 0;
            socklen_t length = sizeof(error);
            if (getsockopt(dns_fd_, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error)
                return false;
            if (configuration_.dns_transport == RemoteJwks::DnsTransport::Tls) {
                if (!begin_dns_tls()) return false;
            } else {
                dns_step_ = DnsStep::Write;
            }
            continue;
        }
        if (dns_step_ == DnsStep::TlsHandshake) {
            ERR_clear_error();
            const int kResult = SSL_connect(dns_ssl_.get());
            if (kResult != 1) {
                const int kError = SSL_get_error(dns_ssl_.get(), kResult);
                if (kError == SSL_ERROR_WANT_READ || kError == SSL_ERROR_WANT_WRITE) return true;
                return false;
            }
            if (SSL_get_verify_result(dns_ssl_.get()) != X509_V_OK) return false;
            dns_step_ = DnsStep::Write;
            continue;
        }
        if (dns_step_ == DnsStep::Write) {
            const auto status =
                dns_transfer<true>(dns_fd_, dns_ssl_.get(), dns_out_, dns_out_len_, &dns_out_sent_);
            if (status == DnsTransfer::Error) return false;
            if (status == DnsTransfer::Blocked) return true;
            if (status == DnsTransfer::Complete) dns_step_ = DnsStep::ReadLength;
            continue;
        }
        if (dns_step_ == DnsStep::ReadLength) {
            const auto status = dns_transfer<false>(
                dns_fd_, dns_ssl_.get(), dns_length_, sizeof(dns_length_), &dns_length_have_);
            if (status == DnsTransfer::Error) return false;
            if (status == DnsTransfer::Blocked) return true;
            if (status == DnsTransfer::Partial) continue;
            const i64 expected = range_int{read16(dns_length_)}.value();
            if (expected < 12 || expected > range_constant<sizeof(dns_in_)>().value()) return false;
            dns_in_expected_ = expected;
            dns_in_len_ = 0;
            dns_step_ = DnsStep::ReadBody;
            continue;
        }
        const auto status =
            dns_transfer<false>(dns_fd_, dns_ssl_.get(), dns_in_, dns_in_expected_, &dns_in_len_);
        if (status == DnsTransfer::Error) return false;
        if (status == DnsTransfer::Blocked) return true;
        if (status == DnsTransfer::Partial) continue;
        JwksDnsAddresses result;
        range_int<0, sizeof(dns_in_) + 1> body_length;
        if (!body_length.try_set(dns_in_len_) ||
            !jwks_dns_answer(
                {dns_in_, body_length},
                {reinterpret_cast<const char*>(query_), range_int{query_length_}.value()},
                configuration_,
                result))
            return false;
        return accept_dns_result(result, now);
    }
    return true;
}
bool JwksFetch::advance_dns_https(u64 now) {
    dns_https_->advance(now);
    if (dns_https_->state() == State::Busy) return true;
    JwksDnsAddresses result;
    const Str kQuery{reinterpret_cast<const char*>(query_), range_int{query_length_}.value()};
    ParsedResponse response{};
    if (dns_https_->state() != State::Done || !dns_https_->headers(response) ||
        !jwks_dns_answer(dns_https_->body(), kQuery, configuration_, result))
        return false;

    // RFC 8484: an HTTP cache's age consumes the DNS record lifetime.
    checked_index_range<kMaxHeaders> headers;
    if (!decltype(headers)::try_make(response.header_count, &headers)) return false;
    bool seen_age = false;
    for (const auto i : headers) {
        const auto& header = i.at(response.headers);
        if (!http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "Age", 3)) continue;
        checked_index_range<10> digits;
        if (seen_age || !decltype(digits)::try_make(header.value.len.value(), &digits) ||
            digits.size() == 0)
            return false;
        range_int<0, __int128_t{UINT32_MAX} + 1> age;
        for (const auto j : digits) {
            if (!append_decimal_digit(header.value.ptr[j.index()], &age)) return false;
        }
        if (age.value() != 0 && age.value() >= range_int{result.ttl_seconds}.value()) return false;
        if (!(range_int{result.ttl_seconds} - age).to(&result.ttl_seconds)) return false;
        seen_age = true;
    }
    return accept_dns_result(result, now);
}
bool JwksFetch::accept_dns_result(const JwksDnsAddresses& result, u64 now) {
    using AddressSlots = checked_index_range<RemoteJwks::kMaxDnsAddresses>;
    AddressSlots incoming;
    if (!AddressSlots::try_make(result.count, &incoming)) return false;
    if (configuration_.dns_dual_stack) {
        using QueryLength = range_int<17, sizeof(query_) + 1>;
        QueryLength query_size;
        if (!query_size.try_set(query_length_)) return false;
        if (query_[(query_size - range_int<3, 4>{}).index()] == 28) {
            addresses_ = result;
            return send_dns_query(false, now);
        }
    }
    AddressSlots::count_type existing;
    AddressSlots merged;
    if (!existing.try_set(addresses_.count) ||
        !AddressSlots::try_make((existing + incoming.size()).value(), &merged))
        return false;
    if (existing == 0 || result.ttl_seconds < addresses_.ttl_seconds)
        addresses_.ttl_seconds = result.ttl_seconds;
    auto source = incoming.begin();
    for (const auto destination : merged) {
        if (destination < existing.value()) continue;
        const auto& address = (*source).at(result.values);
        addresses_.count = (destination + range_constant<1>()).to<decltype(addresses_.count)>();
        __builtin_memcpy(destination.at(addresses_.values), address, sizeof(address));
        ++source;
    }
    close_dns();
    if (configuration_.dns_cache_seconds) {
        const u32 kTtl = addresses_.ttl_seconds < configuration_.dns_cache_seconds
                             ? addresses_.ttl_seconds
                             : configuration_.dns_cache_seconds;
        cached_addresses_ = addresses_;
        dns_cached_at_ = now;
        dns_cache_deadline_ =
            jwks_refresh_deadline(configuration_.dns_dual_stack ? started_ : now, kTtl);
    }
    return begin_http(now);
}
bool JwksFetch::accept_discovery(u64 now) {
    if (discovery_.status() == 304) {
        ParsedResponse response{};
        Str tag{};
        if (!sent_discovery_validator_ ||
            !jwks_cache_fresh(now, discovery_accepted_at_, configuration_.max_age_seconds) ||
            !discovery_.headers(response) || !jwks_response_etag(response, tag) ||
            !tag.eq(discovery_validator_.matching(discovery_selected_address())))
            return false;
        discovery_accepted_at_ = now;
        return true;
    }
    json::Document document;
    if (!jwks_discovery_valid(document, discovery_.body(), configuration_)) return false;
    if (configuration_.conditional_discovery) {
        ParsedResponse response{};
        Str tag{};
        JwksValidator next{};
        if (!discovery_.headers(response) || !jwks_response_etag(response, tag) ||
            (tag.len.value() && !next.bind(tag, discovery_selected_address())))
            return false;
        discovery_validator_ = next;
    }
    if (configuration_.discovery_cache_seconds) {
        const Str kAddress = discovery_selected_address();
        range_int<0, sizeof(discovery_address_)> end;
        if (!end.try_set(kAddress.len.value())) return false;
        if (end != 0) __builtin_memcpy(discovery_address_, kAddress.ptr, end.to_u64());
        discovery_address_[end.index()] = 0;
    }
    if (configuration_.conditional_discovery || configuration_.discovery_cache_seconds)
        discovery_accepted_at_ = now;
    return true;
}
void JwksFetch::advance(u64 now) {
    if (state_ != State::Busy) return;
    if (!now || now < started_ || now < dns_cached_at_ || now < discovery_accepted_at_) {
        cancel();
        state_ = State::Failed;
        return;
    }
    u64 elapsed = 0;
    if (sub_overflow(now, started_, &elapsed) || elapsed >= timeout_) {
        mark_failed();
        return;
    }
    const bool kDnsHttpsActive = dns_https_ && dns_https_->state() == State::Busy;
    const bool kDnsActive = kDnsHttpsActive || dns_step_ != DnsStep::None || dns_fd_ >= 0;
    if (kDnsActive) {
        constexpr auto kMaxTimeout = range_int<UINT32_MAX, UINT32_MAX + 1LL>{};
        const u32 kDnsTimeout = range_int(configuration_.dns_timeout_seconds)
                                    .scaled_by<1000>()
                                    .min(kMaxTimeout)
                                    .to<u32>();
        if (kDnsTimeout && elapsed >= kDnsTimeout) {
            mark_failed();
            return;
        }
        bool dns_ok;
        if (kDnsHttpsActive)
            dns_ok = advance_dns_https(now);
        else if (dns_step_ != DnsStep::None)
            dns_ok = advance_dns_stream(now);
        else
            dns_ok = advance_dns_datagram(now);
        if (!dns_ok && state_ == State::Busy) mark_failed();
        return;
    }
    auto& fetch = discovering_ ? discovery_ : keys_;
    fetch.advance(now);
    if (fetch.state() == State::Busy) return;
    if (fetch.state() != State::Done) {
        AddressSlot next;
        if (next_address(fetch, &next)) {
            address_index_ = next.to<decltype(address_index_)>();
            if (!begin_http(now)) return;
        } else {
            if (fetch.connect_failed()) clear_dns_cache();
            mark_failed();
        }
        return;
    }
    if (discovering_) {
        if (!accept_discovery(now)) {
            mark_failed();
            return;
        }
        discovery_.cancel();
        discovering_ = false;
        if (!start_http(keys_, now)) return;
    } else {
        if (keys_.status() == 429 || keys_.status() == 503) {
            ParsedResponse response{};
            const u32 kDelay =
                keys_.headers(response)
                    ? jwks_response_retry_after(response, configuration_.max_retry_after_seconds)
                    : 0;
            mark_failed();
            retry_after_seconds_ = kDelay;
            return;
        }
        if (configuration_.conditional_requests) {
            ParsedResponse response{};
            Str tag{};
            if (!keys_.headers(response) || !jwks_response_etag(response, tag)) {
                mark_failed();
                return;
            }
            if (keys_.status() == 304) {
                if (!sent_validator_ || !tag.eq(ctext(request_validator_.tag))) {
                    mark_failed();
                    return;
                }
            } else if (tag.len.value()) {
                if (!response_validator_.bind(tag, selected_address())) {
                    mark_failed();
                    return;
                }
            }
        }
        state_ = State::Done;
    }
}
}  // namespace rut
