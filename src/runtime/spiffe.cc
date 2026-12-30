#include "rut/runtime/spiffe.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>

namespace rut {

namespace {

constexpr i64 kMaxSanEntries = 4096;

[[nodiscard]] constexpr bool is_trust_domain_char(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

[[nodiscard]] constexpr bool is_path_segment_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
           c == '_' || c == '-';
}

[[nodiscard]] bool bytes_equal(const char* a, i64 a_len, const char* b, i64 b_len) noexcept {
    if (a == nullptr || b == nullptr || a_len != b_len) return false;
    range_int<0, kSpiffeMaxUriLen + 1> checked_len;
    if (!checked_len.try_set(a_len)) return false;
    return checked_len.value() == 0 || memcmp(a, b, checked_len.to_u64()) == 0;
}

[[nodiscard]] bool is_wildcard(const char* s, i64 len) noexcept {
    return s != nullptr && len == 1 && s[0] == '*';
}

[[nodiscard]] bool valid_optional_field(const char* ptr, i64 len, i64 max_len) noexcept {
    if (ptr == nullptr) return len == 0;
    return len > 0 && len <= max_len;
}

}  // namespace

bool parse_spiffe_id(const char* uri, i64 len, SpiffeId& out) noexcept {
    out = {};
    if (uri == nullptr) return false;

    using UriOffset = range_int<0, kSpiffeMaxUriLen + 1>;
    UriOffset uri_len;
    if (len <= 0 || !uri_len.try_set(len)) return false;

    static constexpr char kScheme[] = "spiffe://";
    constexpr auto kSchemeLen = range_constant<9>();
    if (uri_len.value() < kSchemeLen.value()) return false;
    if (memcmp(uri, kScheme, kSchemeLen.to_u64()) != 0) return false;

    constexpr auto kOne = range_constant<1>();
    const auto td_start = UriOffset::constant<9>();
    UriOffset pos = td_start;
    while (pos < uri_len.value() && uri[pos.index()] != '/') {
        if (!is_trust_domain_char(uri[pos.index()])) return false;
        if (!pos.try_set((pos + kOne).value())) return false;
    }

    range_int<1, kSpiffeMaxTrustDomainLen + 1> td_len;
    if (!td_len.try_set((pos - td_start).value())) return false;

    // SPIFFE workload IDs require a non-empty path starting with '/'.
    if (pos == uri_len.value() || uri[pos.index()] != '/') return false;

    const UriOffset path_start = pos;
    range_int<1, kSpiffeMaxPathLen> path_len;
    if (!path_len.try_set((uri_len - path_start).value())) return false;

    using SegCount = range_int<0, 6>;
    SegCount seg_count;
    bool k8s_candidate = true;
    UriOffset ns_start;
    UriOffset ns_len;
    UriOffset sa_start;
    UriOffset sa_len;

    while (pos < uri_len.value()) {
        if (uri[pos.index()] != '/') return false;
        if (!pos.try_set((pos + kOne).value())) return false;
        if (pos == uri_len.value()) return false;  // trailing '/'

        const UriOffset seg_start = pos;
        while (pos < uri_len.value() && uri[pos.index()] != '/') {
            if (!is_path_segment_char(uri[pos.index()])) return false;
            if (!pos.try_set((pos + kOne).value())) return false;
        }

        range_int<1, kSpiffeMaxUriLen + 1> seg_len;
        if (!seg_len.try_set((pos - seg_start).value())) return false;  // empty segment '//'

        // Reject dot segments "." and ".." per SPIFFE ID spec.
        if (seg_len.value() == 1 && uri[seg_start.index()] == '.') return false;
        if (seg_len.value() == 2 && uri[seg_start.index()] == '.' &&
            uri[(seg_start + kOne).index()] == '.') {
            return false;
        }

        if (seg_count.value() == 0) {
            if (seg_len.value() != 2 || memcmp(uri + seg_start.index(), "ns", 2) != 0)
                k8s_candidate = false;
        } else if (seg_count.value() == 1) {
            ns_start = seg_start;
            if (!ns_len.try_set(seg_len.value())) k8s_candidate = false;
        } else if (seg_count.value() == 2) {
            if (seg_len.value() != 2 || memcmp(uri + seg_start.index(), "sa", 2) != 0)
                k8s_candidate = false;
        } else if (seg_count.value() == 3) {
            sa_start = seg_start;
            if (!sa_len.try_set(seg_len.value())) k8s_candidate = false;
        } else {
            k8s_candidate = false;
        }

        if (seg_count.value() < 5) {
            if (!seg_count.try_set((seg_count + kOne).value())) return false;
        }
    }

    memcpy(out.trust_domain, uri + td_start.index(), td_len.to_u64());
    out.trust_domain[td_len.index()] = '\0';
    out.trust_domain_len = td_len.value();

    memcpy(out.path, uri + path_start.index(), path_len.to_u64());
    out.path[path_len.index()] = '\0';
    out.path_len = path_len.value();

    if (k8s_candidate && seg_count.value() == 4) {
        range_int<1, kSpiffeMaxK8sNamespaceLen + 1> checked_ns_len;
        range_int<1, kSpiffeMaxK8sServiceAccountLen + 1> checked_sa_len;
        if (checked_ns_len.try_set(ns_len.value()) && checked_sa_len.try_set(sa_len.value())) {
            memcpy(out.k8s_namespace, uri + ns_start.index(), checked_ns_len.to_u64());
            out.k8s_namespace[checked_ns_len.index()] = '\0';
            out.k8s_namespace_len = checked_ns_len.value();

            memcpy(out.k8s_service_account, uri + sa_start.index(), checked_sa_len.to_u64());
            out.k8s_service_account[checked_sa_len.index()] = '\0';
            out.k8s_service_account_len = checked_sa_len.value();

            out.is_k8s_workload = true;
        }
    }

    return true;
}

bool extract_x509_spiffe_id(const X509* cert, SpiffeId& out) noexcept {
    out = {};
    if (cert == nullptr) return false;

    auto* sans = reinterpret_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (sans == nullptr) return false;

    checked_index_range<kMaxSanEntries> san_range;
    if (!checked_index_range<kMaxSanEntries>::try_make(sk_GENERAL_NAME_num(sans), &san_range)) {
        GENERAL_NAMES_free(sans);
        return false;
    }

    const ASN1_IA5STRING* uri_san = nullptr;
    for (auto i : san_range) {
        const GENERAL_NAME* name = sk_GENERAL_NAME_value(sans, i.to_u64());
        if (name == nullptr || name->type != GEN_URI) continue;
        // SPIFFE X.509-SVID spec requires strictly one URI SAN.
        if (uri_san != nullptr) {
            GENERAL_NAMES_free(sans);
            return false;
        }
        uri_san = name->d.uniformResourceIdentifier;
        if (uri_san == nullptr) {
            GENERAL_NAMES_free(sans);
            return false;
        }
    }

    if (uri_san == nullptr) {
        GENERAL_NAMES_free(sans);
        return false;
    }

    const unsigned char* uri_bytes = ASN1_STRING_get0_data(uri_san);
    range_int<1, kSpiffeMaxUriLen + 1> uri_len;
    if (uri_bytes == nullptr || !uri_len.try_set(ASN1_STRING_length(uri_san))) {
        GENERAL_NAMES_free(sans);
        return false;
    }

    // Reject embedded NUL bytes in ASN.1 IA5STRING before parsing.
    if (memchr(uri_bytes, '\0', uri_len.to_u64()) != nullptr) {
        GENERAL_NAMES_free(sans);
        return false;
    }

    const bool ok = parse_spiffe_id(reinterpret_cast<const char*>(uri_bytes), uri_len.value(), out);
    GENERAL_NAMES_free(sans);
    return ok;
}

bool extract_verified_peer_spiffe_id(SSL* ssl, SpiffeId& out) noexcept {
    out = {};
    if (ssl == nullptr) return false;

    range_int<0, kI64ExclusiveEnd> verify_mode;
    if (!verify_mode.try_set(SSL_get_verify_mode(ssl))) return false;
    if ((verify_mode.to_u64() & range_constant<SSL_VERIFY_FAIL_IF_NO_PEER_CERT>().to_u64()) == 0) {
        return false;
    }

    if (!SSL_is_init_finished(ssl) || SSL_get_verify_result(ssl) != X509_V_OK) return false;

    X509* peer = SSL_get1_peer_certificate(ssl);
    if (peer == nullptr) return false;

    const bool ok = extract_x509_spiffe_id(peer, out);
    X509_free(peer);
    return ok;
}

bool spiffe_authz_matches(const SpiffeId& id, const SpiffeAuthzRule& rule) noexcept {
    // Validate identity invariants fail-closed.
    if (id.trust_domain_len <= 0 || id.trust_domain_len > kSpiffeMaxTrustDomainLen ||
        id.path_len <= 0 || id.path_len >= kSpiffeMaxPathLen) {
        return false;
    }

    // Rule must specify a non-empty exact trust domain.
    if (rule.trust_domain == nullptr || rule.trust_domain_len <= 0 ||
        rule.trust_domain_len > kSpiffeMaxTrustDomainLen) {
        return false;
    }

    // Validate optional rule fields: reject null-with-length or non-null-with-zero-length.
    if (!valid_optional_field(rule.path, rule.path_len, kSpiffeMaxPathLen - 1) ||
        !valid_optional_field(
            rule.k8s_namespace, rule.k8s_namespace_len, kSpiffeMaxK8sNamespaceLen) ||
        !valid_optional_field(rule.k8s_service_account,
                              rule.k8s_service_account_len,
                              kSpiffeMaxK8sServiceAccountLen)) {
        return false;
    }

    const bool has_path = rule.path != nullptr;
    const bool has_ns = rule.k8s_namespace != nullptr;
    const bool has_sa = rule.k8s_service_account != nullptr;

    // Mixing exact path and K8s selectors is invalid -> fail closed.
    if (has_path && (has_ns || has_sa)) return false;

    // Exact trust domain match required.
    if (!bytes_equal(
            id.trust_domain, id.trust_domain_len, rule.trust_domain, rule.trust_domain_len)) {
        return false;
    }

    if (has_path) {
        if (rule.path[0] != '/') return false;
        return bytes_equal(id.path, id.path_len, rule.path, rule.path_len);
    }

    if (has_ns || has_sa) {
        if (!id.is_k8s_workload) return false;
        if (id.k8s_namespace_len <= 0 || id.k8s_namespace_len > kSpiffeMaxK8sNamespaceLen ||
            id.k8s_service_account_len <= 0 ||
            id.k8s_service_account_len > kSpiffeMaxK8sServiceAccountLen) {
            return false;
        }
        if (has_ns && !is_wildcard(rule.k8s_namespace, rule.k8s_namespace_len) &&
            !bytes_equal(id.k8s_namespace,
                         id.k8s_namespace_len,
                         rule.k8s_namespace,
                         rule.k8s_namespace_len)) {
            return false;
        }
        if (has_sa && !is_wildcard(rule.k8s_service_account, rule.k8s_service_account_len) &&
            !bytes_equal(id.k8s_service_account,
                         id.k8s_service_account_len,
                         rule.k8s_service_account,
                         rule.k8s_service_account_len)) {
            return false;
        }
    }

    return true;
}

}  // namespace rut
