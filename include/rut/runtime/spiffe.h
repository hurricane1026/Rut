#pragma once

#include "rut/common/types.h"

// Public runtime interfaces need only opaque crypto handles. Keep vendored
// OpenSSL headers out of compiler/configuration-only translation units.
struct ssl_st;
struct x509_st;
using SSL = ssl_st;
using X509 = x509_st;

namespace rut {

inline constexpr i64 kSpiffeMaxUriLen = 2048;
inline constexpr i64 kSpiffeMaxTrustDomainLen = 255;
inline constexpr i64 kSpiffeMaxPathLen = 1024;
inline constexpr i64 kSpiffeMaxK8sNamespaceLen = 63;
inline constexpr i64 kSpiffeMaxK8sServiceAccountLen = 253;

// Parsed SPIFFE workload identity extracted from a SPIFFE URI or X.509-SVID.
struct SpiffeId {
    char trust_domain[256]{};
    i64 trust_domain_len = 0;

    char path[1024]{};
    i64 path_len = 0;

    // Populated iff path matches /ns/<namespace>/sa/<service_account>.
    bool is_k8s_workload = false;
    char k8s_namespace[64]{};
    i64 k8s_namespace_len = 0;
    char k8s_service_account[254]{};
    i64 k8s_service_account_len = 0;
};

// L7 authorization matcher rule for SPIFFE identities.
// - trust_domain is required and matched exactly (non-empty, no wildcards).
// - Either path (exact full path match) OR optional k8s_namespace /
//   k8s_service_account selectors (exact match or "*" wildcard) may be set.
// - Empty, malformed, or conflicting rules fail closed.
struct SpiffeAuthzRule {
    const char* trust_domain = nullptr;
    i64 trust_domain_len = 0;

    const char* path = nullptr;
    i64 path_len = 0;

    const char* k8s_namespace = nullptr;
    i64 k8s_namespace_len = 0;

    const char* k8s_service_account = nullptr;
    i64 k8s_service_account_len = 0;
};

// Strictly parse a SPIFFE ID URI per the SPIFFE ID specification.
// Requires exact lowercase "spiffe://" scheme, valid trust domain (1..255 bytes
// of [a-z0-9._-]), and non-empty workload path starting with '/' containing
// valid segments ([A-Za-z0-9._-], no empty segments, no '.' or '..' segments).
[[nodiscard]] bool parse_spiffe_id(const char* uri, i64 len, SpiffeId& out) noexcept;

// Extract and parse the SPIFFE ID from an X.509-SVID certificate's Subject
// Alternative Name extension. Per the SPIFFE X.509-SVID specification, the
// certificate must contain exactly one URI SAN (0 or >1 URI SANs fail closed).
[[nodiscard]] bool extract_x509_spiffe_id(const X509* cert, SpiffeId& out) noexcept;

// Extract and parse the verified mTLS peer's SPIFFE ID from a completed TLS
// session. Fails closed unless SSL_VERIFY_FAIL_IF_NO_PEER_CERT is enabled,
// the handshake is finished, X.509 verification succeeded (X509_V_OK), and
// the peer certificate carries a single valid SPIFFE URI SAN.
[[nodiscard]] bool extract_verified_peer_spiffe_id(SSL* ssl, SpiffeId& out) noexcept;

// Evaluate whether a parsed SPIFFE identity satisfies an L7 AuthZ rule.
// Fails closed on invalid/empty rules or malformed identities.
[[nodiscard]] bool spiffe_authz_matches(const SpiffeId& id, const SpiffeAuthzRule& rule) noexcept;

}  // namespace rut
