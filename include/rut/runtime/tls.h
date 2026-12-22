#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/upstream_tls.h"
#include "rut/runtime/error.h"

// Public runtime interfaces need only opaque crypto handles. Keep vendored
// OpenSSL headers out of compiler/configuration-only translation units.
struct ssl_st;
struct ssl_ctx_st;
struct bio_method_st;
using SSL = ssl_st;
using SSL_CTX = ssl_ctx_st;
using BIO_METHOD = bio_method_st;

namespace rut {

// Application-Layer Protocol Negotiation result. None = the client sent no
// ALPN extension or offered nothing we support; callers treat None as HTTP/1.1.
enum class AlpnProtocol : u8 {
    None,
    Http11,
    H2,
};

struct TlsServerContext {
    // Owns the BIO methods used by SSL objects created from this context.
    // Keep the context alive until every SSL/TlsEngine using it is freed.
    static void free_method(BIO_METHOD* method) noexcept;
    static void free_context(SSL_CTX* context) noexcept;
    using Method = UniquePtr<BIO_METHOD, free_method>;
    using Context = UniquePtr<SSL_CTX, free_context>;

    // Reverse destruction releases SSL_CTX before either BIO method.
    Method socket_bio_method;
    Method bridge_bio_method;
    Context ssl_ctx;
    // Bounded downstream SNI multi-certificate table (exact + single-label wildcard).
    static constexpr i64 kMaxSniCerts = 16;
    static constexpr i64 kMaxSniHostLen = 253;
    static constexpr i64 kSniHostBufSize = kMaxSniHostLen + 1;
    struct SniEntry {
        char host[kSniHostBufSize]{};
        range_int<0, kMaxSniHostLen + 1> host_len{};
        bool wildcard = false;
        Context ssl_ctx;
    };
    SniEntry sni_entries[kMaxSniCerts]{};
    range_int<0, kMaxSniCerts + 1> sni_count{};
    // Whether the ALPN select callback advertises "h2". When false the server
    // only ever selects "http/1.1", so an h2-capable client downgrades.
    bool offer_h2 = false;
    bool require_client_certificate = false;

    // OpenSSL retains this object's address as the ALPN callback argument.
    TlsServerContext() = default;
    TlsServerContext(const TlsServerContext&) = delete;
    [[nodiscard]] TlsServerContext& operator=(const TlsServerContext&) = delete;
};

using TlsServerOwner = MappedUnique<TlsServerContext>;

// One upstream session owns this context; no process-global mutable trust state.
struct TlsClientContext {
    SSL_CTX* ssl_ctx;
    BIO_METHOD* socket_bio_method;
    BIO_METHOD* bridge_bio_method;
    bool http2;
    bool offer_alpn;
};
core::Expected<void, Error> init_tls_client_context(TlsClientContext& ctx,
                                                    const UpstreamTlsSpec& spec,
                                                    bool http2 = true,
                                                    bool offer_alpn = true);
void destroy_tls_client_context(TlsClientContext& ctx);
core::Expected<SSL*, Error> create_tls_client_ssl(TlsClientContext& ctx,
                                                  i32 fd,
                                                  const char* server_name);
bool configure_tls_client_ssl(SSL* ssl,
                              const char* server_name,
                              bool http2 = true,
                              bool offer_alpn = true);
bool tls_client_peer_valid(SSL* ssl, bool http2 = true);
bool tls_handshake_finished(SSL* ssl);

// Optional client_crl_path requires client_ca_path. Loads one current direct-issuer
// full PEM leaf CRL (<=64 KiB) at startup; failure prevents context publication.
// CRL signature/issuer/serial/time validation occurs in each new full handshake.
// verify_crl_issuer additionally requires a unique directly matching CA in the
// bundle and verifies its CRL signature before publishing the context.
// offer_h2: advertise HTTP/2 over ALPN. Leave false until the HTTP/2 data
// path is wired, otherwise an h2 client would be handed to the HTTP/1 parser.
[[nodiscard]] core::Expected<TlsServerOwner, Error> create_tls_server_context(
    const char* cert_path,
    const char* key_path,
    bool offer_h2 = false,
    const char* client_ca_path = nullptr,
    const char* client_crl_path = nullptr,
    bool verify_crl_issuer = false);

// Add a host-specific SNI certificate (exact hostname or single-label wildcard
// "*.example.com") to an existing TlsServerContext before serving.
[[nodiscard]] core::Expected<void, Error> add_tls_server_sni_cert(
    TlsServerContext* ctx,
    const char* host,
    const char* cert_path,
    const char* key_path,
    const char* client_ca_path = nullptr,
    const char* client_crl_path = nullptr,
    bool verify_crl_issuer = false);
core::Expected<SSL*, Error> create_tls_server_ssl(TlsServerContext* ctx, i32 fd);
void destroy_tls_session(SSL* ssl) noexcept;
// Pooled connections release sessions explicitly before slot reuse. Standalone
// clients transfer ownership with take() and reset before freeing the context.
using TlsSessionOwner = UniquePtr<SSL, destroy_tls_session>;

// Pure ALPN selection: given the client's ALPN protocol list (wire format:
// repeated 1-byte-length-prefixed names) pick the server-preferred protocol.
// Server preference is h2 (only if offer_h2) before http/1.1. Returns None when
// nothing overlaps. Exposed for unit testing; the select callback wraps it.
AlpnProtocol alpn_pick(bool offer_h2, const u8* client_protos, u32 client_len);

// Read the ALPN protocol negotiated on a completed handshake. None when the
// handshake selected no ALPN protocol (plain HTTP/1.1).
AlpnProtocol tls_negotiated_protocol(SSL* ssl);

// Capture a verified peer certificate's SHA-256 DER fingerprint after a
// successful required-client-certificate handshake. Returns true for ordinary
// server TLS (out_valid=false) and false on any mTLS verification/capture error.
bool tls_capture_verified_client_fingerprint(SSL* ssl, char out_hex[64], bool& out_valid);
void tls_capture_verified_client_identity(SSL* ssl,
                                          char subject[256],
                                          u16* subject_len,
                                          char issuer[256],
                                          u16* issuer_len,
                                          char san[512],
                                          u16* san_len);
void tls_capture_server_name(SSL* ssl, char out[254], u16& length);

}  // namespace rut
