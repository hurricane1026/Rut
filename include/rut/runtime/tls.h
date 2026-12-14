#pragma once

#include "core/expected.h"
#include "rut/common/types.h"
#include "rut/common/upstream_tls.h"
#include "rut/runtime/error.h"

// Public runtime interfaces need only opaque crypto handles. Keep vendored
// OpenSSL headers out of compiler/configuration-only translation units.
struct ssl_st;
struct ssl_ctx_st;
struct bio_method_st;
struct x509_store_st;
using SSL = ssl_st;
using SSL_CTX = ssl_ctx_st;
using BIO_METHOD = bio_method_st;
using X509_STORE = x509_store_st;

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
    SSL_CTX* ssl_ctx;
    BIO_METHOD* socket_bio_method;
    BIO_METHOD* bridge_bio_method;
    // Whether the ALPN select callback advertises "h2". When false the server
    // only ever selects "http/1.1", so an h2-capable client downgrades.
    bool offer_h2;
    bool require_client_certificate;
};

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
// client_ocsp_path selects one signed DER response and excludes CRL mode.
// offer_h2: advertise HTTP/2 over ALPN. Leave false until the HTTP/2 data
// path is wired, otherwise an h2 client would be handed to the HTTP/1 parser.
[[nodiscard]] core::Expected<TlsServerContext*, Error> create_tls_server_context(
    const char* cert_path,
    const char* key_path,
    bool offer_h2 = false,
    const char* client_ca_path = nullptr,
    const char* client_crl_path = nullptr,
    bool verify_crl_issuer = false,
    bool reload_client_crl = false,
    const char* client_ocsp_path = nullptr);
[[nodiscard]] X509_STORE* reload_tls_client_store(TlsServerContext* ctx,
                                                  const char* path,
                                                  X509_STORE* previous,
                                                  bool ocsp);
void release_tls_client_store(X509_STORE* store);
void set_shard_tls_client_store(X509_STORE* store);
[[nodiscard]] bool set_tls_client_store(SSL* ssl);
void destroy_tls_server_context(TlsServerContext* ctx);
core::Expected<SSL*, Error> create_tls_server_ssl(TlsServerContext* ctx, i32 fd);
void destroy_tls_server_ssl(SSL* ssl);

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
void tls_capture_server_name(SSL* ssl, char out[254], u16& length);

}  // namespace rut
