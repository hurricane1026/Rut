#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/common/upstream_tls.h"
#include "rut/runtime/error.h"
#include <atomic>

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

inline constexpr i64 kSniMaxExactEntries = 256;
inline constexpr i64 kSniMaxWildcardEntries = 128;
inline constexpr i64 kSniMaxHostnameLen = 253;

void free_tls_ssl_ctx(SSL_CTX* context) noexcept;
using SniSslCtx = UniquePtr<SSL_CTX, free_tls_ssl_ctx>;

// Specification for one SNI certificate entry in a candidate SniCertTable.
// Supports two mutually exclusive loading modes:
//   1. Identity-file mode: `identity_path` non-null (`cert_path`/`key_path`
//      null). Enforces strict single-file identity validation.
//   2. Cert+key file mode: `cert_path` and `key_path` non-null
//      (`identity_path` null). Loads PEM cert chain + private key and verifies
//      the leaf certificate validity window and key match.
struct SniCertEntrySpec {
    const char* hostname = nullptr;
    const char* identity_path = nullptr;
    const char* cert_path = nullptr;
    const char* key_path = nullptr;
};

struct SniCertEntry {
    char name[kSniMaxHostnameLen + 1]{};
    u16 name_len = 0;
    SniSslCtx ssl_ctx;
};

// Immutable multi-certificate SNI snapshot owned by MappedUnique<SniCertTable>.
struct SniCertTable {
    u64 generation = 0;
    u64 owner_context_id = 0;
    SniSslCtx default_ctx;
    SniCertEntry exact_entries[kSniMaxExactEntries]{};
    i64 exact_count = 0;
    SniCertEntry wildcard_entries[kSniMaxWildcardEntries]{};
    i64 wildcard_count = 0;

    SniCertTable() = default;
    SniCertTable(const SniCertTable&) = delete;
    [[nodiscard]] SniCertTable& operator=(const SniCertTable&) = delete;
};

using SniCertTableOwner = MappedUnique<SniCertTable>;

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
    Context retired_ctx;
    Context ssl_ctx;
    SniCertTableOwner retired_sni_table;
    SniCertTableOwner sni_table;
    std::atomic<SSL_CTX*> active_ctx{nullptr};
    std::atomic<const SniCertTable*> active_sni_table{nullptr};
    u64 context_id = 0;
    // Whether the ALPN select callback advertises "h2". When false the server
    // only ever selects "http/1.1", so an h2-capable client downgrades.
    bool offer_h2 = false;
    bool require_client_certificate = false;
    bool identity_file_mode = false;

    void reclaim_retired_sni_table() noexcept { retired_sni_table.reset(); }

    // OpenSSL retains this object's address as the ALPN and SNI callback argument.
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
[[nodiscard]] core::Expected<TlsServerOwner, Error> create_tls_server_context_from_identity_file(
    const char* path, bool offer_h2 = false);
[[nodiscard]] core::Expected<TlsServerContext::Context, Error> prepare_tls_identity_context(
    TlsServerContext& ctx, const char* path);
[[nodiscard]] bool publish_tls_identity_context(TlsServerContext& ctx,
                                                TlsServerContext::Context candidate);
// Prepare an immutable candidate SniCertTable for atomic publication on `ctx`.
// Fails closed if `ctx.require_client_certificate` is true (mTLS contexts do
// not support SNI table switching), or if any entry or the default certificate
// is invalid, duplicate, expired, has a mismatched key, or exceeds table
// capacity; `ctx` is untouched.
[[nodiscard]] core::Expected<SniCertTableOwner, Error> prepare_sni_cert_table(
    TlsServerContext& ctx,
    u64 generation,
    const char* default_identity_path,
    const SniCertEntrySpec* entries,
    i64 entry_count);
[[nodiscard]] core::Expected<SniCertTableOwner, Error> prepare_sni_cert_table_from_files(
    TlsServerContext& ctx,
    u64 generation,
    const char* default_cert_path,
    const char* default_key_path,
    const SniCertEntrySpec* entries,
    i64 entry_count);
// Atomically publish a prepared SniCertTable on `ctx` with monotonic generation.
// Fails closed (returns false) if `ctx.require_client_certificate` is true,
// `ctx.context_id` is 0, `candidate` is null, `candidate->owner_context_id`
// does not match `ctx.context_id`, `candidate->default_ctx` is null,
// `ctx.retired_sni_table` has not yet been reclaimed, or `candidate->generation`
// is not strictly greater than the active generation (or 0 if no table is
// published yet).
[[nodiscard]] bool publish_sni_cert_table(TlsServerContext& ctx, SniCertTableOwner candidate);
void reclaim_retired_sni_cert_table(TlsServerContext& ctx) noexcept;

// Pure SNI hostname matching helper (RFC 6125 / Kubernetes Gateway API).
// `pattern` is either an exact DNS hostname ("api.example.com") or a
// single-label wildcard ("*.example.com"). `sni` is the incoming TLS SNI
// hostname (normalized to lowercase ASCII; a single trailing dot is stripped).
[[nodiscard]] bool sni_match_hostname(const char* pattern, const char* sni);

// Look up the matching SSL_CTX* in `table` for `sni` (exact > single-label
// wildcard > default_ctx). Returns nullptr only when `table.default_ctx` is null.
[[nodiscard]] SSL_CTX* sni_cert_table_lookup(const SniCertTable& table, const char* sni);
[[nodiscard]] SSL* new_tls_server_ssl(TlsServerContext* ctx);
[[nodiscard]] core::Expected<SSL*, Error> create_tls_server_ssl(TlsServerContext* ctx, int fd);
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
void tls_capture_server_name(SSL* ssl, char out[254], u16& length);

}  // namespace rut
