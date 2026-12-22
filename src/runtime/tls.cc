#include "rut/runtime/tls.h"

#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/upstream_tls.h"
#include "rut/platform/socket.h"
#include "rut/runtime/error.h"
#include "tls_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/safestack.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {

namespace {

// Cold startup only: one complete direct-issuer PEM CRL, at most 64 KiB.
// Import CRLs explicitly so this file can never add a trusted CA certificate.
// The store owns its reference; no BIO/file/input views outlive this function.
bool load_client_crl(SSL_CTX* ctx, const char* path, bool verify_issuer) {
    if (!path || path[0] == '\0') return false;
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (!store) return false;
    // A certificate-only CA bundle keeps this explicit CRL authoritative.
    // Do not let another CRL imported by the CA loader compete with it.
    const STACK_OF(X509_OBJECT)* objects = X509_STORE_get0_objects(store);
    for (size_t i = 0; i < sk_X509_OBJECT_num(objects); ++i)
        if (X509_OBJECT_get_type(sk_X509_OBJECT_value(objects, i)) == X509_LU_CRL) return false;
    const int kFd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (kFd < 0) return false;
    struct stat info{};
    if (fstat(kFd, &info) != 0 || !S_ISREG(info.st_mode)) {
        close(kFd);
        return false;
    }
    char pem[65536];
    u32 length = 0;
    bool ok = true;
    while (length < sizeof(pem)) {
        range_int<0, sizeof(pem)> current;
        if (!current.try_set(length)) {
            ok = false;
            break;
        }
        constexpr auto capacity = range_constant<sizeof(pem)>();
        const auto room = capacity - current;
        const ssize_t kRead = read(kFd, pem + current.index(), room.to_u64());
        if (kRead < 0 && errno == EINTR) continue;
        if (kRead < 0) ok = false;
        if (kRead <= 0) break;
        range_int<1, __int128_t{sizeof(pem)} + 1> received;
        range_int<0, __int128_t{sizeof(pem)} + 1> next_length;
        if (!received.try_set(kRead) ||
            !next_length.try_set_at_most(current + received, capacity)) {
            ok = false;
            break;
        }
        length = next_length.to<decltype(length)>();
    }
    char extra;
    ssize_t remaining;
    do {
        remaining = read(kFd, &extra, 1);
    } while (remaining < 0 && errno == EINTR);
    close(kFd);
    constexpr char kBegin[] = "-----BEGIN X509 CRL-----";
    if (!ok || remaining != 0 || length < sizeof(kBegin) - 1 ||
        memcmp(pem, kBegin, sizeof(kBegin) - 1) != 0)
        return false;
    int pem_length = 0;
    if (!range_int{length}.to(&pem_length)) return false;
    BIO* input = BIO_new_mem_buf(pem, pem_length);
    if (!input) return false;
    BIO_set_mem_eof_return(input, 0);
    X509_CRL* crl = PEM_read_bio_X509_CRL(input, nullptr, nullptr, nullptr);
    ok = crl != nullptr;
    char tail[256];
    int count;
    while ((count = BIO_read(input, tail, sizeof(tail))) > 0) {
        for (int i = 0; i < count; ++i)
            if (tail[i] != ' ' && tail[i] != '\t' && tail[i] != '\r' && tail[i] != '\n') ok = false;
    }
    BIO_free(input);
    ok = ok && count == 0;
    if (ok) {
        const ASN1_TIME* last = X509_CRL_get0_lastUpdate(crl);
        const ASN1_TIME* next = X509_CRL_get0_nextUpdate(crl);
        ok = last && next && X509_cmp_current_time(last) < 0 && X509_cmp_current_time(next) > 0 &&
             X509_CRL_get_ext_by_NID(crl, NID_delta_crl, -1) < 0 &&
             X509_CRL_get_ext_by_NID(crl, NID_issuing_distribution_point, -1) < 0;
    }
    if (ok && verify_issuer) {
        X509* issuer = nullptr;
        range_int<0, __int128_t{INT_MAX} + 1> matches;
        const X509_NAME* name = X509_CRL_get_issuer(crl);
        for (size_t i = 0; i < sk_X509_OBJECT_num(objects); ++i) {
            X509_OBJECT* object = sk_X509_OBJECT_value(objects, i);
            if (X509_OBJECT_get_type(object) != X509_LU_X509) continue;
            X509* certificate = X509_OBJECT_get0_X509(object);
            if (X509_NAME_cmp(X509_get_subject_name(certificate), name) != 0) continue;
            issuer = certificate;
            ++matches;
        }
        if (matches != 1 || X509_check_ca(issuer) <= 0) {
            ok = false;
        } else {
            const uint32_t usage = X509_get_key_usage(issuer);
            EVP_PKEY* key = X509_get_pubkey(issuer);
            ok = (usage == UINT32_MAX || (usage & KU_CRL_SIGN) != 0) && key &&
                 X509_CRL_verify(crl, key) == 1;
            EVP_PKEY_free(key);
        }
    }
    if (ok) {
        ok = X509_STORE_add_crl(store, crl) == 1 &&
             X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK) == 1;
    }
    X509_CRL_free(crl);
    return ok;
}

// The standard socket BIO writes with write(2), which raises SIGPIPE when the
// peer has already closed. This BIO sends with platform::kSendFlags
// (MSG_NOSIGNAL; macOS sockets set SO_NOSIGPIPE instead), so a disconnect
// surfaces as EPIPE on its own connection. It never owns the descriptor.
int nosigpipe_socket_fd(BIO* bio) {
    int fd = -1;
    if (!range_int{reinterpret_cast<intptr_t>(BIO_get_data(bio))}.to(&fd)) return -1;
    return fd;
}

bool nosigpipe_socket_should_retry() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

int nosigpipe_socket_write(BIO* bio, const char* in, int len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    const ssize_t n = ::send(nosigpipe_socket_fd(bio),
                             in,
                             range_int{len}.max(range_constant<0>()).to_u64(),
                             platform::kSendFlags);
    if (n < 0 && nosigpipe_socket_should_retry()) BIO_set_retry_write(bio);
    int result = -1;
    if (!range_int{n}.to(&result)) return -1;
    return result;
}

int nosigpipe_socket_read(BIO* bio, char* out, int len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    const ssize_t n =
        ::recv(nosigpipe_socket_fd(bio), out, range_int{len}.max(range_constant<0>()).to_u64(), 0);
    if (n < 0 && nosigpipe_socket_should_retry()) BIO_set_retry_read(bio);
    if (n == 0) BIO_set_flags(bio, BIO_FLAGS_IN_EOF);
    int result = -1;
    if (!range_int{n}.to(&result)) return -1;
    return result;
}

long nosigpipe_socket_ctrl(BIO* bio, int cmd, long /*num*/, void* /*ptr*/) {
    // OpenSSL distinguishes a transport EOF from other BIO failures through
    // this control operation. A missing close_notify must remain a TLS error.
    if (cmd == BIO_CTRL_EOF) return BIO_test_flags(bio, BIO_FLAGS_IN_EOF) != 0;
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

BIO_METHOD* make_nosigpipe_socket_method() {
    BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOCKET, "rut socket (no SIGPIPE)");
    if (m == nullptr) return nullptr;
    if (!BIO_meth_set_write(m, nosigpipe_socket_write) ||
        !BIO_meth_set_read(m, nosigpipe_socket_read) ||
        !BIO_meth_set_ctrl(m, nosigpipe_socket_ctrl)) {
        BIO_meth_free(m);
        return nullptr;
    }
    return m;
}

BIO* new_nosigpipe_socket_bio(BIO_METHOD* method, i32 fd) {
    if (method == nullptr || fd < 0) return nullptr;
    BIO* bio = BIO_new(method);
    if (bio == nullptr) return nullptr;
    // The descriptor lives in BIO's opaque data pointer; it is never dereferenced.
    BIO_set_data(bio,
                 reinterpret_cast<void*>(  // NOLINT(performance-no-int-to-ptr)
                     range_int{fd}.template to<intptr_t>()));
    BIO_set_init(bio, 1);
    return bio;
}

// Configuration has no passphrase source. Reject encrypted private keys rather
// than invoking OpenSSL's interactive default password prompt on a shard.
int no_client_key_password(char*, int, int, void*) {
    return 0;
}

// Wire-format ALPN protocol names (1-byte length prefix per RFC 7301).
constexpr u8 kAlpnH2[] = {2, 'h', '2'};
constexpr u8 kAlpnHttp11[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

// Does the client's ALPN list contain `name` (length `nlen`, no prefix)?
bool client_offers(const u8* in, u32 len, const char* name, u8 nlen) {
    using Cursor = range_int<0, __int128_t{UINT32_MAX} + 1>;
    const Cursor limit{len};
    Cursor cursor;
    while (cursor < limit.value()) {
        range_int<0, UINT32_MAX> prefix;
        if (!prefix.try_set(cursor.value())) break;
        const auto entry_length = range_int{in[prefix.index()]};
        const auto payload_start = prefix + range_constant<1>();
        Cursor next;
        if (!next.try_set_at_most(payload_start + entry_length, limit)) break;  // truncated entry
        if (entry_length == nlen) {
            if (entry_length == 0) return true;
            range_int<0, UINT32_MAX> payload_slot;
            if (!payload_slot.try_set(payload_start.value())) break;
            if (__builtin_memcmp(in + payload_slot.index(), name, nlen) == 0) return true;
        }
        cursor = next;
    }
    return false;
}

// ALPN select callback. arg points at the owning TlsServerContext so the
// callback reads its offer_h2 flag. Picks server-preferred protocol; on no
// overlap returns NOACK so the handshake proceeds without ALPN (HTTP/1.1).
int alpn_select_cb(
    SSL* /*ssl*/, const u8** out, u8* outlen, const u8* in, unsigned inlen, void* arg) {
    const auto* ctx = static_cast<const TlsServerContext*>(arg);
    const bool kOfferH2 = ctx && ctx->offer_h2;
    const AlpnProtocol kPick = alpn_pick(kOfferH2, in, inlen);
    if (kPick == AlpnProtocol::H2) {
        *out = kAlpnH2 + 1;
        *outlen = kAlpnH2[0];
        return SSL_TLSEXT_ERR_OK;
    }
    if (kPick == AlpnProtocol::Http11) {
        *out = kAlpnHttp11 + 1;
        *outlen = kAlpnHttp11[0];
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

}  // namespace

AlpnProtocol alpn_pick(bool offer_h2, const u8* client_protos, u32 client_len) {
    if (!client_protos || client_len == 0) return AlpnProtocol::None;
    if (offer_h2 && client_offers(client_protos, client_len, "h2", 2)) return AlpnProtocol::H2;
    if (client_offers(client_protos, client_len, "http/1.1", 8)) return AlpnProtocol::Http11;
    return AlpnProtocol::None;
}

AlpnProtocol tls_negotiated_protocol(SSL* ssl) {
    if (!ssl) return AlpnProtocol::None;
    const u8* proto = nullptr;
    unsigned len = 0;
    SSL_get0_alpn_selected(ssl, &proto, &len);
    if (!proto || len == 0) return AlpnProtocol::None;
    if (len == 2 && __builtin_memcmp(proto, "h2", 2) == 0) return AlpnProtocol::H2;
    if (len == 8 && __builtin_memcmp(proto, "http/1.1", 8) == 0) return AlpnProtocol::Http11;
    return AlpnProtocol::None;
}

void tls_capture_server_name(SSL* ssl, char out[254], u16& length) {
    length = 0;
    out[0] = '\0';
    if (!ssl) return;
    const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name) return;
    range_int<0, 255> size;
    while (size.value() < 254 && name[size.index()]) {
        if (!size.try_set((size + range_constant<1>()).value())) return;
    }
    range_int<1, 254> name_end;
    if (!name_end.try_set(size.value())) return;
    __builtin_memcpy(out, name, name_end.to_u64());
    out[name_end.index()] = '\0';
    length = name_end.to<u16>();
}

bool tls_capture_verified_client_fingerprint(SSL* ssl, char out_hex[64], bool& out_valid) {
    out_valid = false;
    if (out_hex == nullptr) return false;
    __builtin_memset(out_hex, 0, 64);
    if (ssl == nullptr) return false;
    range_int<0, __int128_t{INT32_MAX} + 1> verify_mode;
    if (!verify_mode.try_set(SSL_get_verify_mode(ssl))) return false;
    if ((verify_mode.to_u64() & range_constant<SSL_VERIFY_FAIL_IF_NO_PEER_CERT>().to_u64()) == 0)
        return true;
    if (!SSL_is_init_finished(ssl) || SSL_get_verify_result(ssl) != X509_V_OK) return false;
    X509* peer = SSL_get1_peer_certificate(ssl);
    if (peer == nullptr) return false;
    u8 digest[EVP_MAX_MD_SIZE]{};
    unsigned digest_len = 0;
    const bool kOk = X509_digest(peer, EVP_sha256(), digest, &digest_len) == 1 && digest_len == 32;
    X509_free(peer);
    if (!kOk) return false;
    static constexpr char kHex[] = "0123456789abcdef";
    constexpr auto kNext = range_int<1, 2>::constant<1>();
    range_int<0, 32> i;
    do {
        const auto offset = i.scaled_by<2>();
        const u64 byte = i.at(digest);
        out_hex[offset.index()] = kHex[byte >> 4u];
        out_hex[(offset + kNext).index()] = kHex[byte & 0x0fu];
    } while (i.try_set((i + kNext).value()));
    out_valid = true;
    return true;
}

static void capture_x509_name_rfc2253(X509_NAME* name, char out[256], u16* out_len) {
    if (out_len) *out_len = 0;
    if (!name || !out || !out_len) return;
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return;
    if (X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253) >= 0) {
        const char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        range_int<1, 257> checked;
        if (data && checked.try_set(len)) {
            __builtin_memcpy(out, data, checked.to_u64());
            *out_len = checked.to<u16>();
        }
    }
    BIO_free(bio);
}

void tls_capture_verified_client_identity(SSL* ssl,
                                          char subject[256],
                                          u16* subject_len,
                                          char issuer[256],
                                          u16* issuer_len,
                                          char san[512],
                                          u16* san_len) {
    if (subject_len) *subject_len = 0;
    if (issuer_len) *issuer_len = 0;
    if (san_len) *san_len = 0;
    if (subject) __builtin_memset(subject, 0, 256);
    if (issuer) __builtin_memset(issuer, 0, 256);
    if (san) __builtin_memset(san, 0, 512);
    if (!ssl) return;
    range_int<0, __int128_t{INT32_MAX} + 1> verify_mode;
    if (!verify_mode.try_set(SSL_get_verify_mode(ssl))) return;
    if ((verify_mode.to_u64() & range_constant<SSL_VERIFY_FAIL_IF_NO_PEER_CERT>().to_u64()) == 0)
        return;
    if (!SSL_is_init_finished(ssl) || SSL_get_verify_result(ssl) != X509_V_OK) return;
    X509* peer = SSL_get1_peer_certificate(ssl);
    if (!peer) return;
    capture_x509_name_rfc2253(X509_get_subject_name(peer), subject, subject_len);
    capture_x509_name_rfc2253(X509_get_issuer_name(peer), issuer, issuer_len);
    if (san) {
        auto* sans = reinterpret_cast<GENERAL_NAMES*>(
            X509_get_ext_d2i(peer, NID_subject_alt_name, nullptr, nullptr));
        if (sans) {
            range_int<0, 513> pos;
            range_int<0, __int128_t{INT32_MAX} + 1> count;
            if (count.try_set(sk_GENERAL_NAME_num(sans))) {
                for (range_int<0, __int128_t{INT32_MAX} + 1> i; i.value() < count.value();) {
                    const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans, i.to_u64());
                    if (gn) {
                        const char* prefix = nullptr;
                        range_int<0, 16> prefix_len;
                        const char* val = nullptr;
                        range_int<1, __int128_t{INT32_MAX} + 1> val_len;
                        bool has_entry = false;
                        char ip_buf[INET6_ADDRSTRLEN]{};
                        if (gn->type == GEN_DNS && gn->d.dNSName) {
                            prefix = "DNS:";
                            val =
                                reinterpret_cast<const char*>(ASN1_STRING_get0_data(gn->d.dNSName));
                            has_entry = val && prefix_len.try_set(4) &&
                                        val_len.try_set(ASN1_STRING_length(gn->d.dNSName));
                        } else if (gn->type == GEN_URI && gn->d.uniformResourceIdentifier) {
                            prefix = "URI:";
                            val = reinterpret_cast<const char*>(
                                ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier));
                            has_entry = val && prefix_len.try_set(4) &&
                                        val_len.try_set(
                                            ASN1_STRING_length(gn->d.uniformResourceIdentifier));
                        } else if (gn->type == GEN_EMAIL && gn->d.rfc822Name) {
                            prefix = "email:";
                            val = reinterpret_cast<const char*>(
                                ASN1_STRING_get0_data(gn->d.rfc822Name));
                            has_entry = val && prefix_len.try_set(6) &&
                                        val_len.try_set(ASN1_STRING_length(gn->d.rfc822Name));
                        } else if (gn->type == GEN_IPADD && gn->d.iPAddress) {
                            const unsigned char* raw = ASN1_STRING_get0_data(gn->d.iPAddress);
                            const int n = ASN1_STRING_length(gn->d.iPAddress);
                            if (raw && (n == 4 || n == 16) &&
                                inet_ntop(
                                    n == 4 ? AF_INET : AF_INET6, raw, ip_buf, sizeof(ip_buf))) {
                                prefix = "IP:";
                                val = ip_buf;
                                has_entry =
                                    prefix_len.try_set(3) && val_len.try_set(__builtin_strlen(val));
                            }
                        }
                        if (has_entry) {
                            range_int<0, 2> sep_len;
                            if (pos.value() > 0 && !sep_len.try_set(1)) break;
                            range_int<0, 513> next_pos;
                            if (!next_pos.try_set((pos + sep_len + prefix_len + val_len).value()))
                                break;
                            if (sep_len.value() != 0) {
                                san[pos.index()] = ',';
                                if (!pos.try_set((pos + sep_len).value())) break;
                            }
                            __builtin_memcpy(san + pos.index(), prefix, prefix_len.to_u64());
                            if (!pos.try_set((pos + prefix_len).value())) break;
                            __builtin_memcpy(san + pos.index(), val, val_len.to_u64());
                            pos = next_pos;
                        }
                    }
                    if (!i.try_set((i + range_constant<1>()).value())) break;
                }
            }
            if (san_len) *san_len = pos.to<u16>();
            GENERAL_NAMES_free(sans);
        }
    }
    X509_free(peer);
}

void TlsServerContext::free_method(BIO_METHOD* method) noexcept {
    BIO_meth_free(method);
}

void TlsServerContext::free_context(SSL_CTX* context) noexcept {
    SSL_CTX_free(context);
}

[[nodiscard]] core::Expected<TlsServerOwner, Error> create_tls_server_context(
    const char* cert_path,
    const char* key_path,
    bool offer_h2,
    const char* client_ca_path,
    const char* client_crl_path,
    bool verify_crl_issuer) {
    if ((client_crl_path && !client_ca_path) || (verify_crl_issuer && !client_crl_path))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));

    auto ctx = make_mapped<TlsServerContext>();
    if (!ctx) return core::make_unexpected(Error::make(ENOMEM, Error::Source::Socket));
    ctx->socket_bio_method = TlsServerContext::Method::adopt(make_nosigpipe_socket_method());
    if (!ctx->socket_bio_method)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    ctx->bridge_bio_method = TlsServerContext::Method::adopt(make_tls_engine_bridge_method());
    if (!ctx->bridge_bio_method)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    ctx->ssl_ctx = TlsServerContext::Context::adopt(SSL_CTX_new(TLS_server_method()));
    if (!ctx->ssl_ctx) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    auto* ssl_ctx = ctx->ssl_ctx.get();
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_RELEASE_BUFFERS);

    if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_path) != 1) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    if (SSL_CTX_check_private_key(ssl_ctx) != 1) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }

    const bool kRequireClientCertificate = client_ca_path != nullptr;
    if (kRequireClientCertificate) {
        if (client_ca_path[0] == '\0' ||
            SSL_CTX_load_verify_locations(ssl_ctx, client_ca_path, nullptr) != 1 ||
            (client_crl_path && !load_client_crl(ssl_ctx, client_crl_path, verify_crl_issuer))) {
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        // This profile has startup-static CA trust and no session/renegotiation
        // path that could inherit authentication from an earlier handshake.
        SSL_CTX_set_session_cache_mode(ssl_ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
        if (SSL_CTX_set_num_tickets(ssl_ctx, 0) != 1) {
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
    }

    ctx->offer_h2 = offer_h2;
    ctx->require_client_certificate = kRequireClientCertificate;
    // Register ALPN negotiation. arg = ctx so the callback can read offer_h2.
    SSL_CTX_set_alpn_select_cb(ssl_ctx, alpn_select_cb, ctx.get());
    return ctx;
}

[[nodiscard]] constexpr char sni_ascii_lower(char c) noexcept {
    range_int<'A', 'Z' + 1> upper;
    if (upper.try_set(byte_value(c))) return (upper + range_constant<'a' - 'A'>()).to<char>();
    return c;
}

[[nodiscard]] static bool normalize_sni_pattern(
    const char* raw,
    char (&out)[TlsServerContext::kSniHostBufSize],
    range_int<0, TlsServerContext::kMaxSniHostLen + 1>* out_len,
    bool* out_wildcard) {
    if (!out_len || !out_wildcard) return false;
    *out_len = range_constant<0>();
    *out_wildcard = false;
    if (!raw || raw[0] == '\0') return false;
    const char* p = raw;
    if (p[0] == '*' && p[1] == '.') {
        *out_wildcard = true;
        p += 1;  // keep leading '.' (e.g. ".beta.example.com")
        if (p[1] == '\0' || p[1] == '.') return false;
    }
    range_int<0, TlsServerContext::kMaxSniHostLen + 1> n{};
    bool prev_dot = false;
    for (; *p != '\0'; ++p) {
        range_int<0, TlsServerContext::kMaxSniHostLen> pos;
        if (!pos.try_set(n.value())) return false;
        const char c = sni_ascii_lower(*p);
        const bool is_label =
            (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!is_label) return false;
        if (c == '.') {
            if (prev_dot || (!*out_wildcard && n == 0)) return false;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
        pos.at(out) = c;
        if (!n.try_set((pos + range_constant<1>()).value())) return false;
    }
    if (n == 0 || prev_dot) return false;
    if (*out_wildcard) {
        // Require at least one dot after the leading dot (e.g. ".example.com", not ".com").
        bool inner_dot = false;
        range_int<1, TlsServerContext::kMaxSniHostLen> idx{};
        while (idx < n.value()) {
            if (idx.at(out) == '.') inner_dot = true;
            if (!idx.try_set((idx + range_constant<1>()).value())) break;
        }
        if (!inner_dot) return false;
    }
    n.at(out) = '\0';
    *out_len = n;
    return true;
}

[[nodiscard]] static int sni_select_cb(SSL* ssl, int* /*ad*/, void* arg) {
    const auto* ctx = reinterpret_cast<const TlsServerContext*>(arg);
    if (!ctx || ctx->sni_count == 0) return SSL_TLSEXT_ERR_OK;
    const char* raw = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!raw || raw[0] == '\0') return SSL_TLSEXT_ERR_NOACK;
    char lower[TlsServerContext::kSniHostBufSize]{};
    range_int<0, TlsServerContext::kMaxSniHostLen + 1> len{};
    for (const char* p = raw; *p != '\0'; ++p) {
        range_int<0, TlsServerContext::kMaxSniHostLen> pos;
        if (!pos.try_set(len.value())) return SSL_TLSEXT_ERR_OK;
        pos.at(lower) = sni_ascii_lower(*p);
        if (!len.try_set((pos + range_constant<1>()).value())) return SSL_TLSEXT_ERR_OK;
    }
    // 1. Exact match takes precedence over wildcard.
    range_int<0, TlsServerContext::kMaxSniCerts> idx{};
    while (idx < ctx->sni_count.value()) {
        const auto& e = idx.at(ctx->sni_entries);
        if (!e.wildcard && e.ssl_ctx && e.host_len == len.value() &&
            __builtin_memcmp(lower, e.host, len.to_u64()) == 0) {
            SSL_set_SSL_CTX(ssl, e.ssl_ctx.get());
            return SSL_TLSEXT_ERR_OK;
        }
        if (!idx.try_set((idx + range_constant<1>()).value())) break;
    }
    // 2. Single-label wildcard match (RFC 6125: "*.beta.example.com" matches
    //    "api.beta.example.com", NOT "beta.example.com" and NOT "a.b.beta.example.com").
    range_int<0, TlsServerContext::kMaxSniHostLen + 1> first_dot{};
    while (first_dot < len.value()) {
        range_int<0, TlsServerContext::kMaxSniHostLen> scan_pos;
        if (!scan_pos.try_set(first_dot.value()) || scan_pos.at(lower) == '.') break;
        if (!first_dot.try_set((scan_pos + range_constant<1>()).value())) break;
    }
    if (first_dot > 0 && first_dot < len.value()) {
        const char* suffix = lower + first_dot.index();  // includes leading '.'
        range_int<1, TlsServerContext::kMaxSniHostLen> suffix_len;
        if (suffix_len.try_set((len - first_dot).value())) {
            range_int<0, TlsServerContext::kMaxSniCerts> widx{};
            while (widx < ctx->sni_count.value()) {
                const auto& e = widx.at(ctx->sni_entries);
                if (e.wildcard && e.ssl_ctx && e.host_len == suffix_len.value() &&
                    __builtin_memcmp(suffix, e.host, suffix_len.to_u64()) == 0) {
                    SSL_set_SSL_CTX(ssl, e.ssl_ctx.get());
                    return SSL_TLSEXT_ERR_OK;
                }
                if (!widx.try_set((widx + range_constant<1>()).value())) break;
            }
        }
    }
    return SSL_TLSEXT_ERR_OK;
}

[[nodiscard]] core::Expected<void, Error> add_tls_server_sni_cert(TlsServerContext* ctx,
                                                                  const char* host,
                                                                  const char* cert_path,
                                                                  const char* key_path,
                                                                  const char* client_ca_path,
                                                                  const char* client_crl_path,
                                                                  bool verify_crl_issuer) {
    if (!ctx || !ctx->ssl_ctx || !host || !cert_path || !key_path)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    range_int<0, TlsServerContext::kMaxSniCerts> slot_idx;
    if (!slot_idx.try_set(ctx->sni_count.value()))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    range_int<0, TlsServerContext::kMaxSniCerts + 1> next_count;
    if (!next_count.try_set((slot_idx + range_constant<1>()).value()))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    char norm[TlsServerContext::kSniHostBufSize]{};
    range_int<0, TlsServerContext::kMaxSniHostLen + 1> norm_len{};
    bool wildcard = false;
    if (!normalize_sni_pattern(host, norm, &norm_len, &wildcard))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    range_int<0, TlsServerContext::kMaxSniCerts> idx{};
    while (idx < ctx->sni_count.value()) {
        const auto& e = idx.at(ctx->sni_entries);
        if (e.wildcard == wildcard && e.host_len == norm_len.value() &&
            __builtin_memcmp(e.host, norm, norm_len.to_u64()) == 0)
            return core::make_unexpected(Error::make(EEXIST, Error::Source::Socket));
        if (!idx.try_set((idx + range_constant<1>()).value())) break;
    }
    auto sni_ssl_ctx = TlsServerContext::Context::adopt(SSL_CTX_new(TLS_server_method()));
    if (!sni_ssl_ctx) return core::make_unexpected(Error::make(ENOMEM, Error::Source::Socket));
    SSL_CTX* raw_ctx = sni_ssl_ctx.get();
    SSL_CTX_set_min_proto_version(raw_ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(raw_ctx, SSL_MODE_RELEASE_BUFFERS);
    if (SSL_CTX_use_certificate_chain_file(raw_ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(raw_ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(raw_ctx) != 1) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    if (ctx->require_client_certificate) {
        if (!client_ca_path || client_ca_path[0] == '\0' ||
            SSL_CTX_load_verify_locations(raw_ctx, client_ca_path, nullptr) != 1 ||
            (client_crl_path && !load_client_crl(raw_ctx, client_crl_path, verify_crl_issuer))) {
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
        SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(raw_ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
        if (SSL_CTX_set_num_tickets(raw_ctx, 0) != 1)
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    SSL_CTX_set_alpn_select_cb(raw_ctx, alpn_select_cb, ctx);
    auto& slot = slot_idx.at(ctx->sni_entries);
    __builtin_memcpy(slot.host, norm, (norm_len + range_constant<1>()).to_u64());
    slot.host_len = norm_len;
    slot.wildcard = wildcard;
    slot.ssl_ctx = sni_ssl_ctx.take();
    ctx->sni_count = next_count;
    if (ctx->sni_count == 1) {
        SSL_CTX_set_tlsext_servername_callback(ctx->ssl_ctx.get(), sni_select_cb);
        SSL_CTX_set_tlsext_servername_arg(ctx->ssl_ctx.get(), ctx);
    }
    return {};
}

core::Expected<SSL*, Error> create_tls_server_ssl(TlsServerContext* ctx, i32 fd) {
    if (!ctx || !ctx->ssl_ctx)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    SSL* ssl = SSL_new(ctx->ssl_ctx.get());
    if (!ssl) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));

    BIO* bio = new_nosigpipe_socket_bio(ctx->socket_bio_method.get(), fd);
    if (!bio) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    SSL_set_bio(ssl, bio, bio);
    SSL_set_accept_state(ssl);
    SSL_set_mode(ssl,
                 SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                     SSL_MODE_RELEASE_BUFFERS);
    return ssl;
}

void destroy_tls_session(SSL* ssl) noexcept {
    if (ssl) SSL_free(ssl);
}

void destroy_tls_client_context(TlsClientContext& ctx) {
    if (ctx.ssl_ctx) SSL_CTX_free(ctx.ssl_ctx);
    if (ctx.bridge_bio_method) BIO_meth_free(ctx.bridge_bio_method);
    if (ctx.socket_bio_method) BIO_meth_free(ctx.socket_bio_method);
    ctx = {};
}

core::Expected<void, Error> init_tls_client_context(TlsClientContext& ctx,
                                                    const UpstreamTlsSpec& spec,
                                                    bool http2,
                                                    bool offer_alpn) {
    if (ctx.ssl_ctx || !spec.enabled || !valid_upstream_tls(spec))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    ctx.ssl_ctx = SSL_CTX_new(TLS_client_method());
    ctx.http2 = http2;
    ctx.offer_alpn = offer_alpn;
    ctx.socket_bio_method = make_nosigpipe_socket_method();
    ctx.bridge_bio_method = make_tls_engine_bridge_method();
    if (!ctx.ssl_ctx || !ctx.socket_bio_method || !ctx.bridge_bio_method) {
        destroy_tls_client_context(ctx);
        return core::make_unexpected(Error::make(ENOMEM, Error::Source::Socket));
    }
    SSL_CTX_set_verify(ctx.ssl_ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_default_passwd_cb(ctx.ssl_ctx, no_client_key_password);
    if (SSL_CTX_set_min_proto_version(ctx.ssl_ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_load_verify_locations(ctx.ssl_ctx, spec.ca, nullptr) != 1 ||
        (spec.cert[0] &&
         (SSL_CTX_use_certificate_chain_file(ctx.ssl_ctx, spec.cert) != 1 ||
          SSL_CTX_use_PrivateKey_file(ctx.ssl_ctx, spec.key, SSL_FILETYPE_PEM) != 1 ||
          SSL_CTX_check_private_key(ctx.ssl_ctx) != 1))) {
        destroy_tls_client_context(ctx);
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    return {};
}

bool configure_tls_client_ssl(SSL* ssl, const char* server_name, bool http2, bool offer_alpn) {
    if (!ssl || !server_name || !server_name[0]) return false;
    in_addr address{};
    const bool kIsIp = inet_pton(AF_INET, server_name, &address) == 1;
    if (kIsIp) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), server_name) != 1) return false;
    } else if (SSL_set1_host(ssl, server_name) != 1 ||
               SSL_set_tlsext_host_name(ssl, server_name) != 1) {
        return false;
    }
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    SSL_set_connect_state(ssl);
    SSL_set_mode(ssl,
                 SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                     SSL_MODE_RELEASE_BUFFERS);
    if (!offer_alpn) return true;
    return http2 ? SSL_set_alpn_protos(ssl, kAlpnH2, sizeof(kAlpnH2)) == 0
                 : SSL_set_alpn_protos(ssl, kAlpnHttp11, sizeof(kAlpnHttp11)) == 0;
}

core::Expected<SSL*, Error> create_tls_client_ssl(TlsClientContext& ctx,
                                                  i32 fd,
                                                  const char* server_name) {
    SSL* ssl = ctx.ssl_ctx ? SSL_new(ctx.ssl_ctx) : nullptr;
    if (!ssl) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    BIO* bio = new_nosigpipe_socket_bio(ctx.socket_bio_method, fd);
    if (!bio) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    SSL_set_bio(ssl, bio, bio);
    if (!configure_tls_client_ssl(ssl, server_name, ctx.http2, ctx.offer_alpn)) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    return ssl;
}

bool tls_handshake_finished(SSL* ssl) {
    return ssl && SSL_is_init_finished(ssl);
}

bool tls_client_peer_valid(SSL* ssl, bool http2) {
    return ssl && SSL_is_init_finished(ssl) && SSL_get_verify_result(ssl) == X509_V_OK &&
           (http2 ? tls_negotiated_protocol(ssl) == AlpnProtocol::H2
                  : tls_negotiated_protocol(ssl) != AlpnProtocol::H2);
}

}  // namespace rut
