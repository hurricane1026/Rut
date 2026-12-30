#include "rut/runtime/tls.h"

#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/upstream_tls.h"
#include "rut/platform/socket.h"
#include "rut/runtime/error.h"
#include "safecpp/checked_index_range.h"
#include "tls_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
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

// The complete identity is read from one private regular file before publication.
struct IdentityBuffer {
    char data[65536]{};
    ~IdentityBuffer() { OPENSSL_cleanse(data, sizeof(data)); }
};

[[nodiscard]] bool identity_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

// Validate the complete text before PEM_read_bio, which otherwise scans ahead.
using IdentityOffset = range_int<0, 65537>;

[[nodiscard]] bool identity_block(const char* text,
                                  IdentityOffset length,
                                  IdentityOffset& pos,
                                  const char* begin,
                                  const char* end,
                                  IdentityOffset& start,
                                  IdentityOffset& block_length) {
    constexpr auto one = range_constant<1>();
    while (pos < length.value() && identity_space(text[pos.index()]))
        if (!pos.try_set((pos + one).value())) return false;
    start = pos;
    constexpr auto begin_length = range_constant<27>();
    if (length - pos < 27 || memcmp(text + pos.index(), begin, 27) != 0 ||
        !pos.try_set_at_most(pos + begin_length, length))
        return false;
    if (pos < length.value() && text[pos.index()] == '\r')
        if (!pos.try_set((pos + one).value())) return false;
    if (pos == length.value() || text[pos.index()] != '\n' || !pos.try_set((pos + one).value()))
        return false;
    constexpr auto end_length = range_constant<25>();
    bool content = false;
    while (pos < length.value()) {
        if (length - pos >= 25 && memcmp(text + pos.index(), end, 25) == 0) {
            if (!content || !pos.try_set_at_most(pos + end_length, length) ||
                !block_length.try_set((pos - start).value()))
                return false;
            return pos == length.value() || identity_space(text[pos.index()]);
        }
        const char c = text[pos.index()];
        if (!pos.try_set((pos + one).value())) return false;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '+' || c == '/' || c == '=') {
            content = true;
        } else if (c == '\n') {
            continue;
        } else if (c == '\r' && pos < length.value() && text[pos.index()] == '\n') {
            if (!pos.try_set((pos + one).value())) return false;
        } else {
            return false;
        }
    }
    return false;
}

[[nodiscard]] bool identity_pem(
    const char* text, i64 length, const char* expected, unsigned char** data, long* data_length) {
    int size = 0;
    if (!range_int{length}.to(&size)) return false;
    BIO* bio = BIO_new_mem_buf(text, size);
    if (!bio) return false;
    char* name = nullptr;
    char* header = nullptr;
    const bool ok = PEM_read_bio(bio, &name, &header, data, data_length) == 1 && name &&
                    strcmp(name, expected) == 0 && header && header[0] == '\0' && *data_length > 0;
    OPENSSL_free(name);
    OPENSSL_free(header);
    BIO_free(bio);
    return ok;
}

[[nodiscard]] bool install_identity(SSL_CTX* ctx, const char* path) {
    if (!path || !path[0]) return false;
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat info{};
    const bool stat_ok = fstat(fd, &info) == 0;
    bool ok = stat_ok && S_ISREG(info.st_mode) && info.st_uid == geteuid() && info.st_nlink == 1 &&
              ((info.st_mode & 07777u) == 0400u || (info.st_mode & 07777u) == 0600u) &&
              info.st_size > 0 && info.st_size <= 65536;
    IdentityBuffer input;
    IdentityOffset length;
    IdentityOffset expected;
    if (ok) ok = expected.try_set(info.st_size);
    while (ok && length < expected.value()) {
        IdentityOffset room;
        if (!room.try_set((expected - length).value())) {
            ok = false;
            break;
        }
        const ssize_t n = read(fd, input.data + length.index(), room.to_u64());
        if (n < 0 && errno == EINTR) continue;
        IdentityOffset received;
        if (n <= 0 || !received.try_set(n) ||
            !length.try_set_at_most(length + received, expected)) {
            ok = false;
            break;
        }
    }
    char extra = 0;
    ssize_t remaining = -1;
    if (ok) {
        do {
            remaining = read(fd, &extra, 1);
        } while (remaining < 0 && errno == EINTR);
        ok = remaining == 0;
    }
    if (close(fd) != 0) ok = false;
    if (!ok) return false;
    // CR must always belong to a CRLF pair, including between blocks.
    constexpr auto one = range_constant<1>();
    IdentityOffset i;
    while (i < length.value()) {
        const char c = input.data[i.index()];
        if (!i.try_set((i + one).value())) return false;
        if (c == '\0' || (c == '\r' && (i == length.value() || input.data[i.index()] != '\n')))
            return false;
    }
    IdentityOffset pos, cert_start, cert_size, key_start, key_size;
    if (!identity_block(input.data,
                        length,
                        pos,
                        "-----BEGIN CERTIFICATE-----",
                        "-----END CERTIFICATE-----",
                        cert_start,
                        cert_size) ||
        !identity_block(input.data,
                        length,
                        pos,
                        "-----BEGIN PRIVATE KEY-----",
                        "-----END PRIVATE KEY-----",
                        key_start,
                        key_size))
        return false;
    while (pos < length.value() && identity_space(input.data[pos.index()]))
        if (!pos.try_set((pos + one).value())) return false;
    if (pos != length.value()) return false;
    unsigned char* cert_der = nullptr;
    unsigned char* key_der = nullptr;
    long cert_len = 0, key_len = 0;
    ok = identity_pem(input.data + cert_start.index(),
                      cert_size.to<i64>(),
                      "CERTIFICATE",
                      &cert_der,
                      &cert_len) &&
         identity_pem(
             input.data + key_start.index(), key_size.to<i64>(), "PRIVATE KEY", &key_der, &key_len);
    X509* cert = nullptr;
    EVP_PKEY* key = nullptr;
    if (ok) {
        const unsigned char* cursor = cert_der;
        cert = d2i_X509(nullptr, &cursor, cert_len);
        ok = cert && cursor == cert_der + cert_len;
    }
    if (ok) {
        size_t size = 0;
        ok = key_len > 0 && range_int{key_len}.try_to_unsigned(&size);
        if (ok) {
            CBS cbs;
            CBS_init(&cbs, key_der, size);
            key = EVP_parse_private_key(&cbs);
            ok = key && CBS_len(&cbs) == 0;
        }
    }
    if (ok) {
        const ASN1_TIME* before = X509_get0_notBefore(cert);
        const ASN1_TIME* after = X509_get0_notAfter(cert);
        ok = before && after && X509_cmp_current_time(before) < 0 &&
             X509_cmp_current_time(after) > 0 && X509_check_ca(cert) == 0 &&
             X509_check_purpose(cert, X509_PURPOSE_SSL_SERVER, 0) == 1 &&
             SSL_CTX_use_certificate(ctx, cert) == 1 && SSL_CTX_use_PrivateKey(ctx, key) == 1;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    OPENSSL_free(cert_der);
    if (key_der) {
        size_t size = 0;
        if (key_len > 0 && range_int{key_len}.try_to_unsigned(&size))
            OPENSSL_cleanse(key_der, size);
        OPENSSL_free(key_der);
    }
    return ok;
}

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
    for (::safecpp::range_int<0> i; i < sk_X509_OBJECT_num(objects); ++i)
        if (X509_OBJECT_get_type(sk_X509_OBJECT_value(objects, i.to_u64())) == X509_LU_CRL)
            return false;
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
        for (::safecpp::range_int<0, INT32_MAX + 1LL> i; i < count; ++i)
            if (tail[i.index()] != ' ' && tail[i.index()] != '\t' && tail[i.index()] != '\r' &&
                tail[i.index()] != '\n')
                ok = false;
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
        for (::safecpp::range_int<0> i; i < sk_X509_OBJECT_num(objects); ++i) {
            X509_OBJECT* object = sk_X509_OBJECT_value(objects, i.to_u64());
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

[[nodiscard]] char ascii_lower(char c) noexcept {
    range_int<'A', 'Z' + 1> upper;
    if (upper.try_set(byte_value(c))) {
        return (upper + range_constant<'a' - 'A'>()).to<char>();
    }
    return c;
}

[[nodiscard]] bool is_dns_label_char(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
}

// Validate and lowercase a DNS hostname per RFC 1035 / RFC 1123:
// - Total length 1..253 bytes (after optional single trailing dot strip when
//   `allow_trailing_dot` is true).
// - Each label is 1..63 bytes of [a-z0-9-], not starting or ending with '-'.
// - Rejects empty labels, leading dot, double dot, wildcards, and non-ASCII.
[[nodiscard]] bool normalize_dns_hostname(const char* raw,
                                          bool allow_trailing_dot,
                                          char out[kSniMaxHostnameLen + 1],
                                          u16* out_len) noexcept {
    if (!out_len) return false;
    *out_len = 0;
    out[0] = '\0';
    if (!raw || raw[0] == '\0') return false;

    constexpr auto kOne = range_constant<1>();
    const i64 max_raw_len = allow_trailing_dot ? (kSniMaxHostnameLen + 1) : kSniMaxHostnameLen;
    range_int<0, kSniMaxHostnameLen + 3> raw_len;
    while (raw_len.value() <= max_raw_len && raw[raw_len.index()] != '\0') {
        if (!raw_len.try_set((raw_len + kOne).value())) return false;
    }
    if (raw_len.value() == 0 || raw_len.value() > max_raw_len) return false;

    range_int<0, kSniMaxHostnameLen + 2> trimmed_len;
    if (!trimmed_len.try_set(raw_len.value())) return false;
    if (allow_trailing_dot) {
        range_int<0, kSniMaxHostnameLen + 1> last;
        if (!last.try_set((trimmed_len - kOne).value())) return false;
        if (raw[last.index()] == '.') {
            if (!trimmed_len.try_set(last.value())) return false;
        }
    }
    range_int<1, kSniMaxHostnameLen + 1> effective_len;
    if (!effective_len.try_set(trimmed_len.value())) return false;

    range_int<0, 64> label_len;
    char prev_char = '\0';
    range_int<0, kSniMaxHostnameLen> i;
    while (i < effective_len.value()) {
        const char c = ascii_lower(raw[i.index()]);
        if (c == '.') {
            if (label_len.value() == 0 || prev_char == '-') return false;
            label_len = range_int<0, 64>{};
        } else if (is_dns_label_char(c)) {
            if (label_len.value() == 0 && c == '-') return false;
            if (!label_len.try_set((label_len + kOne).value())) return false;
        } else {
            return false;
        }
        out[i.index()] = c;
        prev_char = c;
        if ((i + kOne).value() == effective_len.value()) break;
        if (!i.try_set((i + kOne).value())) return false;
    }
    if (label_len.value() == 0 || prev_char == '-') return false;

    out[effective_len.index()] = '\0';
    *out_len = effective_len.to<u16>();
    return true;
}

// Parse a configured SNI hostname pattern: either an exact DNS hostname
// ("api.example.com") or a single-label wildcard ("*.example.com").
// For wildcards, `out` receives the normalized lowercase suffix ("example.com").
[[nodiscard]] bool parse_sni_pattern(const char* pattern,
                                     bool* is_wildcard,
                                     char out[kSniMaxHostnameLen + 1],
                                     u16* out_len) noexcept {
    if (!is_wildcard || !out_len) return false;
    *is_wildcard = false;
    *out_len = 0;
    out[0] = '\0';
    if (!pattern || pattern[0] == '\0') return false;
    if (pattern[0] == '*') {
        if (pattern[1] != '.' || pattern[2] == '\0') return false;
        if (!normalize_dns_hostname(pattern + 2, false, out, out_len)) return false;
        // Total pattern "*." + suffix must not exceed kSniMaxHostnameLen.
        if (range_int{*out_len} > kSniMaxHostnameLen - 2) return false;
        *is_wildcard = true;
        return true;
    }
    return normalize_dns_hostname(pattern, false, out, out_len);
}

// SNI servername callback. arg points at the owning TlsServerContext.
// Atomically loads active_sni_table and switches the SSL session to the
// matching SSL_CTX (exact > single-label wildcard > table default).
[[nodiscard]] int sni_servername_cb(SSL* ssl, int* /*ad*/, void* arg) {
    const auto* ctx = reinterpret_cast<const TlsServerContext*>(arg);
    if (!ctx || !ssl) return SSL_TLSEXT_ERR_NOACK;
    const SniCertTable* table = ctx->active_sni_table.load(std::memory_order_acquire);
    if (!table) return SSL_TLSEXT_ERR_NOACK;
    const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    SSL_CTX* matched = sni_cert_table_lookup(*table, sni);
    if (!matched) return SSL_TLSEXT_ERR_ALERT_FATAL;
    if (matched != SSL_get_SSL_CTX(ssl) && !SSL_set_SSL_CTX(ssl, matched)) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return (sni && sni[0] != '\0') ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

[[nodiscard]] core::Expected<SniSslCtx, Error> build_sni_ssl_ctx(TlsServerContext& ctx,
                                                                 const char* identity_path,
                                                                 const char* cert_path,
                                                                 const char* key_path) {
    const bool has_identity = identity_path && identity_path[0] != '\0';
    const bool has_cert = cert_path && cert_path[0] != '\0';
    const bool has_key = key_path && key_path[0] != '\0';
    const bool identity_mode = has_identity && !cert_path && !key_path;
    const bool files_mode = !identity_path && has_cert && has_key;
    if (!identity_mode && !files_mode) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }

    auto candidate = SniSslCtx::adopt(SSL_CTX_new(TLS_server_method()));
    if (!candidate) {
        ERR_clear_error();
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    SSL_CTX* ssl_ctx = candidate.get();
    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_session_cache_mode(ssl_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_default_passwd_cb(ssl_ctx, no_client_key_password);
    SSL_CTX_set_alpn_select_cb(ssl_ctx, alpn_select_cb, &ctx);
    SSL_CTX_set_tlsext_servername_callback(ssl_ctx, sni_servername_cb);
    SSL_CTX_set_tlsext_servername_arg(ssl_ctx, &ctx);
    if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_num_tickets(ssl_ctx, 0) != 1) {
        ERR_clear_error();
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }

    if (identity_mode) {
        if (!install_identity(ssl_ctx, identity_path) || SSL_CTX_check_private_key(ssl_ctx) != 1) {
            ERR_clear_error();
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
    } else {
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_path) != 1 ||
            SSL_CTX_use_PrivateKey_file(ssl_ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ssl_ctx) != 1) {
            ERR_clear_error();
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
        X509* leaf = SSL_CTX_get0_certificate(ssl_ctx);
        const ASN1_TIME* before = leaf ? X509_get0_notBefore(leaf) : nullptr;
        const ASN1_TIME* after = leaf ? X509_get0_notAfter(leaf) : nullptr;
        if (!leaf || !before || !after || X509_cmp_current_time(before) >= 0 ||
            X509_cmp_current_time(after) <= 0) {
            ERR_clear_error();
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
    }

    ERR_clear_error();
    return candidate;
}

[[nodiscard]] core::Expected<SniCertTableOwner, Error> prepare_sni_cert_table_impl(
    TlsServerContext& ctx,
    u64 generation,
    const char* default_identity_path,
    const char* default_cert_path,
    const char* default_key_path,
    const SniCertEntrySpec* entries,
    i64 entry_count) {
    if (ctx.require_client_certificate || ctx.context_id == 0 || generation == 0 ||
        entry_count < 0 || entry_count > kSniMaxExactEntries + kSniMaxWildcardEntries ||
        (entry_count > 0 && !entries)) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1) {
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }

    auto table = make_mapped<SniCertTable>();
    if (!table) return core::make_unexpected(Error::make(ENOMEM, Error::Source::Socket));

    auto default_ctx =
        build_sni_ssl_ctx(ctx, default_identity_path, default_cert_path, default_key_path);
    if (!default_ctx) return core::make_unexpected(default_ctx.error());
    table->default_ctx = default_ctx.value().take();

    constexpr auto kOne = range_constant<1>();
    range_int<0, kSniMaxExactEntries + 1> exact_count;
    range_int<0, kSniMaxWildcardEntries + 1> wildcard_count;

    if (entry_count > 0) {
        using EntryCursor = range_int<0, kSniMaxExactEntries + kSniMaxWildcardEntries + 1>;
        EntryCursor limit;
        if (!limit.try_set(entry_count)) {
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
        }
        EntryCursor i;
        while (i < limit.value()) {
            const SniCertEntrySpec& spec = entries[i.index()];
            bool is_wildcard = false;
            char norm[kSniMaxHostnameLen + 1]{};
            u16 norm_len = 0;
            if (!parse_sni_pattern(spec.hostname, &is_wildcard, norm, &norm_len)) {
                return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
            }

            if (is_wildcard) {
                range_int<0, kSniMaxWildcardEntries> dup;
                while (dup < wildcard_count.value()) {
                    const SniCertEntry& existing = table->wildcard_entries[dup.index()];
                    if (existing.name_len == norm_len &&
                        __builtin_memcmp(existing.name, norm, norm_len) == 0) {
                        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                    }
                    if (!dup.try_set((dup + kOne).value())) break;
                }
                range_int<0, kSniMaxWildcardEntries> slot;
                if (!slot.try_set(wildcard_count.value())) {
                    return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                }
                auto entry_ctx =
                    build_sni_ssl_ctx(ctx, spec.identity_path, spec.cert_path, spec.key_path);
                if (!entry_ctx) return core::make_unexpected(entry_ctx.error());
                SniCertEntry& dst = table->wildcard_entries[slot.index()];
                __builtin_memcpy(dst.name, norm, norm_len);
                dst.name[norm_len] = '\0';
                dst.name_len = norm_len;
                dst.ssl_ctx = entry_ctx.value().take();
                if (!wildcard_count.try_set((wildcard_count + kOne).value())) {
                    return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                }
            } else {
                range_int<0, kSniMaxExactEntries> dup;
                while (dup < exact_count.value()) {
                    const SniCertEntry& existing = table->exact_entries[dup.index()];
                    if (existing.name_len == norm_len &&
                        __builtin_memcmp(existing.name, norm, norm_len) == 0) {
                        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                    }
                    if (!dup.try_set((dup + kOne).value())) break;
                }
                range_int<0, kSniMaxExactEntries> slot;
                if (!slot.try_set(exact_count.value())) {
                    return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                }
                auto entry_ctx =
                    build_sni_ssl_ctx(ctx, spec.identity_path, spec.cert_path, spec.key_path);
                if (!entry_ctx) return core::make_unexpected(entry_ctx.error());
                SniCertEntry& dst = table->exact_entries[slot.index()];
                __builtin_memcpy(dst.name, norm, norm_len);
                dst.name[norm_len] = '\0';
                dst.name_len = norm_len;
                dst.ssl_ctx = entry_ctx.value().take();
                if (!exact_count.try_set((exact_count + kOne).value())) {
                    return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
                }
            }

            if (!i.try_set((i + kOne).value())) {
                return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
            }
        }
    }

    table->generation = generation;
    table->owner_context_id = ctx.context_id;
    table->exact_count = exact_count.to<i64>();
    table->wildcard_count = wildcard_count.to<i64>();
    return table;
}

std::atomic<u64> next_tls_server_context_id{1};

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
        out_hex[offset.index()] = kHex[shift_right_bits<4u>(byte)];
        out_hex[(offset + kNext).index()] = kHex[byte & 0x0fu];
    } while (i.try_set((i + kNext).value()));
    out_valid = true;
    return true;
}

void free_tls_ssl_ctx(SSL_CTX* context) noexcept {
    SSL_CTX_free(context);
}

void TlsServerContext::free_method(BIO_METHOD* method) noexcept {
    BIO_meth_free(method);
}

void TlsServerContext::free_context(SSL_CTX* context) noexcept {
    free_tls_ssl_ctx(context);
}

[[nodiscard]] bool sni_match_hostname(const char* pattern, const char* sni) {
    bool is_wildcard = false;
    char norm_pat[kSniMaxHostnameLen + 1]{};
    u16 pat_len = 0;
    if (!parse_sni_pattern(pattern, &is_wildcard, norm_pat, &pat_len)) return false;

    char norm_sni[kSniMaxHostnameLen + 1]{};
    u16 sni_len = 0;
    if (!normalize_dns_hostname(sni, true, norm_sni, &sni_len)) return false;

    if (!is_wildcard) {
        return sni_len == pat_len && __builtin_memcmp(norm_sni, norm_pat, pat_len) == 0;
    }

    constexpr auto kOne = range_constant<1>();
    const range_int sni_limit{sni_len};
    range_int<0, kSniMaxHostnameLen> dot;
    while (dot < sni_limit.value()) {
        if (norm_sni[dot.index()] == '.') {
            range_int<1, kSniMaxHostnameLen + 1> suffix_start;
            if (!suffix_start.try_set((dot + kOne).value())) return false;
            const auto suffix_len = sni_limit - suffix_start;
            return suffix_len == pat_len &&
                   __builtin_memcmp(norm_sni + suffix_start.index(), norm_pat, pat_len) == 0;
        }
        if (dot + kOne == sni_limit) break;
        if (!dot.try_set((dot + kOne).value())) return false;
    }
    return false;
}

[[nodiscard]] SSL_CTX* sni_cert_table_lookup(const SniCertTable& table, const char* sni) {
    if (!table.default_ctx) return nullptr;
    if (!sni || sni[0] == '\0') return table.default_ctx.get();

    char norm[kSniMaxHostnameLen + 1]{};
    u16 norm_len = 0;
    if (!normalize_dns_hostname(sni, true, norm, &norm_len)) return table.default_ctx.get();

    constexpr auto kOne = range_constant<1>();

    // 1. Exact match takes precedence over wildcard match.
    range_int<0, kSniMaxExactEntries + 1> exact_limit;
    if (exact_limit.try_set(table.exact_count)) {
        range_int<0, kSniMaxExactEntries> i;
        while (i < exact_limit.value()) {
            const SniCertEntry& entry = table.exact_entries[i.index()];
            if (entry.name_len == norm_len && __builtin_memcmp(entry.name, norm, norm_len) == 0) {
                return entry.ssl_ctx.get();
            }
            if (!i.try_set((i + kOne).value())) break;
        }
    }

    // 2. Single-label wildcard match (*.suffix matches <single-label>.suffix only).
    range_int<0, kSniMaxWildcardEntries + 1> wildcard_limit;
    if (wildcard_limit.try_set(table.wildcard_count) && wildcard_limit.value() > 0) {
        const range_int norm_limit{norm_len};
        range_int<0, kSniMaxHostnameLen> dot;
        while (dot < norm_limit.value()) {
            if (norm[dot.index()] == '.') {
                range_int<1, kSniMaxHostnameLen + 1> suffix_start;
                if (suffix_start.try_set((dot + kOne).value())) {
                    const auto suffix_len = norm_limit - suffix_start;
                    range_int<0, kSniMaxWildcardEntries> i;
                    while (i < wildcard_limit.value()) {
                        const SniCertEntry& entry = table.wildcard_entries[i.index()];
                        if (suffix_len == entry.name_len &&
                            __builtin_memcmp(
                                norm + suffix_start.index(), entry.name, entry.name_len) == 0) {
                            return entry.ssl_ctx.get();
                        }
                        if (!i.try_set((i + kOne).value())) break;
                    }
                }
                break;
            }
            if (dot + kOne == norm_limit) break;
            if (!dot.try_set((dot + kOne).value())) break;
        }
    }

    // 3. Default fallback certificate.
    return table.default_ctx.get();
}

[[nodiscard]] static core::Expected<TlsServerOwner, Error> create_server_context(
    const char* identity_path,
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
    ctx->context_id = next_tls_server_context_id.fetch_add(1, std::memory_order_relaxed);
    ctx->socket_bio_method = TlsServerContext::Method::adopt(make_nosigpipe_socket_method());
    if (!ctx->socket_bio_method)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    ctx->bridge_bio_method = TlsServerContext::Method::adopt(make_tls_engine_bridge_method());
    if (!ctx->bridge_bio_method)
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    ctx->offer_h2 = offer_h2;
    if (identity_path) {
        ctx->identity_file_mode = true;
        auto candidate = prepare_tls_identity_context(*ctx, identity_path);
        if (!candidate) return core::make_unexpected(candidate.error());
        ctx->ssl_ctx = candidate.value().take();
        ctx->active_ctx.store(ctx->ssl_ctx.get(), std::memory_order_release);
        return ctx;
    }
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
    // Register ALPN and SNI callbacks. arg = ctx so callbacks read live state.
    SSL_CTX_set_alpn_select_cb(ssl_ctx, alpn_select_cb, ctx.get());
    SSL_CTX_set_tlsext_servername_callback(ssl_ctx, sni_servername_cb);
    SSL_CTX_set_tlsext_servername_arg(ssl_ctx, ctx.get());
    ctx->active_ctx.store(ssl_ctx, std::memory_order_release);
    return ctx;
}

[[nodiscard]] core::Expected<TlsServerOwner, Error> create_tls_server_context(
    const char* cert_path,
    const char* key_path,
    bool offer_h2,
    const char* client_ca_path,
    const char* client_crl_path,
    bool verify_crl_issuer) {
    return create_server_context(
        nullptr, cert_path, key_path, offer_h2, client_ca_path, client_crl_path, verify_crl_issuer);
}

[[nodiscard]] core::Expected<TlsServerOwner, Error> create_tls_server_context_from_identity_file(
    const char* path, bool offer_h2) {
    if (!path || !path[0]) return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    return create_server_context(path, nullptr, nullptr, offer_h2, nullptr, nullptr, false);
}

core::Expected<TlsServerContext::Context, Error> prepare_tls_identity_context(TlsServerContext& ctx,
                                                                              const char* path) {
    if (!ctx.identity_file_mode || !path || !path[0])
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    auto candidate = TlsServerContext::Context::adopt(SSL_CTX_new(TLS_server_method()));
    if (!candidate) {
        ERR_clear_error();
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    SSL_CTX* ssl = candidate.get();
    SSL_CTX_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_session_cache_mode(ssl, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ssl, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ssl, alpn_select_cb, &ctx);
    SSL_CTX_set_tlsext_servername_callback(ssl, sni_servername_cb);
    SSL_CTX_set_tlsext_servername_arg(ssl, &ctx);
    if (SSL_CTX_set_min_proto_version(ssl, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_num_tickets(ssl, 0) != 1 || !install_identity(ssl, path) ||
        SSL_CTX_check_private_key(ssl) != 1) {
        ERR_clear_error();
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    ERR_clear_error();
    return candidate;
}

[[nodiscard]] bool publish_tls_identity_context(TlsServerContext& ctx,
                                                TlsServerContext::Context candidate) {
    if (!ctx.identity_file_mode || !candidate || !ctx.ssl_ctx || ctx.retired_ctx) return false;
    ctx.retired_ctx = ctx.ssl_ctx.take();
    ctx.ssl_ctx = candidate.take();
    ctx.active_ctx.store(ctx.ssl_ctx.get(), std::memory_order_release);
    return true;
}

[[nodiscard]] core::Expected<SniCertTableOwner, Error> prepare_sni_cert_table(
    TlsServerContext& ctx,
    u64 generation,
    const char* default_identity_path,
    const SniCertEntrySpec* entries,
    i64 entry_count) {
    return prepare_sni_cert_table_impl(
        ctx, generation, default_identity_path, nullptr, nullptr, entries, entry_count);
}

[[nodiscard]] core::Expected<SniCertTableOwner, Error> prepare_sni_cert_table_from_files(
    TlsServerContext& ctx,
    u64 generation,
    const char* default_cert_path,
    const char* default_key_path,
    const SniCertEntrySpec* entries,
    i64 entry_count) {
    return prepare_sni_cert_table_impl(
        ctx, generation, nullptr, default_cert_path, default_key_path, entries, entry_count);
}

[[nodiscard]] bool publish_sni_cert_table(TlsServerContext& ctx, SniCertTableOwner candidate) {
    if (ctx.require_client_certificate || ctx.context_id == 0 || !candidate ||
        candidate->owner_context_id != ctx.context_id || !candidate->default_ctx ||
        ctx.retired_sni_table)
        return false;
    const u64 current_generation = ctx.sni_table ? ctx.sni_table->generation : 0;
    if (candidate->generation == 0 || candidate->generation <= current_generation) return false;
    ctx.retired_sni_table = ctx.sni_table.take();
    ctx.sni_table = candidate.take();
    ctx.active_sni_table.store(ctx.sni_table.get(), std::memory_order_release);
    return true;
}

void reclaim_retired_sni_cert_table(TlsServerContext& ctx) noexcept {
    ctx.reclaim_retired_sni_table();
}

[[nodiscard]] SSL* new_tls_server_ssl(TlsServerContext* ctx) {
    if (!ctx) return nullptr;
    if (const SniCertTable* table = ctx->active_sni_table.load(std::memory_order_acquire)) {
        return table->default_ctx ? SSL_new(table->default_ctx.get()) : nullptr;
    }
    SSL_CTX* active = ctx->active_ctx.load(std::memory_order_acquire);
    return active ? SSL_new(active) : nullptr;
}

[[nodiscard]] core::Expected<SSL*, Error> create_tls_server_ssl(TlsServerContext* ctx, int fd) {
    if (!ctx) return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    SSL* ssl = new_tls_server_ssl(ctx);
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
