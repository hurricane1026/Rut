#include "rut/runtime/tls_engine.h"

#include "rut/common/range_int.h"
#include "rut/runtime/tls.h"
#include "tls_internal.h"

#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

namespace rut {

namespace {

using OpenSslIoLength = range_int<0, __int128_t{INT_MAX} + 1>;

// --- Custom zero-copy BIO bridging SSL to TlsEngine's caller buffers ---
//
// SSL pulls network ciphertext through bridge_bio_read (from eng->in) and pushes
// outgoing ciphertext through bridge_bio_write (into eng->out). When a region is
// exhausted/full the callback returns -1 with the retry flag set, which SSL maps
// to WANT_READ / WANT_WRITE — telling the backend to recv more or flush+retry.

[[nodiscard]] OpenSslIoCount bridge_bio_write(BIO* bio, const char* data, OpenSslIoCount len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    auto* eng = static_cast<TlsEngine*>(BIO_get_data(bio));
    if (!eng || !eng->out) {
        BIO_set_retry_write(bio);
        return -1;
    }
    const auto kSpace = (eng->out_cap - eng->out_len).max(range_constant<0>());
    if (kSpace == 0) {
        BIO_set_retry_write(bio);
        return -1;
    }
    const auto kCopied = range_int{len}.max(range_constant<0>()).min(kSpace);
    __builtin_memcpy(eng->out + eng->out_len.index(), data, kCopied.to_u64());
    // Recover the new cursor from the unfilled tail without adding to an i64 cursor.
    const auto kRemaining = (kSpace - kCopied).max(range_constant<0>());
    eng->out_len = (eng->out_cap - kRemaining).max(range_constant<0>());
    return kCopied.to<OpenSslIoCount>();
}

[[nodiscard]] OpenSslIoCount bridge_bio_read(BIO* bio, char* data, OpenSslIoCount len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    auto* eng = static_cast<TlsEngine*>(BIO_get_data(bio));
    if (!eng) {
        BIO_set_retry_read(bio);
        return -1;
    }
    const auto kAvailable = (eng->in_len - eng->in_off).max(range_constant<0>());
    if (kAvailable == 0) {
        BIO_set_retry_read(bio);
        return -1;
    }
    const auto kCopied = range_int{len}.max(range_constant<0>()).min(kAvailable);
    __builtin_memcpy(data, eng->in + eng->in_off.index(), kCopied.to_u64());
    const auto kRemaining = (kAvailable - kCopied).max(range_constant<0>());
    eng->in_off = (eng->in_len - kRemaining).max(range_constant<0>());
    return kCopied.to<OpenSslIoCount>();
}

long bridge_bio_ctrl(BIO*, int cmd, long, void*) {
    // SSL flushes the write BIO after each record; a memory bridge needs no
    // flush. Every other control op is irrelevant to a source/sink memory BIO.
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

int bridge_bio_create(BIO* bio) {
    BIO_set_init(bio, 1);
    BIO_set_data(bio, nullptr);
    return 1;
}

int bridge_bio_destroy(BIO* bio) {
    if (bio) BIO_set_data(bio, nullptr);
    return 1;
}

BIO_METHOD* make_tls_engine_bridge_method_impl() {
    // The bridge is only used through its BIO callbacks, so it needs no
    // process-global custom type index. A fixed source/sink type is sufficient.
    BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "rut-tls-bridge");
    if (method == nullptr) return nullptr;
    if (!BIO_meth_set_write(method, bridge_bio_write) ||
        !BIO_meth_set_read(method, bridge_bio_read) ||
        !BIO_meth_set_ctrl(method, bridge_bio_ctrl) ||
        !BIO_meth_set_create(method, bridge_bio_create) ||
        !BIO_meth_set_destroy(method, bridge_bio_destroy)) {
        BIO_meth_free(method);
        return nullptr;
    }
    return method;
}

TlsOp classify(SSL* ssl, int rc) {
    switch (SSL_get_error(ssl, rc)) {
        case SSL_ERROR_WANT_READ:
            return TlsOp::WantRead;
        case SSL_ERROR_WANT_WRITE:
            return TlsOp::WantWrite;
        case SSL_ERROR_ZERO_RETURN:
            return TlsOp::Closed;
        default:
            return TlsOp::Error;
    }
}

}  // namespace

BIO_METHOD* make_tls_engine_bridge_method() {
    return make_tls_engine_bridge_method_impl();
}

core::Expected<void, Error> tls_engine_init(TlsEngine& eng, TlsServerContext* ctx) {
    if (!ctx || !ctx->ssl_ctx)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    BIO_METHOD* method = ctx->bridge_bio_method;
    if (!method) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));

    SSL* ssl = SSL_new(ctx->ssl_ctx);
    if (!ssl) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    if (!set_tls_client_store(ssl)) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    const u64 session_tickets = SSL_get_num_tickets(ssl);
    if (SSL_set_num_tickets(ssl, 0) != 1) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }

    BIO* bio = BIO_new(method);
    if (!bio) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    BIO_set_data(bio, &eng);
    // SSL takes ownership of the BIO for both directions (freed by SSL_free).
    SSL_set_bio(ssl, bio, bio);
    SSL_set_accept_state(ssl);
    SSL_set_mode(ssl,
                 SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                     SSL_MODE_RELEASE_BUFFERS);

    eng.ssl = ssl;
    eng.handshake_done = false;
    eng.deferred_session_tickets = session_tickets;
    return {};
}

core::Expected<void, Error> tls_engine_init_client(TlsEngine& eng,
                                                   TlsClientContext& ctx,
                                                   const char* server_name) {
    if (!ctx.ssl_ctx || !ctx.bridge_bio_method)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    SSL* ssl = SSL_new(ctx.ssl_ctx);
    if (!ssl) return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    BIO* bio = BIO_new(ctx.bridge_bio_method);
    if (!bio) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EIO, Error::Source::Socket));
    }
    BIO_set_data(bio, &eng);
    SSL_set_bio(ssl, bio, bio);
    if (!configure_tls_client_ssl(ssl, server_name, ctx.http2, ctx.offer_alpn)) {
        SSL_free(ssl);
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    eng.ssl = ssl;
    eng.handshake_done = false;
    eng.deferred_session_tickets = 0;
    return {};
}

void tls_engine_free(TlsEngine& eng) {
    if (eng.ssl) {
        SSL_free(eng.ssl);  // frees the attached BIO too
        eng.ssl = nullptr;
    }
    eng.deferred_session_tickets = 0;
}

TlsOp tls_engine_handshake(TlsEngine& eng) {
    if (!eng.ssl) return TlsOp::Error;
    ERR_clear_error();
    const int kRc = SSL_do_handshake(eng.ssl);
    if (kRc == 1) {
        eng.handshake_done = true;
        return TlsOp::Ok;
    }
    return classify(eng.ssl, kRc);
}

[[nodiscard]] OpenSslIoCount tls_engine_read(TlsEngine& eng, u8* dst, i64 cap, TlsOp* st) {
    if (!st) return 0;
    OpenSslIoLength size;
    if (!eng.ssl || !size.try_set(cap) || (!dst && cap)) {
        *st = TlsOp::Error;
        return 0;
    }
    ERR_clear_error();
    const OpenSslIoCount kN = SSL_read(eng.ssl, dst, size.to<OpenSslIoCount>());
    if (kN > 0) {
        *st = TlsOp::Ok;
        return kN;
    }
    *st = classify(eng.ssl, kN);
    return 0;
}

OpenSslIoCount tls_engine_write(TlsEngine& eng, const u8* src, i64 n, TlsOp* st) {
    if (!st) return 0;
    OpenSslIoLength size;
    if (!eng.ssl || !size.try_set(n) || (!src && n)) {
        *st = TlsOp::Error;
        return 0;
    }
    ERR_clear_error();
    if (eng.handshake_done && eng.deferred_session_tickets != 0) {
        const u64 requested = eng.deferred_session_tickets;
        eng.deferred_session_tickets = 0;
        if (SSL_version(eng.ssl) == TLS1_3_VERSION) {
            // Match the configured full-handshake count and OpenSSL's one-ticket
            // limit for a resumed session. Queue once, before SSL_write can
            // return WANT_WRITE; retries must not request duplicate tickets.
            const u64 count = SSL_session_reused(eng.ssl) ? 1 : requested;
            for (u64 i = 0; i < count; ++i) {
                if (SSL_new_session_ticket(eng.ssl) != 1) {
                    *st = TlsOp::Error;
                    return 0;
                }
            }
        }
    }
    const OpenSslIoCount kW = SSL_write(eng.ssl, src, size.to<OpenSslIoCount>());
    if (kW > 0) {
        *st = TlsOp::Ok;
        return kW;
    }
    *st = classify(eng.ssl, kW);
    return 0;
}

TlsOp tls_engine_shutdown(TlsEngine& eng) {
    if (!eng.ssl || !eng.handshake_done) return TlsOp::Error;
    ERR_clear_error();
    const int kRc = SSL_shutdown(eng.ssl);
    // Zero is successful local shutdown, not an SSL_get_error input.
    return kRc >= 0 ? TlsOp::Ok : classify(eng.ssl, kRc);
}

}  // namespace rut
