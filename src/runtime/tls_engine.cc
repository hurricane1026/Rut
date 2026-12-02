#include "rut/runtime/tls_engine.h"

#include "rut/common/range_int.h"
#include "rut/runtime/tls.h"
#include "tls_internal.h"

#include <errno.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

namespace rut {

namespace {

// --- Custom zero-copy BIO bridging SSL to TlsEngine's caller buffers ---
//
// SSL pulls network ciphertext through bridge_bio_read (from eng->in) and pushes
// outgoing ciphertext through bridge_bio_write (into eng->out). When a region is
// exhausted/full the callback returns -1 with the retry flag set, which SSL maps
// to WANT_READ / WANT_WRITE — telling the backend to recv more or flush+retry.

int bridge_bio_write(BIO* bio, const char* data, int len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    auto* eng = static_cast<TlsEngine*>(BIO_get_data(bio));
    if (!eng || !eng->out) {
        BIO_set_retry_write(bio);
        return -1;
    }
    u32 space = 0;
    if (!(range_int{eng->out_cap} - range_int{eng->out_len}).to(&space) || space == 0) {
        BIO_set_retry_write(bio);
        return -1;
    }
    range_int<1, __int128_t{INT32_MAX} + 1> requested;
    if (!requested.try_set(len)) return -1;
    const u32 kRequested = requested.to<u32>();
    const u32 kN = kRequested < space ? kRequested : space;
    range_int<0, __int128_t{INT32_MAX} + 1> copied;
    if (!copied.try_set(kN)) return -1;
    u32 end = 0;
    if (!(range_int{eng->out_len} + range_int{kN}).to(&end)) return -1;
    __builtin_memcpy(eng->out + range_int{eng->out_len}.to<i64>(), data, kN);
    eng->out_len = end;
    return copied.to<int>();
}

int bridge_bio_read(BIO* bio, char* data, int len) {
    BIO_clear_retry_flags(bio);
    if (len <= 0) return 0;
    auto* eng = static_cast<TlsEngine*>(BIO_get_data(bio));
    if (!eng) {
        BIO_set_retry_read(bio);
        return -1;
    }
    u32 avail = 0;
    if (!(range_int{eng->in_len} - range_int{eng->in_off}).to(&avail) || avail == 0) {
        BIO_set_retry_read(bio);
        return -1;
    }
    range_int<1, __int128_t{INT32_MAX} + 1> requested;
    if (!requested.try_set(len)) return -1;
    const u32 kRequested = requested.to<u32>();
    const u32 kN = kRequested < avail ? kRequested : avail;
    range_int<0, __int128_t{INT32_MAX} + 1> copied;
    if (!copied.try_set(kN)) return -1;
    u32 end = 0;
    if (!(range_int{eng->in_off} + range_int{kN}).to(&end)) return -1;
    __builtin_memcpy(data, eng->in + range_int{eng->in_off}.to<i64>(), kN);
    eng->in_off = end;
    return copied.to<int>();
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

[[nodiscard]] i32 tls_engine_read(TlsEngine& eng, u8* dst, i64 cap, TlsOp* st) {
    if (!st) return 0;
    range_int<0, __int128_t{INT32_MAX} + 1> size;
    int native_size = 0;
    if (!eng.ssl || !size.try_set(cap) || !size.try_to_signed(&native_size) || (!dst && cap)) {
        *st = TlsOp::Error;
        return 0;
    }
    ERR_clear_error();
    const int kN = SSL_read(eng.ssl, dst, native_size);
    if (kN > 0) {
        *st = TlsOp::Ok;
        return kN;
    }
    *st = classify(eng.ssl, kN);
    return 0;
}

i32 tls_engine_write(TlsEngine& eng, const u8* src, i64 n, TlsOp* st) {
    if (!st) return 0;
    range_int<0, __int128_t{INT32_MAX} + 1> size;
    int native_size = 0;
    if (!eng.ssl || !size.try_set(n) || !size.try_to_signed(&native_size) || (!src && n)) {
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
    const int kW = SSL_write(eng.ssl, src, native_size);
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
