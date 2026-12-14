#pragma once

#include "core/expected.h"
#include "rut/common/buffer.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/tls.h"

#include <openssl/types.h>

namespace rut {

// TlsEngine bridges OpenSSL to caller-owned ciphertext buffers for a
// completion-model backend (io_uring), where SSL must NEVER touch the fd.
//
// The epoll backend uses a context-owned socket BIO: SSL_read/SSL_write do
// their own recv()/send() at the moment epoll signals readiness. io_uring hands
// us bytes that already arrived in a kernel-chosen buffer, so SSL must instead
// pull ciphertext from memory we fill and push ciphertext to memory we drain.
//
// Rather than BIO_s_mem (which mallocs and adds a second copy), the engine wires
// a custom zero-copy BIO_METHOD: its read callback memcpy's straight out of the
// caller's `in` region and its write callback straight into the caller's `out`
// region — the single copy each crypto layer fundamentally needs, no malloc.
//
// Per-call protocol: the backend points the engine at the current ciphertext
// regions (set_input / set_output), then drives a crypto op (handshake / read /
// write). Afterwards it reads input_consumed() (advance the recv ring) and
// output_len() (ciphertext to io_uring-send).
enum class TlsOp : u8 {
    Ok,         // operation produced data / completed
    WantRead,   // need more network ciphertext — submit another recv
    WantWrite,  // output region full — flush ciphertext, then retry
    Closed,     // peer sent close_notify (clean shutdown)
    Error,      // fatal protocol/crypto error — drop the connection
};

// The legacy OpenSSL BIO and SSL read/write APIs pass and return int counts.
using OpenSslIoCount = int;
using TlsCiphertextSize = range_int<0, kI64ExclusiveEnd>;

struct TlsEngine {
    SSL* ssl = nullptr;
    // Network ciphertext fed to SSL via the read BIO (set_input).
    View in;
    TlsCiphertextSize in_off;
    // Ciphertext produced by SSL via the write BIO (set_output), to be sent.
    Buffer out;
    bool handshake_done = false;
    // Queue TLS 1.3 tickets with the first application write, so a ticket-only
    // flight cannot park request decryption behind an asynchronous raw send.
    u64 deferred_session_tickets = 0;
};

// Create the SSL object in server-accept state, wired to the custom BIO with
// `eng` as the bridge state. On success `eng.ssl` is non-null.
core::Expected<void, Error> tls_engine_init(TlsEngine& eng, TlsServerContext* ctx);
core::Expected<void, Error> tls_engine_init_client(TlsEngine& eng,
                                                   TlsClientContext& ctx,
                                                   const char* server_name);
void tls_engine_free(TlsEngine& eng);

// Point the engine at the current ciphertext regions for the next crypto op.
inline void tls_engine_set_input(TlsEngine& eng, const u8* p, i64 n) {
    TlsCiphertextSize checked_len;
    if (!checked_len.try_set(n)) RUT_TRAP("TLS input length is negative");
    eng.in = View::borrowed(p, checked_len.value());
    eng.in_off = {};
}
inline void tls_engine_set_output(TlsEngine& eng, u8* p, i64 cap) {
    TlsCiphertextSize checked_cap;
    if (!checked_cap.try_set(cap)) RUT_TRAP("TLS output capacity is negative");
    eng.out.bind(p, checked_cap.value());
}
[[nodiscard]] inline i64 tls_engine_input_consumed(const TlsEngine& eng) {
    return eng.in_off.value();
}
[[nodiscard]] inline i64 tls_engine_output_len(const TlsEngine& eng) {
    return eng.out.len();
}

// Advance the handshake. On TlsOp::Ok the handshake is complete and
// eng.handshake_done is set. May produce ciphertext into the output region.
TlsOp tls_engine_handshake(TlsEngine& eng);

// Decrypt application data into `dst` (capacity `cap`). Returns bytes written;
// `st` carries the status (WantRead = drained all available ciphertext).
[[nodiscard]] OpenSslIoCount tls_engine_read(TlsEngine& eng, u8* dst, i64 cap, TlsOp* st);

// Encrypt `src` (length `n`) application data; ciphertext lands in the output
// region. Returns plaintext bytes consumed; `st` carries the status
// (WantWrite = output region filled before all plaintext was encrypted).
[[nodiscard]] OpenSslIoCount tls_engine_write(TlsEngine& eng, const u8* src, i64 n, TlsOp* st);

// Generate the local close_notify into the current output region. Ok means
// SSL_shutdown returned 0 or 1: local alert generation is complete, but the
// caller still owns/drains ciphertext. WantRead/WantWrite require a retry.
TlsOp tls_engine_shutdown(TlsEngine& eng);

}  // namespace rut
