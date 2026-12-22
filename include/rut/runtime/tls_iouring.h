#pragma once

// io_uring TLS termination, event-loop layer.
//
// The epoll backend terminates TLS *inside* the backend: its readiness model
// lets SSL_read/SSL_write do their own recv()/send() the moment epoll signals.
// io_uring's completion model can't — bytes already arrived in a kernel buffer,
// so SSL must be driven over the custom zero-copy BIO (TlsEngine) from here.
//
// Interposition relies on splitting ciphertext and plaintext callbacks:
//   * on_recv stays owned by TLS (tls_recv) so kernel recv completions always
//     enter the decrypt path.
//   * tls_pending_on_recv carries the plaintext HTTP/body continuation that the
//     normal state machine would otherwise store in on_recv.
//   * on_send is otherwise unused (full-send is guaranteed by the backend) — so
//     TLS is free to use it as the ciphertext-send completion hook.
//
// Ciphertext-out production (handshake flights and encrypted app data) is gated
// on tls_out_inflight: only one party may write tls_out_buf at a time, or a
// fast loopback peer's next flight could overwrite a flight the kernel is still
// sending.

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/h1_tls_upstream.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/jit_dispatch.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/tls.h"
#include "rut/runtime/tls_engine.h"

namespace rut {
// The drain driver is also declared by callbacks_grpc.h in full runtime builds.
template <typename Self>
// NOLINTNEXTLINE(readability-redundant-declaration)
void grpc_drive_upstream(Self*, Connection&);

// Optional integration-test observation points. Production links no
// definitions, so these weak calls add no per-connection storage or config /
// struct-layout change; the real-socket test supplies atomic observers to prove
// that a response episode actually crossed both watermark transitions.
#ifdef __linux__
void observe_iouring_tls_high_water_pause_for_test() __attribute__((weak));
void observe_iouring_tls_low_water_resume_for_test() __attribute__((weak));

inline void observe_iouring_tls_high_water_pause() {
    if (observe_iouring_tls_high_water_pause_for_test)
        observe_iouring_tls_high_water_pause_for_test();
}

inline void observe_iouring_tls_low_water_resume() {
    if (observe_iouring_tls_low_water_resume_for_test)
        observe_iouring_tls_low_water_resume_for_test();
}
#else
// Simulated io_uring tests can instantiate these paths without the Linux backend.
inline void observe_iouring_tls_high_water_pause() {}
inline void observe_iouring_tls_low_water_resume() {}
#endif

// Defined in callbacks_impl.h — the HTTP recv entrypoint we hand plaintext to.
template <class Self>
void on_header_received(void* lp, Connection& conn, IoEvent ev);
template <class Self>
void on_ws_client_recv(void* lp, Connection& conn, IoEvent ev);
template <class Self>
bool ws_drive_close(Self* loop, Connection& conn);
template <class Self>
bool ws_finish_tls_shutdown(Self* loop, Connection& conn);

// Defined in callbacks_impl.h — proxy body fully forwarded: release the upstream
// slot, complete the request, continue keep-alive. Shared with the io_uring-TLS
// owned-buffer drain path (tls_on_out_drain).
template <typename Loop>
void proxy_stream_complete(Loop* loop, Connection& conn);
// Defined in callbacks_impl.h — drain-side accounting for a parked proxy-body
// remainder re-encrypted from the drain / WANT_READ-resume paths. May close the
// connection (re-check tls_active after calling).
template <typename Loop>
void proxy_tls_parked_drained(Loop* loop, Connection& conn, i64 newly);
// Defined in callbacks_impl.h — @throttle gate: pauses + arms the timer and
// returns true when the byte-rate budget is in the future. Used to keep the
// watermark resume from bypassing @throttle.
template <typename Loop>
bool throttle_pause_before_pump(Loop* loop, Connection& conn, u32 pending_remaining);
// Deferred request-body overflow classification after control ciphertext drains.
template <typename Loop>
void resume_request_body_tls_overflow(Loop* loop, Connection& conn);

template <class Self>
void tls_on_out_drain(void* lp, Connection& c, IoEvent ev);
template <class Self>
void tls_process(Self* loop, Connection& c);
template <class Self>
bool tls_discard_abandoned_input(Self* loop, Connection& c);
template <class Self>
void tls_resume_pending_handler_recv(void* lp, Connection& c, IoEvent ev);
template <class Self>
void tls_resume_pending_send_recv(void* lp, Connection& c, IoEvent ev);

// Owned ciphertext output buffer primitives (see docs/iouring-tls-output-buffer.md).
// Why fill_output stopped before the whole chunk was consumed.
enum class TlsFill : u8 {
    Done,      // all `len` plaintext encrypted into tls_out_buf
    NeedRoom,  // output buffer filled mid-chunk (SSL_write WantWrite) — resume at drain
    NeedRead,  // SSL_write needs peer input (post-handshake control) — submit a recv
    Fatal,     // crypto error or raw-send submission failure — caller closes
};

// Restricted-operator identity token for a logical TLS send source pointer.
// Used strictly for witness identity comparison without retaining a raw pointer.
struct TlsSendSourceToken {
    uintptr_t addr = 0;

    [[nodiscard]] static TlsSendSourceToken from_ptr(const u8* ptr) {
        return TlsSendSourceToken{reinterpret_cast<uintptr_t>(ptr)};
    }
    [[nodiscard]] constexpr bool valid() const { return addr != 0; }
    [[nodiscard]] friend constexpr bool operator==(TlsSendSourceToken a, TlsSendSourceToken b) {
        return a.addr == b.addr;
    }
    [[nodiscard]] friend constexpr bool operator!=(TlsSendSourceToken a, TlsSendSourceToken b) {
        return a.addr != b.addr;
    }
};

// Synchronous witness for the one logical plaintext completion. It is copied
// before the owner is detached and never retained as a reusable cache.
struct TlsLogicalSendCompletionWitness {
    u32 generation = 0;
    i32 fd = -1;
    u32 handler_generation = 0;
    TlsSendSourceToken src{};
    u32 len = 0;
};

template <class Self>
bool tls_single_shot_send_owner_is_current(const Connection& c) {
    return c.tls_active && !c.tls_proxy_stream && c.tls_send_owner_generation != 0 &&
           (c.tls_send_owner_generation & kNonUpstreamSendCancelBit) == 0 && c.fd >= 0 &&
           c.tls_send_owner_fd == c.fd && c.tls_send_owner_handler_generation == c.handler_gen &&
           c.tls_send_src.valid() && c.tls_send_len != 0 && c.tls_send_off <= c.tls_send_len;
}

template <class Self>
bool tls_send_retry_has_driver(Self* loop, Connection& c, TlsFill status) {
    if (status == TlsFill::Fatal) return false;
    if (c.tls_send_owner_generation != 0 && !tls_single_shot_send_owner_is_current<Self>(c))
        return false;
    if (c.tls_send_owner_generation == 0 && !c.tls_proxy_stream) return false;
    if (status == TlsFill::NeedRead) {
        c.tls_pending_on_recv = &tls_resume_pending_send_recv<Self>;
        const bool submitted = loop->submit_recv(c);
        if (!submitted) h1_tls_mark_local_setup_failure(c);
        return submitted;
    }
    if (!c.tls_out_inflight) return false;
    if constexpr (requires { loop->tls_ciphertext_send_is_current(c); })
        return loop->tls_ciphertext_send_is_current(c);
    return true;
}

template <class Self>
bool tls_finish_single_shot_send(Self* loop, Connection& c) {
    if (c.tls_send_owner_generation == 0) return true;
    if (!tls_single_shot_send_owner_is_current<Self>(c) || c.tls_send_off != c.tls_send_len ||
        c.tls_out_inflight || c.tls_out_buf.len() != 0 ||
        c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self> || c.send_armed ||
        c.tls_send_len > INT32_MAX) {
        loop->close_conn(c);
        return false;
    }

    const TlsLogicalSendCompletionWitness witness{
        c.tls_send_owner_generation,
        c.tls_send_owner_fd,
        c.tls_send_owner_handler_generation,
        TlsSendSourceToken::from_ptr(c.tls_send_src.data()),
        c.tls_send_len};
    const auto continuation = c.tls_pending_on_send;
    c.on_send = continuation;
    Connection::visit_tls_single_shot_send_owner_fields(
        c, [](auto& value, const auto& reset_value) { value = reset_value; });
    c.clear_recv_pause_for_send();
    loop->complete_tls_logical_send(c, witness, continuation);

    // The continuation may close/reuse the slot or synchronously install the
    // next response body's logical owner. No old completion tail may alter it.
    return c.tls_active && c.fd == witness.fd && c.handler_gen == witness.handler_generation &&
           c.tls_send_owner_generation == 0;
}

template <class Self>
bool tls_discard_abandoned_input(Self* loop, Connection& c) {
    c.tls_in_buf.reset();
    c.reset_request_receive_buffer();
    if constexpr (requires(Self* candidate, Connection& conn) { candidate->pause_recv(conn); }) {
        if (c.recv_armed && !c.recv_pause_cancel_pending && !loop->pause_recv(c)) {
            loop->close_conn(c);
            return false;
        }
    }
    return true;
}

// Ensure exactly one raw send is draining tls_out_buf. Proxy streaming retains
// record-sized CQEs because its watermark accounting depends on each drain; a
// connection-closing non-streaming single-shot owner can submit the currently
// queued ciphertext in one full-send, reducing repeated raw drain rounds. The
// SQE-captured length stays immutable, so ciphertext appended while it is in
// flight remains a suffix for the next drain. Returns false (caller fails
// closed) if the send cannot be queued.
template <class Self>
u32 tls_drain_submission_len(const Connection& c, u32 available) {
    if (!c.keep_alive && tls_single_shot_send_owner_is_current<Self>(c)) return available;
    return available < Self::kTlsDrainChunk ? available : Self::kTlsDrainChunk;
}

template <class Self>
bool tls_ensure_draining(Self* loop, Connection& c) {
    if (c.tls_out_inflight) {
        if (loop == nullptr || !loop->tls_ciphertext_send_is_current(c)) return false;
        // A send is already draining its chunk; its completion must still reach
        // tls_on_out_drain even if the upper layer overwrote on_send via
        // transition_to_sending() — e.g. a response started while a control/
        // handshake flight is in flight. Otherwise the raw Send CQE is dispatched
        // as the response completion, tls_out_inflight is never cleared, and the
        // output buffer/accounting get stuck.
        c.on_send = &tls_on_out_drain<Self>;
        return true;
    }
    if (c.tls_out_buf.len() == 0) return true;
    const u32 kAvail = c.tls_out_buf.len();
    const u32 kN = tls_drain_submission_len<Self>(c, kAvail);
    const bool submitted = loop->submit_tls_ciphertext_send(c, c.tls_out_buf.data(), kN);
    if (!submitted) h1_tls_mark_local_setup_failure(c);
    return submitted;
}

// Encrypt plaintext src[0..len) into the owned tls_out_buf, keeping a send
// draining as it fills. Loops on partial SSL_write (SSL_MODE_ENABLE_PARTIAL_WRITE
// means a positive result < len is legal) and commits produced ciphertext every
// pass — the custom BIO writes into the output region before SSL_write returns
// (incl. on WantWrite), so committing each pass keeps those bytes drainable.
// `out_consumed` returns how much plaintext was encrypted.
template <class Self>
[[nodiscard]] TlsFill tls_fill_output(
    Self* loop, Connection& c, const u8* src, i64 len, i64* out_consumed) {
    StrLength total;
    if (!out_consumed || !total.try_set(len) || (!src && total != 0)) return TlsFill::Fatal;
    // Defer the initial drain only for a validated closing single-shot owner.
    const bool kDeferInitialDrain = !c.tls_out_inflight && c.tls_out_buf.len() == 0 &&
                                    !c.keep_alive && tls_single_shot_send_owner_is_current<Self>(c);
    bool defer_initial_drain = kDeferInitialDrain;
    auto remaining = total;
    while (remaining != 0) {
        const auto consumed = (total - remaining).max(range_constant<0>());
        range_int<0, INT64_MAX> source_slot;
        if (!source_slot.try_set(consumed.value())) {
            *out_consumed = consumed.value();
            return TlsFill::Fatal;
        }
        const auto chunk = remaining.min(range_constant<INT32_MAX>());
        tls_engine_set_output(c.tls_engine, c.tls_out_buf.write_ptr(), c.tls_out_buf.write_avail());
        TlsOp st = TlsOp::Ok;
        const i64 kW =
            tls_engine_write(c.tls_engine, src + source_slot.index(), chunk.value(), &st);
        c.tls_out_buf.commit(tls_engine_output_len(c.tls_engine));
        if (kW > 0) {
            range_int<1, __int128_t{INT32_MAX} + 1> written;
            if (!written.try_set(kW) || written.value() > chunk.value()) {
                *out_consumed = consumed.value();
                return TlsFill::Fatal;
            }
            remaining = (remaining - written).max(range_constant<0>());
            if (!defer_initial_drain || remaining == 0) {
                if (!tls_ensure_draining<Self>(loop, c)) {
                    *out_consumed = consumed.value();
                    return TlsFill::Fatal;
                }
                defer_initial_drain = false;
            }
            continue;
        }
        *out_consumed = consumed.value();
        if (!tls_ensure_draining<Self>(loop, c)) return TlsFill::Fatal;
        defer_initial_drain = false;
        if (st == TlsOp::WantWrite) return TlsFill::NeedRoom;
        if (st == TlsOp::WantRead) return TlsFill::NeedRead;
        return TlsFill::Fatal;
    }
    *out_consumed = total.value();
    return TlsFill::Done;
}

// Publish checked plaintext progress to the existing u32 send-owner offset.
[[nodiscard]] inline bool tls_publish_consumed(Connection& c, i64 consumed) {
    range_int<0, __int128_t{UINT32_MAX} + 1> admitted;
    const auto kOffset = range_int{c.tls_send_off};
    const auto kRemaining = range_int{c.tls_send_len} - kOffset;
    if (!admitted.try_set(consumed) || admitted.value() > kRemaining.value()) return false;
    return (kOffset + admitted).to(&c.tls_send_off);
}

// Ciphertext-send completion. The io_uring backend has full-send semantics (it
// re-submits a partial IORING_OP_SEND internally and only emits this event once
// the whole submitted chunk drained), so ev.result == tls_out_inflight_len.
// Consume the sent chunk; resume encrypting a parked plaintext remainder; keep a
// send draining while ciphertext remains; once the buffer is empty fire the
// single-shot continuation (tls_pending_on_send) or run the handshake tail.
// Proxy-streaming completion (resp_fully_buffered / watermark) is added in a
// later phase.
template <class Self>
void tls_on_out_drain(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Self*>(lp);
    if (loop == nullptr) return;
    h1_tls_mark_socket_timeout(c, ev.result);
    if (ev.type != IoEventType::Send || ev.more || ev.aux != 0 || !c.tls_out_inflight ||
        c.tls_out_inflight_generation == 0 ||
        ev.non_upstream_generation != c.tls_out_inflight_generation || ev.result <= 0 ||
        range_int{ev.result}.value() != range_int{c.tls_out_inflight_len}.value() ||
        !c.tls_out_inflight_src.valid() || c.tls_out_inflight_src.data() != c.tls_out_buf.data() ||
        c.tls_out_inflight_len == 0 || c.tls_out_inflight_len > c.tls_out_buf.len() ||
        c.tls_out_inflight_fd < 0) {
        if (ev.aux == kLocalSubmitFailureAux) h1_tls_mark_local_setup_failure(c);
        loop->close_conn(c);
        return;
    }
    if ((c.tls_send_owner_generation != 0 && !tls_single_shot_send_owner_is_current<Self>(c)) ||
        (c.tls_send_owner_generation == 0 && c.tls_send_src.valid() && !c.tls_proxy_stream) ||
        (c.tls_send_owner_generation == 0 && c.tls_pending_on_send != nullptr)) {
        loop->close_conn(c);
        return;
    }
    const u32 kDrainedLen = c.tls_out_inflight_len;
    if (c.id >= loop->connection_capacity) {
        loop->close_conn(c);
        return;
    }
    using Backend = decltype(loop->backend);
    if constexpr (requires { typename Backend::SendAccess; })
        Backend::SendAccess::clear_send(loop->backend.send_state, c.id);
    else
        loop->backend.send_state[c.id] = {};
    Connection::visit_tls_raw_send_owner_fields(
        c, [](auto& value, const auto& reset_value) { value = reset_value; });
    c.tls_out_buf.consume(kDrainedLen);

    if constexpr (requires { loop->advance_ws_tls_shutdown(c); }) {
        if (c.ws_tls_shutdown_pending) {
            if (!loop->advance_ws_tls_shutdown(c) ||
                (!c.ws_tls_shutdown_pending && !ws_drive_close(loop, c)))
                loop->close_conn(c);
            return;
        }
    }

    // A request-body overflow prefix can contain an app record behind control
    // output (for example a TLS 1.3 KeyUpdate response). Resume its deferred
    // classification only after the kernel no longer owns tls_out_buf.
    if (c.tls_recv_overflow_resume_pending()) {
        resume_request_body_tls_overflow<Self>(loop, c);
        // The deferred routine owns every continuation: it may park another
        // raw flight, classify the overflow, or close the connection. Do not
        // fall through to the generic TLS tail and re-arm the lossy recv.
        return;
    }

    // Low-watermark resume: the proxy read side pauses the upstream recv once the
    // ciphertext buffer crosses the high watermark; as it drains back below the
    // low watermark, re-arm the read so producer and consumer ping-pong inside
    // [low, high] instead of the buffer growing without bound. Gated on the
    // io_uring-TLS loop interface (the test harness has no kTlsOutLow).
    //
    // Skip once resp_fully_buffered: if the final upstream CQE raced in after the
    // HW pause (marking the body complete with tls_recv_paused_hw still set), the
    // response is only waiting for ciphertext to drain — re-arming the read would
    // pull stale bytes that proxy_stream_complete then mistakes for the next
    // pipelined response. The empty-buffer branch below runs proxy_stream_complete.
    if constexpr (requires { Self::kTlsOutLow; }) {
        if (c.tls_recv_paused_hw && !c.resp_fully_buffered &&
            c.tls_out_buf.len() <= Self::kTlsOutLow) {
            c.tls_recv_paused_hw = false;
            observe_iouring_tls_low_water_resume();
            // Re-check @throttle so the watermark resume doesn't bypass the byte
            // rate. If throttle pauses, its timer re-arms the read later — but it
            // can also fail closed (cancel SQE couldn't queue), so bail if it did.
            // Otherwise re-arm now. submit_recv_upstream is called unconditionally
            // (never guarded on upstream_recv_armed): when it races ahead of the
            // pause cancel CQE the recv is still "armed" but about to be cancelled,
            // and submit_recv_upstream sets the rearm-pending flag the cancel
            // handler needs; it returns false only on a real add_recv failure.
            // Re-arming is a side effect — drain still continues below to push any
            // remaining ciphertext.
            if (throttle_pause_before_pump<Self>(loop, c, 0)) {
                if (!c.tls_active) return;  // throttle pause failed and closed
            } else if (!loop->submit_recv_upstream(c)) {
                loop->close_conn(c);
                return;
            }
        }
    }

    // A recv CQE may have arrived while this raw send was in flight. tls_process
    // deliberately left it in tls_in_buf because SSL cannot consume input while
    // tls_out_buf is kernel-owned. If the parked write is waiting for peer input,
    // feed that buffered ciphertext back through the normal TLS resume path before
    // retrying SSL_write; otherwise a second WANT_READ can arm a recv after the
    // only input CQE has already been consumed.
    if (c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self> && c.tls_in_buf.len() > 0) {
        tls_process<Self>(loop, c);
        if (c.tls_active && (c.req_body_abandoned || c.req_body_overflow_rejected) &&
            c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>) {
            tls_discard_abandoned_input<Self>(loop, c);
        }
        return;
    }

    // (a) Finish a parked plaintext remainder (the buffer filled mid-chunk)
    // before any completion, so the chunk's tail is never lost.
    if (c.tls_send_src.valid() && c.tls_send_off < c.tls_send_len) {
        const auto start = range_int{c.tls_send_off}.min(range_constant<UINT32_MAX - 1>());
        i64 consumed = 0;
        const TlsFill kSt = tls_fill_output<Self>(
            loop,
            c,
            c.tls_send_src.data() + start.index(),
            (range_int{c.tls_send_len} - start).max(range_constant<0>()).value(),
            &consumed);
        if (!tls_publish_consumed(c, consumed)) {
            loop->close_conn(c);
            return;
        }
        if (kSt == TlsFill::Fatal) {
            loop->close_conn(c);
            return;
        }
        // For a parked proxy-body remainder, account the bytes just encrypted; when
        // the remainder finishes this advances the body state (resp_fully_buffered)
        // and resumes the paused upstream read. (Single-shot sends skip this and
        // finalize via the buffer-empty branch below.) It can replay raced-in bytes
        // and close on failure — bail if it did.
        if (c.tls_proxy_stream) {
            proxy_tls_parked_drained<Self>(loop, c, consumed);
            if (!c.tls_active) return;
        }
        if (kSt == TlsFill::NeedRoom || kSt == TlsFill::NeedRead) {
            if (!tls_send_retry_has_driver<Self>(loop, c, kSt)) loop->close_conn(c);
            return;
        }
        // Done: remainder fully encrypted — fall through.
    }

    if (c.tls_out_buf.len() > 0) {  // more ciphertext queued — push the next chunk
        if (!tls_ensure_draining<Self>(loop, c)) loop->close_conn(c);
        return;
    }

    // Buffer empty: app-data send fully drained (or a handshake/control flight,
    // which has no upper-layer continuation).
    if (c.tls_send_owner_generation != 0) {
        // Detach before callback. It may close, advance the HTTP request or
        // synchronously install a successor owner; stop on any identity change.
        if (!tls_finish_single_shot_send<Self>(loop, c)) return;
    } else if (c.tls_proxy_stream) {
        // Proxy streaming body (read/drain decoupled): the request completes only
        // when the whole body is buffered AND the buffer is empty. Otherwise the
        // body is still arriving — stay idle and wait for the next upstream recv;
        // do NOT fall into the handshake tail (it would clear on_send / submit a
        // client recv mid-body and read pipelined data out of order).
        if (c.resp_fully_buffered) {
            c.tls_proxy_stream = false;
            proxy_stream_complete<Self>(loop, c);
            // On keep-alive, proxy_stream_complete armed a recv for the next
            // request — but the client may have already pipelined it, and that
            // ciphertext is sitting in tls_in_buf from a recv CQE that landed
            // while we were mid-drain (tls_process bailed on tls_out_inflight). No
            // further CQE will drive it, so decrypt the buffered request now.
            if (c.tls_active && !c.tls_out_inflight && c.tls_in_buf.len() > 0)
                tls_process<Self>(loop, c);
        }
        return;
    } else {
        if (c.tls_send_src.valid() || c.tls_pending_on_send != nullptr) {
            loop->close_conn(c);
            return;
        }
        c.on_send = nullptr;  // handshake/control flight; no upper-layer continuation
    }
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                      loop->upstream_release(u16{});
                  }) {
        if (const Http2Conn* h2 = resolve_h2(loop, c);
            h2 && h2->grpc.websocket_http1 && h2->grpc.tls_verified) {
            // HTTP/1 peers wait for GET before writing anything. If the final
            // handshake flight owned on_send at grpc_tls_ready, its drain is
            // the only event that can start the pending opening request.
            grpc_drive_upstream(loop, c);
            if (!c.tls_active || c.tls_out_inflight) return;
        }
    }
    if (c.h1_tls_transport && c.tls_engine.handshake_done) {
        h1_tls_ready(loop, c);
        if (!c.h1_tls_transport || !c.tls_active || c.tls_out_inflight) return;
    }
    if (c.tls_engine.ssl && c.pending_handler_fn &&
        yield_kind_matches_event(c.pending_yield_kind, IoEventType::Recv))
        c.tls_pending_on_recv = &tls_resume_pending_handler_recv<Self>;
    if (c.tls_engine.ssl && (!c.tls_engine.handshake_done || c.tls_in_buf.len() > 0)) {
        tls_process<Self>(loop, c);  // continue handshake or drain deferred ciphertext
        if (c.tls_active && (c.req_body_abandoned || c.req_body_overflow_rejected) &&
            c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>)
            tls_discard_abandoned_input<Self>(loop, c);
    } else if (!c.recv_armed && loop) {
        if (c.req_body_abandoned || c.req_body_overflow_rejected) {
            tls_discard_abandoned_input<Self>(loop, c);
            return;
        }
        loop->submit_recv(c);
    }
}

// Drive the engine over whatever ciphertext sits in tls_in_buf: advance the
// handshake, then decrypt app data into recv_buf and hand it to the HTTP layer.
// Deferred entirely while a ciphertext send is in flight (see file header).
template <class Self>
void tls_process(Self* loop, Connection& c) {
    if (c.tls_out_inflight) return;  // can't touch tls_out_buf mid-send
    if constexpr (requires { loop->advance_ws_tls_shutdown(c); }) {
        if (c.ws_tls_shutdown_pending) {
            if (!loop->advance_ws_tls_shutdown(c) ||
                (!c.ws_tls_shutdown_pending && !ws_drive_close(loop, c)))
                loop->close_conn(c);
            return;
        }
    }
    tls_engine_set_input(c.tls_engine, c.tls_in_buf.data(), c.tls_in_buf.len());

    if (!c.tls_engine.handshake_done) {
        tls_engine_set_output(c.tls_engine, c.tls_out_buf.write_ptr(), c.tls_out_buf.write_avail());
        const TlsOp kSt = tls_engine_handshake(c.tls_engine);
        c.tls_in_buf.consume(tls_engine_input_consumed(c.tls_engine));
        if (kSt == TlsOp::Error) {
            if constexpr (requires { loop->grpc_upstreams; }) {
                if (const Http2Conn* h2 = resolve_h2(loop, c); h2 && h2->grpc.upstream)
                    grpc_record_handshake_result(loop, c, false, monotonic_us());
            }
            loop->close_conn(c);
            return;
        }
        c.tls_out_buf.commit(tls_engine_output_len(c.tls_engine));
        if (!tls_ensure_draining<Self>(loop, c)) {
            loop->close_conn(c);
            return;
        }
        if (!c.tls_engine.handshake_done) {
            if (!c.tls_out_inflight && !loop->submit_recv(c)) {
                h1_tls_mark_local_setup_failure(c);  // await the client's next flight
                if (c.h1_tls_transport) loop->close_conn(c);
            }
            return;
        }
        if (tls_negotiated_protocol(c.tls_engine.ssl) == AlpnProtocol::H2) {
            c.protocol = ConnProtocol::Http2;
            if constexpr (requires { loop->grow_h2_tls_input(c); }) {
                if (!loop->grow_h2_tls_input(c)) {
                    loop->close_conn(c);
                    return;
                }
            }
        }
        if (!tls_capture_verified_client_fingerprint(
                c.tls_engine.ssl, c.tls_client_cert_sha256, c.tls_client_cert_sha256_valid)) {
            loop->close_conn(c);
            return;
        }
        tls_capture_server_name(c.tls_engine.ssl, c.tls_server_name, c.tls_server_name_length);
        tls_capture_verified_client_identity(c.tls_engine.ssl,
                                             c.tls_client_subject,
                                             &c.tls_client_subject_len,
                                             c.tls_client_issuer,
                                             &c.tls_client_issuer_len,
                                             c.tls_client_san,
                                             &c.tls_client_san_len);
        c.tls_handshake_complete = true;
        if (c.h1_tls_transport) {
            h1_tls_ready(loop, c);
            if (!c.h1_tls_transport || !c.tls_active) return;
        }
        if constexpr (requires { loop->grpc_upstreams; }) {
            if (const Http2Conn* h2 = resolve_h2(loop, c); h2 && h2->grpc.upstream) {
                if (!tls_client_peer_valid(c.tls_engine.ssl, !h2->grpc.websocket_http1)) {
                    grpc_record_handshake_result(loop, c, false, monotonic_us());
                    loop->close_conn(c);
                    return;
                }
                grpc_tls_ready(loop, c);
                if (c.h2.empty()) return;
            }
        }
        // The handshake-completion flight just queued (above) may include the
        // TLS 1.3 NewSessionTicket and is still draining tls_out_buf. Don't fall
        // into the decrypt loop yet — SSL_read can emit control output (post-
        // handshake messages) that we'd append to a buffer the kernel is still
        // sending. tls_on_out_drain re-enters tls_process once the CQE clears it,
        // with the client's pipelined app data still buffered in tls_in_buf.
        if (c.tls_out_inflight) return;
        // Decrypt any app data the client pipelined after its Finished.
        tls_engine_set_input(c.tls_engine, c.tls_in_buf.data(), c.tls_in_buf.len());
    }

    if (!c.tls_pending_on_recv) {
        if (c.req_body_abandoned || c.req_body_overflow_rejected) {
            tls_discard_abandoned_input<Self>(loop, c);
            return;
        }
        if (c.tls_send_owner_generation != 0) {
            loop->close_conn(c);
            return;
        }
        if (!c.recv_armed && !loop->submit_recv(c)) {
            h1_tls_mark_local_setup_failure(c);
            if (c.h1_tls_transport) loop->close_conn(c);
        }
        return;
    }

    for (;;) {
        const i64 kBefore = c.recv_buf.len();
        bool saw_close_notify = false;
        // SSL_read can emit control ciphertext (e.g. a KeyUpdate response) into
        // the output region; point it at the current tls_out_buf write position
        // each round so produced bytes append, never overwrite queued ciphertext.
        tls_engine_set_output(c.tls_engine, c.tls_out_buf.write_ptr(), c.tls_out_buf.write_avail());
        for (;;) {
            const i64 kAvail = c.recv_buf.write_avail();
            if (kAvail == 0) break;
            TlsOp st = TlsOp::Ok;
            const i64 kN = tls_engine_read(c.tls_engine, c.recv_buf.write_ptr(), kAvail, &st);
            if (kN > 0) {
                c.recv_buf.commit(kN);
                continue;
            }
            if (st == TlsOp::WantRead) break;  // drained all complete records
            if (st == TlsOp::Closed) {
                const Http2Conn* h2 = resolve_h2(loop, c);
                const bool kBridge =
                    c.h1_tls_transport ||
                    (h2 && (h2->grpc.websocket_http1 || h2->grpc.websocket_http1_downstream));
                if (c.recv_buf.len() == 0 && !kBridge && !(c.is_ws_terminate && c.ws_closing)) {
                    loop->close_conn(c);
                    return;
                }
                saw_close_notify = true;
                c.keep_alive = false;
                break;
            }
            if (st == TlsOp::WantWrite) {
                c.tls_in_buf.consume(tls_engine_input_consumed(c.tls_engine));
                c.tls_out_buf.commit(tls_engine_output_len(c.tls_engine));
                if (!tls_ensure_draining<Self>(loop, c)) loop->close_conn(c);
                return;
            }
            loop->close_conn(c);  // fatal
            return;
        }
        const i64 kConsumed = tls_engine_input_consumed(c.tls_engine);
        c.tls_in_buf.consume(kConsumed);
        const bool kHasControlOutput = tls_engine_output_len(c.tls_engine) > 0;
        if (kHasControlOutput) c.tls_out_buf.commit(tls_engine_output_len(c.tls_engine));
        if (saw_close_notify && c.h1_tls_transport) {
            if (auto* state = h1_tls_transport_state(c)) state->eof = true;
            if (c.recv_buf.len() == 0 && c.tls_pending_on_recv &&
                c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>) {
                IoEvent eof{};
                eof.conn_id = c.id;
                eof.type = IoEventType::Recv;
                c.tls_pending_on_recv(loop, c, eof);
                return;
            }
        }
        if (Http2Conn* h2 = resolve_h2(loop, c);
            saw_close_notify && h2 &&
            (h2->grpc.websocket_http1 || h2->grpc.websocket_http1_downstream)) {
            h2->grpc.websocket_http1_eof = true;
            // A response can arrive before its opening-write CQE. Preserve the
            // parked send continuation; its completion invokes the adapter and
            // drains this plaintext prefix together with the remembered EOF.
            if (c.tls_send_owner_generation == 0 &&
                c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>) {
                IoEvent eof{};
                eof.conn_id = c.id;
                eof.type = IoEventType::Recv;
                c.tls_pending_on_recv(loop, c, eof);
                return;
            }
        }
        if constexpr (requires { loop->advance_ws_tls_shutdown(c); }) {
            if (saw_close_notify && c.is_ws_terminate && c.ws_closing &&
                c.tls_pending_on_recv == &on_ws_client_recv<Self>) {
                c.ws_client_eof = true;
                if (range_int{c.recv_buf.len()}.value() <= kBefore) {
                    if (kHasControlOutput && !tls_ensure_draining<Self>(loop, c)) {
                        loop->close_conn(c);
                        return;
                    }
                    IoEvent eof{};
                    eof.conn_id = c.id;
                    eof.type = IoEventType::Recv;
                    c.tls_pending_on_recv(loop, c, eof);
                    return;
                }
            }
        }
        if (range_int{c.recv_buf.len()}.value() <= kBefore) {
            if (kConsumed > 0 && c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self>) {
                tls_resume_pending_send_recv<Self>(loop, c, {});
                return;
            }
            if (kHasControlOutput) {
                if (!tls_ensure_draining<Self>(loop, c)) loop->close_conn(c);
                return;
            }
            break;  // produced nothing this round
        }
        if (saw_close_notify) c.keep_alive = false;
        if (kHasControlOutput && !tls_ensure_draining<Self>(loop, c)) {
            loop->close_conn(c);
            return;
        }

        IoEvent pev = {};
        pev.conn_id = c.id;
        pev.type = IoEventType::Recv;
        if (!range_int{range_int{c.recv_buf.len()}.value() - kBefore}.to(&pev.result)) {
            loop->close_conn(c);
            return;
        }
        auto pending_recv = c.tls_pending_on_recv;
        if (c.tls_send_owner_generation != 0 &&
            pending_recv != &tls_resume_pending_send_recv<Self>) {
            loop->close_conn(c);
            return;
        }
        if (pending_recv == &tls_resume_pending_send_recv<Self>) {
            const bool single_shot = c.tls_send_owner_generation != 0;
            if ((single_shot && !tls_single_shot_send_owner_is_current<Self>(c)) ||
                (!single_shot && !c.tls_proxy_stream)) {
                loop->close_conn(c);
                return;
            }
            c.tls_pending_on_recv = nullptr;
            if (c.tls_send_src.valid() && c.tls_send_off < c.tls_send_len) {
                const auto start = range_int{c.tls_send_off}.min(range_constant<UINT32_MAX - 1>());
                i64 consumed = 0;
                const TlsFill kFs = tls_fill_output<Self>(
                    loop,
                    c,
                    c.tls_send_src.data() + start.index(),
                    (range_int{c.tls_send_len} - start).max(range_constant<0>()).value(),
                    &consumed);
                if (!tls_publish_consumed(c, consumed)) {
                    loop->close_conn(c);
                    return;
                }
                if (kFs == TlsFill::Fatal) {
                    loop->close_conn(c);
                    return;
                }
                // Same parked-proxy-tail accounting as the other resume paths —
                // without it a NeedRead that unblocks via a recv carrying app data
                // would drop the just-encrypted body bytes.
                if (c.tls_proxy_stream) {
                    proxy_tls_parked_drained<Self>(loop, c, consumed);
                    if (!c.tls_active) return;
                }
                if (kFs == TlsFill::NeedRead || kFs == TlsFill::NeedRoom) {
                    if (!tls_send_retry_has_driver<Self>(loop, c, kFs)) loop->close_conn(c);
                    // Newly decrypted application bytes remain in recv_buf until
                    // the current logical send advances the HTTP request boundary.
                    return;
                }
            } else if (single_shot && c.tls_send_off != c.tls_send_len) {
                loop->close_conn(c);
                return;
            }
            // For a proxy stream, the plaintext just decrypted is the client's
            // pipelined NEXT request. Parsing/dispatching it now — mid-response,
            // while the body is still being proxied/drained — would reorder HTTP/1.1
            // pipelining and clobber per-request proxy state. Leave it buffered in
            // recv_buf; proxy_stream_complete dispatches it once the response ends.
            if (c.tls_proxy_stream) return;
            if (single_shot) {
                if (c.tls_out_inflight || c.tls_out_buf.len() != 0) return;
                if (!tls_finish_single_shot_send<Self>(loop, c)) return;
                if (c.req_body_abandoned || c.req_body_overflow_rejected) {
                    tls_discard_abandoned_input<Self>(loop, c);
                }
                // Completion callbacks own pipeline_shift / request-boundary
                // replay. This pre-completion Recv event is stale after they may
                // have consumed or moved recv_buf, even if handler_gen is stable.
                return;
            } else {
                pending_recv = c.tls_pending_on_recv;
            }
            if (pending_recv == nullptr) pending_recv = &on_header_received<Self>;
        } else if (!pending_recv) {
            pending_recv = &on_header_received<Self>;
        }
        if ((c.req_body_abandoned || c.req_body_overflow_rejected) &&
            pending_recv != &tls_resume_pending_send_recv<Self>) {
            // Early-response ownership has no request parser.  Discard any
            // plaintext decrypted before the parked send continuation changed
            // state, then leave the response drain in charge of the connection.
            tls_discard_abandoned_input<Self>(loop, c);
            return;
        }
        const i32 callback_fd = c.fd;
        const u32 callback_handler_generation = c.handler_gen;
        const u32 callback_send_owner_generation = c.tls_send_owner_generation;
        pending_recv(loop, c, pev);

        // on_header_received may have closed the connection synchronously (EOF /
        // malformed request / h2 setup failure / handler-initiated close). The
        // io_uring close path reset()s the slot (tls_active=false, fd=-1, buffers
        // unbound) — touching c past here is use-after-close, and the trailing
        // submit_recv would arm a recv on a dead fd. Bail immediately.
        if (!c.tls_active || c.fd != callback_fd || c.handler_gen != callback_handler_generation ||
            c.tls_send_owner_generation != callback_send_owner_generation ||
            c.tls_send_owner_generation != 0)
            return;

        // on_header_received may have started a response send (tls_out_inflight)
        // or drained recv_buf. Stop if we can't safely produce more.
        if (c.tls_out_inflight) return;
        if (!c.tls_pending_on_recv) return;
        if (c.tls_in_buf.len() == 0 || c.recv_buf.write_avail() == 0) break;
        tls_engine_set_input(c.tls_engine, c.tls_in_buf.data(), c.tls_in_buf.len());
    }
    if (c.req_body_abandoned || c.req_body_overflow_rejected) {
        c.reset_request_receive_buffer();
        if (c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>)
            tls_discard_abandoned_input<Self>(loop, c);
        return;
    }
    // Fail closed if a needed recv can't be armed: reaching here with no armed
    // recv means peer input is required to make progress (e.g. a pending
    // SSL_write WANT_READ), so a failed submit would otherwise hang the conn.
    if (!c.tls_out_inflight && !c.recv_armed && !loop->submit_recv(c)) {
        h1_tls_mark_local_setup_failure(c);
        loop->close_conn(c);
    }
}

// Keep generic callback validation usable by loops that do not implement the
// io_uring TLS engine. Taking the address of tls_recv<Self> instantiates its
// body, which requires the io_uring-specific TLS drain interface.
template <class Self>
void tls_recv(void* lp, Connection& c, IoEvent ev);

template <class Self>
inline bool tls_recv_callback_is_current(const Connection& c) {
    if constexpr (requires(Self* loop, Connection& conn, const u8* src, u32 len) {
                      Self::kTlsDrainChunk;
                      Self::kTlsOutHigh;
                      loop->tls_ciphertext_send_is_current(conn);
                      loop->submit_tls_ciphertext_send(conn, src, len);
                  }) {
        return c.on_recv != nullptr && c.on_recv == &tls_recv<Self>;
    }
    return false;
}

// on_recv handler for TLS connections: validate the recv, then drive the engine.
template <class Self>
void tls_recv(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Self*>(lp);
    h1_tls_mark_socket_timeout(c, ev.result);
    // A parked prefix belongs to the request upload. Once an early response
    // has abandoned that upload, its owner must hand off before prefix handling:
    // discard it, or feed it to a pending TLS send that owns WANT_READ.
    if (c.req_body_abandoned) c.tls_recv_overflow_prefix_len = 0;
    if (c.tls_recv_overflow_prefix_len != 0) {
        // The overflow path owns the copied prefix until the in-flight body
        // send completes.  Do not feed raced CQEs back into TLS: a positive
        // CQE may contain the same truncated record and another overflow must
        // not queue a second pause/rearm pair.
        if (ev.result > 0 || (ev.result == -ENOBUFS && !ev.provided_ring_empty)) {
            if (c.tls_recv_overflow_prefix_size() > c.tls_in_buf.len()) {
                c.tls_recv_overflow_prefix_len = 0;
                loop->close_conn(c);
            } else if (c.tls_in_buf.len() > c.tls_recv_overflow_prefix_size()) {
                c.tls_in_buf.set_len(c.tls_recv_overflow_prefix_size());
            }
            return;
        }
        c.tls_recv_overflow_prefix_len = 0;
        loop->close_conn(c);
        return;
    }
    if (c.req_body_abandoned) {
        // An early upstream response owns the connection's logical send.  TLS
        // still receives ciphertext while that response drains, but there is
        // no request callback left to consume the plaintext.  Drop the copied
        // ciphertext instead of leaving tls_in_buf (and the recv owner) stuck.
        // A send WANT_READ is different: its pending continuation must consume
        // valid ciphertext through tls_process before the logical send can run.
        if (c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self>) {
            if (ev.result <= 0) {
                tls_discard_abandoned_input<Self>(loop, c);
                c.tls_pending_on_recv = nullptr;
                loop->close_conn(c);
                return;
            }
            tls_process<Self>(loop, c);
            if (c.req_body_abandoned || c.req_body_overflow_rejected) {
                c.reset_request_receive_buffer();
                if (c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>)
                    tls_discard_abandoned_input<Self>(loop, c);
            }
            return;
        }
        tls_discard_abandoned_input<Self>(loop, c);
        return;
    }
    // A prior body overflow already committed the 413 response. A recv owned by
    // the pending TLS send continuation still has to feed that send; unrelated
    // late upload CQEs remain discarded.
    if (c.req_body_overflow_rejected) {
        if (c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self> && ev.result <= 0) {
            tls_discard_abandoned_input<Self>(loop, c);
            c.tls_pending_on_recv = nullptr;
            loop->close_conn(c);
            return;
        }
        if (c.tls_pending_on_recv == &tls_resume_pending_send_recv<Self> && ev.result > 0) {
            tls_process<Self>(loop, c);
            if (c.tls_active && c.req_body_overflow_rejected &&
                c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>) {
                c.reset_request_receive_buffer();
                tls_discard_abandoned_input<Self>(loop, c);
            }
            return;
        }
        tls_discard_abandoned_input<Self>(loop, c);
        return;
    }
    // The first non-empty-ring overflow establishes the lossy successor only
    // when the TLS response owner is exact. WANT_READ owns ciphertext input and
    // remains the exception.
    const bool tls_response_completion = c.tls_pending_on_send == &on_proxy_response_sent<Self> ||
                                         c.tls_pending_on_send == &on_response_sent<Self> ||
                                         c.tls_pending_on_send == &on_response_header_sent<Self> ||
                                         c.tls_pending_on_send == &on_response_body_sent<Self> ||
                                         c.tls_pending_on_send == &on_complete_response_sent<Self>;
    const bool tls_raw_backend_current = [&]() {
        if constexpr (requires(const Self* candidate, const Connection& conn) {
                          candidate->tls_ciphertext_send_is_current(conn);
                      }) {
            return loop->tls_ciphertext_send_is_current(c);
        }
        return false;
    }();
    const bool tls_raw_owner =
        c.on_send == &tls_on_out_drain<Self> && c.send_armed && c.proxy_resp_started &&
        c.tls_out_inflight && c.tls_send_owner_generation != 0 && tls_response_completion &&
        tls_single_shot_send_owner_is_current<Self>(c) && tls_raw_backend_current;
    const bool tls_response_owner = tls_raw_owner || preserved_response_late_recv_owner<Self>(c);
    const bool tls_response_core = c.state == ConnState::Sending &&
                                   !c.upstream_request_incomplete && c.proxy_resp_started &&
                                   c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>;
    if (c.tls_active && tls_response_core && ev.result == -ENOBUFS && !ev.provided_ring_empty &&
        !c.req_body_lossy_successor && tls_response_owner) {
        c.req_body_lossy_successor = true;
        c.keep_alive = false;
        tls_discard_abandoned_input<Self>(loop, c);
        return;
    }
    // A lossy successor is never TLS input for the committed response.  Keep
    // the raw response send owner intact while discarding both positive CQEs
    // already copied by io_uring and the specific non-empty-ring overflow CQE.
    // A WANT_READ continuation is the one exception: it owns the ciphertext
    // needed to resume the pending TLS send.
    if (c.tls_active && tls_response_core && c.req_body_lossy_successor && tls_response_owner &&
        (ev.result > 0 || (ev.result == -ENOBUFS && !ev.provided_ring_empty))) {
        tls_discard_abandoned_input<Self>(loop, c);
        return;
    }
    if constexpr (requires { loop->advance_ws_tls_shutdown(c); }) {
        if (ev.result == 0 && c.is_ws_terminate && c.ws_closing && !c.ws_tls_shutdown_need_read &&
            c.tls_pending_on_recv == &on_ws_client_recv<Self>) {
            c.tls_pending_on_recv(loop, c, ev);
            return;
        }
    }
    if (const Http2Conn* h2 = resolve_h2(loop, c);
        ev.result == 0 && h2 && (h2->grpc.websocket_http1 || h2->grpc.websocket_http1_downstream) &&
        h2->grpc.websocket_http1_eof && c.tls_pending_on_recv &&
        c.tls_pending_on_recv != &tls_resume_pending_send_recv<Self>) {
        // A raced TCP FIN after a verified close_notify is a read half-close.
        // The bridge still owns the independent write side and its queued data.
        c.tls_pending_on_recv(loop, c, ev);
        return;
    }
    if (ev.result <= 0) {  // peer EOF or recv error
        // A body send may have a valid TLS prefix already copied into tls_in_buf
        // when the multishot CQE reports a dropped tail. Decrypt it only after
        // the exact send owner completes: the prefix may finish the current body
        // before the dropped tail, so classifying ciphertext as a 413 is premature.
        const bool tls_streaming_body_send_owner =
            c.state == ConnState::Proxying && c.upstream_send_armed &&
            c.on_upstream_send == &on_request_body_sent<Self> && c.request_body_incomplete();
        const bool tls_initial_request_send_owner =
            (initial_connect_request_owner<Self>(c) || initial_request_send_owner<Self>(c)) &&
            c.request_body_incomplete();
        const bool tls_partial_initial_connect_owner =
            tls_partial_initial_connect_request_owner<Self>(c);
        if (ev.result == -ENOBUFS && !ev.provided_ring_empty && c.tls_in_buf.len() != 0 &&
            (tls_streaming_body_send_owner || tls_initial_request_send_owner ||
             tls_partial_initial_connect_owner)) {
            c.tls_recv_overflow_prefix_len = c.tls_in_buf.len();
            if (!loop->pause_recv(c)) {
                c.tls_recv_overflow_prefix_len = 0;
                loop->close_conn(c);
            }
            return;
        }
        if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
            (initial_connect_request_owner<Self>(c) || tls_partial_initial_connect_owner)) {
            respond_request_body_overflow(loop, c);
            return;
        }
        // -ENOBUFS: the backend dropped the tail of a CQE that did not fit tls_in_buf,
        // which corrupts the record stream. A streamed request body is refused with
        // 413 instead of a silent close.
        if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
            (c.request_body_incomplete() || final_request_body_send_inflight<Self>(c) ||
             initial_request_send_owner<Self>(c) ||
             completed_request_waiting_response_owner<Self>(c))) {
            respond_request_body_overflow<Self>(loop, c);
            return;
        }
        loop->close_conn(c);
        return;
    }
    tls_process<Self>(loop, c);
}

// Plaintext continuation used only while a JIT handler is waiting on downstream
// recv/any. The io_uring backend has copied the CQE bytes into tls_in_buf, so the
// handler must resume after TLS decrypts those bytes into recv_buf, not directly
// from the ciphertext CQE.
template <class Self>
void tls_resume_pending_handler_recv(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Self*>(lp);
    c.tls_pending_on_recv = nullptr;
    if (!c.pending_handler_fn) return;
    loop->disarm_yield_timer(c);
    c.resume_event_kind = yield_kind_from_event(IoEventType::Recv);
    c.resume_event_result = ev.result;
    resume_jit_handler<Self>(loop, c);
}

// SSL_write can need peer input for post-handshake TLS control messages. While
// app-data plaintext remains pending, route one recv through TLS and then retry
// encryption instead of treating WANT_READ as a fatal send failure.
template <class Self>
void tls_resume_pending_send_recv(void* lp, Connection& c, IoEvent /*ev*/) {
    auto* loop = static_cast<Self*>(lp);
    const bool single_shot = c.tls_send_owner_generation != 0;
    if ((single_shot && !tls_single_shot_send_owner_is_current<Self>(c)) ||
        (!single_shot && !c.tls_proxy_stream)) {
        loop->close_conn(c);
        return;
    }
    c.tls_pending_on_recv = nullptr;
    i64 consumed = 0;
    TlsFill kSt = TlsFill::Done;
    if (c.tls_send_src.valid() && c.tls_send_off < c.tls_send_len) {
        const auto start = range_int{c.tls_send_off}.min(range_constant<UINT32_MAX - 1>());
        kSt = tls_fill_output<Self>(
            loop,
            c,
            c.tls_send_src.data() + start.index(),
            (range_int{c.tls_send_len} - start).max(range_constant<0>()).value(),
            &consumed);
        if (!tls_publish_consumed(c, consumed)) {
            loop->close_conn(c);
            return;
        }
    } else if (c.tls_send_off != c.tls_send_len) {
        loop->close_conn(c);
        return;
    }
    if (kSt == TlsFill::Fatal) {
        loop->close_conn(c);
        return;
    }
    // A parked proxy-body remainder advances its accounting here too (same as the
    // drain path) — otherwise a NeedRead-resumed proxy chunk would lose its body
    // bytes / never mark resp_fully_buffered. It may close on a replay failure.
    if (c.tls_proxy_stream) {
        proxy_tls_parked_drained<Self>(loop, c, consumed);
        if (!c.tls_active) return;
    }
    if (kSt == TlsFill::NeedRead || kSt == TlsFill::NeedRoom) {
        if (!tls_send_retry_has_driver<Self>(loop, c, kSt)) loop->close_conn(c);
        return;
    }
    if (c.tls_out_inflight) {
        if (!loop->tls_ciphertext_send_is_current(c)) loop->close_conn(c);
        return;
    }
    if (c.tls_out_buf.len() != 0) {
        if (!tls_ensure_draining<Self>(loop, c)) loop->close_conn(c);
        return;
    }
    if (single_shot) {
        tls_finish_single_shot_send<Self>(loop, c);
        return;
    }
    // A proxy-stream write retry with no raw target has no future driver.
    // Normally SSL_write emits ciphertext; treat a no-output terminal retry as
    // an invalid state rather than leaving the parked body unowned.
    loop->close_conn(c);
}

}  // namespace rut
