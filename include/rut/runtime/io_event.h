#pragma once

#include "rut/common/byte_span.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include <cerrno>
#include <utility>

namespace rut {

// io_uring exposes only source identity. Readiness backends still use
// their borrowed view directly.
template <typename Send>
[[nodiscard]] bool send_source_matches(const Send& send, const u8* expected) {
    if constexpr (requires { send.src.matches(expected); })
        return send.src.matches(expected);
    else
        return send.src.data() == expected;
}

// I/O event types — shared by both io_uring and epoll backends
enum class IoEventType : u8 {
    Accept,
    Recv,
    Send,
    UpstreamConnect,
    UpstreamRecv,
    UpstreamSend,
    // A response-body splice owns a pipe rather than an upstream buffer or
    // downstream SendState.  These remain upstream-episode tokens so stale
    // completions cannot be accepted after pooling or slot reuse.
    RelayRead,
    RelayWrite,
    Timeout,            // 1-second TimerWheel tick (keepalive driver)
    HandlerTimer,       // JIT handler yield timer expired. Precise to ms.
                        // io_uring: IORING_OP_TIMEOUT — conn_id identifies the
                        //   target connection whose pending_handler_fn resumes.
                        // epoll:   shared one-shot timerfd — event is a global
                        //   notification; conn_id is unused, the event loop
                        //   drains its min-heap to find which conns to resume.
    ResponseReadTimer,  // Generic precise response-read transport timer.
                        // Kept distinct from JIT and TimerWheel wakeups.
    L4Ready,
    L4Cancel,
    Count,
};

static_assert(std::to_underlying(IoEventType::Count) == 13u,
              "IoEventType should keep all runtime event tags and remain small");

struct IoL4Mask {
    static const IoL4Mask None;
    static const IoL4Mask Read;
    static const IoL4Mask Write;
    static const IoL4Mask Hangup;
    static const IoL4Mask Error;

    explicit constexpr IoL4Mask(u64 raw) : value(raw) {}
    [[nodiscard]] constexpr u64 bits() const { return value; }
    [[nodiscard]] constexpr bool operator==(const IoL4Mask&) const = default;

private:
    u64 value;
};

inline constexpr IoL4Mask IoL4Mask::None{0};
inline constexpr IoL4Mask IoL4Mask::Read{1};
inline constexpr IoL4Mask IoL4Mask::Write{2};
inline constexpr IoL4Mask IoL4Mask::Hangup{4};
inline constexpr IoL4Mask IoL4Mask::Error{8};

[[nodiscard]] constexpr IoL4Mask operator|(IoL4Mask left, IoL4Mask right) {
    return IoL4Mask{left.bits() | right.bits()};
}

inline constexpr IoL4Mask kL4Read = IoL4Mask::Read;
inline constexpr IoL4Mask kL4Write = IoL4Mask::Write;
inline constexpr IoL4Mask kL4Hangup = IoL4Mask::Hangup;
inline constexpr IoL4Mask kL4Error = IoL4Mask::Error;

// Future upstream-event token layout in the existing 64-bit user_data budget:
// [63:56] aux (8 bits) | [55:32] upstream episode (24 bits) |
// [31:8] conn_id (24 bits) | [7:0] event type.
// Non-upstream events retain the existing [63:32] full generation field. These
// helpers are used by both upstream transports (io_uring user_data and epoll
// event.data.u64); non-upstream events retain the legacy representation with
// a neutral episode. Episode zero is reserved; lifecycle counters must refuse
// advancement at max and quarantine their owner rather than reuse a token.
inline constexpr u32 kIoUserDataMaxConnId = 0x00FFFFFFu;
inline constexpr u32 kIoUserDataMaxUpstreamEpisode = 0x00FFFFFFu;
// Not representable in the 24-bit token field. Backend decoders use this
// nonzero value for a malformed upstream token so dispatch treats it as stale
// rather than falling back to a neutral legacy event.
inline constexpr u32 kInvalidUpstreamEventEpisode =
    (range_constant<kIoUserDataMaxUpstreamEpisode>() + range_constant<1>()).value();
inline constexpr u64 kInvalidIoUserData = ~u64{0};

inline constexpr bool io_event_is_upstream(IoEventType type) {
    return type == IoEventType::UpstreamConnect || type == IoEventType::UpstreamRecv ||
           type == IoEventType::UpstreamSend;
}

// New event types must choose their wire layout explicitly.
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch-enum"
#pragma GCC diagnostic error "-Wswitch"
inline constexpr bool io_event_uses_upstream_episode(IoEventType type) {
    switch (type) {
        case IoEventType::UpstreamConnect:
        case IoEventType::UpstreamRecv:
        case IoEventType::UpstreamSend:
        case IoEventType::RelayRead:
        case IoEventType::RelayWrite:
            return true;
        case IoEventType::Accept:
        case IoEventType::Recv:
        case IoEventType::Send:
        case IoEventType::Timeout:
        case IoEventType::HandlerTimer:
        case IoEventType::ResponseReadTimer:
        case IoEventType::L4Ready:
        case IoEventType::L4Cancel:
        case IoEventType::Count:
            return false;
    }
    return false;
}
#pragma GCC diagnostic pop

using IoUpstreamEpisode = u32;  // RUT_32BIT: PROTOCOL 24-bit I/O token plus invalid sentinel.

struct UpstreamEventToken {
    u32 conn_id = 0;
    IoEventType type = IoEventType::Count;
    IoUpstreamEpisode episode = 0;
    u8 aux = 0;
};

struct NonUpstreamUserData {
    u32 conn_id = 0;
    IoEventType type = IoEventType::Count;
    u32 generation = 0;
};

using IoWatchId = decltype(NonUpstreamUserData::conn_id);
using IoWatchGeneration = decltype(NonUpstreamUserData::generation);

using HandlerTimerGeneration =
    decltype(NonUpstreamUserData::generation);  // RUT_32BIT: PROTOCOL timeout generation.
inline constexpr HandlerTimerGeneration kHandlerTimerCancelBit = 0x80000000u;
inline constexpr HandlerTimerGeneration kHandlerTimerMax = 0x7fffffffu;
inline constexpr u8 kHandlerTimerCancelAux = 7;

// Disarming a yield suppresses its callback but leaves its target CQE
// outstanding. Bit zero denotes the latest target, older targets shift
// left on each submission. Only the latest timer can have a close cancel.
class HandlerTimerOwners {
    using Bits = HandlerTimerGeneration;
    static constexpr Bits kClose = kHandlerTimerCancelBit;
    Bits bits = 0;

    [[nodiscard]] static constexpr Bits mask(HandlerTimerGeneration latest,
                                             HandlerTimerGeneration generation,
                                             bool cancel) {
        if (generation == 0 || generation > latest || latest > kHandlerTimerMax) return 0;
        if (cancel) return generation == latest ? kClose : 0;
        range_int<0, 31> age;
        if (!age.try_set((range_int{latest} - range_int{generation}).value())) return 0;
        return ModularBits{Bits{1}}.shift_left(age).bits();
    }

public:
    [[nodiscard]] constexpr bool empty() const { return bits == 0; }
    [[nodiscard]] constexpr bool can_submit() const {
        return (bits & (kClose | (kClose >> HandlerTimerGeneration{1}))) == 0;
    }
    [[nodiscard]] constexpr bool record_target() {
        if (!can_submit()) return false;
        bits = ModularBits{bits}.shift_left<1>().bits() | Bits{1};
        return true;
    }
    [[nodiscard]] constexpr bool record_close() {
        if ((bits & (kClose | Bits{1})) != Bits{1}) return false;
        bits |= kClose;
        return true;
    }
    [[nodiscard]] constexpr bool owns(HandlerTimerGeneration latest,
                                      HandlerTimerGeneration generation,
                                      bool cancel) const {
        return (bits & mask(latest, generation, cancel)) != 0;
    }
    constexpr void retire(HandlerTimerGeneration latest,
                          HandlerTimerGeneration generation,
                          bool cancel) {
        bits &= ~mask(latest, generation, cancel);
    }
};

// Only receive cancel CQEs use this layout. Their target still carries
// its original user_data, including the upstream episode.
using IoPauseGeneration = u32;  // RUT_32BIT: PROTOCOL high word of io_uring user_data.
inline constexpr IoPauseGeneration kRecvPauseBit = 0x80000000u;
inline constexpr IoPauseGeneration kRecvPauseMask = 0x7fffffffu;

// The high word of a downstream receive distinguishes a target (01)
// from a pause cancellation (1x) and close/control records (00).
using IoRecvGeneration = u32;  // RUT_32BIT: PROTOCOL io_uring receive target.
inline constexpr IoRecvGeneration kRecvTargetBit = 0x40000000u;
inline constexpr IoRecvGeneration kRecvTargetMask = 0x3fffffffu;
// Reserve the one-byte control tags. A close cancel uses the target's
// generation plus this bias, so it never aliases the target or a pause.
inline constexpr IoRecvGeneration kRecvCloseBias = 0xffu;
inline constexpr IoRecvGeneration kRecvGenerationMax =
    (range_constant<kRecvTargetMask>() - range_constant<kRecvCloseBias>()).to<IoRecvGeneration>();

[[nodiscard]] inline constexpr IoRecvGeneration recv_target_tag(IoRecvGeneration generation) {
    return generation == 0 ? 0 : kRecvTargetBit | generation;
}

inline constexpr u32 kNonUpstreamSendCancelBit = 0x80000000u;
inline constexpr u32 kNonUpstreamSendGenerationMask = 0x7FFFFFFFu;
inline constexpr u32 kResponseReadTimerCancelBit = 0x80000000u;
inline constexpr u32 kResponseReadTimerGenerationMask = 0x7FFFFFFFu;

// A persistent counter may publish its last representable generation once.
// On exhaustion, leave both the counter and the caller's owner untouched.
constexpr bool allocate_io_generation(u32& counter, u32& owner, u32 maximum) {
    if (counter >= maximum) return false;
    counter = (range_int(counter) + range_int<1, 2>{}).min(range_int(maximum)).to<u32>();
    owner = counter;
    return true;
}

inline constexpr bool valid_upstream_event_token(const UpstreamEventToken& token) {
    return token.conn_id <= kIoUserDataMaxConnId && io_event_uses_upstream_episode(token.type) &&
           token.episode != 0 && token.episode <= kIoUserDataMaxUpstreamEpisode;
}

[[nodiscard]] inline constexpr bool valid_upstream_episode(IoUpstreamEpisode episode) {
    return episode != 0 && episode <= kIoUserDataMaxUpstreamEpisode;
}

inline constexpr u64 encode_upstream_event_token(const UpstreamEventToken& token) {
    if (!valid_upstream_event_token(token)) return kInvalidIoUserData;
    return range_int{std::to_underlying(token.type)}.to_u64() |
           shift_left_bits<8>(range_int{token.conn_id}.to_u64()) |
           shift_left_bits<32>(range_int{token.episode}.to_u64()) |
           shift_left_bits<56>(range_int{token.aux}.to_u64());
}

// A CQE may still own resources even when its token is malformed. Preserve the
// routing fields for cleanup and give dispatch an unconditionally stale episode.
inline constexpr UpstreamEventToken decode_upstream_completion_token(u64 data) {
    UpstreamEventToken token;
    token.type = static_cast<IoEventType>(data & 0xFFu);
    token.conn_id =
        bounded_remainder<__int128_t{kIoUserDataMaxConnId} + 1>(shift_right_bits<8>(data))
            .to<decltype(token.conn_id)>();
    token.episode =
        bounded_remainder<__int128_t{kIoUserDataMaxUpstreamEpisode} + 1>(shift_right_bits<32>(data))
            .to<decltype(token.episode)>();
    token.aux = bounded_remainder<256>(shift_right_bits<56>(data)).to<u8>();
    if (!valid_upstream_event_token(token)) token.episode = kInvalidUpstreamEventEpisode;
    return token;
}

inline constexpr bool decode_upstream_event_token(u64 data, UpstreamEventToken* out) {
    if (out == nullptr) return false;
    const auto token = decode_upstream_completion_token(data);
    if (token.episode == kInvalidUpstreamEventEpisode) return false;
    *out = token;
    return true;
}

inline constexpr bool valid_non_upstream_user_data(const NonUpstreamUserData& value) {
    if (value.conn_id > kIoUserDataMaxConnId ||
        std::to_underlying(value.type) >= std::to_underlying(IoEventType::Count) ||
        io_event_uses_upstream_episode(value.type))
        return false;
    if ((value.type == IoEventType::L4Ready || value.type == IoEventType::L4Cancel) &&
        value.generation == 0)
        return false;
    if (value.type == IoEventType::ResponseReadTimer)
        return (value.generation & kResponseReadTimerGenerationMask) != 0;
    return true;
}

inline constexpr u64 encode_non_upstream_user_data(const NonUpstreamUserData& value) {
    if (!valid_non_upstream_user_data(value)) return kInvalidIoUserData;
    return range_int{std::to_underlying(value.type)}.to_u64() |
           shift_left_bits<8>(range_int{value.conn_id}.to_u64()) |
           shift_left_bits<32>(range_int{value.generation}.to_u64());
}

inline constexpr bool decode_non_upstream_user_data(u64 data, NonUpstreamUserData* out) {
    if (out == nullptr) return false;
    NonUpstreamUserData value;
    value.type = static_cast<IoEventType>(data & 0xFFu);
    value.conn_id =
        bounded_remainder<__int128_t{kIoUserDataMaxConnId} + 1>(shift_right_bits<8>(data))
            .to<decltype(value.conn_id)>();
    value.generation = bounded_remainder<u64{1} << 32u>(shift_right_bits<32>(data))
                           .to<decltype(value.generation)>();
    if (!valid_non_upstream_user_data(value)) return false;
    *out = value;
    return true;
}

// user_data aux tag marking a pause cancel's OWN completion (vs the recv CQE it
// cancels, aux 0). Shared by the io_uring backend (sets it) and the event loop
// (recognizes it via IoEvent::aux to re-arm only after the cancel has drained).
inline constexpr u8 kPauseCancelAux = 1;
// Local backend submission/registration failure. The completion is synthetic: real
// proxy paths fail closed, while health probes drop it without recording backend health.
inline constexpr u8 kLocalSubmitFailureAux = 2;
// The cancel SQE owned by strict upstream-episode retirement. It is distinct
// from the retiring recv target (aux 0) and from pause/rearm cancellation: its
// final CQE retires only the explicit C1 cancel ownership.
inline constexpr u8 kUpstreamRetirementCancelAux = 3;
// Close-path cancel ownership for a live successor episode. Unlike aux 0
// (the operation target), this completion owns the cancel SQE's pending-op
// count. Keeping it distinct prevents either record from stealing the other.
inline constexpr u8 kUpstreamCloseCancelAux = 4;
// Close-path ownership for a downstream recv ASYNC_CANCEL SQE.  The recv
// target remains aux 0; keeping the cancel completion distinct prevents its
// positive cancellation count from being mistaken for selected-buffer data.
inline constexpr u8 kDownstreamCloseCancelAux = 5;
// Epoll-only progress notification for a partial send. It refreshes the
// connection timer without being presented to the send callback, whose
// contract remains one event per fully drained buffer.
inline constexpr u8 kEpollSendProgressAux = 6;

// io_uring upstream requests use a persistent per-slot sequence. The top
// bit distinguishes the tagged wire format from ordinary episode tokens.
using UpstreamGeneration = u32;  // RUT_32BIT: PROTOCOL io_uring upstream user_data high word.
class UpstreamFlight {
    static constexpr UpstreamGeneration kTarget = 0x80000000u;
    static constexpr UpstreamGeneration kClose = 0x40000000u;
    static constexpr UpstreamGeneration kRetire = 0x20000000u;
    UpstreamGeneration state = 0;
    friend struct FlightLedger;
    friend struct IoUringBackend;
    // Partial writes and empty-ring retries replace a target without changing pending_ops.
    [[nodiscard]] constexpr bool advance_target(UpstreamGeneration current) {
        if (current != generation()) return false;
        const auto next = replacement();
        if (!next) return false;
        state = kTarget | next;
        return true;
    }
    [[nodiscard]] constexpr UpstreamGeneration replacement() const {
        auto current = generation();
        UpstreamGeneration next = 0;
        if (state != (current | kTarget) || !allocate_io_generation(current, next, kMax)) return 0;
        return next;
    }
    constexpr void retire(u8 aux) { state &= ~owner(aux); }

    [[nodiscard]] static constexpr UpstreamGeneration owner(u8 aux) {
        if (aux == 0) return kTarget;
        if (aux == kUpstreamCloseCancelAux) return kClose;
        if (aux == kUpstreamRetirementCancelAux) return kRetire;
        return 0;
    }

    friend struct FlightLedgerFixture;
    [[nodiscard]] constexpr bool record(UpstreamGeneration sequence, u8 aux) {
        if (sequence == 0 || !owner(aux)) return false;
        if (aux == 0) {
            if (sequence != next()) return false;
            state = sequence | kTarget;
        } else {
            if (state != (sequence | kTarget)) return false;
            state |= owner(aux);
        }
        return true;
    }

public:
    static constexpr UpstreamGeneration kMax = 0x1fffffffu;
    [[nodiscard]] constexpr UpstreamGeneration generation() const { return state & kMax; }
    [[nodiscard]] constexpr bool pending() const { return (state & ~kMax) != 0; }
    [[nodiscard]] constexpr UpstreamGeneration next() const {
        auto sequence = generation();
        UpstreamGeneration result = 0;
        if (pending() || !allocate_io_generation(sequence, result, kMax)) return 0;
        return result;
    }
    [[nodiscard]] constexpr bool owns(UpstreamGeneration sequence, u8 aux) const {
        return sequence == generation() && (state & owner(aux)) != 0;
    }
    [[nodiscard]] static constexpr UpstreamGeneration tag(UpstreamGeneration sequence, u8 aux) {
        return sequence | kTarget | owner(aux);
    }
    // Upstream receive pauses use bit 31 and legacy episodes use bits 0..23
    // plus a small aux byte. Keep all three wire formats disjoint.
    [[nodiscard]] static constexpr UpstreamGeneration recv_tag(UpstreamGeneration sequence,
                                                               u8 aux) {
        return sequence | (aux == 0                         ? kRetire
                           : aux == kUpstreamCloseCancelAux ? kClose
                                                            : kClose | kRetire);
    }
    [[nodiscard]] static constexpr bool recv_tagged(UpstreamGeneration word) {
        return !(word & kTarget) && (word & (kClose | kRetire));
    }
    [[nodiscard]] static constexpr u8 recv_role(UpstreamGeneration word) {
        if (!(word & kClose)) return 0;
        return word & kRetire ? kUpstreamRetirementCancelAux : kUpstreamCloseCancelAux;
    }
    [[nodiscard]] static constexpr bool tagged(UpstreamGeneration word) {
        return (word & kTarget) != 0;
    }
    [[nodiscard]] static constexpr bool decode(UpstreamGeneration word, u8* aux) {
        if (!aux || !tagged(word) || !(word & kMax) ||
            (word & (kClose | kRetire)) == (kClose | kRetire))
            return false;
        *aux = (word & kClose)    ? kUpstreamCloseCancelAux
               : (word & kRetire) ? kUpstreamRetirementCancelAux
                                  : 0;
        return true;
    }
};

inline constexpr u8 kUpstreamOpConnect = 1u << 0u;
inline constexpr u8 kUpstreamOpRecv = 1u << 1u;
inline constexpr u8 kUpstreamOpSend = 1u << 2u;

// Backend copy evidence for an upstream response CQE.  The io_uring event
// loop accepts deadline progress only when the provided-buffer payload was
// copied atomically into the current response buffer.  All other producers
// leave this neutral.
enum class IoEventCopyWitness : u8 {
    None,
    Full,
    Invalid,
};

// Unified completion event — field order optimized for minimal padding.
struct IoEvent {
    using Result = i32;  // RUT_32BIT: ABI Kernel and reactor completion result (bytes or -errno).
    u32 conn_id;
    Result result;  // nonnegative operation result, or negative errno on failure
    u16 buf_id;     // provided buffer id (io_uring only; valid iff has_buf != 0)
    u8 has_buf;     // non-zero if this event owns a provided buffer in buf_id
    IoEventType type;
    u8 more;                   // non-zero if the SQE will produce more CQEs (multishot recv)
    u8 aux = 0;                // decoded user_data aux tag; kPauseCancelAux marks a pause cancel's
                               // own completion (distinct from the recv CQE it cancels)
    u32 upstream_episode = 0;  // neutral for non-upstream/legacy backend events
    u32 non_upstream_generation = 0;
    IoEventCopyWitness copy_witness = IoEventCopyWitness::None;
    u32 copy_deadline_generation = 0;
    u8 copy_deadline_profile = 0;
    u8 copy_deadline_method = 0xffu;
    // Retain the submitted direction independently of the dispatch type.
    bool upstream_send_ticket = false;
    bool upstream_recv_ticket = false;
    UpstreamGeneration upstream_generation = 0;
    i64 copy_begin = 0;
    i64 copy_end = 0;
    // io_uring only: an UpstreamRecv or downstream Recv failed with -ENOBUFS
    // because its provided buffer ring was empty, so no socket bytes were
    // consumed. A -ENOBUFS produced after a selected buffer's bytes were
    // dropped leaves this clear.
    u8 provided_ring_empty = 0;
    IoPauseGeneration pause_generation = 0;
};

// A full positive copy must cover exactly the next interval in the buffer.
[[nodiscard]] constexpr bool matches_positive_copy_span(const IoEvent& event, i64 expected_begin) {
    return event.copy_witness == IoEventCopyWitness::Full && event.result > 0 &&
           event.copy_begin == expected_begin &&
           nonnegative_interval_has_size(event.copy_begin, event.copy_end, event.result);
}

// ResponseReadTimer is a transport-only event. Accept only the exact result
// domains emitted by IORING_OP_TIMEOUT / IORING_OP_ASYNC_CANCEL and require
// every unrelated payload field to remain canonical-neutral before ownership
// may be consumed.
inline constexpr bool valid_response_read_timer_transport_event(const IoEvent& event) {
    if (event.type != IoEventType::ResponseReadTimer) return false;
    const bool cancel = (event.non_upstream_generation & kResponseReadTimerCancelBit) != 0;
    const u32 generation = event.non_upstream_generation & kResponseReadTimerGenerationMask;
    const bool result_valid = cancel ? (event.result == 0 || event.result == -ENOENT)
                                     : (event.result == -ETIME || event.result == -ECANCELED);
    return generation != 0 && result_valid && event.buf_id == 0 && event.has_buf == 0 &&
           event.more == 0 && event.aux == 0 && event.upstream_episode == 0 &&
           event.copy_witness == IoEventCopyWitness::None && event.copy_deadline_generation == 0 &&
           event.copy_deadline_profile == 0 && event.copy_deadline_method == 0xffu &&
           event.copy_begin == 0 && event.copy_end == 0 && event.provided_ring_empty == 0 &&
           event.pause_generation == 0 && event.upstream_generation == 0 &&
           !event.upstream_send_ticket && !event.upstream_recv_ticket;
}

inline constexpr bool io_event_is_tagged_stale(const IoEvent& event, u32 current_episode) {
    return io_event_uses_upstream_episode(event.type) &&
           (event.upstream_episode == kInvalidUpstreamEventEpisode ||
            (event.upstream_episode != 0 && event.upstream_episode != current_episode));
}

}  // namespace rut
