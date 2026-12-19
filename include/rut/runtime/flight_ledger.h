#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/io_event.h"

namespace rut {

struct FlightLedger;
namespace sim {
struct FlightSnapshot;
}

// Complete snapshot of kernel-owned operations and reuse barriers that must be
// drained before a closed connection slot's kernel-referenced slices may be
// returned to SlicePool or its slot recycled into free_stack.
//
// Centralizing every ownership bit here eliminates copy-pasted reclaim gates
// across reclaim_slot(), reclaim_pending(), and free_conn_impl() and ensures
// none of them can omit pending_ops, deadline_send_close, or fail-closed
// accounting quarantine checks.
struct FlightQuiescenceInput {
    i64 pending_ops = 0;
    bool batch_reuse_pinned = false;
    bool recv_pause_cancel_pending = false;
    bool recv_target_owned = false;
    bool recv_close_cancel_owned = false;
    bool handler_timer_owned = false;
    bool upstream_flight_owned = false;
    bool request_slice_borrowed = false;
    bool upstream_retirement_active = false;
    bool upstream_retirement_has_owned = false;
    bool upstream_close_has_owned = false;
    bool chain_direct_recv_active = false;
    bool relay_has_owned = false;
    bool response_read_timer_neutral = true;
    bool deadline_send_close_has_owned = false;
    bool flight_accounting_quarantined = false;

    [[nodiscard]] constexpr bool is_quiescent() const {
        return pending_ops == 0 && !batch_reuse_pinned && !recv_pause_cancel_pending &&
               !recv_target_owned && !recv_close_cancel_owned && !handler_timer_owned &&
               !upstream_flight_owned && !request_slice_borrowed && !upstream_retirement_active &&
               !upstream_retirement_has_owned && !upstream_close_has_owned &&
               !chain_direct_recv_active && !relay_has_owned && response_read_timer_neutral &&
               !deadline_send_close_has_owned && !flight_accounting_quarantined;
    }
};

// Compile-time unforgeable linear proof that a specific connection slot has
// drained every kernel-owned I/O operation and reuse barrier.
//
// Only FlightLedger::try_prove_quiescent() can mint a valid QuiescentProof.
// With Clang -Wconsumed -Werror=consumed:
//   1. Callers must test `if (!proof)` before passing it to reclamation.
//   2. Every control-flow path must consume a valid proof (via transfer into
//      finalize_quiescent_slot() or explicit dismiss() if the slot is no
//      longer in pending_free).
//   3. Reclaiming a slot without a valid proof, forging a proof, or double-
//      consuming a proof fails at compile time.
class RUT_CONSUMABLE(unknown) QuiescentProof {
    struct ProvenTag {};

    i64 slot_index_value = -1;
    bool proven = false;

    QuiescentProof(i64 slot_index, bool is_proven)
        : slot_index_value(slot_index), proven(is_proven) {
        if (is_proven && slot_index < 0)
            RUT_TRAP("QuiescentProof created with negative slot index");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    QuiescentProof(ProvenTag, i64 slot_index) : slot_index_value(slot_index), proven(true) {
        if (slot_index < 0) RUT_TRAP("QuiescentProof created with negative slot index");
    }

    friend struct FlightLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) QuiescentProof() = default;
    QuiescentProof(const QuiescentProof&) = delete;
    [[nodiscard]] QuiescentProof& operator=(const QuiescentProof&) = delete;
    // Delete the move constructor so Clang -Wconsumed tracks ownership transfer
    // through transfer() or a RUT_CONSUME_PARAM QuiescentProof&& sink.
    QuiescentProof(QuiescentProof&&) = delete;
    [[nodiscard]] QuiescentProof& operator=(QuiescentProof&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~QuiescentProof() {
        if (proven) RUT_TRAP("QuiescentProof destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 slot_index() const { return slot_index_value; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] QuiescentProof transfer() {
        const i64 kIdx = slot_index_value;
        slot_index_value = -1;
        proven = false;
        return QuiescentProof{ProvenTag{}, kIdx};
    }

    // Consume this proof inside the single reclamation sink and return the
    // verified slot index for defense-in-depth slot-identity matching.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 kIdx = slot_index_value;
        slot_index_value = -1;
        proven = false;
        return kIdx;
    }

    // Explicitly retire a valid proof when the caller discovers the slot is
    // already absent from pending_free (idempotent duplicate-final CQE path).
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        slot_index_value = -1;
        proven = false;
    }
};

// Pure constexpr flight/close/cancel/reclaim state machine used to prove
// safety, conservation, idempotence, fail-closed underflow quarantine, and
// liveness across all reachable kernel-operation interleavings at compile time.
enum class FlightLane : u8 {
    Recv = 0,
    Send = 1,
    Upstream = 2,
};

enum class FlightAction : u8 {
    SubmitRecv,
    SubmitSend,
    SubmitUpstream,
    ArmTimer,
    PinBatch,
    UnpinBatch,
    BeginClose,
    CancelRecvSqOk,
    CancelRecvSqFull,
    CancelSendSqOk,
    CancelSendSqFull,
    CancelUpstreamSqOk,
    CancelUpstreamSqFull,
    RetryCancelRecv,
    RetryCancelSend,
    RetryCancelUpstream,
    RecvMoreCqe,
    RecvFinalCqe,
    SendFinalCqe,
    UpstreamFinalCqe,
    CancelRecvCqe,
    CancelSendCqe,
    CancelUpstreamCqe,
    TimerDrainCqe,
    DuplicateOrStaleCqe,
};

struct FlightStateModel {
    static constexpr u8 kRecvBit = 1u;
    static constexpr u8 kSendBit = 2u;
    static constexpr u8 kUpstreamBit = 4u;
    static constexpr u8 kAllLaneBits = 7u;
    static constexpr i64 kLaneCount = 3;
    using LaneCount = range_int<0, kLaneCount + 1>;
    using PendingCount = range_int<0, 2 * kLaneCount + 1>;

    PendingCount pending_ops;
    u8 target_mask = 0;
    u8 cancel_mask = 0;
    u8 cancel_retry_mask = 0;
    bool timer_owned = false;
    bool batch_pinned = false;
    bool closing = false;
    bool quarantined = false;

    [[nodiscard]] static constexpr u8 lane_bit(FlightLane lane) {
        if (lane == FlightLane::Recv) return kRecvBit;
        if (lane == FlightLane::Send) return kSendBit;
        return kUpstreamBit;
    }

    [[nodiscard]] static constexpr LaneCount popcount3(u8 mask) {
        const auto owned = [mask](u8 bit) -> range_int<0, 2> {
            if ((mask & bit) != 0) return range_constant<1>();
            return {};
        };
        return owned(kRecvBit) + owned(kSendBit) + owned(kUpstreamBit);
    }

    [[nodiscard]] constexpr i64 expected_pending_ops() const {
        return (popcount3(target_mask) + popcount3(cancel_mask)).value();
    }

    [[nodiscard]] constexpr FlightQuiescenceInput quiescence_input() const {
        FlightQuiescenceInput in{};
        in.pending_ops = pending_ops.value();
        in.batch_reuse_pinned = batch_pinned;
        const u64 target = target_mask;
        const u64 cancel = cancel_mask;
        const u64 retry = cancel_retry_mask;
        const u64 upstream_bit = kUpstreamBit;
        const u64 send_bit = kSendBit;
        const u64 owned = target | cancel | retry;
        in.upstream_close_has_owned = (owned & upstream_bit) != 0;
        in.deadline_send_close_has_owned = closing && ((owned & send_bit) != 0);
        in.response_read_timer_neutral = !timer_owned;
        in.flight_accounting_quarantined = quarantined;
        return in;
    }

    [[nodiscard]] constexpr bool is_quiescent() const { return quiescence_input().is_quiescent(); }

    [[nodiscard]] constexpr bool has_any_kernel_owner() const {
        return target_mask != 0 || cancel_mask != 0 || cancel_retry_mask != 0 || timer_owned ||
               batch_pinned || quarantined;
    }

    constexpr void quarantine_fail_closed() { quarantined = true; }

private:
    template <i64 Delta>
    [[nodiscard]] constexpr bool prepare_pending_count(PendingCount& next) {
        if (next.try_set((pending_ops + range_constant<Delta>()).value())) return true;
        quarantine_fail_closed();
        return false;
    }

public:
    constexpr void submit_target(FlightLane lane) {
        if (closing || quarantined) return;
        const u8 bit = lane_bit(lane);
        if ((target_mask & bit) != 0 || (cancel_mask & bit) != 0 || (cancel_retry_mask & bit) != 0)
            return;
        PendingCount next;
        if (!prepare_pending_count<1>(next)) return;
        target_mask |= bit;
        pending_ops = next;
    }

    constexpr void request_cancel(FlightLane lane, bool sq_available) {
        if (!closing || quarantined) return;
        const u8 bit = lane_bit(lane);
        if ((target_mask & bit) == 0 || (cancel_mask & bit) != 0 || (cancel_retry_mask & bit) != 0)
            return;
        if (sq_available) {
            PendingCount next;
            if (!prepare_pending_count<1>(next)) return;
            cancel_mask |= bit;
            pending_ops = next;
        } else {
            cancel_retry_mask |= bit;
        }
    }

    constexpr void retry_cancel(FlightLane lane) {
        if (quarantined) return;
        const u8 bit = lane_bit(lane);
        const u8 keep_mask = kAllLaneBits ^ bit;
        if ((cancel_retry_mask & bit) == 0) return;
        if ((target_mask & bit) == 0) {
            cancel_retry_mask &= keep_mask;
            return;
        }
        PendingCount next;
        if (!prepare_pending_count<1>(next)) return;
        cancel_retry_mask &= keep_mask;
        cancel_mask |= bit;
        pending_ops = next;
    }

    constexpr void on_target_cqe(FlightLane lane, bool more) {
        if (quarantined) return;
        const u8 bit = lane_bit(lane);
        const u8 keep_mask = kAllLaneBits ^ bit;
        if ((target_mask & bit) == 0) return;  // unowned/duplicate CQE: idempotent no-op
        if (more) return;                      // multishot F_MORE keeps SQE in flight
        PendingCount next;
        if (!prepare_pending_count<-1>(next)) return;
        target_mask &= keep_mask;
        pending_ops = next;
        // If a cancel was queued for SQ retry and the target completed first,
        // no kernel SQE remains to cancel; retire the retry obligation now.
        if ((cancel_retry_mask & bit) != 0) cancel_retry_mask &= keep_mask;
    }

    constexpr void on_cancel_cqe(FlightLane lane) {
        if (quarantined) return;
        const u8 bit = lane_bit(lane);
        const u8 keep_mask = kAllLaneBits ^ bit;
        if ((cancel_mask & bit) == 0) return;  // unowned/duplicate CQE: idempotent no-op
        PendingCount next;
        if (!prepare_pending_count<-1>(next)) return;
        cancel_mask &= keep_mask;
        pending_ops = next;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch-enum"
#pragma GCC diagnostic error "-Wswitch"
    [[nodiscard]] constexpr FlightStateModel step(FlightAction action) const {
        FlightStateModel next = *this;
        switch (action) {
            case FlightAction::SubmitRecv:
                next.submit_target(FlightLane::Recv);
                break;
            case FlightAction::SubmitSend:
                next.submit_target(FlightLane::Send);
                break;
            case FlightAction::SubmitUpstream:
                next.submit_target(FlightLane::Upstream);
                break;
            case FlightAction::ArmTimer:
                if (!next.closing && !next.quarantined) next.timer_owned = true;
                break;
            case FlightAction::PinBatch:
                if (!next.quarantined) next.batch_pinned = true;
                break;
            case FlightAction::UnpinBatch:
                next.batch_pinned = false;
                break;
            case FlightAction::BeginClose:
                next.closing = true;
                break;
            case FlightAction::CancelRecvSqOk:
                next.request_cancel(FlightLane::Recv, true);
                break;
            case FlightAction::CancelRecvSqFull:
                next.request_cancel(FlightLane::Recv, false);
                break;
            case FlightAction::CancelSendSqOk:
                next.request_cancel(FlightLane::Send, true);
                break;
            case FlightAction::CancelSendSqFull:
                next.request_cancel(FlightLane::Send, false);
                break;
            case FlightAction::CancelUpstreamSqOk:
                next.request_cancel(FlightLane::Upstream, true);
                break;
            case FlightAction::CancelUpstreamSqFull:
                next.request_cancel(FlightLane::Upstream, false);
                break;
            case FlightAction::RetryCancelRecv:
                next.retry_cancel(FlightLane::Recv);
                break;
            case FlightAction::RetryCancelSend:
                next.retry_cancel(FlightLane::Send);
                break;
            case FlightAction::RetryCancelUpstream:
                next.retry_cancel(FlightLane::Upstream);
                break;
            case FlightAction::RecvMoreCqe:
                next.on_target_cqe(FlightLane::Recv, true);
                break;
            case FlightAction::RecvFinalCqe:
                next.on_target_cqe(FlightLane::Recv, false);
                break;
            case FlightAction::SendFinalCqe:
                next.on_target_cqe(FlightLane::Send, false);
                break;
            case FlightAction::UpstreamFinalCqe:
                next.on_target_cqe(FlightLane::Upstream, false);
                break;
            case FlightAction::CancelRecvCqe:
                next.on_cancel_cqe(FlightLane::Recv);
                break;
            case FlightAction::CancelSendCqe:
                next.on_cancel_cqe(FlightLane::Send);
                break;
            case FlightAction::CancelUpstreamCqe:
                next.on_cancel_cqe(FlightLane::Upstream);
                break;
            case FlightAction::TimerDrainCqe:
                next.timer_owned = false;
                break;
            case FlightAction::DuplicateOrStaleCqe:
                // Stray completion for a non-owned lane must leave state untouched.
                break;
        }
        return next;
    }
#pragma GCC diagnostic pop

    [[nodiscard]] constexpr range_int<-1, 1000> encode_valid_state() const {
        auto lane_code = [](bool target, bool cancel, bool retry) constexpr -> i64 {
            if (!target && !cancel && !retry) return 0;
            if (target && !cancel && !retry) return 1;
            if (target && cancel && !retry) return 2;
            if (target && !cancel && retry) return 3;
            if (!target && cancel && !retry) return 4;
            return -1;
        };
        const i64 raw_l0 = lane_code((target_mask & kRecvBit) != 0,
                                     (cancel_mask & kRecvBit) != 0,
                                     (cancel_retry_mask & kRecvBit) != 0);
        const i64 raw_l1 = lane_code((target_mask & kSendBit) != 0,
                                     (cancel_mask & kSendBit) != 0,
                                     (cancel_retry_mask & kSendBit) != 0);
        const i64 raw_l2 = lane_code((target_mask & kUpstreamBit) != 0,
                                     (cancel_mask & kUpstreamBit) != 0,
                                     (cancel_retry_mask & kUpstreamBit) != 0);
        range_int<0, 5> l0, l1, l2;
        if (!l0.try_set(raw_l0) || !l1.try_set(raw_l1) || !l2.try_set(raw_l2))
            return range_constant<-1>();
        const auto flag = [](bool value) constexpr -> range_int<0, 2> {
            if (value) return range_constant<1>();
            return range_constant<0>();
        };
        const auto lanes = (l0.scaled_by<5>() + l1).scaled_by<5>() + l2;
        const auto flags =
            flag(timer_owned).scaled_by<4>() + flag(batch_pinned).scaled_by<2>() + flag(closing);
        return lanes.scaled_by<8>() + flags;
    }
};

// Every claimed completion must reach the ledger exactly once. Invalid
// claims follow the same path so the ledger can quarantine the connection.
class RUT_CONSUMABLE(unconsumed) CompletionProof {
    friend class CompletionDispatch;
    friend struct FlightLedger;
    static constexpr i64 kConsumed = -2;
    enum class Owner : u8 {
        Invalid,
        Send,
        SendCancel,
        UpstreamPause,
        RelayRead,
        RelayWrite,
        RecvTarget,
        RecvPause,
        RecvClose,
        TimerTarget,
        TimerClose,
        Connect,
        UpstreamSend,
        UpstreamRecv
    };
    struct Identity {
        i64 slot = -1;
        IoRecvGeneration generation = 0;
        Owner owner = Owner::Invalid;
        u8 aux = 0;
        IoUpstreamEpisode episode = 0;

        [[nodiscard]] bool matches_upstream(const UpstreamFlight& flight,
                                            IoUpstreamEpisode current) const {
            // Untagged backends never allocate a sequence.
            if (generation == 0) return flight.generation() == 0;
            return episode == current && flight.owns(generation, aux);
        }

        template <typename Conn>
        [[nodiscard]] bool owned_by(const Conn& conn) const {
            if (slot < 0 || slot != range_int{conn.id}.value() || conn.pending_ops == 0)
                return false;
            switch (owner) {
                case Owner::Connect:
                    return matches_upstream(conn.connect_flight, conn.connect_flight_episode);
                case Owner::UpstreamRecv:
                    return matches_upstream(conn.recv_flight, conn.recv_flight_episode);
                case Owner::UpstreamSend:
                    return matches_upstream(conn.send_flight, conn.send_flight_episode);
                case Owner::TimerTarget:
                case Owner::TimerClose:
                    return conn.yield_timer_owners.owns(
                        conn.yield_timer_gen, generation, owner == Owner::TimerClose);
                case Owner::RecvTarget:
                    return generation == conn.recv_generation &&
                           (generation == 0 || conn.recv_armed);
                case Owner::RecvPause:
                    return generation == conn.recv_pause_generation &&
                           conn.recv_pause_cancel_pending;
                case Owner::RecvClose:
                    return generation == conn.recv_generation && conn.recv_close_cancel_owned;
                case Owner::Send:
                case Owner::SendCancel:
                    if (owner == Owner::SendCancel)
                        return !aux &&
                               generation == conn.response_read_deadline_send_close_generation &&
                               conn.response_read_deadline_send_close_cancel_owned;
                    if (generation != 0 &&
                        generation == conn.response_read_deadline_send_close_generation)
                        return !aux && conn.response_read_deadline_send_close_target_owned;
                    if (!conn.send_armed) return false;
                    // The logical TLS send may have advanced the shared allocator.
                    // Even malformed terminal metadata drains the matching raw target.
                    if (conn.tls_out_inflight)
                        return generation != 0 && generation == conn.tls_out_inflight_generation;
                    return !aux && generation == conn.response_read_deadline_send_generation;
                case Owner::UpstreamPause:
                    if (generation != conn.upstream_recv_pause_generation) return false;
                    if (episode == conn.upstream_close_episode)
                        return conn.upstream_close_pause_cancel_owned;
                    return episode == conn.upstream_episode &&
                           conn.upstream_recv_pause_cancel_pending;
                case Owner::RelayRead:
                case Owner::RelayWrite: {
                    const auto& relay = conn.relay_owner;
                    using Phase = decltype(relay.phase);
                    if (episode != relay.upstream_episode) return false;
                    if (owner == Owner::RelayRead)
                        return relay.phase == Phase::Reading &&
                               (aux ? relay.read_cancel_owned : relay.read_armed);
                    return relay.phase == Phase::Writing &&
                           (aux ? relay.write_cancel_owned : relay.write_armed);
                }
                case Owner::Invalid:
                    return false;
            }
            return false;
        }
    };
    Identity identity;

    RUT_RETURN_TYPESTATE(unconsumed)
    explicit CompletionProof(Identity value) : identity(value) {}

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] Identity consume() {
        if (identity.slot == kConsumed) RUT_TRAP("completion already consumed");
        const auto value = identity;
        identity.slot = kConsumed;
        return value;
    }

public:
    CompletionProof(const CompletionProof&) = delete;
    [[nodiscard]] CompletionProof& operator=(const CompletionProof&) = delete;
    RUT_CALLABLE_WHEN(consumed)
    ~CompletionProof() {
        if (identity.slot != kConsumed) RUT_TRAP("completion dropped");
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] CompletionProof transfer() { return CompletionProof{consume()}; }
};

// Share one source across all handlers for this event. Stale or unowned
// events can leave without a claim. Handlers still validate operation tokens.
class CompletionDispatch {
    friend struct IoUringEventLoop;
    template <typename Backend>
    friend struct EventLoop;
    friend class CompletionDispatchFixture;

    CompletionProof::Identity identity;

    explicit CompletionDispatch(const IoEvent& ev) {
        if (ev.more ||
            ev.upstream_recv_ticket !=
                (ev.type == IoEventType::UpstreamRecv && ev.upstream_generation != 0) ||
            ev.upstream_send_ticket !=
                (ev.type == IoEventType::UpstreamSend && ev.upstream_generation != 0) ||
            (ev.upstream_generation != 0 && ev.type != IoEventType::UpstreamConnect &&
             ev.type != IoEventType::UpstreamSend && ev.type != IoEventType::UpstreamRecv))
            return;
        if (ev.type == IoEventType::Recv) {
            if (ev.aux == 0) {
                if (ev.pause_generation != 0) return;
                identity.owner = CompletionProof::Owner::RecvTarget;
                identity.generation = ev.non_upstream_generation;
            } else if (ev.aux == kPauseCancelAux) {
                if (ev.non_upstream_generation != 0) return;
                identity.owner = CompletionProof::Owner::RecvPause;
                identity.generation = ev.pause_generation;
            } else if (ev.aux == kDownstreamCloseCancelAux) {
                if (ev.pause_generation != 0 || ev.has_buf) return;
                identity.owner = CompletionProof::Owner::RecvClose;
                identity.generation = ev.non_upstream_generation;
            } else {
                return;
            }
        } else if (ev.type == IoEventType::UpstreamRecv && ev.aux != kPauseCancelAux) {
            if (ev.has_buf) return;
            identity.owner = CompletionProof::Owner::UpstreamRecv;
            identity.generation = ev.upstream_generation;
            identity.episode = ev.upstream_episode;
            identity.aux = ev.aux;
        } else if (ev.type == IoEventType::UpstreamConnect ||
                   ev.type == IoEventType::UpstreamSend) {
            if (ev.has_buf) return;
            identity.owner = ev.type == IoEventType::UpstreamConnect
                                 ? CompletionProof::Owner::Connect
                                 : CompletionProof::Owner::UpstreamSend;
            identity.generation = ev.upstream_generation;
            identity.episode = ev.upstream_episode;
            identity.aux = ev.aux;
        } else if (ev.type == IoEventType::HandlerTimer) {
            if (ev.has_buf || ev.result <= 0 || (ev.aux != 0 && ev.aux != kHandlerTimerCancelAux) ||
                !range_int{ev.result}.to(&identity.generation))
                return;
            identity.owner = ev.aux == 0 ? CompletionProof::Owner::TimerTarget
                                         : CompletionProof::Owner::TimerClose;
        } else if (ev.type == IoEventType::Send) {
            if (ev.pause_generation || ev.has_buf || ev.upstream_episode) return;
            const bool cancel = (ev.non_upstream_generation & kNonUpstreamSendCancelBit) != 0;
            identity.generation = ev.non_upstream_generation & kNonUpstreamSendGenerationMask;
            identity.aux = ev.aux;
            identity.owner =
                cancel ? CompletionProof::Owner::SendCancel : CompletionProof::Owner::Send;
        } else if (ev.type == IoEventType::UpstreamRecv && ev.aux == kPauseCancelAux) {
            if (!valid_upstream_episode(ev.upstream_episode) || ev.upstream_generation ||
                ev.non_upstream_generation || ev.has_buf)
                return;
            identity.owner = CompletionProof::Owner::UpstreamPause;
            identity.episode = ev.upstream_episode;
            identity.generation = ev.pause_generation;
        } else if (ev.type == IoEventType::RelayRead || ev.type == IoEventType::RelayWrite) {
            if (!valid_upstream_episode(ev.upstream_episode) || ev.non_upstream_generation ||
                ev.pause_generation || (ev.aux && ev.aux != kUpstreamRetirementCancelAux))
                return;
            identity.owner = ev.type == IoEventType::RelayRead ? CompletionProof::Owner::RelayRead
                                                               : CompletionProof::Owner::RelayWrite;
            identity.episode = ev.upstream_episode;
            identity.aux = ev.aux;
        } else {
            return;
        }
        identity.slot = range_int{ev.conn_id}.value();
    }

public:
    CompletionDispatch(const CompletionDispatch&) = delete;
    [[nodiscard]] CompletionDispatch& operator=(const CompletionDispatch&) = delete;

private:
    template <typename Conn>
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] CompletionProof claim(const Conn& conn) {
        auto value = identity;
        identity.slot = -1;
        // A later submission must never turn a rejected claim into a valid proof.
        if (!value.owned_by(conn)) value.slot = -1;
        return CompletionProof{value};
    }
};

struct FlightLedger {
private:
    friend struct IoUringBackend;
    friend struct IoUringEventLoop;
    template <typename Backend>
    friend struct EventLoop;
    friend struct sim::FlightSnapshot;
    friend struct FlightLedgerFixture;

    // Successful submissions and the counts preserved across a slot reset
    // must fit before the connection can participate in another wait.
    template <typename Conn>
    static constexpr void record_submission(Conn& conn, i64 count = 1) {
        if (count < 0 || !try_add_to(&conn.pending_ops, count))
            RUT_TRAP("invalid pending operation count");
    }

public:
    template <typename Conn>
    [[nodiscard]] static bool consume_completion(Conn& conn,
                                                 RUT_CONSUME_PARAM CompletionProof&& proof) {
        const auto id = proof.consume();
        // Ownership can also expire after claim and before consumption.
        if (!id.owned_by(conn)) {
            conn.flight_accounting_quarantined = true;
            return false;
        }
        if (!consume_owned_op(&conn.pending_ops, &conn.flight_accounting_quarantined)) return false;
        using Owner = CompletionProof::Owner;
        if (id.generation != 0) {
            if (id.owner == Owner::UpstreamRecv) conn.recv_flight.retire(id.aux);
            if (id.owner == Owner::UpstreamSend) {
                conn.send_flight.retire(id.aux);
                if (!id.aux) conn.request_slice_sends.upstream = false;
            }
            if (id.owner == Owner::Send) conn.request_slice_sends.downstream = false;
            if (id.owner == Owner::Connect) conn.connect_flight.retire(id.aux);
            if (id.owner == Owner::RecvTarget) conn.recv_armed = false;
        }
        if (id.owner == Owner::TimerTarget || id.owner == Owner::TimerClose)
            conn.yield_timer_owners.retire(
                conn.yield_timer_gen, id.generation, id.owner == Owner::TimerClose);
        if (id.owner == Owner::SendCancel)
            conn.response_read_deadline_send_close_cancel_owned = false;
        if (id.owner == Owner::Send) {
            if (id.generation != 0 &&
                id.generation == conn.response_read_deadline_send_close_generation)
                conn.response_read_deadline_send_close_target_owned = false;
            else
                conn.send_armed = false;
        }
        if (id.owner == Owner::UpstreamPause) {
            if (id.episode == conn.upstream_close_episode)
                conn.upstream_close_pause_cancel_owned = false;
            else
                conn.upstream_recv_pause_cancel_pending = false;
        }
        if (id.owner == Owner::RelayRead) {
            if (id.aux)
                conn.relay_owner.read_cancel_owned = false;
            else
                conn.relay_owner.read_armed = false;
        }
        if (id.owner == Owner::RelayWrite) {
            if (id.aux)
                conn.relay_owner.write_cancel_owned = false;
            else
                conn.relay_owner.write_armed = false;
        }
        if (id.owner == Owner::RecvPause) conn.recv_pause_cancel_pending = false;
        if (id.owner == Owner::RecvClose) conn.recv_close_cancel_owned = false;
        return true;
    }

private:
    // Sole minter of QuiescentProof. Returns a valid (unconsumed) proof if and
    // only if every kernel-owned operation and reuse barrier is drained and the
    // slot is not under fail-closed accounting quarantine.
    [[nodiscard]] static QuiescentProof try_prove_quiescent(i64 slot_index,
                                                            const FlightQuiescenceInput& input) {
        if (slot_index < 0 || !input.is_quiescent()) return QuiescentProof{-1, false};
        return QuiescentProof{slot_index, true};
    }

    // Checked decrement helper for owned kernel-operation completions.
    // Returns false and marks fail-closed quarantine if pending_ops is already
    // 0, guaranteeing a corrupted count can never silently reach 0 and trigger
    // premature DMA buffer reclamation.
    template <typename CounterT>
    [[nodiscard]] static constexpr bool consume_owned_op(CounterT* pending_ops,
                                                         bool* flight_accounting_quarantined) {
        if (pending_ops == nullptr || flight_accounting_quarantined == nullptr) return false;
        if (*pending_ops == 0 || !try_subtract_from(pending_ops, CounterT{1})) {
            *flight_accounting_quarantined = true;
            return false;
        }
        return true;
    }
};

// Shared exhaustive state-space verifier parameterized by whether the third
// lane (Upstream) is enabled:
//   - Compile-time consteval static_assert verifies the full 2-lane closure
//     (Recv multishot F_MORE + Send deadline-close + independent timer + batch
//     pin + close + cancel/SQ-full retry: 200 reachable states, fast enough
//     for every translation unit under default constexpr step limits).
//   - Unit tests additionally invoke the full 3-lane verifier (1,000 states).
template <bool kIncludeUpstreamLane>
[[nodiscard]] constexpr bool verify_flight_state_model_bfs() {
    constexpr i64 kMaxStates = kIncludeUpstreamLane ? (5 * 5 * 5 * 2 * 2 * 2) : (5 * 5 * 2 * 2 * 2);
    constexpr FlightAction kTwoLaneActions[] = {
        FlightAction::SubmitRecv,
        FlightAction::SubmitSend,
        FlightAction::ArmTimer,
        FlightAction::PinBatch,
        FlightAction::UnpinBatch,
        FlightAction::BeginClose,
        FlightAction::CancelRecvSqOk,
        FlightAction::CancelRecvSqFull,
        FlightAction::CancelSendSqOk,
        FlightAction::CancelSendSqFull,
        FlightAction::RetryCancelRecv,
        FlightAction::RetryCancelSend,
        FlightAction::RecvMoreCqe,
        FlightAction::RecvFinalCqe,
        FlightAction::SendFinalCqe,
        FlightAction::CancelRecvCqe,
        FlightAction::CancelSendCqe,
        FlightAction::TimerDrainCqe,
        FlightAction::DuplicateOrStaleCqe,
    };
    constexpr FlightAction kThreeLaneActions[] = {
        FlightAction::SubmitRecv,
        FlightAction::SubmitSend,
        FlightAction::SubmitUpstream,
        FlightAction::ArmTimer,
        FlightAction::PinBatch,
        FlightAction::UnpinBatch,
        FlightAction::BeginClose,
        FlightAction::CancelRecvSqOk,
        FlightAction::CancelRecvSqFull,
        FlightAction::CancelSendSqOk,
        FlightAction::CancelSendSqFull,
        FlightAction::CancelUpstreamSqOk,
        FlightAction::CancelUpstreamSqFull,
        FlightAction::RetryCancelRecv,
        FlightAction::RetryCancelSend,
        FlightAction::RetryCancelUpstream,
        FlightAction::RecvMoreCqe,
        FlightAction::RecvFinalCqe,
        FlightAction::SendFinalCqe,
        FlightAction::UpstreamFinalCqe,
        FlightAction::CancelRecvCqe,
        FlightAction::CancelSendCqe,
        FlightAction::CancelUpstreamCqe,
        FlightAction::TimerDrainCqe,
        FlightAction::DuplicateOrStaleCqe,
    };

    using StateEncoding = range_int<-1, kMaxStates>;
    auto encode = [](const FlightStateModel& s) constexpr -> StateEncoding {
        range_int<0, 1000> full;
        if (!full.try_set(s.encode_valid_state().value())) return range_constant<-1>();
        if constexpr (kIncludeUpstreamLane) {
            return full;
        } else {
            // Upstream lane is always 0 when excluded; compress index to [0, 200).
            const auto flags = bounded_remainder<8>(full.to_u64());
            const auto lanes = full.divided_by<8>();
            const auto l0 = lanes.divided_by<25>();
            const auto l1 = bounded_remainder<5>(lanes.divided_by<5>().to_u64());
            const auto l2 = bounded_remainder<5>(lanes.to_u64());
            if (l2 != 0) return range_constant<-1>();
            return (l0.scaled_by<5>() + l1).scaled_by<8>() + flags;
        }
    };

    bool visited[kMaxStates]{};
    FlightStateModel states[kMaxStates]{};
    using StateIndex = range_int<0, kMaxStates>;
    StateIndex queue[kMaxStates]{};
    range_int<0, kMaxStates + 1> head, tail;
    auto enqueue = [&](StateIndex id) constexpr -> bool {
        StateIndex slot;
        if (!slot.try_set(tail.value())) return false;
        slot.at(queue) = id;
        tail = slot + range_constant<1>();
        return true;
    };

    const FlightStateModel init{};
    StateIndex init_id;
    if (!init_id.try_set(encode(init).value())) return false;
    init_id.at(visited) = true;
    init_id.at(states) = init;
    if (!enqueue(init_id)) return false;

    while (head < tail.value()) {
        StateIndex slot;
        if (!slot.try_set(head.value())) return false;
        const auto cur_id = slot.at(queue);
        head = slot + range_constant<1>();
        const FlightStateModel cur = cur_id.at(states);

        // Theorem 1 (Conservation): pending_ops exactly equals active targets + cancels.
        if (cur.pending_ops != cur.expected_pending_ops()) return false;

        // Theorem 2 (Safety): no state with any live kernel owner or reuse pin
        // may ever satisfy is_quiescent().
        if (cur.has_any_kernel_owner() && cur.is_quiescent()) return false;
        if (!cur.has_any_kernel_owner() && !cur.is_quiescent()) return false;

        // Theorem 3 (Underflow Fail-Closed): forcing pending_ops == 0 while a
        // target/cancel is still owned must quarantine and permanently block
        // quiescence even if all remaining flags are cleared.
        if (cur.target_mask != 0) {
            FlightStateModel corrupted = cur;
            corrupted.pending_ops = range_constant<0>();
            if ((cur.target_mask & FlightStateModel::kRecvBit) != 0)
                corrupted.on_target_cqe(FlightLane::Recv, false);
            else if ((cur.target_mask & FlightStateModel::kSendBit) != 0)
                corrupted.on_target_cqe(FlightLane::Send, false);
            else
                corrupted.on_target_cqe(FlightLane::Upstream, false);
            if (!corrupted.quarantined || corrupted.is_quiescent() ||
                corrupted.target_mask != cur.target_mask)
                return false;
        }
        if (cur.cancel_mask != 0) {
            FlightStateModel corrupted = cur;
            corrupted.pending_ops = range_constant<0>();
            if ((cur.cancel_mask & FlightStateModel::kRecvBit) != 0)
                corrupted.on_cancel_cqe(FlightLane::Recv);
            else if ((cur.cancel_mask & FlightStateModel::kSendBit) != 0)
                corrupted.on_cancel_cqe(FlightLane::Send);
            else
                corrupted.on_cancel_cqe(FlightLane::Upstream);
            if (!corrupted.quarantined || corrupted.is_quiescent() ||
                corrupted.cancel_mask != cur.cancel_mask)
                return false;
        }

        // Theorem 4 (Multishot F_MORE Safety): intermediate multishot recv CQE
        // never decrements pending_ops or clears target ownership.
        const FlightStateModel after_more = cur.step(FlightAction::RecvMoreCqe);
        if (after_more.pending_ops != cur.pending_ops.value() ||
            after_more.target_mask != cur.target_mask)
            return false;

        auto explore = [&](FlightAction action) constexpr -> bool {
            const FlightStateModel next = cur.step(action);
            if (next.quarantined) return false;
            StateIndex next_id;
            if (!next_id.try_set(encode(next).value())) return false;
            if (!next_id.at(visited)) {
                next_id.at(visited) = true;
                next_id.at(states) = next;
                if (!enqueue(next_id)) return false;
            }
            return true;
        };

        if constexpr (kIncludeUpstreamLane) {
            for (const FlightAction action : kThreeLaneActions) {
                if (!explore(action)) return false;
            }
        } else {
            for (const FlightAction action : kTwoLaneActions) {
                if (!explore(action)) return false;
            }
        }
    }

    // Theorem 5 (Liveness): every reachable state can deterministically drain
    // to a quiescent closed state (no permanent slot/slice deadlock).
    checked_index_range<kMaxStates> indices;
    if (!decltype(indices)::try_make(kMaxStates, &indices)) return false;
    for (const auto id : indices) {
        if (!id.at(visited)) continue;
        FlightStateModel s = id.at(states);
        s = s.step(FlightAction::BeginClose);
        s = s.step(FlightAction::RetryCancelRecv);
        s = s.step(FlightAction::RetryCancelSend);
        if constexpr (kIncludeUpstreamLane) s = s.step(FlightAction::RetryCancelUpstream);
        s = s.step(FlightAction::RecvFinalCqe);
        s = s.step(FlightAction::SendFinalCqe);
        if constexpr (kIncludeUpstreamLane) s = s.step(FlightAction::UpstreamFinalCqe);
        s = s.step(FlightAction::CancelRecvCqe);
        s = s.step(FlightAction::CancelSendCqe);
        if constexpr (kIncludeUpstreamLane) s = s.step(FlightAction::CancelUpstreamCqe);
        s = s.step(FlightAction::TimerDrainCqe);
        s = s.step(FlightAction::UnpinBatch);
        if (!s.is_quiescent() || !s.closing || s.pending_ops != 0) return false;
    }

    constexpr i64 kMinExpectedReachable = kIncludeUpstreamLane ? 500 : 100;
    return tail >= kMinExpectedReachable;
}

[[nodiscard]] consteval bool verify_flight_state_model_exhaustive() {
    return verify_flight_state_model_bfs<false>();
}

}  // namespace rut
