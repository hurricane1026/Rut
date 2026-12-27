#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"
#include "safecpp/linear_type.h"

namespace safecpp {

// Freestanding asynchronous ownership state machine (roadmap #9):
//   - Separately tracks submission, cancellation requests, terminal completion,
//     active user leases, and quiescent reclamation.
//   - Uses Clang linear typestate (-Wconsumed) so submission tickets and
//     quiescent proofs cannot be dropped, double-consumed, or forged.
//   - Stores no raw pointers in tokens or proofs; owner identity and generation
//     are verified dynamically at every state transition.

enum class async_state : u8 {
    Idle = 0,
    Submitting = 1,
    Submitted = 2,
    CancelRequested = 3,
    Completed = 4,
};

class async_slot;

// Linear ticket returned by async_slot::try_begin_submit(). Every control-flow
// path must resolve it via slot.on_submit_ok(...) or slot.on_submit_failed(...).
class SAFECPP_CONSUMABLE(unknown) submission_ticket {
    u64 slot_id_ = 0;
    u64 generation_ = 0;
    bool valid_ = false;

    friend class async_slot;
    SAFECPP_CONSTEXPR_DTOR submission_ticket(u64 slot_id, u64 gen, bool valid) noexcept
        : slot_id_(slot_id), generation_(gen), valid_(valid) {}

    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void clear_moved_from_() noexcept { valid_ = false; }

public:
    SAFECPP_RETURN_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR submission_ticket() noexcept = default;

    submission_ticket(const submission_ticket&) = delete;
    submission_ticket& operator=(const submission_ticket&) = delete;

    SAFECPP_RETURN_TYPESTATE(unknown)
    SAFECPP_CONSTEXPR_DTOR submission_ticket(
        submission_ticket&& other SAFECPP_RETURN_TYPESTATE(consumed)) noexcept
        : slot_id_(other.slot_id_), generation_(other.generation_), valid_(other.valid_) {
        other.clear_moved_from_();
    }

    SAFECPP_CALLABLE_WHEN(consumed)
    SAFECPP_CONSTEXPR_DTOR ~submission_ticket() noexcept {}

    SAFECPP_NODISCARD SAFECPP_TEST_TYPESTATE(unconsumed) SAFECPP_CONSTEXPR_DTOR
        bool is_valid() const noexcept {
        return valid_;
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 slot_id() const noexcept { return slot_id_; }
    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 generation() const noexcept { return generation_; }

    SAFECPP_CALLABLE_WHEN(unconsumed)
    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void consume_internal_() noexcept { valid_ = false; }
};

// Evidence that a backend observed terminal completion for a specific (slot_id, generation).
using async_result_code_t = i32;  // SAFECPP_32BIT: ABI io_uring CQE res / POSIX completion result
using async_user_count_t = u32;   // SAFECPP_32BIT: ABI compact slot user lease counter

class completion_evidence {
    u64 slot_id_ = 0;
    u64 generation_ = 0;
    async_result_code_t result_code_ = 0;
    bool canceled_ = false;

public:
    constexpr completion_evidence(u64 slot_id,
                                  u64 generation,
                                  async_result_code_t result_code,
                                  bool canceled = false) noexcept
        : slot_id_(slot_id),
          generation_(generation),
          result_code_(result_code),
          canceled_(canceled) {}

    SAFECPP_NODISCARD constexpr u64 slot_id() const noexcept { return slot_id_; }
    SAFECPP_NODISCARD constexpr u64 generation() const noexcept { return generation_; }
    SAFECPP_NODISCARD constexpr async_result_code_t result_code() const noexcept {
        return result_code_;
    }
    SAFECPP_NODISCARD constexpr bool was_canceled() const noexcept { return canceled_; }
};

// Unforgeable proof that a slot has no in-flight kernel operation and zero
// active users at the time of proof. Required to recycle the slot's storage.
class SAFECPP_CONSUMABLE(unknown) quiescent_proof {
    u64 slot_id_ = 0;
    u64 generation_ = 0;
    bool valid_ = false;

    friend class async_slot;
    SAFECPP_CONSTEXPR_DTOR quiescent_proof(u64 slot_id, u64 gen, bool valid) noexcept
        : slot_id_(slot_id), generation_(gen), valid_(valid) {}

    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void clear_moved_from_() noexcept { valid_ = false; }

public:
    SAFECPP_RETURN_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR quiescent_proof() noexcept = default;

    quiescent_proof(const quiescent_proof&) = delete;
    quiescent_proof& operator=(const quiescent_proof&) = delete;

    SAFECPP_RETURN_TYPESTATE(unknown)
    SAFECPP_CONSTEXPR_DTOR quiescent_proof(
        quiescent_proof&& other SAFECPP_RETURN_TYPESTATE(consumed)) noexcept
        : slot_id_(other.slot_id_), generation_(other.generation_), valid_(other.valid_) {
        other.clear_moved_from_();
    }

    SAFECPP_CALLABLE_WHEN(consumed)
    SAFECPP_CONSTEXPR_DTOR ~quiescent_proof() noexcept {}

    SAFECPP_NODISCARD SAFECPP_TEST_TYPESTATE(unconsumed) SAFECPP_CONSTEXPR_DTOR
        bool is_valid() const noexcept {
        return valid_;
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 slot_id() const noexcept { return slot_id_; }
    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 generation() const noexcept { return generation_; }

    SAFECPP_CALLABLE_WHEN(unconsumed)
    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void dismiss() noexcept { valid_ = false; }
};

// Linear user lease token: holds a live reference count on an async_slot so
// quiescent proof cannot succeed until every user releases its lease.
class SAFECPP_CONSUMABLE(unknown) async_user_lease {
    u64 slot_id_ = 0;
    u64 generation_ = 0;
    bool active_ = false;

    friend class async_slot;
    SAFECPP_CONSTEXPR_DTOR async_user_lease(u64 slot_id, u64 gen, bool active) noexcept
        : slot_id_(slot_id), generation_(gen), active_(active) {}

    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void clear_moved_from_() noexcept { active_ = false; }

public:
    SAFECPP_RETURN_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR async_user_lease() noexcept = default;

    async_user_lease(const async_user_lease&) = delete;
    async_user_lease& operator=(const async_user_lease&) = delete;

    SAFECPP_RETURN_TYPESTATE(unknown)
    SAFECPP_CONSTEXPR_DTOR async_user_lease(
        async_user_lease&& other SAFECPP_RETURN_TYPESTATE(consumed)) noexcept
        : slot_id_(other.slot_id_), generation_(other.generation_), active_(other.active_) {
        other.clear_moved_from_();
    }

    SAFECPP_CALLABLE_WHEN(consumed)
    SAFECPP_CONSTEXPR_DTOR ~async_user_lease() noexcept {}

    SAFECPP_NODISCARD SAFECPP_TEST_TYPESTATE(unconsumed) SAFECPP_CONSTEXPR_DTOR
        bool is_valid() const noexcept {
        return active_;
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 slot_id() const noexcept { return slot_id_; }
    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR u64 generation() const noexcept { return generation_; }

    SAFECPP_CALLABLE_WHEN(unconsumed)
    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void consume_internal_() noexcept { active_ = false; }
};

class async_slot {
    u64 slot_id_ = 0;
    u64 generation_ = 1;
    async_user_count_t active_users_ = 0;
    async_state state_ = async_state::Idle;
    bool closing_ = false;
    bool completion_observed_ = false;
    async_result_code_t last_result_ = 0;

public:
    explicit constexpr async_slot(u64 slot_id) noexcept : slot_id_(slot_id) {}

    async_slot(const async_slot&) = delete;
    async_slot& operator=(const async_slot&) = delete;

    SAFECPP_NODISCARD constexpr u64 slot_id() const noexcept { return slot_id_; }
    SAFECPP_NODISCARD constexpr u64 generation() const noexcept { return generation_; }
    SAFECPP_NODISCARD constexpr async_state state() const noexcept { return state_; }
    SAFECPP_NODISCARD constexpr async_user_count_t active_users() const noexcept {
        return active_users_;
    }
    SAFECPP_NODISCARD constexpr bool is_closing() const noexcept { return closing_; }
    SAFECPP_NODISCARD constexpr bool is_in_flight() const noexcept {
        return state_ == async_state::Submitting || state_ == async_state::Submitted ||
               state_ == async_state::CancelRequested;
    }
    SAFECPP_NODISCARD constexpr async_result_code_t last_result() const noexcept {
        return last_result_;
    }

    // Acquire a user lease to observe the slot. Denied while closing.
    SAFECPP_NODISCARD SAFECPP_RETURN_TYPESTATE(unknown) SAFECPP_CONSTEXPR_DTOR async_user_lease
        try_acquire_user() noexcept {
        if (closing_ || !try_add_to(&active_users_, 1u)) return async_user_lease(0, 0, false);
        return async_user_lease(slot_id_, generation_, true);
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR bool release_user(
        async_user_lease&& lease SAFECPP_CONSUME_PARAM) noexcept {
        const bool match = lease.active_ && lease.slot_id_ == slot_id_ &&
                           lease.generation_ == generation_ && active_users_ > 0;
        lease.consume_internal_();
        if (!match) return false;
        return try_subtract_from(&active_users_, 1u);
    }

    // Begin an asynchronous submission. Succeeds only from Idle when not closing.
    SAFECPP_NODISCARD SAFECPP_RETURN_TYPESTATE(unknown) SAFECPP_CONSTEXPR_DTOR submission_ticket
        try_begin_submit() noexcept {
        if (closing_ || state_ != async_state::Idle) return submission_ticket(0, 0, false);
        state_ = async_state::Submitting;
        completion_observed_ = false;
        return submission_ticket(slot_id_, generation_, true);
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR bool on_submit_ok(
        submission_ticket&& ticket SAFECPP_CONSUME_PARAM) noexcept {
        const bool ok = ticket.valid_ && ticket.slot_id_ == slot_id_ &&
                        ticket.generation_ == generation_ && state_ == async_state::Submitting;
        ticket.consume_internal_();
        if (!ok) return false;
        state_ = async_state::Submitted;
        return true;
    }

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR bool on_submit_failed(
        submission_ticket&& ticket SAFECPP_CONSUME_PARAM) noexcept {
        const bool ok = ticket.valid_ && ticket.slot_id_ == slot_id_ &&
                        ticket.generation_ == generation_ && state_ == async_state::Submitting;
        ticket.consume_internal_();
        if (!ok) return false;
        state_ = async_state::Idle;
        return true;
    }

    // Request cancellation. Never recycles storage; awaits terminal completion.
    // Late cancellation after completion is an idempotent no-op returning false.
    SAFECPP_NODISCARD constexpr bool request_cancel() noexcept {
        if (state_ == async_state::Submitted) {
            state_ = async_state::CancelRequested;
            return true;
        }
        return false;
    }

    // Mark the slot as closing (stops new submissions and new user leases).
    // If an operation is in flight, automatically transitions Submitted -> CancelRequested.
    constexpr void request_close() noexcept {
        closing_ = true;
        if (state_ == async_state::Submitted) state_ = async_state::CancelRequested;
    }

    // Observe terminal completion from the I/O backend. Accepts both Submitted
    // and CancelRequested (handling cancel-racing-completion), rejects stale
    // generations and duplicate completions.
    SAFECPP_NODISCARD constexpr bool on_terminal_completion(completion_evidence ev) noexcept {
        if (ev.slot_id() != slot_id_ || ev.generation() != generation_) return false;
        if (completion_observed_) return false;
        if (state_ != async_state::Submitted && state_ != async_state::CancelRequested)
            return false;
        completion_observed_ = true;
        last_result_ = ev.result_code();
        state_ = async_state::Completed;
        return true;
    }

    // Mint an unforgeable quiescent proof only when no backend operation is in
    // flight and every user lease has been released.
    SAFECPP_NODISCARD SAFECPP_RETURN_TYPESTATE(unknown) SAFECPP_CONSTEXPR_DTOR quiescent_proof
        try_prove_quiescent() const noexcept {
        if (is_in_flight() || active_users_ != 0) return quiescent_proof(0, 0, false);
        if (state_ != async_state::Idle && state_ != async_state::Completed)
            return quiescent_proof(0, 0, false);
        return quiescent_proof(slot_id_, generation_, true);
    }

    // Recycle the slot for a new lifetime, bumping generation to invalidate stale tokens.
    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR bool try_recycle(
        quiescent_proof&& proof SAFECPP_CONSUME_PARAM) noexcept {
        const bool ok = proof.valid_ && proof.slot_id_ == slot_id_ &&
                        proof.generation_ == generation_ && !is_in_flight() && active_users_ == 0 &&
                        (state_ == async_state::Idle || state_ == async_state::Completed);
        proof.dismiss();
        if (!ok) return false;
        if (!try_add_to(&generation_, u64{1}))
            return false;  // Fail closed on generation exhaustion.
        state_ = async_state::Idle;
        closing_ = false;
        completion_observed_ = false;
        last_result_ = 0;
        return true;
    }
};

}  // namespace safecpp
