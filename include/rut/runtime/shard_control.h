#pragma once

#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/epoch_pin.h"
#include <atomic>
#include <utility>

namespace rut {

struct ConsumerFile;
void set_shard_consumers(const ConsumerFile* file);
class PasswordGateway;
struct RouteConfig;  // forward declare
struct CaptureRing;  // forward declare

// Opaque tag for JIT-compiled handler state passed across the shard control
// block without pulling LLVM headers into rut_runtime or storing raw void*.
struct OpaqueJitCode {};

// Sentinel: "disable capture". Distinct from nullptr ("no pending change").
// NOLINT: reinterpret_cast of integer to pointer is implementation-defined
// but well-defined on all targets we support (x86-64, aarch64). Using a
// pointer type keeps the atomic<CaptureRing*> interface clean.
static inline CaptureRing* kCaptureDisable = reinterpret_cast<CaptureRing*>(1);

// The phase occupies the low three bits. Tickets never wrap or repeat.
enum class TrackedConfigPhase : u8 {
    Idle = 0,
    Queued = 1,
    Installing = 2,
    Installed = 3,
    Failed = 4,
    Cancelled = 5,
    Stopped = 6,
    Stale = 7,
};

// Per-shard control block. Each update has its own atomic slot. A newly started
// password service is published before its requiring config; consumers exchange
// config before service, then install the service before adopting the config.
// nullptr = no pending update. Non-null = fire-and-forget update.
// Producer: pending_config.store(ptr, release)
// Consumer: pending_config.exchange(nullptr, acq_rel)
// Single atomic op per slot — no flag, no load-clear race.
struct alignas(64) ShardControlBlock {
    // One publisher waits for all slots to clear before reusing the previous buffer.
    std::atomic<const ConsumerFile*> pending_consumers{nullptr};
    std::atomic<bool> tls_barrier_pending{false};
    std::atomic<bool> endpoint_barrier_pending{false};

    void acknowledge_tls_barrier() {
        if (tls_barrier_pending.load(std::memory_order_acquire))
            tls_barrier_pending.store(false, std::memory_order_release);
    }

    void acknowledge_endpoint_barrier() {
        if (endpoint_barrier_pending.load(std::memory_order_acquire))
            endpoint_barrier_pending.store(false, std::memory_order_release);
    }
    PinnedConfigSlot::Atomic pending_config{};
    PinnedConfigSlot::Atomic tracked_cfg{};
    std::atomic<u64> tracked_state{0};
    std::atomic<OpaqueJitCode*> pending_jit{nullptr};
    std::atomic<PasswordGateway*> pending_password_gateway{nullptr};
    std::atomic<CaptureRing*> pending_capture{nullptr};

    static constexpr u64 kTrackedPhaseBits = 3;
    static constexpr u64 kTrackedPhaseMask = 7;
    static constexpr u64 kTrackedMaxTicket = ~u64{0} >> kTrackedPhaseBits;

    [[nodiscard]] static constexpr bool valid_tracked_ticket(u64 ticket) {
        return ticket != 0 && ticket <= kTrackedMaxTicket;
    }

    [[nodiscard]] static constexpr u64 tracked_phase_bits(TrackedConfigPhase phase) {
        return std::to_underlying(phase);
    }

    [[nodiscard]] static constexpr u64 tracked_value(u64 ticket, TrackedConfigPhase phase) {
        return shift_left_bits<kTrackedPhaseBits>(ticket) | tracked_phase_bits(phase);
    }

    [[nodiscard]] u64 tracked_ticket() const {
        return shift_right_bits<kTrackedPhaseBits>(tracked_state.load(std::memory_order_acquire));
    }

    // One control thread owns submission, cancellation and consumption.
    [[nodiscard]] bool can_queue_tracked(u64 ticket) const {
        const u64 previous = tracked_state.load(std::memory_order_acquire);
        return pending_config.load(std::memory_order_acquire) == nullptr &&
               valid_tracked_ticket(ticket) &&
               ticket > shift_right_bits<kTrackedPhaseBits>(previous) &&
               (previous & kTrackedPhaseMask) == 0;
    }

    // Requires successful preflight and exclusive control-thread ownership.
    void publish_tracked_prechecked(const RouteConfig* cfg, u64 ticket) {
        tracked_cfg.store(cfg, std::memory_order_relaxed);
        tracked_state.store(tracked_value(ticket, TrackedConfigPhase::Queued),
                            std::memory_order_release);
    }

    [[nodiscard]] bool queue_tracked(const RouteConfig* cfg, u64 ticket) {
        if (!cfg || !can_queue_tracked(ticket)) return false;
        publish_tracked_prechecked(cfg, ticket);
        return true;
    }

    [[nodiscard]] const RouteConfig* claim_tracked(u64* ticket) {
        if (!ticket) return nullptr;
        // The CAS acquires publication only when work is present.
        u64 state = tracked_state.load(std::memory_order_relaxed);
        if ((state & kTrackedPhaseMask) != tracked_phase_bits(TrackedConfigPhase::Queued))
            return nullptr;
        const u64 desired = tracked_value(shift_right_bits<kTrackedPhaseBits>(state),
                                          TrackedConfigPhase::Installing);
        if (!tracked_state.compare_exchange_strong(
                state, desired, std::memory_order_acq_rel, std::memory_order_acquire))
            return nullptr;
        *ticket = shift_right_bits<kTrackedPhaseBits>(desired);
        return tracked_cfg.load(std::memory_order_acquire);
    }

    void finish_tracked(u64 ticket, bool installed) {
        if (!valid_tracked_ticket(ticket)) return;
        u64 expected = tracked_value(ticket, TrackedConfigPhase::Installing);
        [[maybe_unused]] const bool finished = tracked_state.compare_exchange_strong(
            expected,
            tracked_value(ticket,
                          installed ? TrackedConfigPhase::Installed : TrackedConfigPhase::Failed),
            std::memory_order_release,
            std::memory_order_relaxed);
    }

    [[nodiscard]] bool cancel_tracked(u64 ticket) {
        if (!valid_tracked_ticket(ticket)) return false;
        u64 expected = tracked_value(ticket, TrackedConfigPhase::Queued);
        return tracked_state.compare_exchange_strong(
            expected,
            tracked_value(ticket, TrackedConfigPhase::Cancelled),
            std::memory_order_acq_rel,
            std::memory_order_acquire);
    }

    [[nodiscard]] TrackedConfigPhase tracked_phase(u64 ticket) const {
        const u64 state = tracked_state.load(std::memory_order_acquire);
        if (!valid_tracked_ticket(ticket) || shift_right_bits<kTrackedPhaseBits>(state) != ticket)
            return TrackedConfigPhase::Stale;
        switch (state & kTrackedPhaseMask) {
            case tracked_phase_bits(TrackedConfigPhase::Queued):
                return TrackedConfigPhase::Queued;
            case tracked_phase_bits(TrackedConfigPhase::Installing):
                return TrackedConfigPhase::Installing;
            case tracked_phase_bits(TrackedConfigPhase::Installed):
                return TrackedConfigPhase::Installed;
            case tracked_phase_bits(TrackedConfigPhase::Failed):
                return TrackedConfigPhase::Failed;
            case tracked_phase_bits(TrackedConfigPhase::Cancelled):
                return TrackedConfigPhase::Cancelled;
            case tracked_phase_bits(TrackedConfigPhase::Stopped):
                return TrackedConfigPhase::Stopped;
            default:
                return TrackedConfigPhase::Stale;
        }
    }

    [[nodiscard]] bool consume_tracked(u64 ticket) {
        const auto phase = tracked_phase(ticket);
        if (phase != TrackedConfigPhase::Installed && phase != TrackedConfigPhase::Failed &&
            phase != TrackedConfigPhase::Cancelled && phase != TrackedConfigPhase::Stopped)
            return false;
        tracked_cfg.store(nullptr, std::memory_order_relaxed);
        tracked_state.store(tracked_value(ticket, TrackedConfigPhase::Idle),
                            std::memory_order_release);
        return true;
    }

    void stop_queued_tracked() {
        u64 state = tracked_state.load(std::memory_order_acquire);
        if ((state & kTrackedPhaseMask) == tracked_phase_bits(TrackedConfigPhase::Queued)) {
            const u64 stopped = tracked_value(shift_right_bits<kTrackedPhaseBits>(state),
                                              TrackedConfigPhase::Stopped);
            [[maybe_unused]] const bool updated = tracked_state.compare_exchange_strong(
                state, stopped, std::memory_order_acq_rel, std::memory_order_acquire);
        }
    }

    void adopt_consumers() {
        if (auto* file = pending_consumers.load(std::memory_order_acquire)) {
            set_shard_consumers(file);
            // Publication is consumed between dispatch batches, after the last
            // synchronous verifier using the previous file has returned.
            pending_consumers.store(nullptr, std::memory_order_release);
        }
    }
};

}  // namespace rut
