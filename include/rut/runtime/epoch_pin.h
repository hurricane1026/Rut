#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/linear_type.h"
#include "rut/common/modular_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include <atomic>

namespace rut {

struct RouteConfig;
struct PinnedConfigSlot;

// Per-shard monotonic epoch for RCU progress tracking.
// Incremented on every request enter AND leave/close.
//
// LIMITATION: This epoch alone is NOT sufficient for safe reclamation
// when multiple requests overlap on one shard. A long-running request
// that started before a config swap can still be active while a newer
// request advances the epoch past the control plane's snapshot.
//
// For safe reclamation, the control plane must ALSO ensure no request
// that could reference the old config is still in flight. Options:
//   1. Pin config per-request (Connection holds the config pointer it
//      started with) — most precise, enables instant reclamation.
//   2. Drain all connections before reclaiming (simplest, current plan
//      for hot reload: drain old shard → swap config → re-accept).
//
// Shard thread writes, control plane reads via epoch.load(acquire).
struct alignas(64) ShardEpoch {
    std::atomic<u64> epoch{0};
    std::atomic<i64> active_pins{0};
};

inline void advance_shard_epoch(ShardEpoch* epoch) {
    if (epoch != nullptr) {
        const u64 next =
            wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed)).next().raw();
        epoch->epoch.store(next, std::memory_order_release);
    }
}

inline void record_shard_pin_enter(ShardEpoch* epoch) {
    if (epoch != nullptr) {
        i64 pins = epoch->active_pins.load(std::memory_order_relaxed);
        if (try_add_to(&pins, 1LL)) epoch->active_pins.store(pins, std::memory_order_release);
        advance_shard_epoch(epoch);
    }
}

inline void record_shard_pin_leave(ShardEpoch* epoch) {
    if (epoch != nullptr) {
        i64 pins = epoch->active_pins.load(std::memory_order_relaxed);
        if (pins > 0 && try_subtract_from(&pins, 1LL))
            epoch->active_pins.store(pins, std::memory_order_release);
        advance_shard_epoch(epoch);
    }
}

// Linear stack handle binding an RCU RouteConfig pointer to its shard epoch
// enter/leave lifetime.
//
// Enforced at compile time by Clang -Werror=consumed:
//   - Callers cannot read `config()` until checking `if (!lease)`.
//   - Every control-flow path must either `release()` (performing the matching
//     epoch_leave) or transfer ownership into a `PinnedConfigSlot`.
//   - Reading after release, double-releasing, or leaking an epoch pin on any
//     branch is a compile error.
class RUT_LEASE RUT_CONSUMABLE(unknown) EpochLease {
    struct Raw {
        ShardEpoch* epoch_slot;
        const RouteConfig* route_config;
    };
    struct LiveTag {};

    ShardEpoch* epoch_slot = nullptr;
    const RouteConfig* route_config = nullptr;

    EpochLease(ShardEpoch* epoch, const RouteConfig* cfg) : epoch_slot(epoch), route_config(cfg) {}

    RUT_RETURN_TYPESTATE(unconsumed)
    EpochLease(LiveTag, ShardEpoch* epoch, const RouteConfig* cfg)
        : epoch_slot(epoch), route_config(cfg) {}

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] Raw detach_raw() {
        const Raw raw{epoch_slot, route_config};
        epoch_slot = nullptr;
        route_config = nullptr;
        return raw;
    }

    friend struct PinnedConfigSlot;

public:
    RUT_RETURN_TYPESTATE(consumed) EpochLease() = default;
    EpochLease(const EpochLease&) = delete;
    [[nodiscard]] EpochLease& operator=(const EpochLease&) = delete;
    EpochLease(EpochLease&&) = delete;
    [[nodiscard]] EpochLease& operator=(EpochLease&&) = delete;

    // Move ownership into a new local EpochLease, consuming `*this`.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] EpochLease transfer() {
        const Raw raw = detach_raw();
        return EpochLease{LiveTag{}, raw.epoch_slot, raw.route_config};
    }

    RUT_CALLABLE_WHEN(consumed)
    ~EpochLease() {
        if (route_config != nullptr) RUT_TRAP("EpochLease destroyed while unconsumed");
    }

    // Pin `cfg` under `epoch`. If `cfg == nullptr`, returns an empty (consumed)
    // lease without advancing the epoch.
    [[nodiscard]] static EpochLease pin(ShardEpoch* epoch, const RouteConfig* cfg) {
        if (cfg != nullptr) record_shard_pin_enter(epoch);
        return EpochLease{cfg != nullptr ? epoch : nullptr, cfg};
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return route_config != nullptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] const RouteConfig& config() const { return *route_config; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] const RouteConfig* config_ptr() const { return route_config; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void release() {
        const Raw raw = detach_raw();
        record_shard_pin_leave(raw.epoch_slot);
    }
};

// Trivially constructible/destructible RCU pin slot for SlabPool/mmap-backed
// objects (e.g. ConnectionBase, Http2Conn, health probes).
//
// Keeps the RouteConfig pointer and its ShardEpoch leave responsibility bound
// together in one atomic unit: a slot cannot hold a config pointer without
// owning its matching leave, and `release()` is strictly idempotent.
struct RUT_SLOT PinnedConfigSlot {
    ShardEpoch* epoch_slot;
    const RouteConfig* route_config;

    struct Atomic {
        std::atomic<const RouteConfig*> slot{nullptr};

        [[nodiscard]] const RouteConfig* load(
            std::memory_order order = std::memory_order_seq_cst) const {
            return slot.load(order);
        }

        void store(const RouteConfig* cfg, std::memory_order order = std::memory_order_seq_cst) {
            slot.store(cfg, order);
        }

        [[nodiscard]] const RouteConfig* exchange(
            const RouteConfig* cfg, std::memory_order order = std::memory_order_seq_cst) {
            return slot.exchange(cfg, order);
        }

        [[nodiscard]] bool operator==(const RouteConfig* other) const {
            return slot.load(std::memory_order_seq_cst) == other;
        }
    };

    [[nodiscard]] static constexpr PinnedConfigSlot borrowed(const RouteConfig* cfg) {
        return PinnedConfigSlot{nullptr, cfg};
    }

    void set_borrowed(const RouteConfig* cfg) {
        release();
        route_config = cfg;
    }

    [[nodiscard]] bool pinned() const { return route_config != nullptr; }

    [[nodiscard]] constexpr bool operator==(const PinnedConfigSlot& other) const {
        return epoch_slot == other.epoch_slot && route_config == other.route_config;
    }

    [[nodiscard]] const RouteConfig* config_ptr() const RUT_LIFETIMEBOUND { return route_config; }

    [[nodiscard]] EpochLease take() {
        ShardEpoch* const epoch = epoch_slot;
        const RouteConfig* const cfg = route_config;
        epoch_slot = nullptr;
        route_config = nullptr;
        return EpochLease{epoch, cfg};
    }

    void store(RUT_CONSUME_PARAM EpochLease&& lease) {
        release();
        const auto raw = lease.detach_raw();
        epoch_slot = raw.epoch_slot;
        route_config = raw.route_config;
    }

    void release() {
        if (route_config != nullptr) {
            ShardEpoch* const epoch = epoch_slot;
            epoch_slot = nullptr;
            route_config = nullptr;
            record_shard_pin_leave(epoch);
        }
    }
};

static_assert(__is_trivially_constructible(PinnedConfigSlot),
              "PinnedConfigSlot must remain trivially constructible for SlabPool/mmap storage");
static_assert(kTriviallyDestructible<PinnedConfigSlot>,
              "PinnedConfigSlot must remain trivially destructible for SlabPool/mmap storage");

[[nodiscard]] inline const RouteConfig* pinned_config_ptr(const PinnedConfigSlot* slot RUT_VIEW) {
    return slot ? slot->config_ptr() : nullptr;
}

}  // namespace rut
