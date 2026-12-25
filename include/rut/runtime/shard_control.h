#pragma once

#include "rut/common/types.h"
#include "rut/runtime/epoch_pin.h"
#include <atomic>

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

    void acknowledge_tls_barrier() {
        if (tls_barrier_pending.load(std::memory_order_acquire))
            tls_barrier_pending.store(false, std::memory_order_release);
    }
    PinnedConfigSlot::Atomic pending_config{};
    std::atomic<OpaqueJitCode*> pending_jit{nullptr};
    std::atomic<PasswordGateway*> pending_password_gateway{nullptr};
    std::atomic<CaptureRing*> pending_capture{nullptr};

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
