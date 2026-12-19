#pragma once

#include "rut/runtime/iouring_event_loop.h"

#ifdef __linux__
namespace rut {
// Synthetic queues exercise slot ownership without setting up a kernel ring.
struct IoUringStorageFixture {
    using Count = IoUringBackend::TokenSlot;

    [[nodiscard]] static auto submission_tail(const IoUringBackend& backend) {
        return backend.sq_tail ? __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE) : 0u;
    }

    [[nodiscard]] static auto init_slots(IoUringEventLoop& loop, Count capacity) {
        return loop.init_slot_storage(capacity);
    }
    static void destroy_slots(IoUringEventLoop& loop) { loop.destroy_slot_storage(); }
    [[nodiscard]] static auto init_sends(IoUringBackend& backend, Count capacity) {
        return backend.init_send_state_storage(capacity);
    }
    static void destroy_sends(IoUringBackend& backend) { backend.destroy_send_state_storage(); }
};
}  // namespace rut
#endif
