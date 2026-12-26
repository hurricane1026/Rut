#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/io_event.h"
#include "safecpp/checked_index_range.h"

namespace rut {

struct ConnectionBase;              // forward declaration for wait() signature
using Connection = ConnectionBase;  // alias (matches connection.h)

// Mock I/O backend for unit testing.
// Records all submitted operations, lets tests inject completions.
// No real sockets, no syscalls, fully deterministic.

struct MockOp {
    enum Type : u8 { Accept, Recv, Send, Connect, Cancel, PauseRecv, PauseUpstreamRecv };
    Type type;
    i32 fd;
    u32 conn_id;
    const u8* send_buf;
    u32 send_len;
};

struct MockBackend {
    // Mock backend: synchronous like epoll (no deferred reclamation).
    static constexpr bool kAsyncIo = false;

    // Recorded operations (submitted by event loop / callbacks)
    static constexpr u32 kMaxOps = 256;
    MockOp ops[kMaxOps];
    u32 op_count = 0;
    i32 timer_fd = -1;
    bool fail_connect = false;
    bool fail_upstream_recv = false;
    bool fail_upstream_send = false;
    bool fail_send = false;

    // Injected completions (fed back to event loop)
    static constexpr u32 kMaxEvents = 256;
    IoEvent pending[kMaxEvents];
    u32 pending_count = 0;

    core::Expected<void, Error> init(u32 /*shard_id*/, i32 /*listen_fd*/) {
        op_count = 0;
        pending_count = 0;
        timer_fd = -1;
        fail_connect = false;
        fail_upstream_recv = false;
        fail_upstream_send = false;
        fail_send = false;
        return {};
    }

    void add_accept() { record_op({MockOp::Accept, -1, 0, nullptr, 0}); }

    void cancel_accept() {}

    bool add_recv(i32 fd, u32 conn_id) {
        record_op({MockOp::Recv, fd, conn_id, nullptr, 0});
        return true;
    }

    bool add_recv_upstream(i32 fd, u32 conn_id, u32 /*upstream_episode*/ = 1) {
        if (fail_upstream_recv) return false;
        return add_recv(fd, conn_id);
    }

    bool add_send_upstream(
        i32 fd, u32 conn_id, const u8* buf, u32 len, u32 /*upstream_episode*/ = 1) {
        if (fail_upstream_send) return false;
        return add_send(fd, conn_id, buf, len);
    }

    bool add_send(i32 fd, u32 conn_id, const u8* buf, u32 len) {
        if (fail_send) return false;
        record_op({MockOp::Send, fd, conn_id, buf, len});
        return true;
    }

    bool add_connect(
        i32 fd, u32 conn_id, const void* /*addr*/, u32 /*len*/, u32 /*upstream_episode*/ = 1) {
        if (fail_connect) return false;
        record_op({MockOp::Connect, fd, conn_id, nullptr, 0});
        return true;
    }

    void pause_recv(u32 conn_id, bool /*preserve_send_interest*/ = false) {
        record_op({MockOp::PauseRecv, -1, conn_id, nullptr, 0});
    }

    void pause_upstream_recv(u32 conn_id, u32 /*upstream_episode*/ = 1) {
        record_op({MockOp::PauseUpstreamRecv, -1, conn_id, nullptr, 0});
    }

    u32 cancel(i32 fd,
               u32 conn_id,
               bool /*recv_armed*/ = false,
               bool /*send_armed*/ = false,
               bool /*upstream_recv_armed*/ = false,
               bool /*upstream_send_armed*/ = false,
               bool /*has_upstream*/ = false) {
        record_op({MockOp::Cancel, fd, conn_id, nullptr, 0});
        return 0;  // sync backend: no cancel CQEs to track
    }

    void shutdown() {}

    // --- Test helpers ---

    // Inject a completion event. Will be returned by next wait().
    void inject(IoEvent ev) {
        range_int<0, kMaxEvents> index;
        if (!index.try_set(pending_count)) return;
        index.at(pending) = ev;
        if (!try_add_to(&pending_count, 1u)) RUT_TRAP("mock event count overflow");
    }

    // Return injected events, then clear.
    // conns/max_conns match backend concept but unused in mock (no real recv).
    u32 wait(IoEvent* events, u32 max, Connection* /*conns*/ = nullptr, u32 /*max_conns*/ = 0) {
        if (pending_count > kMaxEvents) RUT_TRAP("invalid mock event count");
        u32 n = pending_count < max ? pending_count : max;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) {
            events[i.index()] = {};
            events[i.index()] = pending[i.index()];
        }
        // Shift remaining.
        if (!try_subtract_from(&pending_count, n)) RUT_TRAP("mock event count underflow");
        if (pending_count != 0) {
            size_t bytes = 0;
            if (mul_overflow(pending_count, sizeof(IoEvent), &bytes))
                RUT_TRAP("mock event byte count overflow");
            __builtin_memmove(pending, pending + n, bytes);
        }
        return n;
    }

    // Find last op of given type.
    const MockOp* last_op(MockOp::Type type) const {
        range_int<0, kMaxOps + 1> next;
        if (!next.try_set(op_count)) RUT_TRAP("invalid mock operation count");
        while (next.try_decrement()) {
            const auto index = next.index();
            if (ops[index].type == type) return &ops[index];
        }
        return nullptr;
    }

    // Count ops of given type.
    u32 count_ops(MockOp::Type type) const {
        if (op_count > kMaxOps) RUT_TRAP("invalid mock operation count");
        u32 n = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < op_count; ++i) {
            if (ops[i.index()].type == type && !try_add_to(&n, 1u))
                RUT_TRAP("mock matching operation count overflow");
        }
        return n;
    }

    void clear_ops() { op_count = 0; }

private:
    void record_op(MockOp op) {
        range_int<0, kMaxOps> index;
        if (!index.try_set(op_count)) return;
        index.at(ops) = op;
        if (!try_add_to(&op_count, 1u)) RUT_TRAP("mock operation count overflow");
    }
};

}  // namespace rut
