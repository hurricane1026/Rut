#include "safecpp/async_ownership.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

using namespace safecpp;

namespace {

[[noreturn]] void fail(const char* expr, int line) {
    ::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    ::exit(1);
}

#define EXPECT(expr)               \
    do {                           \
        if (!(expr)) {             \
            fail(#expr, __LINE__); \
        }                          \
    } while (0)

const char* state_name(async_state s) {
    switch (s) {
        case async_state::Idle:
            return "Idle";
        case async_state::Submitting:
            return "Submitting";
        case async_state::Submitted:
            return "Submitted";
        case async_state::CancelRequested:
            return "CancelRequested";
        case async_state::Completed:
            return "Completed";
    }
    return "Unknown";
}

class TraceRecorder {
    FILE* out_ = nullptr;

public:
    TraceRecorder() = default;
    explicit TraceRecorder(const char* path) {
        if (!path) return;
        out_ = ::fopen(path, "wb");
        EXPECT(out_ != nullptr);
        ::fprintf(
            out_,
            "# action\targ0\targ1\tslot_id\tstate\tgen\tin_flight\tactive_users\tclosing\tcompletion_observed\n");
    }

    ~TraceRecorder() {
        if (out_) ::fclose(out_);
    }

    TraceRecorder(const TraceRecorder&) = delete;
    TraceRecorder& operator=(const TraceRecorder&) = delete;

    void record(const char* action, u64 arg0, u64 arg1, const async_slot& slot) {
        if (!out_) return;
        const bool comp_obs = slot.state() == async_state::Completed;
        ::fprintf(out_, "%s\t%llu\t%llu\t%llu\t%s\t%llu\t%s\t%u\t%s\t%s\n", action,
                  static_cast<unsigned long long>(arg0), static_cast<unsigned long long>(arg1),
                  static_cast<unsigned long long>(slot.slot_id()), state_name(slot.state()),
                  static_cast<unsigned long long>(slot.generation()),
                  slot.is_in_flight() ? "true" : "false", static_cast<unsigned>(slot.active_users()),
                  slot.is_closing() ? "true" : "false", comp_obs ? "true" : "false");
    }
};

// Two distinct backend models exercised against the exact same observable async_slot contract:
//   1. ProactorBackend (io_uring style: submission queue + completion queue + async cancel race)
//   2. ReactorBackend (epoll style: armed readiness op + close/disarm + synchronous completion)
struct ProactorBackend {
    bool fail_next_submit = false;
    bool has_pending = false;
    u64 pending_slot = 0;
    u64 pending_gen = 0;
    bool cancel_sent = false;

    bool submit(async_slot& slot, TraceRecorder& trace) {
        auto ticket = slot.try_begin_submit();
        if (!ticket.is_valid()) return false;
        trace.record("SubmitStart", 0, 0, slot);
        if (fail_next_submit) {
            fail_next_submit = false;
            const bool ok = slot.on_submit_failed(static_cast<submission_ticket&&>(ticket));
            if (ok) trace.record("SubmitFail", 0, 0, slot);
            return ok;
        }
        has_pending = true;
        pending_slot = ticket.slot_id();
        pending_gen = ticket.generation();
        cancel_sent = false;
        const bool ok = slot.on_submit_ok(static_cast<submission_ticket&&>(ticket));
        if (ok) trace.record("SubmitSucceed", 0, 0, slot);
        return ok;
    }

    bool cancel(async_slot& slot, TraceRecorder& trace) {
        if (!slot.request_cancel()) {
            trace.record("CancelNoOp", 0, 0, slot);
            return false;
        }
        cancel_sent = true;
        trace.record("RequestCancel", 0, 0, slot);
        return true;
    }

    bool deliver_cqe(async_slot& slot, i32 res, TraceRecorder& trace) {
        if (!has_pending) return false;
        has_pending = false;
        completion_evidence ev(pending_slot, pending_gen, res, cancel_sent);
        const bool ok = slot.on_terminal_completion(ev);
        trace.record(ok ? "DeliverCompletion" : "RejectCompletion", ev.slot_id(), ev.generation(),
                     slot);
        return ok;
    }
};

struct ReactorBackend {
    bool fail_next_arm = false;
    bool armed = false;
    u64 armed_slot = 0;
    u64 armed_gen = 0;

    bool submit(async_slot& slot, TraceRecorder& trace) {
        auto ticket = slot.try_begin_submit();
        if (!ticket.is_valid()) return false;
        trace.record("SubmitStart", 0, 0, slot);
        if (fail_next_arm) {
            fail_next_arm = false;
            const bool ok = slot.on_submit_failed(static_cast<submission_ticket&&>(ticket));
            if (ok) trace.record("SubmitFail", 0, 0, slot);
            return ok;
        }
        armed = true;
        armed_slot = ticket.slot_id();
        armed_gen = ticket.generation();
        const bool ok = slot.on_submit_ok(static_cast<submission_ticket&&>(ticket));
        if (ok) trace.record("SubmitSucceed", 0, 0, slot);
        return ok;
    }

    bool cancel(async_slot& slot, TraceRecorder& trace) {
        if (!slot.request_cancel()) {
            trace.record("CancelNoOp", 0, 0, slot);
            return false;
        }
        trace.record("RequestCancel", 0, 0, slot);
        return true;
    }

    bool deliver_cqe(async_slot& slot, i32 res, TraceRecorder& trace) {
        if (!armed) return false;
        armed = false;
        completion_evidence ev(armed_slot, armed_gen, res,
                               slot.state() == async_state::CancelRequested);
        const bool ok = slot.on_terminal_completion(ev);
        trace.record(ok ? "DeliverCompletion" : "RejectCompletion", ev.slot_id(), ev.generation(),
                     slot);
        return ok;
    }
};

template <typename Backend>
void run_backend_contract_suite(Backend& backend, u64 slot_id, const char* trace_path) {
    TraceRecorder trace(trace_path);
    async_slot slot(slot_id);
    trace.record("Init", 0, 0, slot);
    EXPECT(slot.state() == async_state::Idle);
    EXPECT(slot.generation() == 1);

    // 1. Submission failure cleanly rolls back to Idle without leaking in-flight state.
    backend.fail_next_submit = true;
    EXPECT(backend.submit(slot, trace));
    EXPECT(slot.state() == async_state::Idle);
    EXPECT(!slot.is_in_flight());

    // 2. Normal submit -> cancel racing completion -> cannot recycle until completion arrives.
    EXPECT(backend.submit(slot, trace));
    EXPECT(slot.state() == async_state::Submitted);
    EXPECT(slot.is_in_flight());

    // Quiescent proof must fail while in flight.
    {
        auto p = slot.try_prove_quiescent();
        EXPECT(!p.is_valid());
        trace.record("RejectRecycle", slot.slot_id(), slot.generation(), slot);
    }

    // Cancellation request transitions Submitted -> CancelRequested; still NOT reclaimable!
    EXPECT(backend.cancel(slot, trace));
    EXPECT(slot.state() == async_state::CancelRequested);
    EXPECT(slot.is_in_flight());
    {
        auto p = slot.try_prove_quiescent();
        EXPECT(!p.is_valid());
        trace.record("RejectRecycle", slot.slot_id(), slot.generation(), slot);
    }

    // Hold two concurrent user leases across terminal completion.
    auto user1 = slot.try_acquire_user();
    EXPECT(user1.is_valid());
    trace.record("AcquireUser", 0, 0, slot);
    auto user2 = slot.try_acquire_user();
    EXPECT(user2.is_valid());
    trace.record("AcquireUser", 0, 0, slot);
    EXPECT(slot.active_users() == 2);

    // Deliver terminal completion.
    EXPECT(backend.deliver_cqe(slot, -125, trace));
    EXPECT(slot.state() == async_state::Completed);
    EXPECT(!slot.is_in_flight());
    EXPECT(slot.last_result() == -125);

    // Late cancel after completion is a safe no-op.
    EXPECT(!backend.cancel(slot, trace));

    // Duplicate completion for same generation is rejected.
    EXPECT(!slot.on_terminal_completion(completion_evidence(slot_id, 1, 0, false)));
    trace.record("RejectCompletion", slot_id, 1, slot);

    // Quiescent proof must still fail while active user leases are held!
    {
        auto p = slot.try_prove_quiescent();
        EXPECT(!p.is_valid());
        trace.record("RejectRecycle", slot.slot_id(), slot.generation(), slot);
    }

    // Release user leases; now quiescent proof succeeds and recycle advances generation.
    EXPECT(slot.release_user(static_cast<async_user_lease&&>(user1)));
    trace.record("ReleaseUser", 0, 0, slot);
    {
        auto p = slot.try_prove_quiescent();
        EXPECT(!p.is_valid());
        trace.record("RejectRecycle", slot.slot_id(), slot.generation(), slot);
    }
    EXPECT(slot.release_user(static_cast<async_user_lease&&>(user2)));
    trace.record("ReleaseUser", 0, 0, slot);
    EXPECT(slot.active_users() == 0);
    {
        const u64 prev_gen = slot.generation();
        auto p = slot.try_prove_quiescent();
        EXPECT(p.is_valid());
        EXPECT(slot.try_recycle(static_cast<quiescent_proof&&>(p)));
        trace.record("ProveQuiescentAndRecycle", slot_id, prev_gen, slot);
    }
    EXPECT(slot.state() == async_state::Idle);
    EXPECT(slot.generation() == 2);

    // 3. Close while in flight blocks new users/submissions until terminal completion & recycle.
    EXPECT(backend.submit(slot, trace));
    slot.request_close();
    trace.record("RequestClose", 0, 0, slot);
    // Idempotent second close.
    slot.request_close();
    trace.record("RequestClose", 0, 0, slot);
    EXPECT(slot.is_closing());
    EXPECT(slot.state() == async_state::CancelRequested);
    {
        auto blocked_user = slot.try_acquire_user();
        EXPECT(!blocked_user.is_valid());
    }
    // Stale generation-1 completion is rejected.
    EXPECT(!slot.on_terminal_completion(completion_evidence(slot_id, 1, 0, false)));
    trace.record("RejectCompletion", slot_id, 1, slot);
    EXPECT(backend.deliver_cqe(slot, 64, trace));
    {
        const u64 prev_gen = slot.generation();
        auto p = slot.try_prove_quiescent();
        EXPECT(p.is_valid());
        EXPECT(slot.try_recycle(static_cast<quiescent_proof&&>(p)));
        trace.record("ProveQuiescentAndRecycle", slot_id, prev_gen, slot);
    }
    EXPECT(slot.generation() == 3);
    EXPECT(!slot.is_closing());

    // 4. Recycling directly from Idle (quiescent, not closing) bumps generation safely.
    {
        const u64 prev_gen = slot.generation();
        auto p = slot.try_prove_quiescent();
        EXPECT(p.is_valid());
        EXPECT(slot.try_recycle(static_cast<quiescent_proof&&>(p)));
        trace.record("ProveQuiescentAndRecycle", slot_id, prev_gen, slot);
    }
    EXPECT(slot.generation() == 4);

    // 5. Close during Submitting leaves Submitted with closing=true; calling request_close()
    // again must transition Submitted -> CancelRequested before completion and recycle.
    {
        auto ticket = slot.try_begin_submit();
        EXPECT(ticket.is_valid());
        trace.record("SubmitStart", 0, 0, slot);
        EXPECT(slot.state() == async_state::Submitting);
        slot.request_close();
        trace.record("RequestClose", 0, 0, slot);
        EXPECT(slot.is_closing());
        EXPECT(slot.state() == async_state::Submitting);
        EXPECT(slot.on_submit_ok(static_cast<submission_ticket&&>(ticket)));
        trace.record("SubmitSucceed", 0, 0, slot);
        EXPECT(slot.is_closing());
        EXPECT(slot.state() == async_state::Submitted);
        // Repeated close on an already-closing Submitted slot requests cancellation.
        slot.request_close();
        trace.record("RequestClose", 0, 0, slot);
        EXPECT(slot.is_closing());
        EXPECT(slot.state() == async_state::CancelRequested);
        EXPECT(slot.is_in_flight());
        {
            auto p = slot.try_prove_quiescent();
            EXPECT(!p.is_valid());
            trace.record("RejectRecycle", slot.slot_id(), slot.generation(), slot);
        }
        const u64 prev_gen = slot.generation();
        EXPECT(slot.on_terminal_completion(completion_evidence(slot_id, prev_gen, -125, true)));
        trace.record("DeliverCompletion", slot_id, prev_gen, slot);
        auto p = slot.try_prove_quiescent();
        EXPECT(p.is_valid());
        EXPECT(slot.try_recycle(static_cast<quiescent_proof&&>(p)));
        trace.record("ProveQuiescentAndRecycle", slot_id, prev_gen, slot);
        EXPECT(slot.state() == async_state::Idle);
        EXPECT(slot.generation() == 5);
        EXPECT(!slot.is_closing());
    }
}

void test_cross_slot_proof_rejected(const char* trace_path) {
    TraceRecorder trace(trace_path);
    async_slot a(101);
    async_slot b(202);
    trace.record("Init", 0, 0, b);
    auto proof_a = a.try_prove_quiescent();
    EXPECT(proof_a.is_valid());
    // Proof minted for slot A must not recycle slot B.
    const u64 proof_slot = proof_a.slot_id();
    const u64 proof_gen = proof_a.generation();
    EXPECT(!b.try_recycle(static_cast<quiescent_proof&&>(proof_a)));
    trace.record("RejectRecycle", proof_slot, proof_gen, b);
    EXPECT(b.generation() == 1);

    // Wrong-slot completion evidence must be rejected by slot B.
    EXPECT(!b.on_terminal_completion(completion_evidence(101, 1, 0, false)));
    trace.record("RejectCompletion", 101, 1, b);
    EXPECT(b.state() == async_state::Idle);
}

void join_path(char* dst, size_t cap, const char* dir, const char* file) {
    const int n = ::snprintf(dst, cap, "%s/%s", dir, file);
    EXPECT(n > 0 && static_cast<size_t>(n) < cap);
}

}  // namespace

int main(int argc, char** argv) {
    const char* trace_dir = nullptr;
    if (argc == 3 && ::strcmp(argv[1], "--emit-trace-dir") == 0) {
        trace_dir = argv[2];
    } else if (argc != 1) {
        ::fprintf(stderr, "usage: %s [--emit-trace-dir DIR]\n", argv[0]);
        return 2;
    }

    char proactor_path[512] = {};
    char reactor_path[512] = {};
    char cross_slot_path[512] = {};
    if (trace_dir) {
        join_path(proactor_path, sizeof(proactor_path), trace_dir, "proactor.tsv");
        join_path(reactor_path, sizeof(reactor_path), trace_dir, "reactor.tsv");
        join_path(cross_slot_path, sizeof(cross_slot_path), trace_dir, "cross_slot.tsv");
    }

    ProactorBackend proactor;
    run_backend_contract_suite(proactor, 1, trace_dir ? proactor_path : nullptr);

    ReactorBackend reactor;
    TraceRecorder reactor_trace(trace_dir ? reactor_path : nullptr);
    async_slot slot(2);
    reactor_trace.record("Init", 0, 0, slot);
    reactor.fail_next_arm = true;
    EXPECT(reactor.submit(slot, reactor_trace));
    EXPECT(slot.state() == async_state::Idle);
    EXPECT(reactor.submit(slot, reactor_trace));
    EXPECT(reactor.cancel(slot, reactor_trace));
    EXPECT(reactor.deliver_cqe(slot, 128, reactor_trace));
    {
        const u64 prev_gen = slot.generation();
        auto proof = slot.try_prove_quiescent();
        EXPECT(proof.is_valid());
        EXPECT(slot.try_recycle(static_cast<quiescent_proof&&>(proof)));
        reactor_trace.record("ProveQuiescentAndRecycle", slot.slot_id(), prev_gen, slot);
    }
    EXPECT(slot.generation() == 2);

    test_cross_slot_proof_rejected(trace_dir ? cross_slot_path : nullptr);
    return 0;
}
