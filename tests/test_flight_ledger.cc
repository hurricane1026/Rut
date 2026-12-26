#include "../testing/posix.h"
#include "completion_dispatch_fixture.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/flight_ledger.h"
#include "safecpp/checked_index_range.h"
#ifdef __linux__
#include "iouring_storage_fixture.h"
#include "rut/common/mapped_unique.h"
#include "rut/runtime/iouring_event_loop.h"

#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "test.h"

#include <errno.h>

namespace rut {
struct FlightLedgerFixture {
    [[nodiscard]] static QuiescentProof prove(i64 slot, const FlightQuiescenceInput& input) {
        return FlightLedger::try_prove_quiescent(slot, input);
    }
    [[nodiscard]] static bool debit(decltype(Connection::pending_ops)& pending, bool& quarantined) {
        return FlightLedger::consume_owned_op(&pending, &quarantined);
    }

#ifdef __linux__
    [[nodiscard]] static IoUringBackend::EventCount harvest(IoUringEventLoop& loop,
                                                            IoEvent* events,
                                                            IoUringBackend::EventCount capacity) {
        return loop.backend.wait_owned(IoUringBackend::BatchAccess{loop.backend},
                                       events,
                                       capacity,
                                       loop.conns,
                                       loop.slots_initialized,
                                       false);
    }
#endif
    template <typename Conn>
    static void record_submission(Conn& conn, i64 count = 1) {
        FlightLedger::record_submission(conn, count);
    }
    static bool record_connect(Connection& conn, u8 aux) {
        return conn.connect_flight.record(1, aux);
    }
};
}  // namespace rut

using namespace rut;

namespace {

struct MockAsyncBackend {
    static constexpr bool kAsyncIo = true;

    [[nodiscard]] core::Expected<void, Error> init(i64, i64, i64) { return {}; }
    void shutdown() {}
    [[nodiscard]] bool add_accept(i64) { return true; }
    [[nodiscard]] bool add_recv(i64, i64) { return true; }
    [[nodiscard]] bool add_send(i64, i64, const u8*, i64) { return true; }
    [[nodiscard]] bool add_connect(i64, i64, const void*, i64) { return true; }
    [[nodiscard]] bool add_send_upstream(i64, i64, const u8*, i64) { return true; }
    [[nodiscard]] bool add_recv_upstream(i64, i64) { return true; }
    [[nodiscard]] decltype(Connection::pending_ops) cancel(i64, i64, bool, bool, bool, bool, bool) {
        return 0;
    }
    [[nodiscard]] i64 wait(IoEvent*, i64) { return 0; }
};

[[nodiscard]] i64 consume_proof_for_test(RUT_CONSUME_PARAM QuiescentProof&& proof) {
    return proof.consume();
}

#ifdef __linux__
struct ScopedIoUringLoop {
    IoUringEventLoop* loop = nullptr;

    ScopedIoUringLoop() = default;
    ScopedIoUringLoop(const ScopedIoUringLoop&) = delete;
    [[nodiscard]] ScopedIoUringLoop& operator=(const ScopedIoUringLoop&) = delete;

    [[nodiscard]] bool init() {
        void* mem = mmap(nullptr,
                         sizeof(IoUringEventLoop),
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS,
                         -1,
                         0);
        if (mem == MAP_FAILED) return false;
        loop = new (mem) IoUringEventLoop();
        auto res = loop->init(0, -1, 0, 32);
        if (!res) {
            loop->~IoUringEventLoop();
            munmap(mem, sizeof(IoUringEventLoop));
            loop = nullptr;
            return false;
        }
        return true;
    }

    ~ScopedIoUringLoop() {
        if (loop) {
            loop->shutdown();
            loop->~IoUringEventLoop();
            munmap(loop, sizeof(IoUringEventLoop));
            loop = nullptr;
        }
    }
};
#endif

}  // namespace

TEST(flight_ledger, every_single_kernel_ownership_barrier_blocks_quiescence) {
    const FlightQuiescenceInput clean{};
    CHECK(clean.is_quiescent());

    {
        QuiescentProof proof = FlightLedgerFixture::prove(7, clean);
        if (!proof) {
            FAIL("expected clean snapshot to mint QuiescentProof");
        } else {
            const i64 expected_slot = 7;
            CHECK_EQ(consume_proof_for_test(proof.transfer()), expected_slot);
        }
    }

    auto expect_blocked = [&](const FlightQuiescenceInput& input) {
        CHECK_FALSE(input.is_quiescent());
        QuiescentProof proof = FlightLedgerFixture::prove(7, input);
        if (proof) {
            proof.dismiss();
            FAIL("expected kernel-owned barrier to block QuiescentProof");
        }
    };

    {
        FlightQuiescenceInput in = clean;
        in.pending_ops = 1;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.send_slice_borrowed = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.upstream_flight_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.handler_timer_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.recv_close_cancel_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.recv_target_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.recv_pause_cancel_pending = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.batch_reuse_pinned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.upstream_retirement_active = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.upstream_retirement_has_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.upstream_close_has_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.chain_direct_recv_active = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.relay_has_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.response_read_timer_neutral = false;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.deadline_send_close_has_owned = true;
        expect_blocked(in);
    }
    {
        FlightQuiescenceInput in = clean;
        in.flight_accounting_quarantined = true;
        expect_blocked(in);
    }
    {
        QuiescentProof negative = FlightLedgerFixture::prove(-1, clean);
        if (negative) {
            negative.dismiss();
            FAIL("expected negative slot index to fail QuiescentProof");
        }
    }
}

TEST(flight_ledger, consume_owned_op_quarantines_fail_closed_on_underflow) {
    decltype(Connection::pending_ops) pending = 2;
    bool quarantined = false;

    constexpr i64 kZero = 0;
    constexpr i64 kOne = 1;
    CHECK(FlightLedgerFixture::debit(pending, quarantined));
    CHECK_EQ(range_int{pending}.value(), kOne);
    CHECK_FALSE(quarantined);

    CHECK(FlightLedgerFixture::debit(pending, quarantined));
    CHECK_EQ(range_int{pending}.value(), kZero);
    CHECK_FALSE(quarantined);

    // Underflow must not wrap and must fail-closed quarantine the slot.
    CHECK_FALSE(FlightLedgerFixture::debit(pending, quarantined));
    CHECK_EQ(range_int{pending}.value(), kZero);
    CHECK(quarantined);
}

TEST(flight_ledger, connection_accounting_conserves_batches_and_quarantines_underflow) {
    Connection conn{};
    const auto complete = [&conn]() {
        CompletionDispatchFixture flight(IoEvent{.conn_id = conn.id, .type = IoEventType::Recv});
        return FlightLedger::consume_completion(conn, flight.claim(conn));
    };
    FlightLedgerFixture::record_submission(conn, 0);
    CHECK_EQ(conn.pending_ops, 0u);
    FlightLedgerFixture::record_submission(conn);
    FlightLedgerFixture::record_submission(conn, 2);
    CHECK_EQ(conn.pending_ops, 3u);
    CHECK(complete());
    CHECK(complete());
    CHECK(complete());
    CHECK_EQ(conn.pending_ops, 0u);
    CHECK_FALSE(conn.flight_accounting_quarantined);
    CHECK_FALSE(complete());
    CHECK(conn.flight_accounting_quarantined);
    CHECK_EQ(conn.pending_ops, 0u);
}

TEST(flight_ledger, same_dispatch_cannot_retire_two_operations) {
    Connection conn{};
    FlightLedgerFixture::record_submission(conn, 2);
    conn.send_armed = true;
    CompletionDispatchFixture flight(IoEvent{.conn_id = conn.id, .type = IoEventType::Send});
    CHECK(FlightLedger::consume_completion(conn, flight.claim(conn)));
    CHECK_FALSE(FlightLedger::consume_completion(conn, flight.claim(conn)));
    CHECK_EQ(conn.pending_ops, 1u);
    CHECK(conn.flight_accounting_quarantined);
}

TEST(flight_ledger, send_proofs_distinguish_live_target_close_target_and_cancel) {
    constexpr bool cases[] = {false, true};
    for (const bool closing : cases) {
        Connection conn{};
        conn.response_read_deadline_send_generation = 7;
        conn.send_armed = !closing;
        conn.response_read_deadline_send_close_generation = closing ? 7 : 0;
        conn.response_read_deadline_send_close_target_owned = closing;
        conn.response_read_deadline_send_close_cancel_owned = closing;
        FlightLedgerFixture::record_submission(conn, 3);
        IoEvent event{.conn_id = conn.id, .type = IoEventType::Send};
        event.non_upstream_generation = 7;
        CompletionDispatchFixture target(event);
        CompletionDispatchFixture replay(event);
        auto duplicate = replay.claim(conn);
        CHECK(FlightLedger::consume_completion(conn, target.claim(conn)));
        CHECK_FALSE(conn.send_armed);
        CHECK_FALSE(conn.response_read_deadline_send_close_target_owned);
        CHECK_EQ(conn.response_read_deadline_send_close_cancel_owned, closing);
        CHECK_FALSE(FlightLedger::consume_completion(conn, duplicate.transfer()));
        CHECK_EQ(conn.pending_ops, 2u);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, upstream_pause_cannot_debit_a_different_episode_or_generation) {
    constexpr bool cases[] = {false, true};
    for (const bool closing : cases) {
        Connection conn{};
        conn.upstream_episode = 8;
        conn.upstream_close_episode = closing ? 7 : 0;
        conn.upstream_recv_pause_generation = 3;
        conn.upstream_recv_pause_cancel_pending = !closing;
        conn.upstream_close_pause_cancel_owned = closing;
        FlightLedgerFixture::record_submission(conn, 2);
        IoEvent event{
            .conn_id = conn.id, .type = IoEventType::UpstreamRecv, .aux = kPauseCancelAux};
        event.upstream_episode = closing ? 7 : 8;
        event.pause_generation = 3;
        CompletionDispatchFixture flight(event);
        auto proof = flight.claim(conn);
        if (closing)
            conn.upstream_close_episode = 9;
        else
            conn.upstream_recv_pause_generation = 4;
        CHECK_FALSE(FlightLedger::consume_completion(conn, proof.transfer()));
        CHECK_EQ(conn.pending_ops, 2u);
        CHECK_EQ(conn.upstream_close_pause_cancel_owned, closing);
        CHECK_EQ(conn.upstream_recv_pause_cancel_pending, !closing);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, relay_cancel_cannot_retire_a_target_or_replay) {
    constexpr bool cases[] = {false, true};
    for (const bool read : cases) {
        Connection conn{};
        auto& relay = conn.relay_owner;
        relay.phase = read ? RelayPhase::Reading : RelayPhase::Writing;
        relay.upstream_episode = 7;
        relay.read_armed = relay.read_cancel_owned = read;
        relay.write_armed = relay.write_cancel_owned = !read;
        FlightLedgerFixture::record_submission(conn, 2);
        IoEvent event{.conn_id = conn.id,
                      .type = read ? IoEventType::RelayRead : IoEventType::RelayWrite,
                      .aux = kUpstreamRetirementCancelAux,
                      .upstream_episode = 7};
        CompletionDispatchFixture cancel(event);
        REQUIRE(FlightLedger::consume_completion(conn, cancel.claim(conn)));
        CHECK_FALSE(relay.read_cancel_owned || relay.write_cancel_owned);
        CompletionDispatchFixture replay(event);
        CHECK_FALSE(FlightLedger::consume_completion(conn, replay.claim(conn)));
        CHECK_EQ(conn.pending_ops, 1u);
        CHECK_EQ(relay.read_armed, read);
        CHECK_EQ(relay.write_armed, !read);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, invalid_completion_preserves_count) {
    const IoEvent events[] = {
        {.conn_id = 1, .type = IoEventType::Send},
        {.conn_id = 0, .type = IoEventType::Recv, .more = 1},
        {.conn_id = 0, .type = IoEventType::Recv, .pause_generation = 1},
        {.conn_id = 0, .type = IoEventType::Recv, .aux = kUpstreamCloseCancelAux},
        {.conn_id = 0,
         .type = IoEventType::Recv,
         .aux = kPauseCancelAux,
         .non_upstream_generation = 1},
        {.conn_id = 0, .type = IoEventType::ResponseReadTimer},
        {.conn_id = 0, .type = IoEventType::Accept},
        {.conn_id = 0, .type = IoEventType::Timeout},
    };
    for (const auto& event : events) {
        Connection conn{};
        conn.id = 0;
        conn.recv_pause_cancel_pending = true;
        FlightLedgerFixture::record_submission(conn);
        CompletionDispatchFixture flight(event);
        CHECK_FALSE(FlightLedger::consume_completion(conn, flight.claim(conn)));
        CHECK_EQ(conn.pending_ops, 1u);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, recv_and_pause_claims_cannot_replay_across_dispatches) {
    constexpr bool cases[] = {false, true};
    for (const bool pause : cases) {
        Connection conn{};
        conn.recv_generation = 7;
        conn.recv_pause_generation = 7;
        conn.recv_armed = true;
        conn.recv_pause_cancel_pending = true;
        FlightLedgerFixture::record_submission(conn, 2);
        IoEvent event{.conn_id = conn.id, .type = IoEventType::Recv};
        if (pause) {
            event.aux = kPauseCancelAux;
            event.pause_generation = conn.recv_pause_generation;
        } else {
            event.non_upstream_generation = conn.recv_generation;
        }
        CompletionDispatchFixture first(event);
        CompletionDispatchFixture replay(event);
        auto proof = first.claim(conn);
        CHECK(FlightLedger::consume_completion(conn, proof.transfer()));
        CHECK_FALSE(FlightLedger::consume_completion(conn, replay.claim(conn)));
        CHECK_EQ(conn.pending_ops, 1u);
        CHECK_EQ(conn.recv_armed, pause);
        CHECK_EQ(conn.recv_pause_cancel_pending, !pause);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, later_submission_cannot_validate_an_unowned_claim) {
    constexpr bool cases[] = {false, true};
    for (const bool pending : cases) {
        Connection conn{};
        if (pending) FlightLedgerFixture::record_submission(conn);
        IoEvent event{.conn_id = conn.id, .type = IoEventType::Recv};
        if (pending) event.non_upstream_generation = 1;
        CompletionDispatchFixture flight(event);
        auto proof = flight.claim(conn);

        // Either the counter or the matching generation only becomes live now.
        if (!pending) FlightLedgerFixture::record_submission(conn);
        conn.recv_generation = event.non_upstream_generation;
        conn.recv_armed = true;
        CHECK_FALSE(FlightLedger::consume_completion(conn, proof.transfer()));
        CHECK_EQ(conn.pending_ops, 1u);
        CHECK(conn.recv_armed);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, recv_proof_preserves_identity_until_consumption) {
    constexpr bool cases[] = {false, true};
    for (const bool pause : cases) {
        Connection conn{};
        conn.recv_generation = 1;
        conn.recv_pause_generation = 1;
        conn.recv_armed = true;
        conn.recv_pause_cancel_pending = true;
        FlightLedgerFixture::record_submission(conn, 2);
        IoEvent event{.conn_id = conn.id, .type = IoEventType::Recv};
        if (pause) {
            event.aux = kPauseCancelAux;
            event.pause_generation = conn.recv_pause_generation;
        } else {
            event.non_upstream_generation = conn.recv_generation;
        }
        CompletionDispatchFixture flight(event);
        auto proof = flight.claim(conn);
        conn.recv_generation = 2;
        conn.recv_pause_generation = 2;
        CHECK_FALSE(FlightLedger::consume_completion(conn, proof.transfer()));
        CHECK_EQ(conn.pending_ops, 2u);
        CHECK(conn.recv_armed);
        CHECK(conn.recv_pause_cancel_pending);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, state_model_handles_out_of_order_cancel_and_sq_full_retry) {
    constexpr i64 kZero = 0;
    constexpr i64 kTwo = 2;
    constexpr i64 kThree = 3;
    constexpr i64 kFive = 5;
    FlightStateModel s{};
    s = s.step(FlightAction::SubmitRecv);
    s = s.step(FlightAction::SubmitSend);
    s = s.step(FlightAction::SubmitUpstream);
    s = s.step(FlightAction::ArmTimer);
    s = s.step(FlightAction::PinBatch);
    CHECK_EQ(s.pending_ops.value(), kThree);
    CHECK_FALSE(s.is_quiescent());

    // Multishot F_MORE keeps Recv in flight and pending_ops unchanged.
    s = s.step(FlightAction::RecvMoreCqe);
    CHECK_EQ(s.pending_ops.value(), kThree);

    // Close with mixed SQ availability: Recv/Send cancel SQ ok, Upstream SQ full.
    s = s.step(FlightAction::BeginClose);
    s = s.step(FlightAction::CancelRecvSqOk);
    s = s.step(FlightAction::CancelSendSqOk);
    s = s.step(FlightAction::CancelUpstreamSqFull);
    CHECK_EQ(s.pending_ops.value(), kFive);
    CHECK_FALSE(s.is_quiescent());

    // Cancel arrives before target on Recv; target arrives before cancel on Send.
    s = s.step(FlightAction::CancelRecvCqe);
    CHECK_FALSE(s.is_quiescent());
    s = s.step(FlightAction::SendFinalCqe);
    // Send cancel still owns deadline_send_close -> must remain non-quiescent.
    CHECK_FALSE(s.is_quiescent());
    // Target completes on Upstream while cancel retry was queued -> retry retired.
    s = s.step(FlightAction::UpstreamFinalCqe);
    CHECK_EQ(s.cancel_retry_mask, u8{0});
    CHECK_EQ(s.pending_ops.value(), kTwo);
    CHECK_FALSE(s.is_quiescent());

    // Duplicate/stale completions are idempotent no-ops.
    s = s.step(FlightAction::UpstreamFinalCqe);
    s = s.step(FlightAction::CancelRecvCqe);
    CHECK_EQ(s.pending_ops.value(), kTwo);

    s = s.step(FlightAction::RecvFinalCqe);
    s = s.step(FlightAction::CancelSendCqe);
    CHECK_EQ(s.pending_ops.value(), kZero);
    // Still blocked by independent timer and batch reuse pin.
    CHECK_FALSE(s.is_quiescent());

    s = s.step(FlightAction::TimerDrainCqe);
    CHECK_FALSE(s.is_quiescent());

    s = s.step(FlightAction::UnpinBatch);
    CHECK(s.is_quiescent());
}

TEST(flight_ledger, state_model_drains_six_owned_targets_and_cancels) {
    FlightStateModel state{};
    const FlightAction submit_and_cancel[] = {
        FlightAction::SubmitRecv,
        FlightAction::SubmitSend,
        FlightAction::SubmitUpstream,
        FlightAction::BeginClose,
        FlightAction::CancelRecvSqOk,
        FlightAction::CancelSendSqOk,
        FlightAction::CancelUpstreamSqFull,
        FlightAction::RetryCancelUpstream,
    };
    for (const auto action : submit_and_cancel) state = state.step(action);
    REQUIRE_EQ(state.pending_ops.value(), 6);
    CHECK_EQ(state.expected_pending_ops(), 6);
    CHECK_EQ(state.cancel_retry_mask, u8{0});
    CHECK_FALSE(state.is_quiescent());

    struct Completion {
        FlightAction action;
        i64 remaining;
    };
    const Completion completions[] = {
        {FlightAction::CancelRecvCqe, 5},
        {FlightAction::SendFinalCqe, 4},
        {FlightAction::UpstreamFinalCqe, 3},
        {FlightAction::RecvFinalCqe, 2},
        {FlightAction::CancelUpstreamCqe, 1},
        {FlightAction::CancelSendCqe, 0},
    };
    for (const auto& completion : completions) {
        state = state.step(completion.action);
        CHECK_EQ(state.pending_ops.value(), completion.remaining);
        CHECK_EQ(state.expected_pending_ops(), completion.remaining);
        CHECK_FALSE(state.quarantined);
    }
    CHECK(state.is_quiescent());
}

TEST(flight_ledger, full_three_lane_exhaustive_state_space_proof) {
    CHECK(verify_flight_state_model_bfs<true>());
}

TEST(flight_ledger, event_loop_reclaim_slot_refuses_nonzero_pending_ops_and_quarantine) {
    EventLoop<MockAsyncBackend> loop{};
    REQUIRE(loop.init(0, -1, 0, 8).has_value());

    Connection* c = loop.alloc_conn();
    REQUIRE(c != nullptr);
    const auto cid = c->id;
    const i64 slices_before_free = range_int{loop.pool.in_use()}.value();
    const i64 free_before = range_int{loop.free_top}.value();

    constexpr i64 kZero = 0;
    constexpr i64 kOne = 1;
    // Defer reclamation with pending_ops = 1.
    c->pending_ops = 1;
    loop.free_conn(*c);
    CHECK_EQ(range_int{loop.pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop.free_top}.value(), free_before);
    CHECK(loop.conns[cid].recv_slice.data() != nullptr);
    CHECK(loop.conns[cid].send_slice.data() != nullptr);

    // Direct reclaim_slot() while pending_ops > 0 MUST refuse reclamation.
    loop.reclaim_slot(cid);
    CHECK_EQ(range_int{loop.pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop.pool.in_use()}.value(), slices_before_free);
    CHECK(loop.conns[cid].recv_slice.data() != nullptr);

    // Fail-closed quarantine blocks reclamation even when pending_ops == 0.
    loop.conns[cid].pending_ops = 0;
    loop.conns[cid].flight_accounting_quarantined = true;
    loop.reclaim_slot(cid);
    loop.reclaim_pending();
    CHECK_EQ(range_int{loop.pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop.pool.in_use()}.value(), slices_before_free);
    CHECK(loop.conns[cid].recv_slice.data() != nullptr);

    // Clear quarantine for clean loop teardown verification.
    loop.conns[cid].flight_accounting_quarantined = false;
    loop.reclaim_slot(cid);
    CHECK_EQ(range_int{loop.pending_free_count}.value(), kZero);
    CHECK_EQ(range_int{loop.free_top}.value(), test::checked_test_sum<i64>(free_before, 1));
    CHECK(loop.conns[cid].recv_slice.data() == nullptr);
    CHECK(loop.conns[cid].send_slice.data() == nullptr);

    loop.shutdown();
}

#ifdef __linux__
// A separate call boundary hides the alias from Clang's local capability check.
static void open_batch_reader(IoUringEventLoop& loop) {
    IoUringEventLoop::CompletionBatch other(loop);
}

using StorageAction = void (*)(IoUringEventLoop&);
static constexpr StorageAction storage_conflicts[] = {
    [](IoUringEventLoop& owner) { IoUringStorageFixture::destroy_slots(owner); },
    [](IoUringEventLoop& owner) { IoUringStorageFixture::destroy_sends(owner.backend); },
    [](IoUringEventLoop& owner) { owner.~IoUringEventLoop(); },
    [](IoUringEventLoop& owner) { owner.backend.~IoUringBackend(); },
    [](IoUringEventLoop& owner) {
        [[maybe_unused]] auto result = IoUringStorageFixture::init_slots(owner, 32);
    },
    [](IoUringEventLoop& owner) {
        [[maybe_unused]] auto result = IoUringStorageFixture::init_sends(owner.backend, 32);
    },
};

static void check_storage_trap(rut::test::TestCase* _tc,
                               IoUringEventLoop& loop,
                               StorageAction conflict) {
    const pid_t child = fork();
    if (child == 0) {
        const rlimit no_core{};
        if (setrlimit(RLIMIT_CORE, &no_core) != 0) _exit(2);
        conflict(loop);
        _exit(0);
    }
    REQUIRE(child > 0);
    int status = 0;
    REQUIRE_EQ(waitpid(child, &status, 0), child);
    REQUIRE(rut::test::is_signaled_wait_status(status));
    CHECK(WTERMSIG(status) == SIGILL || WTERMSIG(status) == SIGTRAP);
}

TEST(flight_ledger, submission_cursor_wraps_across_zero) {
    IoUringPosition cursor{UINT32_MAX};
    CHECK_EQ(cursor.distance_to(1), 2u);
    CHECK_EQ(cursor.slot(63), 63u);
    ++cursor;
    CHECK_EQ(cursor.slot(63), 0u);
    ++cursor;
    CHECK(cursor == IoUringPosition{1});
}

TEST(flight_ledger, scheduler_inspects_a_bounded_cq_prefix_without_consuming_it) {
    IoUringPosition head{UINT32_MAX};
    auto tail = head.advanced_by(32);
    IoUringBackend::EventCount mask = 63;
    io_uring_cqe entries[64]{};
    auto mapped = make_mapped<IoUringEventLoop>();
    REQUIRE(mapped != nullptr);
    auto& loop = *mapped;
    CHECK_FALSE(loop.has_ordinary_cq_work());
    REQUIRE(IoUringStorageFixture::init_slots(loop, 32).has_value());
    loop.initialize_slots_to(1);
    auto& conn = loop.conns[0];
    conn.upstream_episode = 7;
    conn.relay_owner.upstream_episode = 7;
    conn.relay_owner.phase = RelayPhase::Reading;
    conn.relay_owner.read_armed = true;
    const auto token = encode_upstream_event_token({0, IoEventType::RelayRead, 7, 0});
    for (auto& entry : entries) entry.user_data = token;
    auto& backend = loop.backend;
    backend.cq_head = &head.value;
    backend.cq_tail = &tail.value;
    backend.cq_ring_mask = &mask;
    backend.cq_ring_entries = 64;
    backend.cq_entries = entries;

    CHECK_FALSE(loop.has_ordinary_cq_work());
    CHECK_EQ(loop.study_cq_entries, 32u);
    CHECK_EQ(backend.cq_unharvested(), 32u);
    tail = head.advanced_by(33);
    CHECK(loop.has_ordinary_cq_work());
    CHECK_EQ(loop.study_cq_entries, 64u);
    tail = head.advanced_by(65);
    CHECK(loop.has_ordinary_cq_work());
    CHECK_EQ(loop.study_cq_entries, 64u);
    tail = head.advanced_by(2);
    entries[0].res = -ECANCELED;
    CHECK(loop.has_ordinary_cq_work());
    CHECK_EQ(loop.study_cq_entries, 66u);
    CHECK_EQ(entries[0].res, -ECANCELED);
    CHECK_EQ(entries[0].user_data, token);
    CHECK_EQ(head.value, UINT32_MAX);
    CHECK_EQ(backend.cq_unharvested(), 2u);
    IoUringStorageFixture::destroy_slots(loop);
}

TEST(flight_ledger, live_ring_owns_storage_between_completion_readers) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    for (auto conflict : storage_conflicts) check_storage_trap(_tc, loop, conflict);
    loop.shutdown();
    CHECK_FALSE(loop.backend.provided_buffer_id_valid(0));
    CHECK_FALSE(loop.backend.provided_buffer_id_valid(kLargeProvidedBufIdBase));
    CHECK_EQ(loop.backend.cq_unharvested(), 0u);
    CHECK_FALSE(loop.has_ordinary_cq_work());
    CHECK_EQ(loop.backend.sq_available(), 0u);
    CHECK_FALSE(loop.backend.sq_has_room());
    REQUIRE(IoUringStorageFixture::init_slots(loop, 32).has_value());
    IoUringStorageFixture::destroy_slots(loop);
}

TEST(flight_ledger, shutdown_drains_kernel_work_and_withdraws_queued_send_after_error) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    auto& backend = loop.backend;
    auto* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    using SocketFd = decltype(io_uring_sqe::fd);  // RUT_32BIT: ABI socketpair descriptors.
    SocketFd peers[2]{};
    REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, peers), 0);
    conn->fd = peers[0];
    auto recv = backend.submit_recv(*conn, false, 0);
    if (!recv) {
        FAIL("failed to arm multishot receive");
        return;
    }
    recv.record(*conn);
    REQUIRE(loop.arm_throttle_timer(*conn, 60'000'000'000ull));
    REQUIRE(backend.flush_pending_nonblocking());
    REQUIRE_EQ(backend.pending, 0u);
    REQUIRE(loop.submit_send_raw(*conn, conn->send_buf.data(), 1));
    REQUIRE_EQ(backend.pending, 1u);

    // Keep a second descriptor open so closing the original cannot cancel
    // the receive on our behalf. Teardown must work even after a sticky error.
    const auto duplicate = dup(backend.ring_fd);
    REQUIRE(duplicate >= 0);
    backend.fatal_error.store(EPROTO, std::memory_order_release);
    loop.shutdown();
    CHECK_EQ(backend.pending, 0u);
    CHECK_EQ(backend.ring_fd, -1);
    char byte = 'x';
    CHECK_EQ(::recv(peers[1], &byte, 1, MSG_DONTWAIT), -1);
    CHECK_EQ(errno, EAGAIN);
    CHECK_EQ(::send(peers[1], &byte, 1, MSG_NOSIGNAL), 1);
    CHECK_EQ(::recv(peers[0], &byte, 1, MSG_DONTWAIT), 1);
    close(duplicate);
    close(peers[0]);
    close(peers[1]);
}

TEST(flight_ledger, completion_reader_excludes_aliases_until_scope_exit) {
    // Reader exclusion does not require kernel io_uring support.
    auto mapped = make_mapped<IoUringEventLoop>();
    REQUIRE(mapped != nullptr);
    auto& loop = *mapped;
    {
        IoUringEventLoop::CompletionBatch batch(loop);
        const StorageAction conflicts[] = {
            open_batch_reader,
            [](IoUringEventLoop& owner) { owner.shutdown(); },
            [](IoUringEventLoop& owner) { owner.backend.shutdown(); },
            [](IoUringEventLoop& owner) { [[maybe_unused]] auto result = owner.init(0, -1); },
            [](IoUringEventLoop& owner) {
                [[maybe_unused]] auto result = owner.backend.init(0, -1);
            },
        };
        for (auto conflict : conflicts) check_storage_trap(_tc, loop, conflict);
        for (auto conflict : storage_conflicts) check_storage_trap(_tc, loop, conflict);
    }
    open_batch_reader(loop);
}

TEST(flight_ledger, completion_batch_reuses_storage_after_failure_and_empty_wait) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    IoUringEventLoop::CompletionBatch batch(loop);
    loop.backend.fatal_error.store(EPROTO, std::memory_order_release);
    CHECK_EQ(batch.wait(false, 0), 0u);
    batch.discard_failed();
    loop.backend.fatal_error.store(0, std::memory_order_release);
    // A successful wait with no CQEs still has end-of-batch work to run.
    loop.study_inside_cq = true;
    const auto count = batch.wait(false, 0);
    if (loop.backend.failure_code()) {
        batch.discard_failed();
        FAIL("empty wait failed");
        return;
    }
    batch.dispatch();
    CHECK_EQ(count, 0u);
    CHECK_FALSE(loop.study_inside_cq);
}

TEST(flight_ledger, owned_wait_discards_untagged_operations_before_copy_or_accounting) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    const auto id = conn->id;
    conn->upstream_episode = 7;
    // Keep an unrelated count live on a fresh slot. Zero must not match zero.
    FlightLedgerFixture::record_submission(*conn);
    const auto returned = __atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE);
    const auto sq_tail = __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE);
    const auto pending = backend.pending;
    backend.pending = 0;
    auto inject = [&](decltype(io_uring_cqe::user_data) token,
                      decltype(io_uring_cqe::flags) flags = 0) {
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = token;
        cqe.res = 1;
        cqe.flags = flags;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
    };
    inject(encode_non_upstream_user_data({id, IoEventType::Recv, 0}), IORING_CQE_F_BUFFER);
    inject(encode_non_upstream_user_data({id, IoEventType::Recv, kDownstreamCloseCancelAux}));
    inject(encode_non_upstream_user_data({id, IoEventType::Recv, kPauseCancelAux}));
    inject(encode_non_upstream_user_data({id, IoEventType::Send, 0}));
    inject(encode_non_upstream_user_data({id, IoEventType::Send, kNonUpstreamSendCancelBit}));
    inject(encode_upstream_event_token({id, IoEventType::UpstreamRecv, 7}),
           IORING_CQE_F_BUFFER | (1u << IORING_CQE_BUFFER_SHIFT));
    inject(encode_upstream_event_token({id, IoEventType::UpstreamRecv, 7, kPauseCancelAux}));
    inject(encode_upstream_event_token({id, IoEventType::UpstreamConnect, 7}));
    inject(encode_upstream_event_token({id, IoEventType::UpstreamSend, 7}));
    IoEvent events[9]{};
    CHECK_EQ(FlightLedgerFixture::harvest(*loop, events, 9), 0u);
    CHECK_EQ(backend.failure_code(), 0);
    CHECK_EQ(__atomic_load_n(backend.cq_head, __ATOMIC_ACQUIRE),
             __atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE));
    CHECK_EQ(__atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE),
             ::rut::test::checked_test_sum<int>(returned, 2));
    CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), sq_tail);
    CHECK_EQ(conn->recv_buf.len(), 0);
    CHECK_EQ(conn->upstream_recv_buf.len(), 0);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK_FALSE(conn->flight_accounting_quarantined);
    backend.pending = pending;
    conn->pending_ops = 0;
    loop->free_conn(*conn);
}

TEST(flight_ledger, recv_generation_rejects_stale_bytes_and_terminals_across_reuse) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 42;
    const auto id = conn->id;
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    REQUIRE(loop->submit_recv_impl(*conn));
    REQUIRE(loop->submit_recv_impl(*conn));
    REQUIRE_EQ(conn->pending_ops, 1u);
    const auto old_token = backend.sq_entries[first.slot(*backend.sq_ring_mask)].user_data;
    CHECK_EQ(conn->recv_generation, 1u);
    const IoUringPosition pause{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    REQUIRE(loop->pause_recv(*conn));
    CHECK_EQ(backend.sq_entries[pause.slot(*backend.sq_ring_mask)].addr, old_token);
    IoEvent cancel{id, -ENOENT, 0, 0, IoEventType::Recv, 0, kPauseCancelAux};
    cancel.pause_generation = conn->recv_pause_generation;
    loop->dispatch(cancel);
    conn->fd = -1;
    loop->free_conn(*conn);
    REQUIRE_EQ(loop->pending_free_count, 1u);
    IoEvent late{id, -ECANCELED, 0, 0, IoEventType::Recv, 0};
    late.non_upstream_generation = 1;
    loop->dispatch(late);
    REQUIRE_EQ(loop->pending_free_count, 0u);

    auto* reused = loop->alloc_conn();
    REQUIRE(reused != nullptr);
    REQUIRE_EQ(reused->id, id);
    reused->fd = 42;
    const IoUringPosition second{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    auto submission = backend.submit_recv(*reused, true, 32);
    if (!submission) {
        FAIL("bounded receive was not queued");
        return;
    }
    submission.record(*reused);
    const auto& sqe = backend.sq_entries[second.slot(*backend.sq_ring_mask)];
    REQUIRE_NE(sqe.user_data, old_token);
    CHECK_EQ(sqe.len, 32u);
    CHECK_EQ(sqe.ioprio, 0u);
    CHECK_EQ(reused->recv_generation, 2u);
    loop->dispatch(late);
    CHECK(reused->recv_armed);
    CHECK_EQ(reused->pending_ops, 1u);

    // Reproduce an old selected buffer followed by a fresh one. Only the
    // fresh completion is published, but both buffers return to the ring.
    backend.pending = 0;
    const auto returned = __atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE);
    auto inject = [&](decltype(io_uring_cqe::user_data) token, decltype(IoEvent::buf_id) buffer) {
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = token;
        cqe.res = 1;
        cqe.flags = IORING_CQE_F_BUFFER | shift_left_bits<IORING_CQE_BUFFER_SHIFT>(
                                              range_int{buffer}.to<decltype(cqe.flags)>());
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
    };
    backend.buf_base[0] = 'a';
    backend.buf_base[kProvidedBufSize] = 'b';
    inject(old_token, 0);
    inject(sqe.user_data, 1);
    IoEvent events[2]{};
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
    CHECK_EQ(events[0].non_upstream_generation, 2u);
    CHECK_EQ(events[0].aux, 0u);
    CHECK_EQ(__atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE),
             ::rut::test::checked_test_sum<int>(returned, 2));
    REQUIRE_EQ(reused->recv_buf.len(), 1);
    CHECK_EQ(reused->recv_buf.data()[0], 'b');
    reused->fd = -1;
    loop->free_conn(*reused);
    loop->dispatch(events[0]);
    CHECK_EQ(loop->pending_free_count, 0u);
}

TEST(flight_ledger, recv_close_cancel_tracks_target_across_reset_replay_and_reuse) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    IoEvent old_cancel{};
    constexpr bool orders[] = {true, false};
    for (const bool cancel_first : orders) {
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->fd = 42;
        if (!cancel_first) {
            REQUIRE_EQ(conn->id, old_cancel.conn_id);
            REQUIRE_EQ(conn->recv_generation, 1u);
            conn->recv_generation = kRecvGenerationMax - 1u;
        }
        const IoUringPosition target_tail{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        REQUIRE(loop->submit_recv_impl(*conn));
        const auto token = backend.sq_entries[target_tail.slot(*backend.sq_ring_mask)].user_data;
        const IoUringPosition cancel_tail{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        // cancel() flushes immediately. Keep the synthetic fd out of the kernel.
        const auto ring_fd = backend.ring_fd;
        backend.ring_fd = -1;
        auto submission = backend.submit_close_cancels(*conn, false);
        backend.ring_fd = ring_fd;
        backend.fatal_error.store(0, std::memory_order_release);
        if (!submission) {
            FAIL("close cancellation was not queued");
            return;
        }
        submission.record(*conn);
        const auto& sqe = backend.sq_entries[cancel_tail.slot(*backend.sq_ring_mask)];
        CHECK_EQ(sqe.addr, token);
        CHECK_NE(sqe.user_data, token);
        const auto cancel_token = sqe.user_data;
        __atomic_store_n(backend.sq_tail, target_tail.value, __ATOMIC_RELEASE);
        const auto generation = conn->recv_generation;
        CHECK_EQ(generation, cancel_first ? 1u : kRecvGenerationMax);
        backend.pending = 0;
        conn->fd = -1;
        loop->free_conn(*conn);
        REQUIRE(conn->recv_close_cancel_owned);
        REQUIRE(conn->recv_armed);
        REQUIRE_EQ(conn->pending_ops, 2u);
        if (!cancel_first) {
            loop->dispatch(old_cancel);
            CHECK_EQ(conn->pending_ops, 2u);
            CHECK(conn->recv_close_cancel_owned);
        }
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = cancel_token;
        cqe.res = cancel_first ? 1 : -ENOENT;
        cqe.flags = 0;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
        IoEvent cancel{};
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, &cancel, 1), 1u);
        CHECK_EQ(cancel.aux, kDownstreamCloseCancelAux);
        CHECK_EQ(cancel.non_upstream_generation, generation);
        IoEvent target{conn->id, -ECANCELED, 0, 0, IoEventType::Recv, 0};
        target.non_upstream_generation = generation;
        loop->dispatch(cancel_first ? cancel : target);
        loop->dispatch(cancel_first ? cancel : target);
        CHECK_EQ(conn->pending_ops, 1u);
        CHECK_EQ(conn->recv_armed, cancel_first);
        CHECK_EQ(conn->recv_close_cancel_owned, !cancel_first);
        CHECK_EQ(loop->pending_free_count, 1u);
        loop->dispatch(cancel_first ? target : cancel);
        CHECK_EQ(loop->pending_free_count, 0u);
        CHECK_FALSE(conn->flight_accounting_quarantined);
        old_cancel = cancel;
    }
}

TEST(flight_ledger, recv_close_cancel_proof_requires_current_owner) {
    constexpr bool cases[] = {true, false};
    for (const bool stale : cases) {
        Connection conn{};
        conn.recv_generation = 2;
        conn.recv_close_cancel_owned = stale;
        conn.recv_armed = true;
        FlightLedgerFixture::record_submission(conn);
        IoEvent cancel{conn.id, 1, 0, 0, IoEventType::Recv, 0, kDownstreamCloseCancelAux};
        cancel.non_upstream_generation = stale ? 1 : 2;
        CompletionDispatchFixture flight(cancel);
        CHECK_FALSE(FlightLedger::consume_completion(conn, flight.claim(conn)));
        CHECK_EQ(conn.pending_ops, 1u);
        CHECK(conn.recv_armed);
        CHECK_EQ(conn.recv_close_cancel_owned, stale);
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, closed_recv_and_pause_drain_once_in_either_order) {
    constexpr bool orders[] = {false, true};
    for (const bool cancel_first : orders) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        const auto id = conn->id;
        conn->fd = 42;
        REQUIRE(loop->submit_recv_impl(*conn));
        REQUIRE(loop->pause_recv(*conn));
        IoEvent target{id, -ECANCELED, 0, 0, IoEventType::Recv, 0};
        target.non_upstream_generation = conn->recv_generation;
        IoEvent cancel{id, -ENOENT, 0, 0, IoEventType::Recv, 0, kPauseCancelAux};
        cancel.pause_generation = conn->recv_pause_generation;
        loop->backend.pending = 0;
        conn->fd = -1;
        loop->free_conn(*conn);
        loop->dispatch(cancel_first ? cancel : target);
        CHECK_EQ(loop->pending_free_count, 1u);
        CHECK_EQ(loop->conns[id].pending_ops, 1u);
        CHECK(loop->conns[id].recv_slice.data() != nullptr);
        loop->dispatch(cancel_first ? target : cancel);
        CHECK_EQ(loop->pending_free_count, 0u);
        CHECK_EQ(loop->conns[id].recv_slice.data(), nullptr);
        CHECK_FALSE(loop->conns[id].flight_accounting_quarantined);
    }
}

TEST(flight_ledger, relay_wait_records_one_direction_and_preserves_episode) {
    constexpr bool directions[] = {false, true};
    for (const bool read : directions) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->fd = 42;
        conn->upstream_fd = 43;
        conn->resp_body_remaining = 1;
        auto& relay = conn->relay_owner;
        relay.phase = read ? RelayPhase::Writing : RelayPhase::Reading;
        relay.upstream_episode = 7;
        relay.pipe_read = 44;
        relay.pipe_write = 45;
        relay.segment_len = 1;
        const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        const auto pending = backend.pending;
        const auto arm = [&]() {
            return read ? loop->arm_response_splice_read(*conn)
                        : loop->arm_response_splice_write(*conn);
        };
        conn->pending_ops = UINT32_MAX;
        CHECK_FALSE(arm());
        CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.value);
        conn->pending_ops = 0;
        REQUIRE(arm());
        CHECK_FALSE(loop->arm_response_splice_read(*conn));
        CHECK_FALSE(loop->arm_response_splice_write(*conn));
        CHECK_EQ(conn->pending_ops, 1u);
        CHECK_EQ(relay.read_armed, read);
        CHECK_EQ(relay.write_armed, !read);
        CHECK_EQ(relay.phase, read ? RelayPhase::Reading : RelayPhase::Writing);
        CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.advanced_by(1).value);
        const auto& sqe = backend.sq_entries[first.slot(*backend.sq_ring_mask)];
        CHECK_EQ(sqe.opcode, IORING_OP_POLL_ADD);
        CHECK_EQ(sqe.fd, read ? conn->upstream_fd : conn->fd);
        CHECK_EQ(sqe.user_data,
                 encode_upstream_event_token(
                     {conn->id, read ? IoEventType::RelayRead : IoEventType::RelayWrite, 7}));
        // Discard the synthetic poll before releasing its test endpoints.
        __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
        backend.pending = pending;
        conn->fd = -1;
        conn->upstream_fd = -1;
        conn->pending_ops = 0;
        relay = {};
        loop->free_conn(*conn);
    }
}

TEST(flight_ledger, handler_wait_rejects_replacement_and_retires_once) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 42;
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    const auto pending = backend.pending;
    REQUIRE(loop->arm_throttle_timer(*conn, 2'000'000));
    const auto timer = conn->yield_timespec;
    CHECK_FALSE(loop->schedule_yield_timer(*conn, 100));
    CHECK_FALSE(loop->arm_throttle_timer(*conn, 9'000'000));
    CHECK_EQ(conn->yield_timespec.tv_nsec, timer.tv_nsec);
    CHECK_EQ(conn->yield_timer_gen, 1u);
    CHECK(conn->yield_armed);
    CHECK(conn->yield_timeout_armed);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.advanced_by(1).value);
    CHECK_EQ(backend.sq_entries[first.slot(*backend.sq_ring_mask)].opcode, IORING_OP_TIMEOUT);
    __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
    backend.pending = pending;
    loop->dispatch({conn->id, 1, 0, 0, IoEventType::HandlerTimer, 0});
    CHECK_FALSE(conn->yield_armed);
    CHECK_FALSE(conn->yield_timeout_armed);
    CHECK_EQ(conn->pending_ops, 0u);
    conn->fd = -1;
    loop->free_conn(*conn);
}

TEST(flight_ledger, handler_timer_window_never_evicts_an_outstanding_target) {
    HandlerTimerOwners owners;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<31>::constant<31>())
        REQUIRE(owners.record_target());
    CHECK_FALSE(owners.record_target());
    CHECK(owners.owns(31, 1, false));
    CHECK_FALSE(owners.owns(31, 32, false));
    owners.retire(31, 1, false);
    REQUIRE(owners.record_target());
    CHECK_FALSE(owners.owns(32, 1, false));
    CHECK(owners.owns(32, 2, false));
    CHECK(owners.owns(32, 32, false));
    REQUIRE(owners.record_close());
    CHECK_FALSE(owners.record_close());
    CHECK_FALSE(owners.owns(32, 31, true));
    owners.retire(32, 32, false);
    CHECK(owners.owns(32, 32, true));
    CHECK_FALSE(owners.owns(32, 32, false));
}

TEST(flight_ledger, handler_timer_close_and_target_drain_in_either_order_across_reuse) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    IoEvent previous{};
    constexpr bool orders[] = {true, false};
    for (const bool cancel_first : orders) {
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        REQUIRE(loop->arm_throttle_timer(*conn, 60'000'000'000ull));
        auto submission = loop->backend.submit_close_cancels(*conn, false);
        if (!submission) {
            FAIL("timer close cancellation was not queued");
            return;
        }
        submission.record(*conn);
        auto duplicate = loop->backend.submit_close_cancels(*conn, false);
        if (duplicate) {
            duplicate.record(*conn);
            FAIL("duplicate timer close cancellation queued");
            return;
        }
        REQUIRE_EQ(conn->pending_ops, 2u);
        loop->free_conn(*conn);
        IoEvent events[2]{};
        ::safecpp::range_int<0, 3> count;
        const auto started = monotonic_ns();
        while (count < 2 &&
               test::checked_test_difference<size_t>(monotonic_ns(), started) < 1'000'000'000ull) {
            if (FlightLedgerFixture::harvest(*loop, &events[count.index()], 1) &&
                events[count.index()].type == IoEventType::HandlerTimer)
                ++count;
        }
        REQUIRE_EQ(count.value(), 2);
        const auto& cancel = events[events[0].aux == kHandlerTimerCancelAux ? 0 : 1];
        const auto& target = events[events[0].aux == kHandlerTimerCancelAux ? 1 : 0];
        REQUIRE_EQ(cancel.aux, kHandlerTimerCancelAux);
        REQUIRE_EQ(target.aux, 0u);
        CHECK_EQ(cancel.result, target.result);
        CHECK_EQ(target.result, cancel_first ? 1 : 2);
        if (!cancel_first) {
            REQUIRE_EQ(conn->id, previous.conn_id);
            loop->dispatch(previous);
            CHECK_EQ(conn->pending_ops, 2u);
        }
        loop->dispatch(cancel_first ? cancel : target);
        loop->dispatch(cancel_first ? cancel : target);
        CHECK_EQ(conn->pending_ops, 1u);
        CHECK_EQ(loop->pending_free_count, 1u);
        CHECK_FALSE(conn->yield_timer_owners.empty());
        loop->dispatch(cancel_first ? target : cancel);
        CHECK_EQ(conn->pending_ops, 0u);
        CHECK_EQ(loop->pending_free_count, 0u);
        CHECK(conn->yield_timer_owners.empty());
        CHECK_FALSE(conn->flight_accounting_quarantined);
        previous = cancel;
    }
}

TEST(flight_ledger, handler_timer_disarm_drains_without_consuming_successor) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    REQUIRE(loop->arm_throttle_timer(*conn, 60'000'000'000ull));
    loop->disarm_yield_timer(*conn);
    REQUIRE(loop->arm_throttle_timer(*conn, 60'000'000'000ull));
    REQUIRE_EQ(conn->pending_ops, 2u);
    REQUIRE_EQ(conn->yield_timer_gen, 2u);
    const IoEvent old{conn->id, 1, 0, 0, IoEventType::HandlerTimer, 0};
    loop->dispatch(old);
    loop->dispatch(old);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK(conn->yield_timeout_armed);
    CHECK(conn->yield_armed);
    loop->dispatch({conn->id, 2, 0, 0, IoEventType::HandlerTimer, 0});
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK(conn->yield_timer_owners.empty());
    CHECK_FALSE(conn->yield_armed);
    loop->free_conn(*conn);
}

TEST(flight_ledger, malformed_handler_timer_flags_are_rejected_before_publication) {
    constexpr decltype(io_uring_cqe::flags) flags[] = {IORING_CQE_F_MORE, IORING_CQE_F_BUFFER};
    for (const auto flag : flags) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = encode_non_upstream_user_data({conn->id, IoEventType::HandlerTimer, 1});
        cqe.res = -ETIME;
        cqe.flags = flag;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
        IoEvent event{};
        CHECK_EQ(FlightLedgerFixture::harvest(*loop, &event, 1), 0u);
        CHECK_EQ(backend.failure_code(), EPROTO);
        loop->free_conn(*conn);
    }
}

TEST(flight_ledger, handler_timer_exhaustion_does_not_wrap_or_submit) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->yield_timer_gen = kHandlerTimerMax;
    const auto tail = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
    CHECK_FALSE(loop->arm_throttle_timer(*conn, 1));
    CHECK_EQ(conn->yield_timer_gen, kHandlerTimerMax);
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK_EQ(__atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE), tail);
    loop->free_conn(*conn);
}

TEST(flight_ledger, yield_wheel_fallback_has_no_kernel_receipt) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->recv_armed = true;
    conn->pending_ops = 1;
    const auto entries = backend.sq_ring_entries;
    const auto tail = __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE);
    backend.disable_full_sq_flush = true;
    backend.sq_ring_entries = 0;
    CHECK_FALSE(loop->schedule_yield_timer(*conn, 64000));
    CHECK_FALSE(conn->yield_armed);
    CHECK(loop->schedule_yield_timer(*conn, 500));
    CHECK(conn->yield_armed);
    CHECK_FALSE(conn->yield_timeout_armed);
    CHECK_EQ(conn->yield_timer_gen, 0u);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), tail);
    backend.sq_ring_entries = entries;
    backend.disable_full_sq_flush = false;
    loop->disarm_yield_timer(*conn);
    conn->recv_armed = false;
    conn->pending_ops = 0;
    loop->free_conn(*conn);
}

TEST(flight_ledger, connect_retry_same_episode_rejects_replayed_cqe_and_harvested_event) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->upstream_fd = 43;
    conn->upstream_episode = 17;
    // Synthetic completions must not submit the initial timer read.
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    auto queue = [&]() -> decltype(io_uring_sqe::user_data) {
        if (!loop->submit_connect_impl(*conn, conn->send_buf.data(), 16)) return 0;
        const auto token = backend.sq_entries[first.slot(*backend.sq_ring_mask)].user_data;
        __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
        backend.pending = 0;
        return token;
    };
    auto inject = [&](decltype(io_uring_cqe::user_data) token) {
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = token;
        cqe.res = -ECONNREFUSED;
        cqe.flags = 0;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
    };
    const auto old_token = queue();
    REQUIRE_NE(old_token, 0u);
    inject(old_token);
    IoEvent events[2]{};
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
    const auto old = events[0];
    CHECK_EQ(old.upstream_episode, 17u);
    CHECK_EQ(old.upstream_generation, 1u);
    loop->dispatch(old);
    REQUIRE_EQ(conn->pending_ops, 0u);
    REQUIRE_FALSE(conn->upstream_connect_armed);
    const auto current = queue();
    REQUIRE_NE(current, 0u);
    REQUIRE_NE(current, old_token);
    loop->dispatch(old);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK(conn->upstream_connect_armed);
    inject(old_token);
    inject(current);
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
    CHECK_EQ(events[0].upstream_episode, 17u);
    CHECK_EQ(events[0].upstream_generation, 2u);
    loop->dispatch(events[0]);
    loop->dispatch(events[0]);
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK_FALSE(conn->connect_flight.pending());
    CHECK_FALSE(conn->flight_accounting_quarantined);
    conn->upstream_fd = -1;
    loop->free_conn(*conn);
}

TEST(flight_ledger, connect_proof_rechecks_generation_and_cancel_kind) {
    constexpr bool cases[] = {false, true};
    for (const bool stale : cases) {
        Connection conn{};
        conn.connect_flight_episode = 9;
        REQUIRE(FlightLedgerFixture::record_connect(conn, 0));
        REQUIRE(FlightLedgerFixture::record_connect(conn, kUpstreamCloseCancelAux));
        FlightLedgerFixture::record_submission(conn, 2);
        IoEvent event{conn.id,
                      -ENOENT,
                      0,
                      0,
                      IoEventType::UpstreamConnect,
                      0,
                      stale ? kUpstreamCloseCancelAux : kUpstreamRetirementCancelAux,
                      9};
        event.upstream_generation = stale ? 2 : 1;
        CompletionDispatchFixture flight(event);
        CHECK_FALSE(FlightLedger::consume_completion(conn, flight.claim(conn)));
        CHECK_EQ(conn.pending_ops, 2u);
        CHECK(conn.connect_flight.owns(1, 0));
        CHECK(conn.connect_flight.owns(1, kUpstreamCloseCancelAux));
        CHECK(conn.flight_accounting_quarantined);
    }
}

TEST(flight_ledger, connect_retirement_receipt_uses_old_episode_and_drains_once) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 42;
    conn->upstream_fd = 43;
    conn->upstream_episode = 7;
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    const auto pending = backend.pending;
    const auto id = conn->id;
    conn->pending_ops = UINT32_MAX;
    CHECK_FALSE(loop->submit_connect_impl(*conn, conn->send_buf.data(), 16));
    CHECK_FALSE(conn->upstream_connect_armed);
    conn->pending_ops = 0;
    REQUIRE(loop->submit_connect_impl(*conn, conn->send_buf.data(), 16));
    CHECK_FALSE(loop->submit_connect_impl(*conn, conn->send_buf.data(), 16));
    CHECK(conn->upstream_connect_armed);
    CHECK_EQ(conn->pending_ops, 1u);
    const auto mask = *backend.sq_ring_mask;
    const auto target = backend.sq_entries[first.slot(mask)].user_data;
    CHECK_EQ(shift_right_bits<32u>(target), UpstreamFlight::tag(1, 0));

    conn->upstream_connect_armed = false;
    conn->upstream_retirement_active = true;
    conn->upstream_retiring_episode = 7;
    conn->upstream_episode = 8;
    conn->upstream_retirement_target_owned = kUpstreamOpConnect;
    conn->upstream_retirement_cancel_retry = kUpstreamOpConnect;
    loop->upstream_retirement_retry_count = 1;
    loop->retry_strict_upstream_retirement_cancels();
    loop->retry_strict_upstream_retirement_cancels();
    CHECK_EQ(loop->upstream_retirement_retry_count, 0u);
    CHECK_EQ(conn->upstream_retirement_cancel_owned, kUpstreamOpConnect);
    CHECK_EQ(conn->pending_ops, 2u);
    CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.advanced_by(2).value);
    const auto& cancel = backend.sq_entries[first.advanced_by(1).slot(mask)];
    CHECK_EQ(cancel.addr, target);
    CHECK_EQ(shift_right_bits<32u>(cancel.user_data),
             UpstreamFlight::tag(1, kUpstreamRetirementCancelAux));
    __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
    backend.pending = pending;
    IoEvent done{
        id, -ENOENT, 0, 0, IoEventType::UpstreamConnect, 0, kUpstreamRetirementCancelAux, 7};
    done.upstream_generation = conn->connect_flight.generation();
    loop->dispatch(done);
    loop->dispatch(done);
    CHECK_EQ(conn->pending_ops, 1u);
    done.aux = 0;
    done.result = -ECANCELED;
    loop->dispatch(done);
    loop->dispatch(done);
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK_FALSE(conn->upstream_retirement_active);
    conn->fd = -1;
    conn->upstream_fd = -1;
    loop->free_conn(*conn);
}

TEST(flight_ledger, close_receipt_counts_only_queued_cancels_when_sq_fills) {
    // One synthetic slot accepts the recv cancel but not the connect cancel.
    IoUringBackend backend{};
    backend.connection_capacity = 1;
    backend.disable_full_sq_flush = true;
    backend.sq_ring_entries = 1;
    IoUringBackend::CancelCount head = 0, tail = 0, mask = 0, index = 0;
    io_uring_sqe entry{};
    backend.sq_head = &head;
    backend.sq_tail = &tail;
    backend.sq_ring_mask = &mask;
    backend.sq_array = &index;
    backend.sq_entries = &entry;
    Connection conn{};
    conn.id = 0;
    conn.upstream_episode = 7;
    conn.upstream_fd = 43;
    conn.upstream_connect_armed = true;
    conn.recv_armed = true;
    conn.pending_ops = 2;
    auto submission = backend.submit_close_cancels(conn, false);
    if (!submission) {
        FAIL("first close cancel was not queued");
        return;
    }
    submission.record(conn);
    CHECK_EQ(tail, 1u);
    CHECK_EQ(entry.opcode, IORING_OP_ASYNC_CANCEL);
    CHECK_EQ(conn.pending_ops, 3u);
    CHECK_EQ(conn.upstream_close_cancel_owned, 0u);
    CHECK_FALSE(conn.response_read_deadline_send_close_cancel_owned);
    conn.upstream_fd = -1;
}

TEST(flight_ledger, upstream_multishot_receive_fences_copy_and_rearm) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    REQUIRE(loop->alloc_upstream_buf(*conn));
    conn->fd = 42;
    conn->upstream_fd = 43;
    conn->upstream_episode = 17;
    const auto pending = backend.pending;
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    auto queue = [&]() -> decltype(io_uring_sqe::user_data) {
        auto receipt =
            backend.submit_upstream_recv(*conn, IoUringBackend::UpstreamRecvMode::Multishot);
        if (!receipt) return 0;
        receipt.record(*conn);
        const auto token = backend.sq_entries[first.slot(*backend.sq_ring_mask)].user_data;
        __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
        backend.pending = 0;
        return token;
    };
    auto inject = [&](decltype(io_uring_cqe::user_data) token,
                      decltype(io_uring_cqe::res) result,
                      decltype(io_uring_cqe::flags) flags) {
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = token;
        cqe.res = result;
        cqe.flags = flags;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
    };
    const auto first_token = queue();
    REQUIRE_NE(first_token, 0u);
    CHECK_EQ(shift_right_bits<32u>(first_token), UpstreamFlight::recv_tag(1, 0));
    const auto before = __atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE);
    backend.buf_base[0] = 'a';
    backend.buf_base[kProvidedBufSize] = 'b';
    constexpr auto data = IORING_CQE_F_BUFFER | IORING_CQE_F_MORE;
    inject(first_token, 1, data);
    inject(first_token, 1, data | (1u << IORING_CQE_BUFFER_SHIFT));
    IoEvent events[4]{};
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 4), 2u);
    CHECK_EQ(conn->upstream_recv_buf.len(), 2u);
    CHECK_EQ(conn->upstream_recv_buf.data()[0], 'a');
    CHECK_EQ(conn->upstream_recv_buf.data()[1], 'b');
    loop->dispatch(events[0]);
    loop->dispatch(events[1]);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK(conn->upstream_recv_armed);
    REQUIRE(loop->pause_upstream_recv_impl(*conn));
    const auto& cancel = backend.sq_entries[first.slot(*backend.sq_ring_mask)];
    CHECK_EQ(cancel.addr, first_token);
    CHECK_EQ(conn->pending_ops, 2u);
    __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
    backend.pending = 0;
    inject(first_token, -ECANCELED, 0);
    inject(first_token, 1, data | (2u << IORING_CQE_BUFFER_SHIFT));
    inject(cancel.user_data, 0, 0);
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 4), 2u);
    const auto old = events[0];
    CHECK_EQ(conn->upstream_recv_buf.len(), 2u);
    loop->dispatch(old);
    CHECK_FALSE(queue());
    loop->dispatch(events[1]);
    REQUIRE_EQ(conn->pending_ops, 0u);
    const auto second = queue();
    REQUIRE_NE(second, 0u);
    REQUIRE_NE(second, first_token);
    loop->dispatch_batch(&old, 1);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK(conn->upstream_recv_armed);
    inject(first_token, 1, data | (3u << IORING_CQE_BUFFER_SHIFT));
    inject(first_token, 0, 0);
    // A selected buffer is still owed on error or an impossible length.
    // An unregistered id must never publish an extra ring entry.
    inject(second, kProvidedBufSize + 1, data | (4u << IORING_CQE_BUFFER_SHIFT));
    inject(second, -EIO, data | (5u << IORING_CQE_BUFFER_SHIFT));
    inject(second, 1, data | (0xffffu << IORING_CQE_BUFFER_SHIFT));
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 4), 3u);
    CHECK_EQ(events[0].result, -ENOBUFS);
    CHECK_EQ(events[1].result, -EIO);
    CHECK_EQ(events[2].result, -ENOBUFS);
    CHECK_FALSE(events[0].has_buf || events[1].has_buf || events[2].has_buf);
    CHECK_EQ(conn->upstream_recv_buf.len(), 2u);
    CHECK_EQ(__atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE),
             ::rut::test::checked_test_sum<unsigned int>(before, 6u));
    inject(second, 0, 0);
    REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 4), 1u);
    CHECK_EQ(events[0].upstream_generation, 2u);
    CHECK_EQ(conn->upstream_recv_buf.len(), 2u);
    CHECK_EQ(__atomic_load_n(&backend.buf_ring->tail, __ATOMIC_ACQUIRE),
             ::rut::test::checked_test_sum<unsigned int>(before, 6u));
    loop->dispatch(events[0]);
    loop->dispatch(events[0]);
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK_FALSE(conn->recv_flight.pending());
    CHECK_FALSE(conn->flight_accounting_quarantined);
    conn->fd = -1;
    conn->upstream_fd = -1;
    backend.pending = pending;
    loop->free_conn(*conn);
}

TEST(flight_ledger, upstream_recv_cancels_match_target_and_drain_in_either_order) {
    for (bool retirement : {false, true}) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->upstream_episode = 19;
        conn->upstream_fd = 43;
        const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        const auto pending = backend.pending;
        auto recv =
            backend.submit_upstream_recv(*conn, IoUringBackend::UpstreamRecvMode::Bounded, 8);
        if (!recv) {
            FAIL("receive not queued");
            return;
        }
        recv.record(*conn);
        if (retirement) {
            conn->upstream_recv_armed = false;
            conn->upstream_retirement_active = true;
            conn->upstream_retiring_episode = 19;
            conn->upstream_episode = 20;
            conn->upstream_retirement_target_owned = kUpstreamOpRecv;
        }
        // Close flushes immediately. Keep synthetic descriptors out of the kernel.
        const auto ring_fd = backend.ring_fd;
        backend.ring_fd = -1;
        auto cancel = retirement ? backend.submit_retirement_cancel(*conn, kUpstreamOpRecv)
                                 : backend.submit_close_cancels(*conn, false);
        backend.ring_fd = ring_fd;
        backend.fatal_error.store(0, std::memory_order_release);
        if (!cancel) {
            FAIL("receive cancellation not queued");
            return;
        }
        cancel.record(*conn);
        const auto mask = *backend.sq_ring_mask;
        const auto token = backend.sq_entries[first.slot(mask)].user_data;
        const auto& sqe = backend.sq_entries[first.advanced_by(1).slot(mask)];
        const auto role = retirement ? kUpstreamRetirementCancelAux : kUpstreamCloseCancelAux;
        CHECK_EQ(sqe.addr, token);
        CHECK_EQ(shift_right_bits<32u>(sqe.user_data), UpstreamFlight::recv_tag(1, role));
        __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
        backend.pending = 0;
        for (bool target : {retirement, !retirement}) {
            const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
            auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
            cqe.user_data = target ? token : sqe.user_data;
            cqe.res = target ? -ECANCELED : -ENOENT;
            cqe.flags = 0;
            __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
            IoEvent event{};
            REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, &event, 1), 1u);
            CHECK_EQ(event.aux, target ? 0 : role);
            CHECK_EQ(event.upstream_episode, 19u);
            CHECK_EQ(event.upstream_generation, 1u);
            CompletionDispatchFixture proof(event);
            REQUIRE(FlightLedger::consume_completion(*conn, proof.claim(*conn)));
            CHECK_EQ(conn->recv_flight.pending(), conn->pending_ops != 0);
        }
        CHECK_EQ(conn->pending_ops, 0u);
        CHECK_FALSE(conn->recv_flight.pending());
        conn->upstream_fd = -1;
        conn->upstream_recv_armed = false;
        conn->upstream_retirement_active = false;
        conn->upstream_retirement_target_owned = 0;
        conn->upstream_retirement_cancel_owned = 0;
        conn->upstream_close_cancel_owned = 0;
        backend.pending = pending;
        loop->free_conn(*conn);
    }
}

TEST(flight_ledger, request_slice_growth_waits_for_both_send_targets) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    auto& backend = loop.backend;
    auto* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->upstream_episode = 17;
    auto* original = conn->recv_slice.data();
    __builtin_memset(original, 'a', 8);
    conn->recv_buf.commit(8);
    const auto pending = backend.pending;
    const auto tail = __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE);
    constexpr i64 grow = SlicePool::kSliceSize;
    auto& parts = conn->response_send_vector;
    REQUIRE(parts.bind(conn->send_buf.data(), 3, original + 1, 4));
    IoUringBackend::SendGeneration generation = 0;
    REQUIRE(conn->next_non_upstream_send_generation(generation));
    auto send = backend.submit_send(*conn, conn->send_buf.data(), 7, generation, false, &parts);
    if (!send) {
        FAIL("vector send not queued");
        return;
    }
    CHECK(conn->slice_sends.pending());
    CHECK_FALSE(reserve_request_receive_headroom(loop.pool, *conn, grow));
    send.record(*conn);
    REQUIRE(loop.submit_send_upstream_impl(*conn, original + 2, 4));
    // Withdraw the synthetic SQEs before injecting terminal completions.
    __atomic_store_n(backend.sq_tail, tail, __ATOMIC_RELEASE);
    backend.pending = pending;
    CHECK(reserve_request_receive_headroom(loop.pool, *conn, 1));
    CHECK_FALSE(reserve_request_receive_headroom(loop.pool, *conn, grow));
    CHECK_EQ(conn->recv_slice.data(), original);
    IoEvent down{conn->id, 7, 0, 0, IoEventType::Send, 0};
    down.non_upstream_generation = generation;
    CompletionDispatchFixture down_proof(down);
    REQUIRE(FlightLedger::consume_completion(*conn, down_proof.claim(*conn)));
    CHECK_FALSE(conn->slice_sends.downstream_pending());
    CHECK_FALSE(reserve_request_receive_headroom(loop.pool, *conn, grow));
    IoEvent up{conn->id, -ECANCELED, 0, 0, IoEventType::UpstreamSend, 0, 0, 17};
    up.upstream_generation = conn->send_flight.generation();
    up.upstream_send_ticket = true;
    CompletionDispatchFixture up_proof(up);
    REQUIRE(FlightLedger::consume_completion(*conn, up_proof.claim(*conn)));
    conn->upstream_send_armed = false;
    CHECK_FALSE(conn->slice_sends.pending());
    conn->tls_send_src = View::Borrowed::from(original + 3, 2);
    CHECK_FALSE(reserve_request_receive_headroom(loop.pool, *conn, grow));
    conn->tls_send_src = {};
    REQUIRE(reserve_request_receive_headroom(loop.pool, *conn, grow));
    CHECK_NE(conn->recv_slice.data(), original);
    CHECK_EQ(conn->recv_buf.len(), 8);
    CHECK_EQ(conn->recv_buf.data()[0], 'a');
    loop.free_conn(*conn);
}

TEST(flight_ledger, response_and_relay_slices_retire_independently) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    auto& backend = loop.backend;
    auto* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    REQUIRE(loop.alloc_upstream_buf(*conn));
    REQUIRE(loop.alloc_upstream_relay_slice(*conn));
    conn->upstream_episode = 17;
    conn->resp_body_mode = BodyMode::ContentLength;
    conn->resp_body_remaining = IoUringEventLoop::kBulkRelayMinRemaining;
    auto* response = conn->upstream_recv_slice.data();
    auto* relay = conn->upstream_relay_slice.data();
    __builtin_memset(response, 'r', 8);
    conn->upstream_recv_buf.commit(8);
    auto& parts = conn->response_send_vector;
    REQUIRE(parts.bind(relay + 1, 3, response + 2, 4));
    const auto pending = backend.pending;
    const auto tail = __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE);
    IoUringBackend::SendGeneration generation = 0;
    REQUIRE(conn->next_non_upstream_send_generation(generation));
    auto send = backend.submit_send(*conn, relay + 1, 7, generation, false, &parts);
    if (!send) {
        FAIL("vector send not queued");
        return;
    }
    CHECK(conn->slice_sends.response_pending());
    CHECK(conn->slice_sends.relay_pending());
    CHECK_FALSE(conn->slice_sends.request_pending());
    send.record(*conn);
    REQUIRE(loop.submit_send_upstream_impl(*conn, relay + 2, 4));
    __atomic_store_n(backend.sq_tail, tail, __ATOMIC_RELEASE);
    backend.pending = pending;

    // The logical relay length is zero, but both targets still read its slice.
    CHECK_FALSE(loop.rotate_relay_slices(*conn));
    CHECK_EQ(conn->upstream_recv_slice.data(), response);
    CHECK_EQ(conn->upstream_relay_slice.data(), relay);
    loop.upgrade_upstream_recv_to_bulk(*conn);
    CHECK_EQ(conn->upstream_recv_slice.data(), response);
    loop.release_upstream_relay_slice(*conn);
    CHECK_EQ(conn->upstream_relay_slice.data(), relay);
    auto idle = loop.take_relay_recv_buffer(*conn);
    if (idle) {
        idle.release(loop.pool);
        FAIL("borrowed relay was detached");
        return;
    }
    IoEvent down{conn->id, 7, 0, 0, IoEventType::Send, 0};
    down.non_upstream_generation = generation;
    CompletionDispatchFixture down_proof(down);
    REQUIRE(FlightLedger::consume_completion(*conn, down_proof.claim(*conn)));
    CHECK_FALSE(conn->slice_sends.response_pending());
    CHECK(conn->slice_sends.relay_pending());
    CHECK_FALSE(loop.rotate_relay_slices(*conn));
    loop.upgrade_upstream_recv_to_bulk(*conn);
    auto* bulk = conn->upstream_recv_slice.data();
    REQUIRE(loop.pool.is_bulk(bulk));
    CHECK_EQ(conn->upstream_recv_buf.len(), 8);
    CHECK_EQ(bulk[0], 'r');
    conn->upstream_recv_buf.reset();
    conn->tls_send_src = View::Borrowed::from(bulk + 1, 3);
    loop.release_upstream_relay_slice(*conn);
    CHECK_EQ(conn->upstream_recv_slice.data(), bulk);
    CHECK_EQ(conn->upstream_relay_slice.data(), relay);

    IoEvent up{conn->id, -ECANCELED, 0, 0, IoEventType::UpstreamSend, 0, 0, 17};
    up.upstream_generation = conn->send_flight.generation();
    up.upstream_send_ticket = true;
    CompletionDispatchFixture up_proof(up);
    REQUIRE(FlightLedger::consume_completion(*conn, up_proof.claim(*conn)));
    conn->upstream_send_armed = false;
    loop.release_upstream_relay_slice(*conn);
    CHECK(conn->upstream_relay_slice.empty());
    CHECK_EQ(conn->upstream_recv_slice.data(), bulk);
    conn->tls_send_src = {};
    loop.release_upstream_relay_slice(*conn);
    CHECK_FALSE(loop.pool.is_bulk(conn->upstream_recv_slice.data()));
    loop.free_conn(*conn);
}

TEST(flight_ledger, upstream_partial_send_changes_ticket_and_cancels_latest_write) {
    enum class Finish { Success, Close, Retirement };
    for (auto finish : {Finish::Success, Finish::Close, Finish::Retirement}) {
        const bool retirement = finish == Finish::Retirement;
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->fd = 42;
        conn->upstream_fd = 43;
        conn->upstream_episode = 17;
        const auto pending = backend.pending;
        const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        auto take_sqe = [&]() {
            const auto entry = backend.sq_entries[first.slot(*backend.sq_ring_mask)];
            __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
            // Keep the initial timer SQE out of the kernel while injecting CQEs.
            backend.pending = 0;
            return entry.user_data;
        };
        auto inject = [&](decltype(io_uring_cqe::user_data) token,
                          decltype(io_uring_cqe::res) result) {
            const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
            auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
            cqe.user_data = token;
            cqe.res = result;
            cqe.flags = 0;
            __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
        };
        REQUIRE(loop->submit_send_upstream_impl(*conn, conn->recv_buf.data(), 8));
        const auto original = take_sqe();
        const auto initial = backend.upstream_send_state.progress(conn->id);
        CHECK(initial.src.matches(conn->recv_buf.data()));
        CHECK_FALSE(initial.src.matches(conn->send_buf.data()));
        CHECK_EQ(initial.remaining, 8u);
        IoEvent old{conn->id, 8, 0, 0, IoEventType::UpstreamSend, 0, 0, 17};
        old.upstream_generation = 1;
        old.upstream_send_ticket = true;
        IoEvent events[2]{};
        inject(original, 3);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 0u);
        const auto current = take_sqe();
        CHECK_NE(original, current);
        CHECK_EQ(shift_right_bits<32u>(current), UpstreamFlight::tag(2, 0));
        CHECK_EQ(conn->pending_ops, 1u);
        loop->dispatch(old);
        inject(original, 3);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 0u);
        const auto partial = backend.upstream_send_state.progress(conn->id);
        CHECK(partial.src == initial.src);
        CHECK_NE(partial.generation, initial.generation);
        CHECK_EQ(partial.offset, 3u);
        CHECK_EQ(partial.remaining, 5u);
        CHECK(conn->slice_sends.pending());
        CHECK_EQ(initial.remaining, 8u);
        CHECK_EQ(conn->pending_ops, 1u);
        if (finish == Finish::Success) {
            inject(current, 5);
            inject(current, 5);
            REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
            CHECK_EQ(events[0].result, 8);
            CHECK_EQ(events[0].upstream_generation, 2u);
            loop->dispatch(events[0]);
            CHECK_EQ(conn->pending_ops, 0u);
            REQUIRE(loop->submit_send_upstream_impl(*conn, conn->send_buf.data(), 4));
            const auto next = take_sqe();
            loop->dispatch(events[0]);
            CHECK_EQ(conn->pending_ops, 1u);
            inject(current, 5);
            inject(next, 4);
            REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
            CHECK_EQ(events[0].result, 4);
            CHECK_EQ(events[0].upstream_generation, 3u);
            loop->dispatch(events[0]);
            CHECK_EQ(conn->pending_ops, 0u);
            CHECK_FALSE(conn->send_flight.pending());
            conn->fd = -1;
            conn->upstream_fd = -1;
            backend.pending = pending;
            loop->free_conn(*conn);
            continue;
        }
        if (retirement) {
            conn->upstream_send_armed = false;
            conn->upstream_retirement_active = true;
            conn->upstream_retiring_episode = 17;
            conn->upstream_episode = 18;
            conn->upstream_retirement_target_owned = kUpstreamOpSend;
        }
        // Close flushes immediately. Keep synthetic descriptors out of the kernel.
        const auto ring_fd = backend.ring_fd;
        backend.ring_fd = -1;
        auto receipt = retirement ? backend.submit_retirement_cancel(*conn, kUpstreamOpSend)
                                  : backend.submit_close_cancels(*conn, false);
        backend.ring_fd = ring_fd;
        backend.fatal_error.store(0, std::memory_order_release);
        if (!receipt) {
            FAIL("send cancellation not queued");
            return;
        }
        receipt.record(*conn);
        CHECK_EQ(backend.sq_entries[first.slot(*backend.sq_ring_mask)].addr, current);
        const auto cancel = take_sqe();
        const auto role = retirement ? kUpstreamRetirementCancelAux : kUpstreamCloseCancelAux;
        CHECK_EQ(shift_right_bits<32u>(cancel), UpstreamFlight::tag(2, role));
        CHECK_EQ(conn->pending_ops, 2u);
        inject(cancel, -ENOENT);
        inject(current, 2);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 2u);
        CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.value);
        CHECK_EQ(events[0].aux, role);
        CHECK_EQ(events[1].aux, 0u);
        CHECK_LT(events[1].result, 0);
        for (auto& event : events) {
            CHECK_EQ(event.upstream_episode, 17u);
            CHECK_EQ(event.upstream_generation, 2u);
            CompletionDispatchFixture proof(event);
            CHECK(FlightLedger::consume_completion(*conn, proof.claim(*conn)));
            CHECK_EQ(conn->slice_sends.pending(), event.aux != 0);
        }
        CHECK_EQ(conn->pending_ops, 0u);
        CHECK_FALSE(conn->send_flight.pending());
        conn->fd = -1;
        conn->upstream_fd = -1;
        conn->upstream_send_armed = false;
        conn->upstream_retirement_active = false;
        conn->upstream_retirement_target_owned = 0;
        conn->upstream_retirement_cancel_owned = 0;
        conn->upstream_close_cancel_owned = 0;
        backend.pending = pending;
        loop->free_conn(*conn);
    }
}

TEST(flight_ledger, upstream_receipts_account_each_direction_once) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto& backend = loop->backend;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->upstream_fd = 43;
    conn->upstream_episode = 9;
    const auto id = conn->id;
    const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
    auto recv = backend.submit_upstream_recv(
        *conn, IoUringBackend::UpstreamRecvMode::Direct, 8, conn->recv_buf.write_ptr());
    if (!recv) {
        FAIL("direct receive was not queued");
        return;
    }
    recv.record(*conn);
    REQUIRE(loop->submit_send_upstream_impl(*conn, conn->send_buf.data(), 1));
    CHECK(conn->upstream_recv_armed);
    CHECK(conn->upstream_recv_direct_armed);
    CHECK(conn->upstream_send_armed);
    CHECK_EQ(conn->pending_ops, 2u);
    const auto mask = *backend.sq_ring_mask;
    CHECK_EQ(shift_right_bits<32u>(backend.sq_entries[first.slot(mask)].user_data),
             UpstreamFlight::recv_tag(1, 0));
    CHECK_EQ(shift_right_bits<32u>(backend.sq_entries[first.advanced_by(1).slot(mask)].user_data),
             UpstreamFlight::tag(1, 0));
    CHECK(loop->submit_recv_upstream_impl(*conn));
    CHECK_FALSE(loop->submit_send_upstream_impl(*conn, conn->send_buf.data(), 1));
    CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), first.advanced_by(2).value);
    CHECK_EQ(conn->pending_ops, 2u);
    // Drop both synthetic SQEs before returning their buffers.
    __atomic_store_n(backend.sq_tail, first.value, __ATOMIC_RELEASE);
    backend.pending = 0;
    conn->upstream_fd = -1;
    IoEvent sent{id, 1, 0, 0, IoEventType::UpstreamSend, 0, 0, 9};
    sent.upstream_generation = 1;
    sent.upstream_send_ticket = true;
    CompletionDispatchFixture proof(sent);
    REQUIRE(FlightLedger::consume_completion(*conn, proof.claim(*conn)));
    conn->upstream_send_armed = false;
    IoEvent recv_done{id, 0, 0, 0, IoEventType::UpstreamRecv, 0, 0, 9};
    recv_done.upstream_generation = 1;
    recv_done.upstream_recv_ticket = true;
    CompletionDispatchFixture recv_proof(recv_done);
    REQUIRE(FlightLedger::consume_completion(*conn, recv_proof.claim(*conn)));
    conn->upstream_recv_armed = false;
    conn->upstream_recv_direct_armed = false;
    loop->free_conn(*conn);
}

TEST(flight_ledger, upstream_rejected_submissions_leave_queue_and_accounting_unchanged) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->upstream_fd = 43;
    const auto tail = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
    constexpr bool exhausted[] = {false, true};
    for (const bool full : exhausted) {
        conn->upstream_episode = full ? 7 : 0;
        conn->pending_ops = full ? UINT32_MAX : 0;
        const auto before = conn->pending_ops;
        CHECK_FALSE(loop->submit_send_upstream_impl(*conn, conn->send_buf.data(), 1));
        CHECK_FALSE(loop->submit_recv_upstream_impl(*conn));
        CHECK_EQ(__atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE), tail);
        CHECK_EQ(conn->pending_ops, before);
        CHECK_FALSE(conn->upstream_recv_armed);
        CHECK_FALSE(conn->upstream_send_armed);
    }
    conn->pending_ops = 0;
    conn->upstream_fd = -1;
    loop->free_conn(*conn);
}

TEST(flight_ledger, ordinary_send_close_and_reuse_reject_stale_completions) {
    constexpr bool orders[] = {false, true};
    for (const bool cancel_first : orders) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        const auto id = conn->id;
        conn->fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        REQUIRE(conn->fd >= 0);
        const IoUringPosition first{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        REQUIRE(loop->submit_send_raw(*conn, conn->recv_buf.data(), 2));
        const auto token = backend.sq_entries[first.slot(*backend.sq_ring_mask)].user_data;
        const auto generation = backend.send_state.progress(id).generation;
        REQUIRE_NE(generation, 0u);
        CHECK_FALSE(loop->submit_send_raw(*conn, conn->send_buf.data(), 2));
        const auto retained = backend.send_state.progress(id);
        CHECK(retained.src.matches(conn->recv_buf.data()));
        CHECK_EQ(retained.generation, generation);
        CHECK_EQ(retained.remaining, 2u);
        CHECK_EQ(conn->pending_ops, 1u);
        const IoUringPosition cancel_pos{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
        loop->close_conn(*conn);
        CHECK(conn->slice_sends.pending());
        backend.pending = 0;
        CHECK_EQ(backend.sq_entries[cancel_pos.slot(*backend.sq_ring_mask)].addr, token);
        REQUIRE_EQ(conn->pending_ops, 2u);
        // A partial positive completion after close must not re-submit
        // the suffix to a descriptor number the kernel can already reuse.
        const auto sq_tail = __atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE);
        const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
        auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
        cqe.user_data = token;
        cqe.res = 1;
        cqe.flags = 0;
        __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
        IoEvent target{};
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, &target, 1), 1u);
        CHECK_EQ(__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE), sq_tail);
        CHECK_EQ(target.non_upstream_generation, generation);
        IoEvent cancel{id, -ENOENT, 0, 0, IoEventType::Send, 0};
        cancel.non_upstream_generation = generation | kNonUpstreamSendCancelBit;
        loop->dispatch(cancel_first ? cancel : target);
        loop->dispatch(cancel_first ? cancel : target);
        CHECK_EQ(conn->pending_ops, 1u);
        CHECK_EQ(loop->pending_free_count, 1u);
        CHECK_EQ(conn->slice_sends.pending(), cancel_first);
        loop->dispatch(cancel_first ? target : cancel);
        REQUIRE_EQ(loop->pending_free_count, 0u);
        auto* reused = loop->alloc_conn();
        REQUIRE(reused != nullptr);
        REQUIRE_EQ(reused->id, id);
        reused->fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        REQUIRE(reused->fd >= 0);
        REQUIRE(loop->submit_send_raw(*reused, reused->send_buf.data(), 1));
        REQUIRE_NE(backend.send_state[id].generation, generation);
        loop->dispatch(target);
        loop->dispatch(cancel);
        target.non_upstream_generation = 0;
        loop->dispatch(target);
        CHECK(reused->send_armed);
        CHECK_EQ(reused->pending_ops, 1u);
        loop->close_conn(*reused);
        backend.pending = 0;
        target.non_upstream_generation = backend.send_state[id].generation;
        cancel.non_upstream_generation = target.non_upstream_generation | kNonUpstreamSendCancelBit;
        loop->dispatch(target);
        loop->dispatch(cancel);
        CHECK_EQ(loop->pending_free_count, 0u);
    }
}

TEST(flight_ledger, ordinary_send_exhaustion_does_not_publish_or_arm) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->response_read_deadline_send_generation = kNonUpstreamSendGenerationMask;
    const auto tail = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
    CHECK_FALSE(loop->submit_send_raw(*conn, conn->send_buf.data(), 1));
    CHECK_EQ(__atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE), tail);
    CHECK_FALSE(conn->send_armed);
    CHECK_EQ(conn->pending_ops, 0u);
    loop->free_conn(*conn);
}

TEST(flight_ledger, recv_generation_exhaustion_does_not_publish_or_arm) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->recv_generation = kRecvGenerationMax;
    const auto tail = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
    CHECK_FALSE(loop->submit_recv_impl(*conn));
    CHECK_EQ(__atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE), tail);
    CHECK_EQ(conn->recv_generation, kRecvGenerationMax);
    CHECK_FALSE(conn->recv_armed);
    CHECK_EQ(conn->pending_ops, 0u);
    loop->free_conn(*conn);
}

TEST(flight_ledger, pause_generation_fences_old_completions_before_and_after_wait) {
    constexpr bool lanes[] = {false, true};
    for (const bool upstream : lanes) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto& backend = loop->backend;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->fd = 42;
        conn->upstream_fd = 43;
        conn->upstream_episode = 9;
        auto submit = [&]() -> decltype(io_uring_sqe::user_data) {
            const IoUringPosition tail{__atomic_load_n(backend.sq_tail, __ATOMIC_ACQUIRE)};
            auto submission = upstream ? backend.submit_upstream_recv_pause(*conn)
                                       : backend.submit_recv_pause(*conn);
            if (!submission) return 0;
            submission.record(*conn);
            backend.pending = 0;
            return backend.sq_entries[tail.slot(*backend.sq_ring_mask)].user_data;
        };
        auto inject = [&](decltype(io_uring_cqe::user_data) token) {
            const IoUringPosition tail{__atomic_load_n(backend.cq_tail, __ATOMIC_ACQUIRE)};
            auto& cqe = backend.cq_entries[tail.slot(*backend.cq_ring_mask)];
            cqe.user_data = token;
            cqe.res = -ENOENT;
            cqe.flags = 0;
            __atomic_store_n(backend.cq_tail, tail.advanced_by(1).value, __ATOMIC_RELEASE);
        };
        IoEvent events[2]{};
        const auto first = submit();
        REQUIRE(first != 0);
        inject(first);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
        const auto late = events[0];
        REQUIRE_EQ(late.pause_generation, 1u);
        loop->dispatch(late);
        REQUIRE_EQ(conn->pending_ops, 0u);

        // A second pause of the same target has the same slot and episode.
        const auto second = submit();
        REQUIRE(second != 0);
        REQUIRE_NE(first, second);
        loop->dispatch(late);
        CHECK_EQ(conn->pending_ops, 1u);
        inject(first);
        inject(second);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 1u);
        CHECK_EQ(events[0].pause_generation, 2u);
        CHECK_EQ(events[0].upstream_episode, upstream ? 9u : 0u);
        loop->dispatch(events[0]);
        CHECK_EQ(conn->pending_ops, 0u);
        CHECK_FALSE(conn->flight_accounting_quarantined);
        conn->fd = -1;
        conn->upstream_fd = -1;
        loop->free_conn(*conn);
        auto* reused = loop->alloc_conn();
        REQUIRE(reused != nullptr);
        REQUIRE_EQ(reused->id, late.conn_id);
        CHECK_EQ(reused->recv_pause_generation, upstream ? 0u : 2u);
        CHECK_EQ(reused->upstream_recv_pause_generation, upstream ? 2u : 0u);
        // No new pause is owned yet. A repeated last CQE still matches the
        // counter, but it must not enter the new connection's wait batch.
        inject(second);
        REQUIRE_EQ(FlightLedgerFixture::harvest(*loop, events, 2), 0u);
        CHECK_EQ(backend.failure_code(), 0);
        loop->free_conn(*reused);
    }
}

TEST(flight_ledger, exhausted_pause_generation_never_wraps_or_publishes) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 42;
    conn->upstream_fd = 43;
    conn->recv_pause_generation = kRecvPauseMask;
    conn->upstream_recv_pause_generation = kRecvPauseMask;
    conn->recv_armed = true;
    conn->upstream_recv_armed = true;
    const auto tail = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
    CHECK_FALSE(loop->pause_recv(*conn));
    CHECK_FALSE(loop->pause_upstream_recv_impl(*conn));
    CHECK_EQ(__atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE), tail);
    CHECK_EQ(conn->recv_pause_generation, kRecvPauseMask);
    CHECK_EQ(conn->upstream_recv_pause_generation, kRecvPauseMask);
    CHECK_EQ(conn->pending_ops, 0u);
    conn->fd = -1;
    conn->upstream_fd = -1;
    loop->free_conn(*conn);
}

TEST(flight_ledger, upstream_pause_requires_exact_live_episode_and_single_completion) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->upstream_episode = 7;
    conn->upstream_recv_pause_cancel_pending = true;
    conn->pending_ops = 2;
    IoEvent cancel{conn->id, -ENOENT, 0, 0, IoEventType::UpstreamRecv, 0, kPauseCancelAux, 6};
    loop->dispatch(cancel);
    cancel.upstream_episode = 0;
    loop->dispatch(cancel);
    cancel.upstream_episode = 7;
    cancel.type = IoEventType::UpstreamSend;
    loop->dispatch(cancel);
    CHECK_EQ(conn->pending_ops, 2u);
    CHECK(conn->upstream_recv_pause_cancel_pending);
    cancel.type = IoEventType::UpstreamRecv;
    loop->dispatch(cancel);
    CHECK_FALSE(conn->upstream_recv_pause_cancel_pending);
    CHECK_EQ(conn->pending_ops, 1u);
    loop->dispatch(cancel);
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK_FALSE(conn->flight_accounting_quarantined);
    conn->pending_ops = 0;
    loop->free_conn(*conn);
}

TEST(flight_ledger, upstream_pause_survives_reset_until_exact_close_completion) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    const auto id = conn->id;
    const auto free_before = loop->free_top;
    conn->upstream_episode = 7;
    conn->upstream_recv_pause_cancel_pending = true;
    conn->pending_ops = 1;
    loop->free_conn(*conn);
    REQUIRE(loop->conns[id].upstream_close_pause_cancel_owned);
    IoEvent cancel{id, -ENOENT, 0, 0, IoEventType::UpstreamRecv, 0, kPauseCancelAux, 6};
    loop->dispatch(cancel);
    CHECK_EQ(loop->conns[id].pending_ops, 1u);
    CHECK_EQ(loop->free_top, free_before);
    cancel.upstream_episode = 7;
    loop->dispatch(cancel);
    CHECK_FALSE(loop->conns[id].upstream_close_pause_cancel_owned);
    CHECK_EQ(loop->pending_free_count, 0u);
    CHECK_EQ(loop->conns[id].pending_ops, 0u);
    CHECK_EQ(loop->conns[id].recv_slice.data(), nullptr);
    const auto free_after = loop->free_top;
    CHECK_GT(free_after, free_before);
    loop->dispatch(cancel);
    CHECK_EQ(loop->free_top, free_after);
}

TEST(flight_ledger, upstream_pause_underflow_and_nonterminal_completion_quarantine) {
    constexpr bool cases[] = {false, true};
    for (const bool more : cases) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->upstream_episode = 7;
        conn->upstream_recv_pause_cancel_pending = true;
        conn->pending_ops = more ? 1 : 0;
        IoEvent cancel{conn->id, -ENOENT, 0, 0, IoEventType::UpstreamRecv, 0, kPauseCancelAux, 7};
        cancel.more = more;
        loop->dispatch(cancel);
        CHECK(conn->flight_accounting_quarantined);
        CHECK(conn->upstream_recv_pause_cancel_pending);
        CHECK_EQ(conn->pending_ops, more ? 1u : 0u);
        CHECK_EQ(loop->backend.fatal_error.load(std::memory_order_acquire), EPROTO);
    }
}

TEST(flight_ledger, iouring_failed_pause_keeps_only_the_receive_owner) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = -1;
    conn->recv_armed = true;
    conn->pending_ops = 1;
    CHECK_FALSE(loop->pause_recv(*conn));
    CHECK_EQ(conn->pending_ops, 1u);
    CHECK_FALSE(conn->recv_pause_cancel_pending);
    CHECK_FALSE(conn->recv_pause_target_inflight);
    conn->recv_armed = false;
    conn->pending_ops = 0;
    loop->free_conn(*conn);
}

TEST(flight_ledger, iouring_pause_cancel_survives_close_and_cannot_retire_twice) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    const auto id = conn->id;
    const auto free_before = loop->free_top;
    conn->pending_ops = 2;
    conn->recv_pause_cancel_pending = true;
    loop->free_conn(*conn);
    REQUIRE(loop->conns[id].recv_pause_cancel_pending);
    const IoEvent cancel{id, -ENOENT, 0, 0, IoEventType::Recv, 0, kPauseCancelAux};
    loop->dispatch(cancel);
    CHECK_FALSE(loop->conns[id].recv_pause_cancel_pending);
    CHECK_EQ(loop->conns[id].pending_ops, 1u);
    CHECK_FALSE(loop->conns[id].flight_accounting_quarantined);

    // A duplicate must not consume the outstanding receive target.
    loop->dispatch(cancel);
    loop->reclaim_pending();
    CHECK_EQ(loop->conns[id].pending_ops, 1u);
    CHECK(loop->conns[id].flight_accounting_quarantined);
    CHECK_EQ(loop->backend.fatal_error.load(std::memory_order_acquire), EPROTO);
    CHECK_EQ(loop->free_top, free_before);
    CHECK(loop->conns[id].recv_slice.data() != nullptr);
}

TEST(flight_ledger, iouring_pause_cancel_blocks_reuse_on_underflow_or_nonterminal_completion) {
    constexpr bool cases[] = {false, true};
    for (const bool more : cases) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        auto* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        const auto id = conn->id;
        const auto free_before = loop->free_top;
        conn->recv_pause_cancel_pending = true;
        conn->pending_ops = more ? 1 : 0;
        loop->free_conn(*conn);
        loop->reclaim_pending();
        REQUIRE_EQ(loop->free_top, free_before);
        IoEvent cancel{id, -ECANCELED, 0, 0, IoEventType::Recv, 0, kPauseCancelAux};
        cancel.more = more;
        loop->dispatch(cancel);
        CHECK(loop->conns[id].flight_accounting_quarantined);
        CHECK(loop->conns[id].recv_pause_cancel_pending);
        CHECK_EQ(loop->conns[id].pending_ops, more ? 1u : 0u);
        CHECK_EQ(loop->backend.fatal_error.load(std::memory_order_acquire), EPROTO);
        CHECK_EQ(loop->free_top, free_before);
        CHECK(loop->conns[id].recv_slice.data() != nullptr);
    }
}

TEST(flight_ledger, direct_free_preserves_tagged_send_even_with_zero_count) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto& loop = *guard.loop;
    auto* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    const auto id = conn->id;
    const auto free_before = loop.free_top;
    conn->send_armed = true;
    loop.backend.send_state[id].generation = 42;
    loop.free_conn(*conn);
    loop.reclaim_slot(id);
    loop.reclaim_pending();
    REQUIRE_EQ(loop.pending_free_count, 1u);
    CHECK_EQ(loop.free_top, free_before);
    CHECK(conn->send_slice.data() != nullptr);
    CHECK(conn->response_read_deadline_send_close_target_owned);
    CHECK_EQ(conn->response_read_deadline_send_close_generation, 42u);

    IoEvent target{.conn_id = id, .result = -ECANCELED, .type = IoEventType::Send};
    target.non_upstream_generation = 42;
    loop.dispatch(target);
    CHECK_EQ(loop.backend.failure_code(), EPROTO);
    CHECK(conn->flight_accounting_quarantined);
    CHECK_EQ(loop.free_top, free_before);
    CHECK(conn->send_slice.data() != nullptr);
}

TEST(flight_ledger, tagged_send_and_cancel_require_both_terminal_completions_in_either_order) {
    constexpr bool orders[] = {false, true};
    for (bool cancel_first : orders) {
        ScopedIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto& loop = *guard.loop;
        auto* conn = loop.alloc_conn();
        REQUIRE(conn != nullptr);
        const auto id = conn->id;
        const auto free_before = loop.free_top;
        const auto in_use = loop.pool.in_use();
        FlightLedgerFixture::record_submission(*conn, 2);
        conn->response_read_deadline_send_close_generation = 42;
        conn->response_read_deadline_send_close_target_owned = true;
        conn->response_read_deadline_send_close_cancel_owned = true;
        loop.free_conn(*conn);
        REQUIRE_EQ(loop.pending_free_count, 1u);

        IoEvent target{.conn_id = id, .result = -ECANCELED, .type = IoEventType::Send};
        target.non_upstream_generation = 42;
        IoEvent cancel = target;
        cancel.result = cancel_first ? 0 : -ENOENT;
        cancel.non_upstream_generation |= kNonUpstreamSendCancelBit;
        auto first = cancel_first ? cancel : target;
        first.more = true;
        loop.dispatch(first);
        CHECK_EQ(conn->pending_ops, 2u);
        first.more = false;
        loop.dispatch(first);
        loop.dispatch(first);
        loop.reclaim_slot(id);
        loop.reclaim_pending();
        CHECK_EQ(conn->pending_ops, 1u);
        CHECK_EQ(conn->response_read_deadline_send_close_target_owned, cancel_first);
        CHECK_EQ(conn->response_read_deadline_send_close_cancel_owned, !cancel_first);
        CHECK_EQ(loop.pending_free_count, 1u);
        CHECK_EQ(loop.free_top, free_before);
        CHECK_EQ(loop.pool.in_use(), in_use);
        CHECK(conn->send_slice.data() != nullptr);

        loop.dispatch(cancel_first ? target : cancel);
        CHECK_EQ(loop.backend.failure_code(), 0);
        CHECK_EQ(conn->pending_ops, 0u);
        CHECK_EQ(loop.pending_free_count, 0u);
        CHECK(conn->recv_slice.data() == nullptr);
        CHECK(conn->send_slice.data() == nullptr);
        CHECK(loop.free_top > free_before);
    }
}

TEST(flight_ledger, iouring_reclaim_blocks_while_deadline_send_close_owned) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    IoUringEventLoop* loop = guard.loop;

    Connection* c = loop->alloc_conn();
    REQUIRE(c != nullptr);
    const auto cid = c->id;
    const i64 slices_in_use = range_int{loop->pool.in_use()}.value();
    const i64 free_before = range_int{loop->free_top}.value();

    constexpr i64 kZero = 0;
    constexpr i64 kOne = 1;
    // Simulate a closed slot where pending_ops reached 0 prematurely while a
    // tagged response_read_deadline send-close cancel SQE is still owned.
    c->pending_ops = 0;
    c->response_read_deadline_send_close_generation = 42;
    c->response_read_deadline_send_close_cancel_owned = true;
    loop->free_conn(*c);

    // free_conn_impl must NOT immediately reclaim slices or slot.
    CHECK_EQ(range_int{loop->pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop->free_top}.value(), free_before);
    CHECK_EQ(range_int{loop->pool.in_use()}.value(), slices_in_use);
    CHECK(loop->conns[cid].recv_slice.data() != nullptr);
    CHECK(loop->conns[cid].send_slice.data() != nullptr);

    // Neither direct reclaim_slot() nor reclaim_pending() may free slices
    // while deadline_send_close_cancel_owned (or target_owned) is set.
    loop->reclaim_slot(cid);
    loop->reclaim_pending();
    CHECK_EQ(range_int{loop->pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop->pool.in_use()}.value(), slices_in_use);

    // Once the final cancel drains, reclamation succeeds cleanly.
    loop->conns[cid].response_read_deadline_send_close_cancel_owned = false;
    loop->conns[cid].response_read_deadline_send_close_generation = 0;
    loop->reclaim_slot(cid);
    CHECK_EQ(range_int{loop->pending_free_count}.value(), kZero);
    CHECK_EQ(range_int{loop->free_top}.value(), test::checked_test_sum<i64>(free_before, 1));
    CHECK(loop->conns[cid].recv_slice.data() == nullptr);
    CHECK(loop->conns[cid].send_slice.data() == nullptr);
}

TEST(flight_ledger, handler_timer_underflow_stops_dispatch_before_reuse) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    auto* loop = guard.loop;
    auto* conn = loop->alloc_conn();
    REQUIRE(conn != nullptr);
    conn->yield_armed = true;
    conn->yield_timeout_armed = true;
    conn->yield_timer_gen = 7;
    REQUIRE(conn->yield_timer_owners.record_target());
    const auto free_before = loop->free_top;
    loop->dispatch({conn->id, 7, 0, 0, IoEventType::HandlerTimer, 0});
    CHECK_EQ(loop->backend.failure_code(), EPROTO);
    CHECK(conn->flight_accounting_quarantined);
    CHECK(conn->yield_timeout_armed);
    CHECK_EQ(conn->pending_ops, 0u);
    CHECK_EQ(loop->free_top, free_before);
    CHECK(conn->recv_slice.data() != nullptr);
}

TEST(flight_ledger, iouring_tagged_send_close_underflow_quarantines_without_reclaim) {
    ScopedIoUringLoop guard;
    if (!guard.init()) SKIP("io_uring unavailable");
    IoUringEventLoop* loop = guard.loop;

    Connection* c = loop->alloc_conn();
    REQUIRE(c != nullptr);
    const auto cid = c->id;
    const i64 slices_in_use = range_int{loop->pool.in_use()}.value();
    const i64 free_before = range_int{loop->free_top}.value();

    constexpr i64 kOne = 1;
    // Park the closed slot with pending_ops == 0 (corrupted underflow state)
    // while both target and cancel are still owned for generation 77.
    c->pending_ops = 0;
    c->response_read_deadline_send_close_generation = 77;
    c->response_read_deadline_send_close_target_owned = true;
    c->response_read_deadline_send_close_cancel_owned = true;
    loop->free_conn(*c);
    REQUIRE_EQ(range_int{loop->pending_free_count}.value(), kOne);

    // Deliver the target Send CQE while pending_ops is 0:
    // must fail-closed with EPROTO + flight_accounting_quarantined and MUST NOT
    // fall through to reclaim_slot() or return slices to SlicePool.
    IoEvent ev{};
    ev.conn_id = cid;
    ev.result = -ECANCELED;
    ev.type = IoEventType::Send;
    ev.non_upstream_generation = 77;
    loop->dispatch(ev);

    CHECK_EQ(loop->backend.fatal_error.load(std::memory_order_acquire), EPROTO);
    CHECK(loop->conns[cid].flight_accounting_quarantined);
    CHECK(loop->conns[cid].upstream_episode_quarantined);
    CHECK_EQ(range_int{loop->pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop->free_top}.value(), free_before);
    CHECK_EQ(range_int{loop->pool.in_use()}.value(), slices_in_use);
    CHECK(loop->conns[cid].recv_slice.data() != nullptr);
    CHECK(loop->conns[cid].send_slice.data() != nullptr);

    CHECK(loop->conns[cid].response_read_deadline_send_close_target_owned);
    CHECK(loop->conns[cid].response_read_deadline_send_close_cancel_owned);
    // Even if all remaining flags clear later, quarantine permanently keeps
    // slices out of SlicePool and slot out of free_stack (zero DMA UAF).
    loop->conns[cid].response_read_deadline_send_close_target_owned = false;
    loop->conns[cid].response_read_deadline_send_close_cancel_owned = false;
    loop->conns[cid].response_read_deadline_send_close_generation = 0;
    loop->reclaim_slot(cid);
    loop->reclaim_pending();
    CHECK_EQ(range_int{loop->pending_free_count}.value(), kOne);
    CHECK_EQ(range_int{loop->free_top}.value(), free_before);
    CHECK_EQ(range_int{loop->pool.in_use()}.value(), slices_in_use);
}
#endif

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(flight_ledger, state_encoding_is_bounded_unique_and_rejects_invalid_lanes) {
    bool seen[1000]{};
    i64 count = 0;
    for (const auto a : ::safecpp::checked_index_range<5>::constant<5>())
        for (const auto b : ::safecpp::checked_index_range<5>::constant<5>())
            for (const auto c : ::safecpp::checked_index_range<5>::constant<5>())
                for (::safecpp::range_int<0, 9> flags; flags < 8; ++flags) {
                    FlightStateModel model;
                    const u8 codes[] = {
                        a.to<::safecpp::u8>(), b.to<::safecpp::u8>(), c.to<::safecpp::u8>()};
                    const u8 bits[] = {FlightStateModel::kRecvBit,
                                       FlightStateModel::kSendBit,
                                       FlightStateModel::kUpstreamBit};
                    for (const auto lane : ::safecpp::checked_index_range<3>::constant<3>()) {
                        if (codes[lane.index()] == 1 || codes[lane.index()] == 2 ||
                            codes[lane.index()] == 3)
                            model.target_mask |= bits[lane.index()];
                        if (codes[lane.index()] == 2 || codes[lane.index()] == 4)
                            model.cancel_mask |= bits[lane.index()];
                        if (codes[lane.index()] == 3) model.cancel_retry_mask |= bits[lane.index()];
                    }
                    model.timer_owned = (flags.to<unsigned char>() & 4) != 0;
                    model.batch_pinned = (flags.to<unsigned char>() & 2) != 0;
                    model.closing = (flags.to<unsigned char>() & 1) != 0;
                    range_int<0, 1000> id;
                    REQUIRE(id.try_set(model.encode_valid_state().value()));
                    CHECK_FALSE(id.at(seen));
                    id.at(seen) = true;
                    test::add_test_count(count);
                }
    CHECK_EQ(count, 1000);
    for (const auto present : seen) CHECK(present);
    FlightStateModel invalid;
    invalid.cancel_retry_mask = FlightStateModel::kRecvBit;
    CHECK_EQ(invalid.encode_valid_state().value(), -1);
}
