#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/trap.h"
#ifdef __APPLE__
#include "rut/runtime/kqueue_event_loop.h"
#else
#include "rut/runtime/epoll_event_loop.h"
#endif
#include "rut/runtime/hotload_controller.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/shard.h"
#include "rut/runtime/socket.h"
#include "test.h"
#include <utility>

#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

using namespace rut;

namespace {

#ifdef __APPLE__
using TestLoop = KqueueEventLoop;
#else
using TestLoop = EpollEventLoop;
#endif

struct FakeArtifactHandle {
    HotloadArtifactHandle tag{};
    i64 id = 0;
    i64 retire_calls = 0;
    i64* order_log = nullptr;
    i64* order_count = nullptr;
    i64 order_cap = 0;

    FakeArtifactHandle() = default;
    FakeArtifactHandle(
        i64 id_in, i64 retire_calls_in, i64* order_log_in, i64* order_count_in, i64 order_cap_in)
        : id(id_in),
          retire_calls(retire_calls_in),
          order_log(order_log_in),
          order_count(order_count_in),
          order_cap(order_cap_in) {}

    [[nodiscard]] HotloadArtifactHandle* as_handle() { return &tag; }
};
static_assert(__is_standard_layout(FakeArtifactHandle));
static_assert(offsetof(FakeArtifactHandle, tag) == 0);

void fake_retire_fn(HotloadArtifactHandle* raw) {
    if (raw == nullptr) return;
    auto* handle = reinterpret_cast<FakeArtifactHandle*>(raw);
    if (!try_add_to(&handle->retire_calls, 1)) RUT_TRAP("retire_calls overflow");
    if (handle->order_log != nullptr && handle->order_count != nullptr &&
        *handle->order_count >= 0 && *handle->order_count < handle->order_cap) {
        handle->order_log[*handle->order_count] = handle->id;
        if (!try_add_to(handle->order_count, 1)) RUT_TRAP("order_count overflow");
    }
}

}  // namespace

// ============================================================
// Component A: HotloadEpochRing tests
// ============================================================

TEST(hotload_controller, epoch_ring_deferred_fifo_and_zero_double_free) {
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());

    i64 order[8]{};
    i64 order_count = 0;
    FakeArtifactHandle h1{1, 0, order, &order_count, 8};
    FakeArtifactHandle h2{2, 0, order, &order_count, 8};
    FakeArtifactHandle h3{3, 0, order, &order_count, 8};

    {
        HotloadEpochRing ring;
        CHECK(ring.empty());
        CHECK(ring.has_room());
        CHECK_EQ(ring.size(), 0);

        CHECK(ring.enqueue(1, &configs[0], h1.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        CHECK(ring.enqueue(2, &configs[1], h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        CHECK(ring.enqueue(3, &configs[2], h3.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        CHECK_EQ(ring.size(), 3);

        // Min pinned gen 1 -> nothing retired yet.
        CHECK_EQ(ring.reclaim_quiescent(1), 0);
        CHECK_EQ(h1.retire_calls, 0);
        CHECK_EQ(h2.retire_calls, 0);
        CHECK_EQ(h3.retire_calls, 0);

        // Min pinned gen 3 -> gen 1 and gen 2 retired in FIFO order; gen 3 retained.
        CHECK_EQ(ring.reclaim_quiescent(3), 2);
        CHECK_EQ(ring.size(), 1);
        CHECK_EQ(h1.retire_calls, 1);
        CHECK_EQ(h2.retire_calls, 1);
        CHECK_EQ(h3.retire_calls, 0);
        CHECK_EQ(order_count, 2);
        CHECK_EQ(order[0], 1);
        CHECK_EQ(order[1], 2);

        // Repeated call at same epoch does not double-free.
        CHECK_EQ(ring.reclaim_quiescent(3), 0);
        CHECK_EQ(h1.retire_calls, 1);
        CHECK_EQ(h2.retire_calls, 1);

        // Advance past gen 3 -> gen 3 retired once.
        CHECK_EQ(ring.reclaim_quiescent(4), 1);
        CHECK(ring.empty());
        CHECK_EQ(h3.retire_calls, 1);
        CHECK_EQ(order_count, 3);
        CHECK_EQ(order[2], 3);
    }

    // Destructor must not double-free already reclaimed handles.
    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);
    CHECK_EQ(h3.retire_calls, 1);
}

TEST(hotload_controller, epoch_ring_selective_unreferenced_and_mask_reclamation) {
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());

    FakeArtifactHandle h0{10, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h1{11, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{12, 0, nullptr, nullptr, 0};

    HotloadEpochRing ring;
    REQUIRE(ring.enqueue(1, &configs[0], h0.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
    REQUIRE(ring.enqueue(2, &configs[1], h1.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
    REQUIRE(ring.enqueue(3, &configs[2], h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);

    // Shard 0 references configs[0], shard 1 references configs[2], and an
    // in-flight request still pins configs[1] -> nothing reclaimed yet!
    const RouteConfig* active_ptrs[2] = {&configs[0], &configs[2]};
    const RouteConfig* inflight_ptrs[1] = {&configs[1]};
    CHECK_EQ(ring.reclaim_unreferenced(active_ptrs, 2, inflight_ptrs, 1), 0);
    CHECK_EQ(h1.retire_calls, 0);

    // Null inflight array with positive count fails closed.
    CHECK_EQ(ring.reclaim_unreferenced(active_ptrs, 2, nullptr, 1), 0);
    CHECK_EQ(h1.retire_calls, 0);

    // Once the in-flight request finishes, only configs[1] is reclaimed.
    CHECK_EQ(ring.reclaim_unreferenced(active_ptrs, 2, nullptr, 0), 1);
    CHECK_EQ(h0.retire_calls, 0);
    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 0);
    CHECK_EQ(ring.size(), 2);

    // Null mask with positive shard count fails closed.
    CHECK_EQ(ring.reclaim_by_mask(nullptr, 2), 0);
    CHECK_EQ(ring.size(), 2);

    // One shard still referencing old -> fails closed.
    const bool busy_mask[2] = {false, true};
    CHECK_EQ(ring.reclaim_by_mask(busy_mask, 2), 0);
    CHECK_EQ(h0.retire_calls, 0);
    CHECK_EQ(h2.retire_calls, 0);

    // All shards quiescent -> reclaims remaining entries.
    const bool clear_mask[2] = {false, false};
    CHECK_EQ(ring.reclaim_by_mask(clear_mask, 2), 2);
    CHECK(ring.empty());
    CHECK_EQ(h0.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);
}

TEST(hotload_controller, epoch_ring_full_backpressure) {
    FakeArtifactHandle handles[HotloadEpochRing::kMaxRetiredArtifacts + 1]{};
    HotloadEpochRing ring;

    for (const auto idx : checked_index_range<HotloadEpochRing::kMaxRetiredArtifacts>::constant<
             HotloadEpochRing::kMaxRetiredArtifacts>()) {
        const auto next_id = idx + range_constant<1>();
        handles[idx.index()].id = next_id.value();
        CHECK(ring.enqueue(
                  next_id.to_u64(), nullptr, handles[idx.index()].as_handle(), fake_retire_fn) ==
              HotloadStatus::Ok);
    }
    CHECK(ring.full());
    CHECK_FALSE(ring.has_room());

    // 9th enqueue must fail closed with BusyRetiredFull and NOT call retire_fn.
    handles[HotloadEpochRing::kMaxRetiredArtifacts].id = 99;
    CHECK(ring.enqueue(99,
                       nullptr,
                       handles[HotloadEpochRing::kMaxRetiredArtifacts].as_handle(),
                       fake_retire_fn) == HotloadStatus::BusyRetiredFull);
    CHECK_EQ(handles[HotloadEpochRing::kMaxRetiredArtifacts].retire_calls, 0);

    // Reclaim oldest entry -> ring has room again.
    CHECK_EQ(ring.reclaim_quiescent(2), 1);
    CHECK_EQ(handles[0].retire_calls, 1);
    CHECK(ring.has_room());
    CHECK(ring.enqueue(99,
                       nullptr,
                       handles[HotloadEpochRing::kMaxRetiredArtifacts].as_handle(),
                       fake_retire_fn) == HotloadStatus::Ok);
    CHECK(ring.full());
}

// ============================================================
// Component B: HotloadCoordinator tests
// ============================================================

TEST(hotload_controller, coordinator_prepare_commit_ack_and_deferred_retirement) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];
    auto* bad_cfg = &configs[2];
    REQUIRE(bad_cfg->add_timer(
        "t", 1, 1000, [](void*, jit::HandlerCtx*, const u8*, auto, void*) -> u64 { return 0; }, 5));

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;
    shards[0].active_config.set_borrowed(cfg1);
    shards[1].active_config.set_borrowed(cfg1);

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};

    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);

        // Fail-closed prepare validations.
        CHECK(coord.prepare(0, cfg2, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::NonMonotonicGeneration);
        CHECK(coord.prepare(1, cfg2, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::NonMonotonicGeneration);
        CHECK(coord.prepare(2, nullptr, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::InvalidArgument);
        CHECK(coord.prepare(2, bad_cfg, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::BatchInvalid);
        CHECK_EQ(coord.active_generation(), 1u);
        CHECK(coord.active_config() == cfg1);
        CHECK_EQ(h1.retire_calls, 0);
        CHECK_EQ(h2.retire_calls, 0);

        // Valid prepare -> commit -> shards install -> Ack.
        CHECK(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        // Second prepare while in flight fails closed.
        CHECK(coord.prepare(3, cfg2, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::TransactionInFlight);

        CHECK(coord.begin_commit() == HotloadStatus::Ok);
        CHECK(coord.poll_commit() == HotloadCommitState::Pending);

        u64 t0 = 0;
        u64 t1 = 0;
        CHECK(shards[0].control.claim_tracked(&t0) == cfg2);
        CHECK(shards[1].control.claim_tracked(&t1) == cfg2);
        CHECK_EQ(t0, t1);
        shards[0].active_config.set_borrowed(cfg2);
        shards[1].active_config.set_borrowed(cfg2);
        shards[0].control.finish_tracked(t0, true);
        CHECK(coord.poll_commit() == HotloadCommitState::Pending);
        shards[1].control.finish_tracked(t1, true);

        CHECK(coord.poll_commit() == HotloadCommitState::Ack);
        CHECK_EQ(coord.active_generation(), 2u);
        CHECK(coord.active_config() == cfg2);
        CHECK_EQ(coord.retired_count(), 1);
        // Old handle h1 must NOT be retired before epoch drain.
        CHECK_EQ(h1.retire_calls, 0);

        // Drain quiescent at gen 2 -> h1 retired once.
        CHECK_EQ(coord.reclaim_quiescent(2), 1);
        CHECK_EQ(h1.retire_calls, 1);
        CHECK_EQ(coord.retired_count(), 0);
    }

    // Active handle h2 retired on coordinator destruction; h1 not double-freed.
    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);

    shards[0].active_config.set_borrowed(nullptr);
    shards[1].active_config.set_borrowed(nullptr);
    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_rejected_and_cancelled_nack_cleans_candidate) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];
    auto* cfg3 = &configs[2];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;
    shards[0].active_config.set_borrowed(cfg1);
    shards[1].active_config.set_borrowed(cfg1);

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h3{3, 0, nullptr, nullptr, 0};

    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);

        // Case 1: Cancelled before any shard installs.
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);
        CHECK(coord.cancel_commit() == HotloadCommitState::Nack);
        CHECK_EQ(coord.active_generation(), 1u);
        CHECK(coord.active_config() == cfg1);
        CHECK_EQ(h1.retire_calls, 0);
        CHECK_EQ(h2.retire_calls, 1);

        // Case 2: All shards reject/stop.
        REQUIRE(coord.prepare(2, cfg3, h3.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);
        shards[0].control.stop_queued_tracked();
        shards[1].control.stop_queued_tracked();
        CHECK(coord.poll_commit() == HotloadCommitState::Nack);
        CHECK_EQ(coord.active_generation(), 1u);
        CHECK(coord.active_config() == cfg1);
        CHECK_EQ(h1.retire_calls, 0);
        CHECK_EQ(h3.retire_calls, 1);
    }

    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);
    CHECK_EQ(h3.retire_calls, 1);

    shards[0].active_config.set_borrowed(nullptr);
    shards[1].active_config.set_borrowed(nullptr);
    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_partial_install_rolls_back_and_converges) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;
    shards[0].active_config.set_borrowed(cfg1);
    shards[1].active_config.set_borrowed(cfg1);

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};

    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);

        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);

        // Shard 0 installs cfg2; shard 1 rejects/fails -> Partial!
        u64 t0 = 0;
        u64 t1 = 0;
        CHECK(shards[0].control.claim_tracked(&t0) == cfg2);
        CHECK(shards[1].control.claim_tracked(&t1) == cfg2);
        shards[0].active_config.set_borrowed(cfg2);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, false);

        CHECK(coord.poll_commit() == HotloadCommitState::ReconcilingRollback);
        CHECK(coord.phase() == HotloadPhase::ReconcilingRollbackQueued);
        // Candidate h2 must NOT be retired yet while shard 0 still holds cfg2.
        CHECK_EQ(h2.retire_calls, 0);

        // Step 1: reconcile_step queues rollback batch back to cfg1 on a fresh ticket.
        // While rollback is queued or in flight, reclaim_after_pin_scan must fail closed.
        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 0);
        CHECK(coord.reconcile_step() == HotloadCommitState::ReconcilingRollback);
        CHECK(coord.phase() == HotloadPhase::ReconcilingRollbackActive);
        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 0);

        u64 rb0 = 0;
        u64 rb1 = 0;
        CHECK(shards[0].control.claim_tracked(&rb0) == cfg1);
        CHECK(shards[1].control.claim_tracked(&rb1) == cfg1);
        CHECK(rb0 > t0);
        CHECK_EQ(rb0, rb1);
        shards[0].active_config.set_borrowed(cfg1);
        shards[1].active_config.set_borrowed(cfg1);
        shards[0].control.finish_tracked(rb0, true);
        shards[1].control.finish_tracked(rb1, true);

        // Step 2: rollback completes -> NackRolledBack, active remains gen 1 / cfg1.
        CHECK(coord.reconcile_step() == HotloadCommitState::NackRolledBack);
        CHECK(coord.phase() == HotloadPhase::Idle);
        CHECK_EQ(coord.active_generation(), 1u);
        CHECK(coord.active_config() == cfg1);
        CHECK(shards[0].active_config.config_ptr() == cfg1);
        CHECK(shards[1].active_config.config_ptr() == cfg1);

        // Candidate h2 is parked in retired_ring_ under its own candidate_generation_ (2).
        CHECK_EQ(coord.retired_count(), 1);
        CHECK_EQ(h2.retire_calls, 0);

        // Requests admitted during the partial install at gen 2 may still be in flight:
        // reclaim_quiescent(2) must NOT reclaim the rolled-back gen-2 candidate!
        CHECK_EQ(coord.reclaim_quiescent(2), 0);
        CHECK_EQ(h2.retire_calls, 0);

        // Even though both shards' active_config is back on cfg1, if an in-flight
        // request still pins cfg2, reclaim_after_pin_scan must NOT reclaim h2.
        const RouteConfig* inflight_pins[1] = {cfg2};
        CHECK_EQ(coord.reclaim_after_pin_scan(inflight_pins, 1), 0);
        CHECK_EQ(h2.retire_calls, 0);

        const bool still_busy[2] = {true, false};
        CHECK_EQ(coord.reclaim_retired(still_busy), 0);
        CHECK_EQ(h2.retire_calls, 0);

        // Once all gen-2 pins have drained (min_pinned_generation == 3), h2 is reclaimed.
        CHECK_EQ(coord.reclaim_quiescent(3), 1);
        CHECK_EQ(h2.retire_calls, 1);
        CHECK_EQ(coord.retired_count(), 0);
        CHECK_EQ(h1.retire_calls, 0);
    }

    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);

    shards[0].active_config.set_borrowed(nullptr);
    shards[1].active_config.set_borrowed(nullptr);
    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_partial_rollback_failure_surfaces_degraded) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};

    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);

        u64 t0 = 0;
        CHECK(shards[0].control.claim_tracked(&t0) == cfg2);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.stop_queued_tracked();

        CHECK(coord.poll_commit() == HotloadCommitState::ReconcilingRollback);
        CHECK(coord.reconcile_step() == HotloadCommitState::ReconcilingRollback);

        // Simulate rollback itself failing on both shards.
        shards[0].control.stop_queued_tracked();
        shards[1].control.stop_queued_tracked();
        CHECK(coord.reconcile_step() == HotloadCommitState::Degraded);
        CHECK(coord.phase() == HotloadPhase::Degraded);
        // Must not UAF candidate while degraded.
        CHECK_EQ(h2.retire_calls, 0);
        // New prepares are refused fail-closed while degraded.
        CHECK(coord.prepare(3, cfg2, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::TransactionInFlight);
    }

    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);

    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_backpressure_when_retired_ring_full) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg_a = &configs[0];
    auto* cfg_b = &configs[1];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;

    FakeArtifactHandle handles[HotloadEpochRing::kMaxRetiredArtifacts + 2]{};
    HotloadCoordinator<TestLoop, 2> coord(
        shards, 2, 1, cfg_a, handles[0].as_handle(), fake_retire_fn);

    for (const auto idx : checked_index_range<HotloadEpochRing::kMaxRetiredArtifacts>::constant<
             HotloadEpochRing::kMaxRetiredArtifacts>()) {
        const u64 gen = (idx + range_constant<2>()).to_u64();
        const RouteConfig* next_cfg = (bounded_remainder<2>(idx.to_u64()) == 0) ? cfg_b : cfg_a;
        REQUIRE(
            coord.prepare(gen, next_cfg, handles[idx.index() + 1].as_handle(), fake_retire_fn) ==
            HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);
        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == next_cfg);
        REQUIRE(shards[1].control.claim_tracked(&t1) == next_cfg);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        REQUIRE(coord.poll_commit() == HotloadCommitState::Ack);
    }

    CHECK(coord.retired_full());
    CHECK(coord.prepare(100,
                        cfg_a,
                        handles[HotloadEpochRing::kMaxRetiredArtifacts + 1].as_handle(),
                        fake_retire_fn) == HotloadStatus::BusyRetiredFull);

    // Reclaim drains space so prepare succeeds again.
    CHECK_EQ(coord.reclaim_quiescent(10), HotloadEpochRing::kMaxRetiredArtifacts);
    CHECK(coord.prepare(100,
                        cfg_a,
                        handles[HotloadEpochRing::kMaxRetiredArtifacts + 1].as_handle(),
                        fake_retire_fn) == HotloadStatus::Ok);
    coord.abort_prepared();

    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_real_spawned_shards_ack) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    REQUIRE(shards[0].spawn(false).has_value());
    REQUIRE(shards[1].spawn(false).has_value());

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};
    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);

        HotloadCommitState state = HotloadCommitState::Pending;
        for ([[maybe_unused]] const auto attempt : checked_index_range<300>::constant<300>()) {
            state = coord.poll_commit();
            if (state != HotloadCommitState::Pending) break;
            struct timespec delay = {0, 10000000L};
            nanosleep(&delay, nullptr);
        }
        shards[0].stop();
        shards[1].stop();
        shards[0].join();
        shards[1].join();

        CHECK(state == HotloadCommitState::Ack);
        CHECK_EQ(coord.active_generation(), 2u);
        CHECK(shards[0].active_config.config_ptr() == cfg2);
        CHECK(shards[1].active_config.config_ptr() == cfg2);
        CHECK_EQ(h1.retire_calls, 0);
        // Simulate an in-flight request still pinning cfg1 after both shards moved to cfg2.
        const RouteConfig* inflight[1] = {cfg1};
        CHECK_EQ(coord.reclaim_after_pin_scan(inflight, 1), 0);
        CHECK_EQ(h1.retire_calls, 0);
        // After all in-flight requests drain, h1 is safely reclaimed.
        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 1);
        CHECK_EQ(h1.retire_calls, 1);
    }

    shards[0].active_config.set_borrowed(nullptr);
    shards[1].active_config.set_borrowed(nullptr);
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_initializes_ticket_above_existing_shard_history) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(2).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;

    // Simulate prior tracked reloads having completed up to ticket 10 on shard 0
    // and ticket 7 on shard 1 before this HotloadCoordinator is constructed.
    {
        ConfigReloadBatch<TestLoop, 2> prior(shards, 2);
        REQUIRE(prior.begin(cfg1, 7) == ConfigBatchStart::Started);
        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg1);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg1);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        REQUIRE(prior.consume(7));

        REQUIRE(shards[0].control.queue_tracked(cfg1, 10));
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg1);
        shards[0].control.finish_tracked(t0, true);
        REQUIRE(shards[0].control.consume_tracked(10));
    }
    CHECK_EQ(shards[0].control.tracked_ticket(), 10u);
    CHECK_EQ(shards[1].control.tracked_ticket(), 7u);

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};
    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);

        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg2);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg2);
        CHECK_EQ(t0, 11u);
        CHECK_EQ(t1, 11u);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        CHECK(coord.poll_commit() == HotloadCommitState::Ack);
        CHECK_EQ(coord.active_generation(), 2u);
    }

    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_ticket_exhaustion_boundary) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());
    const auto* cfg1 = &configs[0];
    const auto* cfg2 = &configs[1];
    const auto* cfg3 = &configs[2];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;

    static_assert(ShardControlBlock::kTrackedMaxTicket > u64{2});
    static constexpr u64 kStartTicket = ShardControlBlock::kTrackedMaxTicket - u64{2};
    {
        ConfigReloadBatch<TestLoop, 2> prior(shards, 2);
        REQUIRE(prior.begin(cfg1, kStartTicket) == ConfigBatchStart::Started);
        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg1);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg1);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        REQUIRE(prior.consume(kStartTicket));
    }

    static constexpr u64 kExpectedCommitTicket = kStartTicket + u64{1};

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h3{3, 0, nullptr, nullptr, 0};
    {
        // Ctor advances start_ticket -> kTrackedMaxTicket - 1.
        // Commit uses kTrackedMaxTicket - 1 and advances next_ticket_ -> kTrackedMaxTicket.
        // Rollback uses kTrackedMaxTicket and advances next_ticket_ -> 0 (exhausted).
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);

        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg2);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg2);
        CHECK_EQ(t0, kExpectedCommitTicket);
        CHECK_EQ(t1, kExpectedCommitTicket);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, false);
        CHECK(coord.poll_commit() == HotloadCommitState::ReconcilingRollback);

        CHECK(coord.reconcile_step() == HotloadCommitState::ReconcilingRollback);
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg1);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg1);
        CHECK_EQ(t0, ShardControlBlock::kTrackedMaxTicket);
        CHECK_EQ(t1, ShardControlBlock::kTrackedMaxTicket);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        CHECK(coord.reconcile_step() == HotloadCommitState::NackRolledBack);

        CHECK(coord.prepare(3, cfg3, h3.as_handle(), fake_retire_fn) ==
              HotloadStatus::TicketExhausted);
    }

    // Fresh coordinator constructed when shards are already at kTrackedMaxTicket fails closed.
    {
        HotloadCoordinator<TestLoop, 2> exhausted(shards, 2, 1, cfg1, nullptr, nullptr);
        CHECK(exhausted.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) ==
              HotloadStatus::TicketExhausted);
    }

    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

TEST(hotload_controller, coordinator_reclaim_after_pin_scan_blocks_while_inflight) {
    static Shard<TestLoop> shards[2];
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(3).has_value());
    auto* cfg1 = &configs[0];
    auto* cfg2 = &configs[1];
    auto* cfg3 = &configs[2];

    auto first = create_listen_socket(0);
    auto second = create_listen_socket(0);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(shards[0].init(0, first.value()).has_value());
    REQUIRE(shards[1].init(1, second.value()).has_value());
    shards[0].thread_spawned = true;
    shards[1].thread_spawned = true;

    FakeArtifactHandle h1{1, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h2{2, 0, nullptr, nullptr, 0};
    FakeArtifactHandle h3{3, 0, nullptr, nullptr, 0};
    {
        HotloadCoordinator<TestLoop, 2> coord(shards, 2, 1, cfg1, h1.as_handle(), fake_retire_fn);

        // First commit: gen 1 -> gen 2, parking h1 in retired_ring_.
        REQUIRE(coord.prepare(2, cfg2, h2.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);
        u64 t0 = 0;
        u64 t1 = 0;
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg2);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg2);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        REQUIRE(coord.poll_commit() == HotloadCommitState::Ack);
        CHECK_EQ(coord.retired_count(), 1);
        CHECK_EQ(h1.retire_calls, 0);

        // Start a second commit (gen 2 -> gen 3). While Prepared or Committing,
        // reclaim_after_pin_scan must fail closed and return 0 without touching h1.
        REQUIRE(coord.prepare(3, cfg3, h3.as_handle(), fake_retire_fn) == HotloadStatus::Ok);
        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 0);
        CHECK_EQ(h1.retire_calls, 0);

        REQUIRE(coord.begin_commit() == HotloadStatus::Ok);
        CHECK(coord.poll_commit() == HotloadCommitState::Pending);
        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 0);
        CHECK_EQ(h1.retire_calls, 0);

        // Complete second commit -> coordinator returns to Idle, now both h1 and h2
        // are retired and can be reclaimed once in-flight request pins drain.
        REQUIRE(shards[0].control.claim_tracked(&t0) == cfg3);
        REQUIRE(shards[1].control.claim_tracked(&t1) == cfg3);
        shards[0].control.finish_tracked(t0, true);
        shards[1].control.finish_tracked(t1, true);
        REQUIRE(coord.poll_commit() == HotloadCommitState::Ack);
        CHECK(coord.phase() == HotloadPhase::Idle);
        CHECK_EQ(coord.retired_count(), 2);

        const RouteConfig* pinned[1] = {cfg2};
        CHECK_EQ(coord.reclaim_after_pin_scan(pinned, 1), 1);
        CHECK_EQ(h1.retire_calls, 1);
        CHECK_EQ(h2.retire_calls, 0);

        CHECK_EQ(coord.reclaim_after_pin_scan(nullptr, 0), 1);
        CHECK_EQ(h2.retire_calls, 1);
        CHECK_EQ(coord.retired_count(), 0);
    }

    CHECK_EQ(h1.retire_calls, 1);
    CHECK_EQ(h2.retire_calls, 1);
    CHECK_EQ(h3.retire_calls, 1);

    shards[0].thread_spawned = false;
    shards[1].thread_spawned = false;
    shards[0].shutdown();
    shards[1].shutdown();
    close(first.value());
    close(second.value());
}

// ============================================================
// Component C: HotloadControlFrame codec tests
// ============================================================

TEST(hotload_controller, control_frame_roundtrip_all_ops) {
    static constexpr u8 kPayload[] = "artifact-manifest-v2";
    static constexpr auto kPayloadLen = range_constant<20>();
    static_assert(sizeof(kPayload) - 1 == kPayloadLen.to_u64());
    const HotloadControlOp ops[] = {
        HotloadControlOp::PrepareProgram,
        HotloadControlOp::Commit,
        HotloadControlOp::ApplyEndpointSnapshot,
        HotloadControlOp::ApplySniSnapshot,
        HotloadControlOp::Ack,
        HotloadControlOp::Nack,
        HotloadControlOp::Rollback,
    };

    for (const auto op : ops) {
        HotloadControlHeader in{};
        in.op = op;
        in.status_code = std::to_underlying(HotloadStatus::Ok);
        in.generation = 0x1122334455667788ULL;
        in.payload_len = kPayloadLen.value();

        u8 wire[256]{};
        i64 wire_len = 0;
        REQUIRE(encode_hotload_frame(in, kPayload, wire, sizeof(wire), &wire_len) ==
                HotloadFrameError::Ok);
        CHECK_EQ(wire_len, HotloadControlHeader::kHeaderSize + kPayloadLen.value());

        HotloadControlHeader out{};
        const u8* out_payload = nullptr;
        REQUIRE(decode_hotload_frame(wire, wire_len, &out, &out_payload) == HotloadFrameError::Ok);
        CHECK_EQ(out.magic, HotloadControlHeader::kMagic);
        CHECK_EQ(out.version, HotloadControlHeader::kVersion);
        CHECK(out.op == op);
        CHECK_EQ(out.status_code, in.status_code);
        CHECK_EQ(out.generation, in.generation);
        CHECK_EQ(out.payload_len, kPayloadLen.value());
        REQUIRE(out_payload != nullptr);
        CHECK_EQ(memcmp(out_payload, kPayload, kPayloadLen.to_u64()), 0);

        u8 expected_sha[HotloadControlHeader::kSha256Size]{};
        REQUIRE(compute_hotload_sha256(kPayload, kPayloadLen.value(), expected_sha));
        CHECK_EQ(memcmp(out.sha256, expected_sha, HotloadControlHeader::kSha256Size), 0);
    }

    // Empty payload frame (e.g. Commit / Ack).
    HotloadControlHeader empty_hdr{};
    empty_hdr.op = HotloadControlOp::Ack;
    empty_hdr.generation = 42;
    empty_hdr.payload_len = 0;
    u8 wire[64]{};
    i64 wire_len = 0;
    REQUIRE(encode_hotload_frame(empty_hdr, nullptr, wire, sizeof(wire), &wire_len) ==
            HotloadFrameError::Ok);
    CHECK_EQ(wire_len, HotloadControlHeader::kHeaderSize);

    HotloadControlHeader decoded{};
    const u8* payload_ptr = wire;
    REQUIRE(decode_hotload_frame(wire, wire_len, &decoded, &payload_ptr) == HotloadFrameError::Ok);
    CHECK(payload_ptr == nullptr);
    CHECK_EQ(decoded.generation, 42u);
    CHECK_EQ(decoded.payload_len, 0);
}

TEST(hotload_controller, control_frame_fail_closed_negative_cases) {
    static constexpr u8 kPayload[] = "hello-hotload";
    static constexpr auto kPayloadLen = range_constant<13>();
    static_assert(sizeof(kPayload) - 1 == kPayloadLen.to_u64());

    HotloadControlHeader hdr{};
    hdr.op = HotloadControlOp::PrepareProgram;
    hdr.generation = 7;
    hdr.payload_len = kPayloadLen.value();

    u8 valid_wire[128]{};
    i64 valid_len = 0;
    REQUIRE(encode_hotload_frame(hdr, kPayload, valid_wire, sizeof(valid_wire), &valid_len) ==
            HotloadFrameError::Ok);

    // Encode errors.
    i64 dummy_len = 0;
    CHECK(encode_hotload_frame(hdr, kPayload, nullptr, sizeof(valid_wire), &dummy_len) ==
          HotloadFrameError::NullBuffer);
    CHECK(encode_hotload_frame(hdr, kPayload, valid_wire, sizeof(valid_wire), nullptr) ==
          HotloadFrameError::NullBuffer);
    CHECK(encode_hotload_frame(
              hdr, kPayload, valid_wire, HotloadControlHeader::kHeaderSize, &dummy_len) ==
          HotloadFrameError::BufferTooSmall);

    HotloadControlHeader oversize_hdr = hdr;
    oversize_hdr.payload_len = HotloadControlHeader::kMaxPayloadLen + 1;
    CHECK(
        encode_hotload_frame(oversize_hdr, kPayload, valid_wire, sizeof(valid_wire), &dummy_len) ==
        HotloadFrameError::OversizedPayload);

    // Decode null / truncated header.
    HotloadControlHeader out{};
    CHECK(decode_hotload_frame(nullptr, valid_len, &out) == HotloadFrameError::NullBuffer);
    CHECK(decode_hotload_frame(valid_wire, valid_len, nullptr) == HotloadFrameError::NullBuffer);
    CHECK(decode_hotload_frame(valid_wire, HotloadControlHeader::kHeaderSize - 1, &out) ==
          HotloadFrameError::TruncatedHeader);

    // Truncated payload.
    u8 bad[128]{};
    range_int<1, sizeof(bad) + 1> checked_valid_len;
    REQUIRE(checked_valid_len.try_set(valid_len));
    CHECK(decode_hotload_frame(valid_wire,
                               (checked_valid_len - range_constant<1>()).value(),
                               &out) == HotloadFrameError::TruncatedPayload);

    // Bad magic.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[0] ^= 0xffu;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::InvalidMagic);

    // Bad version.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[5] = 2u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::UnsupportedVersion);

    // Invalid op.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[6] = 0u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::InvalidOp);
    bad[6] = 99u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::InvalidOp);

    // Non-zero reserved bytes.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[7] = 1u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::NonZeroReserved);
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[10] = 1u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::NonZeroReserved);

    // Oversized payload_len on wire.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[20] = 0x7fu;
    bad[21] = 0xffu;
    bad[22] = 0xffu;
    bad[23] = 0xffu;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::OversizedPayload);

    // Corrupted SHA-256 digest.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[24] ^= 0x01u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::ChecksumMismatch);

    // Corrupted payload byte.
    memcpy(bad, valid_wire, checked_valid_len.to_u64());
    bad[HotloadControlHeader::kHeaderSize] ^= 0x01u;
    CHECK(decode_hotload_frame(bad, valid_len, &out) == HotloadFrameError::ChecksumMismatch);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
