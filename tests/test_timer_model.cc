#include "iouring_storage_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/cross_shard.h"
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/iouring_event_loop.h"
#include "rut/runtime/timer_wheel.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include "test_helpers.h"

using namespace rut;

namespace {
// Independent absolute tick oracle: tick() drains the CURRENT bucket before
// advancing. In particular add(0) fires on the next tick() call, add(1) on
// the following call. No wall-clock sleep or kernel timing is involved.
void replay(rut::test::TestCase* _tc, u32 sequence, u32 depth, u32 start) {
    TimerWheel wheel;
    wheel.init();
    wheel.cursor = TimerWheel::Tick{start};
    Connection owners[2];
    bool armed[2]{};
    u64 due[2]{};
    u64 now = start;
    for (::safecpp::range_int<0, 3> i; i < 2; ++i) {
        owners[i.index()].reset();
        owners[i.index()].id = i.to<unsigned>();
        owners[i.index()].timer_node.init();
    }
    auto tick = [&]() {
        u32 seen[2]{};
        const auto count = wheel.tick([&](Connection* c) {
            range_int<0, 2> owner;
            if (!owner.try_set(c->id)) test::test_arithmetic_failure();
            test::add_test_count(owner.at(seen));
        });
        u32 expected_count = 0;
        for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
            bool expected = armed[i.index()] && due[i.index()] == now;
            CHECK_EQ(seen[i.index()], expected ? 1u : 0u);
            if (expected) {
                armed[i.index()] = false;
                test::add_test_count(expected_count);
            }
            CHECK_EQ(owners[i.index()].timer_node.empty(), !armed[i.index()]);
        }
        CHECK_EQ(count, expected_count);
        test::add_test_count(now);
        CHECK_EQ(wheel.cursor,
                 TimerWheel::Tick{bounded_remainder<(u64{1} << 32)>(now)
                                      .to<std::underlying_type_t<TimerWheel::Tick>>()});
    };
    // 9 actions: tick; remove either owner; arm/refresh either owner at
    // offsets 0, 1, 63. Repeated remove and re-arm exercise intrusive links.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> step; step < depth; ++step) {
        auto action = remainder_const<9>(sequence);
        sequence = divide_const<9>(sequence);
        if (action == 0) {
            tick();
        } else if (action <= 2) {
            auto i = ::rut::test::checked_test_difference(action, 1);
            wheel.remove(&owners[i]);
            armed[i] = false;
            CHECK(owners[i].timer_node.empty());
        } else {
            auto i = divide_const<3>(::rut::test::checked_test_difference(action, 3));
            auto delay_index = remainder_const<3>(::rut::test::checked_test_difference(action, 3));
            u32 delay = delay_index == 2 ? 63 : delay_index;
            owners[i].idle_trim_examined = true;
            if (armed[i])
                wheel.refresh(&owners[i], delay);
            else
                wheel.add(&owners[i], delay);
            armed[i] = true;
            due[i] = test::checked_test_sum<u64>(now, delay);
            CHECK_FALSE(owners[i].idle_trim_examined);
        }
    }
    for (::safecpp::range_int<0, __int128_t{TimerWheel::kSlots} + 2> i; i <= TimerWheel::kSlots;
         ++i)
        tick();
    CHECK_FALSE(armed[0]);
    CHECK_FALSE(armed[1]);
}
}  // namespace

TEST(timer_model, wheel_deadline_boundary_smoke) {
    replay(_tc, 3, 1, 63);
    replay(_tc, 5, 1, 63);
}

TEST(timer_model, bounded_wheel_sequences) {
    // Exhaust all length-4 traces (prefixes are checked along the way) at
    // ordinary, slot-wrap and u32 cursor-wrap origins.
    const u32 origins[] = {0u, 63u, 0xFFFFFFFEu};
    for (u32 start : origins)
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> trace; trace < 9u * 9u * 9u * 9u; ++trace)
            replay(_tc, trace.to<unsigned>(), 4, start);
}

TEST(timer_model, empty_heap_filter_accepts_null_storage) {
    i64 size = 0;
    CHECK_EQ(yield_heap::remove_by_conn(nullptr, &size, 1), 0);
    CHECK_EQ(size, 0u);
}

TEST(timer_model, heap_filter_keeps_entries_for_out_of_range_owners) {
    epoll_yield::YieldHeap heap;
    REQUIRE(heap.init(1).has_value());
    REQUIRE(heap.push(10, 1, 0));
    CHECK_EQ(heap.remove_by_conn(-1), 0);
    CHECK_EQ(heap.remove_by_conn(0x1'0000'0000LL), 0);
    REQUIRE_FALSE(heap.empty());
    CHECK_EQ(heap.top().conn_id, 0u);
    CHECK_EQ(heap.remove_by_conn(0), 1);
}

TEST(timer_model, heap_matches_deadline_oracle) {
    epoll_yield::YieldHeap heap;
    REQUIRE(heap.init(64).has_value());
    // Equal deadlines, duplicate owner entries and removal of swapped tails.
    for (::safecpp::range_int<0, 257> pattern; pattern < 256; ++pattern) {
        heap.clear();
        u64 due[8]{};
        bool present[8]{};
        for (auto i : checked_index_range<8>::constant<8>()) {
            i.at(due) = (bounded_shift_right(pattern.to<unsigned>(), i)) & 1u;
            i.at(present) = true;
            const auto generation = i + range_constant<1>();
            REQUIRE(heap.push(i.at(due),
                              generation.to<decltype(epoll_yield::YieldHeap::Entry::handler_gen)>(),
                              bounded_remainder<3>(i.to_u64())
                                  .to<decltype(epoll_yield::YieldHeap::Entry::conn_id)>()));
        }
        unsigned removed_owner = remainder_const<3>(pattern.to<unsigned>());
        u32 expected_removed = 0;
        for (::safecpp::range_int<0, 9> i; i < 8; ++i)
            if (remainder_const<3>(i.to<unsigned>()) == removed_owner) {
                present[i.index()] = false;
                test::add_test_count(expected_removed);
            }
        CHECK_EQ(heap.remove_by_conn(removed_owner), expected_removed);
        while (!heap.empty()) {
            auto entry = heap.top();
            size_t i = 0;
            REQUIRE(!sub_overflow(entry.handler_gen, 1u, &i));
            REQUIRE(i < 8);
            CHECK(present[i]);
            CHECK_EQ(entry.conn_id, remainder_const<3>(i));
            CHECK_EQ(entry.deadline_ns, due[i]);
            for (const auto j : ::safecpp::checked_index_range<8>::constant<8>())
                if (present[j.index()]) CHECK(entry.deadline_ns <= due[j.index()]);
            present[i] = false;
            heap.pop();
        }
        for (bool remains : present) CHECK_FALSE(remains);
    }
    heap.destroy();
}

TEST(timer_model, stale_uring_completion_preserves_successor) {
    IoUringEventLoop loop;
    REQUIRE(IoUringStorageFixture::init_slots(loop, 64).has_value());
    REQUIRE(loop.pool.init(SlicePool::capacity_for_connections(64u), 0).has_value());
    auto* c = loop.alloc_conn();
    REQUIRE(c != nullptr);
    // No live descriptors, SQ or kernel are needed: exercise production CQE
    // dispatch with the two outstanding old/new timeout identities.
    c->yield_timer_gen = 2;
    REQUIRE(c->yield_timer_owners.record_target());
    REQUIRE(c->yield_timer_owners.record_target());
    c->yield_armed = true;
    c->yield_timeout_armed = true;
    c->pending_ops = 2;
    // A live fd prevents the closed-slot reclaim branch; this test never
    // submits I/O or closes the sentinel descriptor.
    c->fd = 12345;
    loop.dispatch(IoEvent{c->id, 1, 0, 0, IoEventType::HandlerTimer, 0, 0, 0});
    CHECK(c->yield_armed);
    CHECK(c->yield_timeout_armed);
    CHECK_EQ(c->pending_ops, 1u);
    loop.dispatch(IoEvent{c->id, 2, 0, 0, IoEventType::HandlerTimer, 0, 0, 0});
    CHECK_FALSE(c->yield_armed);
    CHECK_FALSE(c->yield_timeout_armed);
    CHECK_EQ(c->pending_ops, 0u);
    c->fd = -1;
    loop.pool.destroy();
    IoUringStorageFixture::destroy_slots(loop);
}

TEST(timer_model, epoll_disarm_removes_all_entries_and_preserves_peer) {
    EpollEventLoop loop;
    REQUIRE(loop.init_slot_storage(64).has_value());
    loop.timer.init();
    REQUIRE(loop.pool.init(SlicePool::capacity_for_connections(64u), 0).has_value());
    auto* c = loop.alloc_conn();
    REQUIRE(c != nullptr);
    c->yield_armed = true;
    c->yield_timer_gen = 9;
    loop.timer.add(c, 1);
    REQUIRE(loop.yield_heap.push(100, 1, c->id));
    REQUIRE(loop.yield_heap.push(200, 2, c->id));
    REQUIRE(loop.yield_heap.push(
        150,
        1,
        bounded_remainder<64>((range_int{c->id} + range_constant<1>()).to_u64())
            .to<decltype(c->id)>()));
    loop.disarm_yield_timer(*c);
    CHECK_FALSE(c->yield_armed);
    CHECK_EQ(c->yield_timer_gen, 9u);
    CHECK(c->timer_node.empty());
    CHECK_EQ(loop.yield_heap.size, 1u);
    CHECK_EQ(loop.yield_heap.top().deadline_ns, 150u);
    loop.disarm_yield_timer(*c);
    CHECK_EQ(c->yield_timer_gen, 9u);
    loop.pool.destroy();
    loop.destroy_slot_storage();
}

TEST(cross_shard, bounded_ring_wraps_and_publishes_batches) {
    ShardSpscRing<i32, 3> ring;
    i32 out[3]{};
    for (auto batch : checked_index_range<12>::constant<12>()) {
        const auto first = batch.scaled_by<3>();
        REQUIRE(ring.stage(first.to<std::remove_reference_t<decltype(out[0])>>()));
        REQUIRE(ring.stage(
            (first + range_constant<1>()).to<std::remove_reference_t<decltype(out[0])>>()));
        REQUIRE(ring.stage(
            (first + range_constant<2>()).to<std::remove_reference_t<decltype(out[0])>>()));
        CHECK_FALSE(ring.stage(-1));
        CHECK_FALSE(ring.has_incoming());
        CHECK_EQ(ring.drain(out, 3), 0);
        REQUIRE(ring.publish());
        CHECK_EQ(ring.drain(out, 1), 1);
        CHECK_EQ(out[0], first.value());
        REQUIRE(ring.stage(
            (first + range_constant<3>()).to<std::remove_reference_t<decltype(out[0])>>()));
        CHECK_EQ(ring.drain(out, 3), 2);
        CHECK_EQ(out[0], (first + range_constant<1>()).value());
        CHECK_EQ(out[1], (first + range_constant<2>()).value());
        REQUIRE(ring.publish());
        CHECK_EQ(ring.drain(out, 3), 1);
        CHECK_EQ(out[0], (first + range_constant<3>()).value());
        CHECK_FALSE(ring.has_incoming());
    }
}

TEST(cross_shard, cache_notify_fifo_wake_full_invalid_and_closed) {
    static i64 received[128];
    static i32 received_count;
    received_count = 0;
    CacheNotifyDispatch dispatch;
    REQUIRE(dispatch.init(3, [](const CacheNotifyMessage& message) {
        if (received_count == 128) return CacheNotifyApplyResult::Discard;
        append_mock_entry(received, received_count) = message.value;
        return CacheNotifyApplyResult::Applied;
    }));
    ShardWakeChannel channels[3];
    i64 signals[3]{};
    for (const auto shard : ::safecpp::checked_index_range<3>::constant<3>()) {
        channels[shard.index()].context = ShardWakeChannel::encode(&signals[shard.index()]);
        channels[shard.index()].signal = [](ShardWakeContext* count) {
            test::add_test_count(ShardWakeChannel::target<i64>(count));
        };
        dispatch.attach(shard.to<unsigned>(), channels[shard.index()]);
    }

    REQUIRE(channels[0].prepare_wait([&] { return dispatch.has_incoming(0); }));
    REQUIRE(dispatch.send(1, 0, {5, 7, 2, 0}));
    REQUIRE(dispatch.send(1, 0, {5, 8, 2, 0}));
    CHECK_EQ(signals[0], 1);
    CHECK_EQ(received_count, 0);
    dispatch.drain(0);
    REQUIRE_EQ(received_count, 2);
    CHECK_EQ(received[0], 7);
    CHECK_EQ(received[1], 8);
    CHECK_FALSE(dispatch.has_incoming(0));

    ::safecpp::range_int<0, 129> staged;
    while (staged < 128 && dispatch.send(1, 2, {5, staged.to<int>(), 2, 0})) ++staged;
    REQUIRE(staged > 0);
    REQUIRE(staged < 128);
    CHECK_FALSE(dispatch.send(1, 2, {5, -1, 2, 0}));
    CHECK_FALSE(dispatch.send(1, -1, {5, -1, 2, 0}));
    CHECK_FALSE(dispatch.send(1, 3, {5, -1, 2, 0}));
    CHECK_FALSE(dispatch.send(1, i64{1} << 32, {5, -1, 2, 0}));
    CHECK_FALSE(dispatch.has_incoming(0));
    CHECK_FALSE(dispatch.has_incoming(1));
    for (::safecpp::range_int<0, INT32_MAX + 1LL> turn;
         turn < staged.value() && dispatch.has_incoming(2);
         ++turn)
        dispatch.drain(2);
    CHECK_FALSE(dispatch.has_incoming(2));
    REQUIRE_EQ(received_count, test::checked_test_sum(staged.to<int>(), 2));
    for (::safecpp::range_int<0, INT32_MAX + 1LL> i; i < staged.value(); ++i)
        CHECK_EQ(received[test::checked_test_sum<size_t>(i.to<int>(), 2)], i.to<int>());

    REQUIRE(dispatch.send(1, 0, {5, 10, 2, 0}));
    CHECK(dispatch.has_incoming(0));
    CHECK_FALSE(dispatch.has_incoming(1));
    CHECK_FALSE(dispatch.has_incoming(2));
    REQUIRE(dispatch.send(1, 1, {5, 11, 2, 0}));
    i64 index = 0;
    REQUIRE(!sub_overflow(received_count, 1, &index));
    CHECK_EQ(received[index], 11);
    dispatch.drain(0);
    dispatch.close(2);
    CHECK_FALSE(dispatch.send(1, 2, {5, 12, 2, 0}));
    CHECK_FALSE(dispatch.has_incoming(0));
}

namespace {
i32 retry_apply_calls;
bool retry_head = true;
i64 retry_received[4];
i32 retry_received_count;

CacheNotifyApplyResult retrying_cache_apply(const CacheNotifyMessage& message) {
    test::add_test_count(retry_apply_calls);
    if (retry_head) return CacheNotifyApplyResult::Retry;
    if (message.value == 9) return CacheNotifyApplyResult::Discard;
    append_mock_entry(retry_received, retry_received_count) = message.value;
    return CacheNotifyApplyResult::Applied;
}

}  // namespace

TEST(cross_shard, cache_notify_retry_keeps_head_and_fifo) {
    retry_apply_calls = 0;
    retry_head = true;
    retry_received_count = 0;
    CacheNotifyDispatch dispatch;
    REQUIRE(dispatch.init(2, retrying_cache_apply));
    ShardWakeChannel channels[2];
    dispatch.attach(0, channels[0]);
    dispatch.attach(1, channels[1]);
    REQUIRE(dispatch.send(1, 0, {5, 7, 2, 0}));
    REQUIRE(dispatch.send(1, 0, {5, 8, 2, 0}));

    dispatch.drain(0);
    CHECK_EQ(retry_apply_calls, 1);
    CHECK(dispatch.has_incoming(0));
    retry_head = false;
    dispatch.drain(0);
    CHECK_EQ(retry_received_count, 2);
    CHECK_EQ(retry_received[0], 7);
    CHECK_EQ(retry_received[1], 8);
    CHECK_FALSE(dispatch.has_incoming(0));

    REQUIRE(dispatch.send(1, 0, {5, 9, 2, 0}));
    REQUIRE(dispatch.send(1, 0, {5, 10, 2, 0}));
    dispatch.drain(0);
    CHECK_EQ(retry_received_count, 3);
    CHECK_EQ(retry_received[2], 10);
    CHECK_FALSE(dispatch.has_incoming(0));
}

TEST(cross_shard, cache_notify_max_shards_bounded_flatten_and_budget) {
    static i64 received;
    received = 0;
    CacheNotifyDispatch dispatch;
    REQUIRE(dispatch.init(64, [](const CacheNotifyMessage&) {
        test::add_test_count(received);
        return CacheNotifyApplyResult::Applied;
    }));
    CacheNotifyDispatch rejected;
    CHECK_FALSE(rejected.init(
        65, [](const CacheNotifyMessage&) { return CacheNotifyApplyResult::Applied; }));

    ShardWakeChannel channels[64];
    for (const auto shard : ::safecpp::checked_index_range<64>::constant<64>())
        dispatch.attach(shard.value(), channels[shard.index()]);
    dispatch.drain(64);
    CHECK_FALSE(dispatch.has_incoming(64));
    checked_index_range<64> sources;
    REQUIRE(decltype(sources)::try_make(63, &sources));
    for (const auto source : sources) {
        const auto key = source.to<decltype(CacheNotifyMessage::key)>();
        REQUIRE(dispatch.send(key, 63, {5, source.value(), 2, key}));
    }
    CHECK(dispatch.has_incoming(63));
    dispatch.drain(63);
    CHECK_EQ(received, 16);
    while (dispatch.has_incoming(63)) dispatch.drain(63);
    CHECK_EQ(received, 63);
    CHECK_FALSE(dispatch.has_incoming(63));
}

TEST(cross_shard, ordering_and_deadline_policies) {
    struct Message {
        ShardWorkSchedule schedule;
        i32 id;
    };
    ShardReadyHeap<Message, 6> heap;
    REQUIRE(heap.push({{20, ShardWorkPriority::High}, 4}));
    REQUIRE(heap.push({{10, ShardWorkPriority::Low}, 3}));
    REQUIRE(heap.push({{10, ShardWorkPriority::High}, 1}));
    REQUIRE(heap.push({{0, ShardWorkPriority::High}, 6}));
    REQUIRE(heap.push({{10, ShardWorkPriority::High}, 2}));
    REQUIRE(heap.push({{20, ShardWorkPriority::Normal}, 5}));
    CHECK_FALSE(heap.push({{}, 7}));
    Message message{};
    for (::safecpp::range_int<1, 8> expected; expected <= 6; ++expected) {
        REQUIRE(heap.pop(message));
        CHECK_EQ(message.id, expected);
    }
    CHECK_FALSE(heap.pop(message));
    const ShardWorkSchedule schedule{10, ShardWorkPriority::Normal};
    CHECK_FALSE(schedule.expires_before_start(9, ShardDeadlinePolicy::Hard));
    CHECK(schedule.expires_before_start(10, ShardDeadlinePolicy::Hard));
    CHECK_FALSE(schedule.expires_before_start(20, ShardDeadlinePolicy::Soft));
    CHECK_FALSE(ShardWorkSchedule{}.expires_before_start(20, ShardDeadlinePolicy::Hard));
}

TEST(cross_shard, single_slot_member_range_survives_full_empty_and_reuse) {
    struct Message {
        ShardWorkSchedule schedule;
        i64 id;
    };
    ShardReadyHeap<Message, 1> heap;
    Message output{{}, -1};
    for (const auto cycle : ::safecpp::checked_index_range<128>::constant<128>()) {
        CHECK_EQ(heap.available(), 1);
        REQUIRE(heap.push({{10, ShardWorkPriority::Normal}, cycle.value()}));
        CHECK_FALSE(heap.push({{1, ShardWorkPriority::High}, -2}));
        CHECK_EQ(heap.available(), 0);
        REQUIRE(heap.pop(output));
        CHECK_EQ(output.id, cycle.value());
        CHECK(heap.empty());
        CHECK_FALSE(heap.pop(output));
        CHECK_EQ(output.id, cycle.value());
    }
}

TEST(cross_shard, wake_only_once_per_idle_arm) {
    ShardWakeChannel wake;
    i64 signals = 0;
    wake.context = ShardWakeChannel::encode(&signals);
    wake.signal = [](ShardWakeContext* count) {
        test::add_test_count(ShardWakeChannel::target<i64>(count));
    };
    wake.notify_published();
    CHECK_EQ(signals, 0);
    CHECK_FALSE(wake.prepare_wait([] { return true; }));
    CHECK(wake.prepare_wait([] { return false; }));
    wake.notify_published();
    wake.notify_published();
    CHECK_EQ(signals, 1);
    wake.finish_wait();

    i32 checks = 0;
    CHECK_FALSE(wake.prepare_wait([&] {
        test::add_test_count(checks);
        return checks == 2;
    }));
    wake.notify_published();
    CHECK_EQ(signals, 1);
}

namespace {
i32 cross_shard_execution_order = 0;
i64 dynamic_timer_callback_count = 0;

template <i32 Id>
u64 record_timer_order(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    cross_shard_execution_order =
        test::checked_test_sum(test::checked_test_product(cross_shard_execution_order, 10), Id);
    return 0;
}

u64 count_dynamic_timer_callback(void*, jit::HandlerCtx*, const u8*, JitRequestLength, void*) {
    test::add_test_count(dynamic_timer_callback_count);
    return 0;
}
}  // namespace

TEST(cross_shard, target_executes_admitted_timers_in_schedule_order) {
    EpollEventLoop target;
    REQUIRE(target.pool.init(8));
    RouteConfig config{};
    REQUIRE(config.add_timer("one", 3, 100, &record_timer_order<1>, 1));
    REQUIRE(config.add_timer("two", 3, 100, &record_timer_order<2>, 1));
    REQUIRE(config.add_timer("three", 5, 100, &record_timer_order<3>, 1));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&config);
    target.config_ptr = &active;
    target.shard_id = 1;

    BackgroundTimerDispatch dispatch;
    dispatch.shard_count = 2;
    target.timer_dispatch = &dispatch;
    auto& channel = dispatch.targets[1];
    channel.stage({{UINT64_MAX - 10, ShardWorkPriority::High}, 1, config.timer_generation, 0, 0});
    channel.stage({{UINT64_MAX - 20, ShardWorkPriority::Low}, 1, config.timer_generation, 0, 1});
    channel.stage({{UINT64_MAX - 20, ShardWorkPriority::High}, 1, config.timer_generation, 0, 2});
    channel.flush();
    cross_shard_execution_order = 0;
    target.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 321);
    CHECK_FALSE(target.has_background_work());
    target.pool.destroy();
}

TEST(cross_shard, expired_timer_is_skipped_and_releases_pending_slot) {
    EpollEventLoop target;
    ShardMetrics metrics{};
    metrics.init();
    target.metrics = &metrics;
    REQUIRE(target.pool.init(8));
    RouteConfig config{};
    REQUIRE(config.add_timer("one", 3, 100, &record_timer_order<1>, 1));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&config);
    target.config_ptr = &active;
    target.shard_id = 1;

    BackgroundTimerDispatch dispatch;
    dispatch.shard_count = 2;
    target.timer_dispatch = &dispatch;
    auto& channel = dispatch.targets[1];
    cross_shard_execution_order = 0;

    channel.stage({{2, ShardWorkPriority::High}, 1, config.timer_generation, 0, 0});
    channel.flush();
    target.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 0);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Expired), 1);
    CHECK_FALSE(target.has_background_work());

    CHECK_EQ(
        channel.stage({{UINT64_MAX, ShardWorkPriority::Low}, 1, config.timer_generation, 0, 0}),
        BackgroundTimerDispatch::Admission::Queued);
    channel.flush();
    target.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Expired), 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Started), 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::LateStart), 1);
    target.pool.destroy();
}

TEST(timer, missed_start_window_skips_firing_and_rearms) {
    EpollEventLoop loop;
    ShardMetrics metrics{};
    metrics.init();
    loop.metrics = &metrics;
    REQUIRE(loop.pool.init(8));
    RouteConfig config{};
    REQUIRE(config.add_timer("one", 3, 1000, &record_timer_order<1>));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&config);
    loop.config_ptr = &active;
    loop.fire_due_timers();

    cross_shard_execution_order = 0;
    loop.timer_deadline_ns[0] = 1;
    loop.background_timer_deadline_ns = 1;
    loop.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 0);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Expired), 1);
    CHECK_GT(loop.background_timer_deadline_ns, 1u);

    const u64 now = monotonic_ns();
    loop.timer_deadline_ns[0] = now;
    loop.background_timer_deadline_ns = now;
    loop.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Expired), 1);
    loop.pool.destroy();
}

TEST(timer, counts_remote_queue_admission_failure) {
    EpollEventLoop scheduler;
    ShardMetrics metrics{};
    metrics.init();
    scheduler.metrics = &metrics;

    RouteConfig config{};
    REQUIRE(config.add_timer("one", 3, 1000, &record_timer_order<1>, 1));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&config);
    scheduler.config_ptr = &active;
    BackgroundTimerDispatch dispatch{};
    dispatch.shard_count = 2;
    scheduler.timer_dispatch = &dispatch;
    scheduler.fire_due_timers();

    auto& ring = dispatch.targets[1].ring;
    for (::safecpp::range_int<0, __int128_t{BackgroundTimerDispatch::kCapacity} + 1> i;
         i < BackgroundTimerDispatch::kCapacity;
         ++i)
        REQUIRE(ring.stage({}));
    scheduler.timer_deadline_ns[0] = 1;
    scheduler.background_timer_deadline_ns = 1;
    scheduler.fire_due_timers();
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::QueueFull), 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Started), 0);
}

TEST(timer, dynamic_handles_reject_reuse_cross_shard_and_preserve_reset_order) {
    DynamicTimers timers;
    const auto first = timers.schedule(1, 0, 7, 20);
    REQUIRE(first.sequence != 0);
    CHECK_FALSE(timers.cancel(first, 0));
    CHECK_EQ(timers.next_deadline(), 20u);
    CHECK(timers.reschedule(first, 1, 40));
    CHECK_EQ(timers.next_deadline(), 40u);
    CHECK(timers.cancel(first, 1));
    CHECK_FALSE(timers.cancel(first, 1));
    const auto second = timers.schedule(1, 1, 7, 30);
    CHECK_EQ(first.slot, second.slot);
    CHECK_FALSE(first == second);
    CHECK_FALSE(timers.reschedule(first, 1, 1));
    DynamicTimers::Due due{};
    CHECK_FALSE(timers.pop_due(1, 29, due));
    CHECK(timers.pop_due(1, 30, due));
    CHECK(due.handle == second);
    CHECK_EQ(due.timer, 1u);
    CHECK_FALSE(timers.cancel(second, 1));
    for (::safecpp::range_int<0, __int128_t{DynamicTimers::kCapacity} + 1> i;
         i < DynamicTimers::kCapacity;
         ++i)
        REQUIRE(timers.schedule(1, 0, 7, 50).sequence != 0);
    CHECK_EQ(timers.schedule(1, 0, 7, 50).sequence, 0);
    timers.clear();
    CHECK_EQ(timers.next_deadline(), 0u);
    CHECK(timers.schedule(1, 0, 8, 50).sequence > second.sequence);
}

TEST(timer, dynamic_timer_bounds_keep_last_slot_and_token_failures_safe) {
    DynamicTimers timers;
    CHECK_EQ(timers.schedule(64, 0, 7, 1).sequence, 0);
    CHECK_EQ(timers.from_token(INT64_MAX, 63).sequence, 0);
    CHECK_EQ(timers.from_token(1, 64).sequence, 0);
    DynamicTimers::Due invalid_due{};
    CHECK_FALSE(timers.pop_due(64, 1, invalid_due));
    CHECK_FALSE(timers.cancel({1, 64, 63}, 63));
    CHECK_FALSE(timers.reschedule({1, 64, 63}, 63, 2));
    CHECK_FALSE(timers.cancel({1, -1, 63}, 63));
    CHECK_FALSE(timers.cancel({INT64_MAX, 0, 63}, 63));

    DynamicTimerHandle handles[DynamicTimers::kCapacity]{};
    checked_index_range<DynamicTimers::kCapacity> slots;
    REQUIRE(decltype(slots)::try_make(DynamicTimers::kCapacity, &slots));
    for (const auto slot : slots)
        REQUIRE((slot.at(handles) =
                     timers.schedule(63, slot.to<decltype(DynamicTimers::Due::timer)>(), 7, 1))
                    .sequence != 0);
    for (::safecpp::range_int<0> i; i < DynamicTimers::kCapacity - 1; ++i)
        CHECK(timers.cancel(handles[i.index()], 63));

    DynamicTimers::Due due{};
    REQUIRE(timers.pop_due(63, 1, due));
    CHECK(due.handle == handles[DynamicTimers::kCapacity - 1]);
    CHECK_FALSE(timers.pop_due(63, 1, due));
    timers.clear();
    CHECK(timers.schedule(63, 0, 7, 1).sequence > handles[DynamicTimers::kCapacity - 1].sequence);
}

TEST(timer, dynamic_timer_sequence_boundary_keeps_final_token_representable) {
    detail::DynamicTimerSequence current;
    REQUIRE(current.try_set(DynamicTimers::kSequenceLimit - 1));
    detail::DynamicTimerNonzeroSequence next;
    REQUIRE(detail::try_next_dynamic_timer_sequence(current, &next));
    CHECK_EQ(next.value(), DynamicTimers::kSequenceLimit);

    const auto final_token = next * range_constant<64>() + range_constant<63>();
    CHECK_EQ(final_token.template to<i64>(), INT64_MAX - 64);

    REQUIRE(current.try_set(DynamicTimers::kSequenceLimit));
    CHECK_FALSE(detail::try_next_dynamic_timer_sequence(current, &next));
    CHECK_EQ(next.value(), DynamicTimers::kSequenceLimit);
}

TEST(timer, language_timer_tokens_keep_shards_and_invalid_changes_separate) {
    EpollEventLoop loop;
    loop.shard_id = 63;
    RouteConfig cfg{};
    REQUIRE(cfg.add_timer("callback", 8, 60000, &record_timer_order<1>));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    const auto control = loop.timer_control();
    const i64 token = control.schedule(control.context, "callback", 8, 1000);
    REQUIRE(token > 0);
    CHECK_EQ(remainder_const<64>(token), 63);
    CHECK_FALSE(control.change(control.context, token, 0, false));
    CHECK_FALSE(control.change(control.context, token, -1, false));
    CHECK(control.change(control.context, token, 2000, false));
    CHECK_EQ(loop.dynamic_timers.from_token(token, 0).sequence, 0);
    CHECK(control.change(control.context, token, 0, true));
    CHECK_FALSE(control.change(control.context, token, 0, true));
    CHECK_EQ(control.schedule(control.context, "callback", 8, 0),
             static_cast<i64>(TimerScheduleFailure::InvalidDelay));
    CHECK_EQ(control.schedule(control.context, "callback", 8, INT64_MAX),
             static_cast<i64>(TimerScheduleFailure::InvalidDelay));
    CHECK_EQ(control.schedule(control.context, "missing", 7, 1000),
             static_cast<i64>(TimerScheduleFailure::Unavailable));
    const i64 successor = control.schedule(control.context, "callback", 8, 1000);
    REQUIRE(successor > token);
    REQUIRE(cfg.refresh_timer_generation());
    CHECK_FALSE(control.change(control.context, successor, 1000, false));
    for (::safecpp::range_int<0, __int128_t{DynamicTimers::kCapacity} + 1> i;
         i < DynamicTimers::kCapacity;
         ++i)
        REQUIRE(control.schedule(control.context, "callback", 8, 1000) > 0);
    CHECK_EQ(control.schedule(control.context, "callback", 8, 1000),
             static_cast<i64>(TimerScheduleFailure::Capacity));
    REQUIRE(control.cancel(control.context, "callback", 8));
    CHECK_EQ(control.schedule(control.context, "callback", 8, 1000),
             static_cast<i64>(TimerScheduleFailure::Cancelled));
    REQUIRE(cfg.refresh_timer_generation());
    cfg.timers[0].shard = 0;
    CHECK_EQ(control.schedule(control.context, "callback", 8, 1000),
             static_cast<i64>(TimerScheduleFailure::ShardMismatch));
}

TEST(timer, signed_timer_name_lengths_preserve_storage_and_control_bounds) {
    EpollEventLoop loop;
    RouteConfig cfg{};
    const char name[] = "1234567890123456789012345678901";
    const char oversized[] = "12345678901234567890123456789012";
    constexpr i64 kLength = sizeof(name) - 1;
    REQUIRE(cfg.add_timer(name, kLength, 1000, &record_timer_order<1>));
    CHECK_FALSE(cfg.add_timer(name, -1, 1000, &record_timer_order<1>));
    CHECK_FALSE(cfg.add_timer(name, 0, 1000, &record_timer_order<1>));
    CHECK_FALSE(cfg.add_timer(name, sizeof(name), 1000, &record_timer_order<1>));
    CHECK_EQ(cfg.timers[0].name_len, kLength);
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    const auto control = loop.timer_control();
    CHECK_EQ(control.schedule(control.context, nullptr, 1, 0),
             timer_schedule_failure_code(TimerScheduleFailure::InvalidDelay));
    CHECK_EQ(control.schedule(control.context, nullptr, 1, 1),
             timer_schedule_failure_code(TimerScheduleFailure::Unavailable));
    CHECK_EQ(control.schedule(control.context, name, -1, 1),
             timer_schedule_failure_code(TimerScheduleFailure::Unavailable));
    CHECK_EQ(control.schedule(control.context, oversized, sizeof(oversized) - 1, 1),
             timer_schedule_failure_code(TimerScheduleFailure::Unavailable));
    CHECK_EQ(control.schedule(control.context, oversized, sizeof(oversized) - 1, 0),
             timer_schedule_failure_code(TimerScheduleFailure::InvalidDelay));
    CHECK_FALSE(control.cancel(control.context, nullptr, 1));
    CHECK_FALSE(control.cancel(control.context, name, -1));
    CHECK_FALSE(control.cancel(control.context, oversized, sizeof(oversized) - 1));
    REQUIRE(control.schedule(control.context, name, kLength, 1000) > 0);
    CHECK(control.cancel(control.context, name, kLength));
}

TEST(timer, manual_callbacks_stay_unarmed_and_reload_never_creates_an_automatic_firing) {
    EpollEventLoop loop;
    REQUIRE(loop.pool.init(8));
    RouteConfig manual{};
    REQUIRE(manual.add_timer("callback", 8, 0, &record_timer_order<1>));
    CHECK_FALSE(manual.add_timer("broken", 6, 0, &record_timer_order<1>, -1, true));
    CHECK_FALSE(manual.add_timer("callback", 8, 100, &record_timer_order<1>));
    CHECK_EQ(manual.timer_count, 1u);
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&manual);
    loop.config_ptr = &active;
    cross_shard_execution_order = 0;
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_deadline_ns[0], 0u);
    CHECK_EQ(loop.background_timer_deadline_ns, 0u);
    CHECK_EQ(loop.background_timer_wait_ms(1000), 1000u);
    CHECK_EQ(cross_shard_execution_order, 0);
    auto handle = loop.schedule_dynamic_timer(0, 100);
    REQUIRE(handle.sequence != 0);
    REQUIRE(loop.dynamic_timers.reschedule(handle, 0, 1));
    loop.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 1);
    CHECK_EQ(loop.next_background_deadline(), 0u);
    CHECK_FALSE(loop.cancel_dynamic_timer(handle));
    auto control = loop.timer_control();
    REQUIRE(control.cancel(control.context, "callback", 8));
    CHECK_EQ(loop.schedule_dynamic_timer(0, 100).sequence, 0);
    REQUIRE(manual.refresh_timer_generation());
    loop.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 1);
    handle = loop.schedule_dynamic_timer(0, 100);
    REQUIRE(handle.sequence != 0);
    REQUIRE(manual.refresh_timer_generation());
    loop.fire_due_timers();
    CHECK_FALSE(loop.cancel_dynamic_timer(handle));
    CHECK_EQ(loop.next_background_deadline(), 0u);
    RouteConfig periodic{};
    REQUIRE(periodic.add_timer("callback", 8, 1000, &record_timer_order<1>));
    active = PinnedConfigSlot::borrowed(&periodic);
    loop.fire_due_timers();
    CHECK(loop.timer_deadline_ns[0] != 0);
    active = PinnedConfigSlot::borrowed(&manual);
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_deadline_ns[0], 0u);
    CHECK_EQ(loop.next_background_deadline(), 0u);
    CHECK_EQ(cross_shard_execution_order, 1);
    loop.pool.destroy();
}

TEST(timer, dynamic_timer_executes_registered_callback_and_reload_invalidates_handle) {
    EpollEventLoop loop;
    ShardMetrics metrics{};
    metrics.init();
    loop.metrics = &metrics;
    REQUIRE(loop.pool.init(8));
    RouteConfig cfg{};
    REQUIRE(cfg.add_timer("callback", 8, 60000, &record_timer_order<1>));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    auto handle = loop.schedule_dynamic_timer(0, 1000);
    REQUIRE(handle.sequence != 0);
    CHECK(loop.reschedule_dynamic_timer(handle, 2000));
    CHECK(loop.dynamic_timers.reschedule(handle, 0, 1));
    CHECK_EQ(loop.background_timer_wait_ms(1000), 0u);
    cross_shard_execution_order = 0;
    loop.fire_due_timers();
    CHECK_EQ(cross_shard_execution_order, 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::Started), 1);
    CHECK_EQ(metrics.background_timer_count(BackgroundTimerEvent::LateStart), 1);
    CHECK_FALSE(loop.cancel_dynamic_timer(handle));
    handle = loop.schedule_dynamic_timer(0, 1000);
    REQUIRE(handle.sequence != 0);
    REQUIRE(cfg.refresh_timer_generation());
    CHECK_FALSE(loop.cancel_dynamic_timer(handle));
    CHECK_EQ(loop.dynamic_timers.next_deadline(), 0u);
    handle = loop.schedule_dynamic_timer(0, 1000);
    REQUIRE(handle.sequence != 0);
    const auto control = loop.timer_control();
    CHECK(control.cancel(control.context, "callback", 8));
    CHECK_FALSE(loop.cancel_dynamic_timer(handle));
    CHECK_EQ(loop.dynamic_timers.next_deadline(), 0u);
    CHECK_EQ(loop.schedule_dynamic_timer(0, 1000).sequence, 0);
    loop.pool.destroy();
}

TEST(timer, dynamic_timer_firing_budget_leaves_later_due_entries_queued) {
    EpollEventLoop loop;
    REQUIRE(loop.pool.init(8));
    RouteConfig cfg{};
    REQUIRE(cfg.add_timer("callback", 8, 60000, &count_dynamic_timer_callback));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    DynamicTimerHandle handles[9]{};
    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>()) {
        handles[i.index()] = loop.schedule_dynamic_timer(0, 1000);
        REQUIRE(handles[i.index()].sequence != 0);
        REQUIRE(loop.dynamic_timers.reschedule(handles[i.index()], 0, 1));
    }
    dynamic_timer_callback_count = 0;
    loop.fire_dynamic_timers();
    CHECK_EQ(dynamic_timer_callback_count, 8);
    loop.fire_dynamic_timers();
    CHECK_EQ(dynamic_timer_callback_count, 9);
    loop.pool.destroy();
}

TEST(timer, cancellation_skips_queued_trigger_and_reload_restores_timer) {
    EpollEventLoop loop;
    REQUIRE(loop.pool.init(8));
    RouteConfig cfg{};
    REQUIRE(cfg.add_timer("pulse", 5, 1000, &record_timer_order<1>));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    loop.fire_due_timers();
    auto control = loop.timer_control();
    loop.timer_deadline_ns[0] = monotonic_ns();
    loop.background_timer_deadline_ns = loop.timer_deadline_ns[0];
    loop.schedule_background_timers(&cfg);
    CHECK(loop.has_background_work());
    CHECK(control.cancel(control.context, "pulse", 5));
    CHECK(control.cancel(control.context, "pulse", 5));
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_fire_count[0], 0);
    REQUIRE(cfg.refresh_timer_generation());
    loop.fire_due_timers();
    loop.timer_deadline_ns[0] = monotonic_ns();
    loop.background_timer_deadline_ns = loop.timer_deadline_ns[0];
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_fire_count[0], 1);
    loop.pool.destroy();
}

TEST(timer, one_shot_disarms_without_disarming_periodic_peer_and_rearms_on_reload) {
    EpollEventLoop loop;
    REQUIRE(loop.pool.init(8));
    RouteConfig config{};
    REQUIRE(config.add_timer("once", 4, 1000, &record_timer_order<1>, -1, true));
    REQUIRE(config.add_timer("periodic", 8, 1000, &record_timer_order<2>));
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&config);
    loop.config_ptr = &active;
    loop.fire_due_timers();
    const u64 now = monotonic_ns();
    loop.timer_deadline_ns[0] = now;
    loop.background_timer_deadline_ns = now;
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_fire_count[0], 1);
    CHECK_EQ(loop.timer_deadline_ns[0], 0u);
    CHECK_GT(loop.background_timer_deadline_ns, 0u);
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_fire_count[0], 1);
    REQUIRE(config.refresh_timer_generation());
    loop.fire_due_timers();
    CHECK_GT(loop.timer_deadline_ns[0], 0u);
    loop.timer_deadline_ns[0] = monotonic_ns();
    loop.background_timer_deadline_ns = loop.timer_deadline_ns[0];
    loop.fire_due_timers();
    CHECK_EQ(loop.timer_fire_count[0], 2);
    loop.pool.destroy();
}

TEST(cross_shard, imported_timer_table_gets_process_local_generation) {
    RouteConfig config{};
    REQUIRE(config.add_timer("timer", 5, 100, &record_timer_order<1>));
    const i64 compiler_generation = config.timer_generation;
    REQUIRE(config.refresh_timer_generation());
    CHECK(config.timer_generation > compiler_generation);
    RouteConfig empty{};
    empty.timer_generation = 123;
    REQUIRE(empty.refresh_timer_generation());
    CHECK_EQ(empty.timer_generation, 0);
}

TEST(cross_shard, drain_clears_armed_background_deadline) {
    EpollEventLoop target;
    target.background_timer_deadline_ns = 1;
    target.drain(1);
    target.fire_due_timers();
    CHECK_EQ(target.background_timer_deadline_ns, 0u);
    CHECK_EQ(target.background_timer_wait_ms(1234), 1234u);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
