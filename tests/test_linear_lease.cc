#include "rut/runtime/epoch_pin.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

namespace rut {
struct RouteConfig {
    u32 version;
};
}  // namespace rut

using namespace rut;

namespace {

static_assert(__is_trivially_constructible(SliceSlot));
static_assert(__is_trivially_destructible(SliceSlot));
static_assert(__is_trivially_constructible(PinnedConfigSlot));
static_assert(__is_trivially_destructible(PinnedConfigSlot));

struct SimulatedInFlightSend {
    SliceSlot pending_buf;
    bool in_flight = false;

    void submit(SlicePool& pool, RUT_CONSUME_PARAM SliceLease&& lease) {
        pending_buf.store(pool, static_cast<SliceLease&&>(lease));
        in_flight = true;
    }

    [[nodiscard]] SliceLease complete() {
        in_flight = false;
        return pending_buf.take();
    }
};

struct SimulatedConnection {
    SliceSlot send_slot;
    PinnedConfigSlot config_slot;
};

void consume_slice_sink(SlicePool& pool, RUT_CONSUME_PARAM SliceLease&& lease) {
    lease.release(pool);
}

void consume_epoch_sink(RUT_CONSUME_PARAM EpochLease&& lease) {
    lease.release();
}

}  // namespace

TEST(linear_lease, slice_lease_branch_release_and_move) {
    SlicePool pool;
    REQUIRE(pool.init(8, 2, 4, 2).has_value());
    CHECK_EQ(pool.in_use(), 0u);

    {
        SliceLease lease = pool.alloc_lease();
        if (!lease) {
            REQUIRE(false);
            return;
        }
        CHECK_EQ(lease.capacity(), SlicePool::kSliceSize);
        lease.data()[0] = 0x5a;
        CHECK_EQ(pool.in_use(), 1u);

        SliceLease moved = lease.transfer();
        CHECK_EQ(moved.data()[0], 0x5a);
        consume_slice_sink(pool, static_cast<SliceLease&&>(moved));
    }
    CHECK_EQ(pool.in_use(), 0u);

    {
        SliceLease bulk = pool.alloc_bulk_lease();
        if (!bulk) {
            REQUIRE(false);
            return;
        }
        CHECK_EQ(bulk.capacity(), SlicePool::kBulkSliceSize);
        bulk.data()[0] = 0x77;
        bulk.release_written(pool, 1);
    }

    {
        SliceLease overwrite = pool.alloc_bulk_overwrite_lease();
        if (!overwrite) {
            REQUIRE(false);
            return;
        }
        CHECK_EQ(overwrite.capacity(), SlicePool::kBulkSliceSize);
        overwrite.data()[0] = 0x33;
        overwrite.release_after_overwrite(pool);
    }

    pool.destroy();
}

TEST(linear_lease, slice_slot_in_flight_ownership_prevents_premature_free) {
    SlicePool pool;
    REQUIRE(pool.init(4, 2, 2, 0).has_value());

    SimulatedConnection conn{};
    SimulatedInFlightSend kernel_slot{};

    SliceLease initial = pool.alloc_lease();
    if (!initial) {
        REQUIRE(false);
        return;
    }
    initial.data()[0] = 0x42;
    conn.send_slot.store_into_empty(static_cast<SliceLease&&>(initial));
    CHECK(!conn.send_slot.empty());
    CHECK_EQ(pool.in_use(), 1u);

    // Move ownership from connection into kernel in-flight descriptor.
    SliceLease to_send = conn.send_slot.take();
    if (!to_send) {
        REQUIRE(false);
        return;
    }
    CHECK(conn.send_slot.empty());
    kernel_slot.submit(pool, static_cast<SliceLease&&>(to_send));
    CHECK_EQ(pool.in_use(), 1u);

    // Connection closes while SQE is still in flight: releasing conn.send_slot is
    // a safe no-op because ownership now lives exclusively in kernel_slot.
    conn.send_slot.release(pool);
    CHECK_EQ(pool.in_use(), 1u);
    CHECK(kernel_slot.in_flight);
    CHECK_EQ(kernel_slot.pending_buf.data()[0], 0x42);

    // Only when the final CQE arrives does the slice return to the pool.
    SliceLease completed = kernel_slot.complete();
    if (!completed) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(completed.data()[0], 0x42);
    completed.release(pool);
    CHECK_EQ(pool.in_use(), 0u);

    pool.destroy();
}

TEST(linear_lease, slice_slot_store_replaces_prior_buffer_without_leak) {
    SlicePool pool;
    REQUIRE(pool.init(4, 2, 2, 0).has_value());

    SliceSlot slot{};
    SliceLease first = pool.alloc_lease();
    if (!first) {
        REQUIRE(false);
        return;
    }
    slot.store(pool, static_cast<SliceLease&&>(first));
    CHECK_EQ(pool.in_use(), 1u);

    SliceLease second = pool.alloc_lease();
    if (!second) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(pool.in_use(), 2u);
    slot.store(pool, static_cast<SliceLease&&>(second));
    CHECK_EQ(pool.in_use(), 1u);

    slot.release(pool);
    CHECK_EQ(pool.in_use(), 0u);
    slot.release(pool);
    CHECK_EQ(pool.in_use(), 0u);

    pool.destroy();
}

TEST(linear_lease, epoch_lease_and_pinned_config_slot_lifecycle) {
    ShardEpoch epoch{};
    const RouteConfig cfg1{1};
    const RouteConfig cfg2{2};

    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 0u);

    // Pinning nullptr must not advance epoch.
    {
        EpochLease empty = EpochLease::pin(&epoch, nullptr);
        if (empty) {
            empty.release();
            REQUIRE(false);
        }
    }
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 0u);

    // Direct pin -> transfer -> release advances epoch on enter and leave.
    {
        EpochLease pin = EpochLease::pin(&epoch, &cfg1);
        if (!pin) {
            REQUIRE(false);
            return;
        }
        CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 1u);
        CHECK_EQ(pin.config().version, 1u);

        EpochLease moved = pin.transfer();
        CHECK_EQ(moved.config().version, 1u);
        consume_epoch_sink(static_cast<EpochLease&&>(moved));
    }
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 2u);

    // PinnedConfigSlot binds config pointer and leave responsibility atomically.
    SimulatedConnection conn{};
    CHECK(!conn.config_slot.pinned());

    EpochLease p1 = EpochLease::pin(&epoch, &cfg1);
    if (!p1) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 3u);
    conn.config_slot.store(static_cast<EpochLease&&>(p1));
    CHECK(conn.config_slot.pinned());
    CHECK_EQ(conn.config_slot.config_ptr(), &cfg1);

    // Replacing slot releases cfg1's epoch before storing cfg2.
    EpochLease p2 = EpochLease::pin(&epoch, &cfg2);
    if (!p2) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 4u);
    conn.config_slot.store(static_cast<EpochLease&&>(p2));
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 5u);
    CHECK_EQ(conn.config_slot.config_ptr(), &cfg2);

    // Taking back onto stack transfers ownership cleanly without extra leave.
    EpochLease taken = conn.config_slot.take();
    CHECK(!conn.config_slot.pinned());
    if (!taken) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(taken.config().version, 2u);
    taken.release();
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 6u);

    // Repeated release on an empty slot is strictly idempotent.
    conn.config_slot.release();
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 6u);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
