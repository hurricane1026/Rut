#include "rut/runtime/epoch_pin.h"
#include "rut/runtime/response_body_chain.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

namespace rut {
struct RouteConfig {
    i64 version;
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
        pending_buf.store(pool, lease.transfer());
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
        consume_slice_sink(pool, moved.transfer());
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
    conn.send_slot.store_into_empty(initial.transfer());
    CHECK(!conn.send_slot.empty());
    CHECK_EQ(pool.in_use(), 1u);

    // Move ownership from connection into kernel in-flight descriptor.
    SliceLease to_send = conn.send_slot.take();
    if (!to_send) {
        REQUIRE(false);
        return;
    }
    CHECK(conn.send_slot.empty());
    kernel_slot.submit(pool, to_send.transfer());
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

TEST(linear_lease, mapped_slot_keeps_extent_and_releases_without_pool_accounting) {
    SlicePool pool;
    REQUIRE(pool.init(2).has_value());
    SliceSlot slot{};
    CHECK_FALSE(slot.map_anonymous(0));
    CHECK_FALSE(slot.map_anonymous(-1));
    REQUIRE(slot.map_anonymous(17408));
    auto* base = slot.data();
    CHECK(slot.mapped());
    CHECK_EQ(slot.capacity(), 17408);
    CHECK_FALSE(slot.map_anonymous(4096));
    CHECK_EQ(slot.data(), base);
    slot.release(pool);
    CHECK(slot.empty());
    CHECK_FALSE(slot.mapped());
    CHECK_EQ(slot.capacity(), 0);
    slot.release(pool);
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
    slot.store(pool, first.transfer());
    CHECK_EQ(pool.in_use(), 1u);

    SliceLease second = pool.alloc_lease();
    if (!second) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(pool.in_use(), 2u);
    slot.store(pool, second.transfer());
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
        CHECK_EQ(pin.config().version, 1);

        EpochLease moved = pin.transfer();
        CHECK_EQ(moved.config().version, 1);
        consume_epoch_sink(moved.transfer());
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
    conn.config_slot.store(p1.transfer());
    CHECK(conn.config_slot.pinned());
    CHECK_EQ(conn.config_slot.config_ptr(), &cfg1);

    // Replacing slot releases cfg1's epoch before storing cfg2.
    EpochLease p2 = EpochLease::pin(&epoch, &cfg2);
    if (!p2) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 4u);
    conn.config_slot.store(p2.transfer());
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 5u);
    CHECK_EQ(conn.config_slot.config_ptr(), &cfg2);

    // Taking back onto stack transfers ownership cleanly without extra leave.
    EpochLease taken = conn.config_slot.take();
    CHECK(!conn.config_slot.pinned());
    if (!taken) {
        REQUIRE(false);
        return;
    }
    CHECK_EQ(taken.config().version, 2);
    taken.release();
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 6u);

    // Repeated release on an empty slot is strictly idempotent.
    conn.config_slot.release();
    CHECK_EQ(epoch.epoch.load(std::memory_order_acquire), 6u);
}

TEST(linear_lease, response_body_chain_bulk_lease_lifecycle) {
    SlicePool pool;
    REQUIRE(pool.init(4, 2, 2, 2));
    ResponseBodyChain chain{};
    u8 payload[256]{};
    REQUIRE(chain.append(pool, payload, sizeof(payload), /*bulk_after=*/0));
    REQUIRE(chain.tail != nullptr);
    CHECK(pool.is_bulk(reinterpret_cast<u8*>(chain.tail)));
    chain.release();
    REQUIRE(chain.reserve_tail(pool, /*bulk_after=*/0));
    REQUIRE(chain.tail != nullptr);
    CHECK(pool.is_bulk(reinterpret_cast<u8*>(chain.tail)));
    chain.release();
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
