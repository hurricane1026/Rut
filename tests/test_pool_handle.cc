#include "rut/runtime/connection.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/slab_pool.h"
#include "rut/runtime/timer_wheel.h"
#include "test.h"

using namespace rut;

namespace {

struct DummyObj {
    u32 tag;
    u32 value;
};

static_assert(__is_trivially_constructible(DummyObj));
static_assert(__is_trivially_destructible(DummyObj));
static_assert(__is_trivially_constructible(SlabSlot<DummyObj>));
static_assert(__is_trivially_destructible(SlabSlot<DummyObj>));

struct MockH2Loop {
    SlabPool<Http2Conn, 4> h2_pool;

    [[nodiscard]] H2Handle h2_handle_of(const ConnectionBase& c) const {
        return h2_pool.handle_of(c.h2);
    }

    [[nodiscard]] Http2Conn* resolve_h2(H2Handle handle) { return h2_pool.resolve(handle); }
};

void dummy_on_headers(void*, Http2Conn&, Http2WireStreamId, const hpack::Header*, i64, bool) {}
void dummy_on_data(void*, Http2Conn&, Http2WireStreamId, const u8*, i64, bool) {}
void dummy_on_reset(void*, Http2Conn&, Http2WireStreamId, Http2Error) {}

}  // namespace

TEST(pool_handle, slab_pool_rejects_stale_handles_and_prevents_aba_free) {
    SlabPool<DummyObj, 4> pool;
    REQUIRE(pool.init().has_value());

    const PoolHandle<DummyObj> h1 = pool.alloc_handle();
    REQUIRE(h1.valid());
    DummyObj* p1 = pool.resolve(h1);
    REQUIRE(p1 != nullptr);
    p1->tag = 1;
    p1->value = 111;
    CHECK_EQ(pool.handle_of(p1), h1);
    CHECK_EQ(pool.in_use(), 1u);

    pool.free(h1);
    CHECK_EQ(pool.in_use(), 0u);
    CHECK(!pool.is_live(h1));
    CHECK_EQ(pool.resolve(h1), nullptr);
    CHECK(!pool.handle_of(p1).valid());

    // LIFO free_stack reuses the exact same physical slot index with a new gen.
    const PoolHandle<DummyObj> h2 = pool.alloc_handle();
    REQUIRE(h2.valid());
    CHECK_EQ(h2.index, h1.index);
    CHECK_EQ(h2.gen, h1.gen + 1u);
    CHECK_NE(h2, h1);

    DummyObj* p2 = pool.resolve(h2);
    REQUIRE(p2 != nullptr);
    p2->tag = 2;
    p2->value = 222;

    // Stale handle must neither resolve nor free the newly allocated object.
    CHECK_EQ(pool.resolve(h1), nullptr);
    bool visited_stale = false;
    CHECK(!pool.with(h1, [&](DummyObj&) { visited_stale = true; }));
    CHECK(!visited_stale);

    pool.free(h1);
    CHECK_EQ(pool.in_use(), 1u);
    CHECK(pool.is_live(h2));
    CHECK_EQ(pool.resolve(h2), p2);
    CHECK_EQ(p2->value, 222u);

    bool visited_live = false;
    CHECK(pool.with(h2, [&](DummyObj& obj) {
        visited_live = true;
        CHECK_EQ(obj.tag, 2u);
    }));
    CHECK(visited_live);

    pool.free(h2);
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(pool_handle, slab_pool_quarantines_slot_when_generation_exhausted) {
    SlabPool<DummyObj, 2> pool;
    REQUIRE(pool.init().has_value());

    const PoolHandle<DummyObj> first = pool.alloc_handle();
    REQUIRE(first.valid());
    // Fast-forward generation so the next allocation issues UINT32_MAX.
    pool.generations[first.index] = UINT32_MAX - 1u;
    pool.free(first.index);

    const PoolHandle<DummyObj> last_valid = pool.alloc_handle();
    REQUIRE(last_valid.valid());
    CHECK_EQ(last_valid.index, first.index);
    CHECK_EQ(last_valid.gen, UINT32_MAX);
    CHECK_EQ(pool.quarantined(), 0u);
    CHECK_EQ(pool.in_use(), 1u);

    // Freeing a UINT32_MAX slot permanently quarantines it instead of wrapping.
    pool.free(last_valid);
    CHECK_EQ(pool.quarantined(), 1u);
    CHECK_EQ(pool.in_use(), 0u);
    CHECK_EQ(pool.available(), 1u);
    CHECK(!pool.is_live(last_valid));

    const PoolHandle<DummyObj> other = pool.alloc_handle();
    REQUIRE(other.valid());
    CHECK_NE(other.index, first.index);
    CHECK(!pool.alloc_handle().valid());

    pool.free(other);
    CHECK_EQ(pool.in_use(), 0u);
    CHECK_EQ(pool.quarantined(), 1u);
    pool.destroy();
}

TEST(pool_handle, slab_lease_and_slab_slot_lifecycle) {
    using Pool = SlabPool<DummyObj, 4>;
    Pool pool;
    REQUIRE(pool.init().has_value());

    SlabSlot<DummyObj> slot{};
    CHECK(slot.empty());

    auto lease1 = pool.alloc_lease();
    if (!lease1) {
        REQUIRE(false);
        return;
    }
    lease1->tag = 10;
    auto moved1 = lease1.transfer();
    slot.store(pool, static_cast<SlabLease<DummyObj, Pool>&&>(moved1));
    CHECK(!slot.empty());
    CHECK_EQ(pool.in_use(), 1u);
    REQUIRE(slot.resolve(pool) != nullptr);
    CHECK_EQ(slot.resolve(pool)->tag, 10u);

    // Storing a second lease replaces and frees the first without leaking.
    auto lease2 = pool.alloc_lease();
    if (!lease2) {
        REQUIRE(false);
        return;
    }
    lease2->tag = 20;
    CHECK_EQ(pool.in_use(), 2u);
    slot.store(pool, static_cast<SlabLease<DummyObj, Pool>&&>(lease2));
    CHECK_EQ(pool.in_use(), 1u);
    REQUIRE(slot.resolve(pool) != nullptr);
    CHECK_EQ(slot.resolve(pool)->tag, 20u);

    slot.release(pool);
    CHECK(slot.empty());
    CHECK_EQ(pool.in_use(), 0u);
    slot.release(pool);
    CHECK_EQ(pool.in_use(), 0u);

    pool.destroy();
}

TEST(pool_handle, conn_generation_table_invalidates_immediately_and_quarantines) {
    ConnGenerationTable table;
    REQUIRE(table.init(4).has_value());

    ConnHandle h1 = ConnHandle::invalid();
    REQUIRE(table.acquire(2, &h1));
    CHECK(h1.valid());
    CHECK_EQ(h1.index, 2u);
    CHECK_EQ(h1.gen, 1u);
    CHECK(table.is_live(h1));
    CHECK_EQ(table.handle_of(2), h1);

    CHECK(!table.release(2));
    CHECK(!table.is_live(h1));
    CHECK(!table.handle_of(2).valid());

    ConnHandle h2 = ConnHandle::invalid();
    REQUIRE(table.acquire(2, &h2));
    CHECK_EQ(h2.gen, 2u);
    CHECK(!table.is_live(h1));
    CHECK(table.is_live(h2));

    // Exhaust generation counter.
    table.generations[2] = UINT32_MAX - 1u;
    CHECK(!table.release(2));
    ConnHandle h_last = ConnHandle::invalid();
    REQUIRE(table.acquire(2, &h_last));
    CHECK_EQ(h_last.gen, UINT32_MAX);
    CHECK(table.release(2));
    CHECK(table.exhausted(2));
    CHECK(!table.acquire(2, &h_last));

    table.destroy();
}

TEST(pool_handle, timer_wheel_advance_reentrancy_close_and_refresh_peers) {
    TimerWheel wheel{};
    wheel.init();

    // Allocate Connection fixtures on mmap-backed MappedArray (never on stack).
    MappedArray<Connection> conns;
    REQUIRE(conns.init(4).has_value());
    Connection* c0 = &conns[0];
    Connection* c1 = &conns[1];
    Connection* c2 = &conns[2];
    Connection* c3 = &conns[3];
    c0->reset();
    c1->reset();
    c2->reset();
    c3->reset();
    c0->id = 0;
    c1->id = 1;
    c2->id = 2;
    c3->id = 3;

    // Insert order into bucket 0 (LIFO insert_after): c2 -> c1 -> c0.
    // Also place c3 in bucket 5 so we can verify refreshing c1 to bucket 5 does
    // not cause the bucket-0 loop to jump into bucket 5 and prematurely expire c3.
    wheel.add(c0, 0);
    wheel.add(c1, 0);
    wheel.add(c2, 0);
    wheel.add(c3, 5);

    u32 visited_mask = 0;
    u32 visit_count = 0;
    wheel.advance([&](Connection* c) {
        visited_mask |= (u32{1} << c->id);
        ++visit_count;
        if (c == c2) {
            // Reentrant close of peer c0 sitting in the same bucket, and
            // reentrant refresh of peer c1 into bucket 5, plus re-arm of c2 at 0.
            wheel.remove(c0);
            wheel.refresh(c1, 5);
            wheel.add(c2, 0);
        }
    });

    // Only c2 should have fired in this tick:
    // - c0 was closed/removed reentrantly -> MUST NOT fire.
    // - c1 was refreshed to +5 -> MUST NOT fire now, and MUST NOT redirect into c3.
    // - c2 was re-added at offset 0 -> enters the wheel bucket, not the local splice.
    CHECK_EQ(visit_count, 1u);
    CHECK_EQ(visited_mask, u32{1} << 2);
    CHECK(c0->timer_node.empty());
    CHECK(!c1->timer_node.empty());
    CHECK(!c2->timer_node.empty());
    CHECK(!c3->timer_node.empty());

    // Advance 4 intermediate ticks (buckets 1..4 are empty), then tick bucket 5.
    for (u32 step = 0; step < 4; ++step) {
        u32 empty_count = 0;
        wheel.advance([&](Connection*) { ++empty_count; });
        CHECK_EQ(empty_count, 0u);
    }

    u32 bucket5_mask = 0;
    wheel.advance([&](Connection* c) { bucket5_mask |= (u32{1} << c->id); });
    CHECK_EQ(bucket5_mask, (u32{1} << 1) | (u32{1} << 3));

    conns.destroy();
}

TEST(pool_handle, scoped_h2_dispatch_clears_ctx_and_skips_reused_slot) {
    MockH2Loop loop;
    REQUIRE(loop.h2_pool.init().has_value());

    MappedArray<Connection> conns;
    REQUIRE(conns.init(2).has_value());
    Connection* c1 = &conns[0];
    Connection* c2 = &conns[1];
    c1->reset();
    c2->reset();

    // Case 1: Normal scope exit clears dangling stack cb_ctx and callbacks.
    c1->h2 = loop.h2_pool.alloc();
    REQUIRE(c1->h2 != nullptr);
    c1->h2->init();
    int stack_ctx = 123;
    {
        ScopedH2Dispatch<MockH2Loop, Connection> guard(&loop,
                                                       *c1,
                                                       &stack_ctx,
                                                       &dummy_on_headers,
                                                       &dummy_on_headers,
                                                       &dummy_on_data,
                                                       &dummy_on_reset);
        CHECK_EQ(c1->h2->cb_ctx, static_cast<void*>(&stack_ctx));
        CHECK_EQ(c1->h2->on_headers, &dummy_on_headers);
    }
    CHECK_EQ(c1->h2->cb_ctx, nullptr);
    CHECK_EQ(c1->h2->on_headers, nullptr);
    CHECK_EQ(c1->h2->on_trailers, nullptr);
    CHECK_EQ(c1->h2->on_data, nullptr);
    CHECK_EQ(c1->h2->on_reset, nullptr);

    // Case 2: Connection closes inside scope, its Http2Conn slot is freed and
    // immediately reused by c2 with a new cb_ctx. The outer guard's destructor
    // sees a stale H2Handle and MUST NOT clobber c2's callbacks.
    int c2_live_ctx = 999;
    {
        ScopedH2Dispatch<MockH2Loop, Connection> guard(&loop,
                                                       *c1,
                                                       &stack_ctx,
                                                       &dummy_on_headers,
                                                       &dummy_on_headers,
                                                       &dummy_on_data,
                                                       &dummy_on_reset);
        loop.h2_pool.free(loop.h2_pool.handle_of(c1->h2));
        c1->h2 = nullptr;

        c2->h2 = loop.h2_pool.alloc();
        REQUIRE(c2->h2 != nullptr);
        c2->h2->cb_ctx = &c2_live_ctx;
        c2->h2->on_headers = &dummy_on_headers;
    }
    CHECK_EQ(c2->h2->cb_ctx, static_cast<void*>(&c2_live_ctx));
    CHECK_EQ(c2->h2->on_headers, &dummy_on_headers);

    loop.h2_pool.free(loop.h2_pool.handle_of(c2->h2));
    c2->h2 = nullptr;
    conns.destroy();
    loop.h2_pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
