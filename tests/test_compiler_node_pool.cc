#include "fault_injection.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/compiler/hir.h"
#include "rut/compiler/lower_rir.h"
#include "rut/compiler/mir.h"
#include "rut/compiler/mir_build.h"
#include "test.h"

using namespace rut;
using rut::test_fault::ScopedMemoryFault;

TEST(node_pool, mapped_owner_reports_allocation_failure) {
    ScopedMemoryFault fault(1);
    auto owner = make_mapped<HirModule>();
    CHECK(!owner);
}

TEST(node_pool, growth_keeps_addresses_and_reports_allocation_failure) {
    NodePool<u64> pool;
    REQUIRE(pool.push(42));
    auto* first = &pool[0];
    for (::safecpp::range_int<1, 4097> i; i < 4096; ++i) REQUIRE(pool.push(i.to<unsigned>()));
    CHECK(first == &pool[0]);
    CHECK(*first == 42);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < pool.len; ++i)
        CHECK(pool.index_of(&pool[i.index()]) == i);
    u64 outside = 0;
    CHECK(pool.index_of(&outside) == 0xffffffffu);
    CHECK(pool.index_of(nullptr) == 0xffffffffu);
    {
        // Chunks already allocated remain readable after a failed extension.
        ScopedMemoryFault fault(1);
        bool failed = false;
        for (::safecpp::range_int<0, 4097> i; i < 4096; ++i) {
            if (!pool.push(i.to<unsigned>())) {
                failed = true;
                break;
            }
        }
        CHECK(failed);
        CHECK(!pool.ok());
        CHECK(!pool.push(0));
        CHECK(*first == 42);
    }
    NodePool<u64> empty;
    {
        ScopedMemoryFault fault(1);
        CHECK(!empty.push(1));
    }
    CHECK(!empty.ok());
    CHECK(empty.len == 0);
}

TEST(node_pool, copy_failure_is_explicit_and_assignment_can_replace_invalid_storage) {
    NodePool<u64> source;
    for (::safecpp::range_int<0, 1025> i; i < 1024; ++i) REQUIRE(source.push(i.to<unsigned>()));
    {
        ScopedMemoryFault fault(1);
        NodePool<u64> failed(source);
        CHECK(!failed.ok());
        CHECK(failed.len == 0);
        CHECK(source.ok());
    }
    {
        ScopedMemoryFault fault(2);
        NodePool<u64> partial(source);
        CHECK(!partial.ok());
        CHECK(partial.len > 0);
        CHECK(partial.len < source.len);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < partial.len; ++i)
            CHECK(partial[i.index()] == i);
    }
    NodePool<u64> assigned;
    {
        ScopedMemoryFault fault(1);
        assigned = source;
        CHECK(!assigned.ok());
    }
    assigned = source;
    REQUIRE(assigned.ok());
    CHECK(assigned.len == source.len);
    assigned[1000] = 7;
    CHECK(source[1000] == 1000);
}

TEST(node_pool, hir_and_mir_copies_rebase_pointers_across_chunks) {
    HirRoute route;
    MirFunction function;
    HirFunction helper;
    for (::safecpp::range_int<0, 1025> i; i < 1024; ++i) {
        HirExpr expr{};
        expr.kind = HirExprKind::IntLit;
        expr.int_value = i.to<unsigned>();
        if (i != 0) expr.lhs = &route.exprs[test::checked_test_difference(i.to<unsigned>(), 1)];
        REQUIRE(route.exprs.push(expr));
        expr.lhs =
            i == 0 ? nullptr : &helper.exprs[test::checked_test_difference(i.to<unsigned>(), 1)];
        REQUIRE(helper.exprs.push(expr));
        MirValue value{};
        value.kind = MirValueKind::IntConst;
        value.int_value = i.to<unsigned>();
        if (i != 0)
            value.lhs = &function.values[test::checked_test_difference(i.to<unsigned>(), 1)];
        REQUIRE(function.values.push(value));
    }
    HirRoute route_copy(route);
    HirFunction helper_copy(helper);
    MirFunction function_copy(function);
    REQUIRE(route_copy.exprs.ok());
    REQUIRE(helper_copy.exprs.ok());
    REQUIRE(function_copy.values.ok());
    for (::safecpp::range_int<1, 1025> i; i < 1024; ++i) {
        CHECK(route_copy.exprs[i.index()].lhs ==
              &route_copy.exprs[test::checked_test_difference(i.to<unsigned>(), 1)]);
        CHECK(helper_copy.exprs[i.index()].lhs ==
              &helper_copy.exprs[test::checked_test_difference(i.to<unsigned>(), 1)]);
        CHECK(function_copy.values[i.index()].lhs ==
              &function_copy.values[test::checked_test_difference(i.to<unsigned>(), 1)]);
    }
    route_copy.exprs[0].int_value = 99;
    CHECK(route.exprs[0].int_value == 0);
    // Exercise assignment and the existing owner move/rebase paths too.
    route = static_cast<HirRoute&&>(route_copy);
    helper = static_cast<HirFunction&&>(helper_copy);
    function = static_cast<MirFunction&&>(function_copy);
    for (::safecpp::range_int<1, 1025> i; i < 1024; ++i) {
        CHECK(route.exprs[i.index()].lhs ==
              &route.exprs[test::checked_test_difference(i.to<unsigned>(), 1)]);
        CHECK(helper.exprs[i.index()].lhs ==
              &helper.exprs[test::checked_test_difference(i.to<unsigned>(), 1)]);
        CHECK(function.values[i.index()].lhs ==
              &function.values[test::checked_test_difference(i.to<unsigned>(), 1)]);
    }
}

TEST(node_pool, pipeline_rejects_failed_owner_storage_as_out_of_memory) {
    MmapArena storage;
    REQUIRE(storage.init(4096));
    auto* hir = storage.alloc_t<HirModule>();
    auto* mir = storage.alloc_t<MirModule>();
    REQUIRE(hir != nullptr);
    REQUIRE(mir != nullptr);
    REQUIRE(hir->routes.ensure_constructed(1));
    hir->routes.len = 1;
    REQUIRE(mir->functions.ensure_constructed(1));
    mir->functions.len = 1;
    {
        ScopedMemoryFault fault(1);
        CHECK(!hir->routes[0].exprs.push(HirExpr{}));
    }
    {
        ScopedMemoryFault fault(1);
        CHECK(!mir->functions[0].values.push(MirValue{}));
    }
    auto built = build_mir(*hir);
    CHECK(!built);
    if (!built) CHECK(built.error().code == FrontendError::OutOfMemory);
    FrontendRirModule rir{};
    auto lowered = lower_to_rir(*mir, rir);
    CHECK(!lowered);
    if (!lowered) CHECK(lowered.error().code == FrontendError::OutOfMemory);
    rir.destroy();
    mir->~MirModule();
    hir->~HirModule();
    storage.destroy();
}

TEST(node_pool, address_index_distinguishes_pools_and_rejects_uncommitted_slots) {
    NodePool<u64> left, right;
    for (::safecpp::range_int<0, 32770> i; i < 32769; ++i) {
        REQUIRE(left.push(i.to<unsigned>()));
        if (remainder_const<3u>(i.to<unsigned>()) == 0)
            REQUIRE(right.push(test::checked_test_sum(i.to<unsigned>(), 1)));
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(left.len); i > 0; --i) {
        CHECK_EQ(left.index_of(&left[test::checked_test_difference(i.to<unsigned>(), 1)]),
                 test::checked_test_difference(i.to<unsigned>(), 1));
        CHECK_EQ(right.index_of(&left[test::checked_test_difference(i.to<unsigned>(), 1)]),
                 0xffffffffu);
    }
    CHECK_EQ(left.index_of(&left[test::checked_test_difference(left.len, 1)] + 1), 0xffffffffu);
    const auto* misaligned =
        reinterpret_cast<const u64*>(reinterpret_cast<const u8*>(&left[31]) + 1);
    CHECK_EQ(left.index_of(misaligned), 0xffffffffu);
    NodePool<u64> copied(left);
    REQUIRE(copied.ok());
    CHECK_EQ(copied.index_of(&copied[test::checked_test_difference(copied.len, 1)]),
             test::checked_test_difference(copied.len, 1));
    CHECK_EQ(copied.index_of(&left[0]), 0xffffffffu);
}

TEST(node_pool, emplace_resets_truncated_slots_and_alias_push_survives_directory_growth) {
    struct Value {
        i64 tag = 17;
        i64 payload = 91;
    };
    NodePool<Value, 1> pool;
    auto* first = pool.emplace();
    REQUIRE(first != nullptr);
    first->tag = 333;
    for (::safecpp::range_int<1, 9> i; i < 8; ++i) {
        auto* next = pool.emplace();
        REQUIRE(next != nullptr);
        CHECK_EQ(next->tag, 17);
        next->payload = i.value();
    }
    REQUIRE(pool.push(*first));
    CHECK(&pool[0] == first);
    CHECK_EQ(pool[8].tag, 333);
    CHECK_EQ(pool[8].payload, 91);
    const auto& grown = pool;
    CHECK_EQ(grown.last_index(), 8u);
    CHECK(&grown.back() == &pool[8]);
    pool.len = 1;
    CHECK(&pool.back() == first);
    auto* reset = pool.emplace();
    REQUIRE(reset != nullptr);
    CHECK_EQ(reset->tag, 17);
    CHECK_EQ(reset->payload, 91);
    CHECK_EQ(pool.index_of(reset), 1u);
    CHECK(&pool.back() == reset);
    CHECK_EQ(pool.index_of(&pool[8]), UINT32_MAX);
}

TEST(node_pool, terminal_lengths_and_emplace_failures_do_not_publish_a_slot) {
    NodePool<i64, 1> terminal;
    terminal.len = UINT32_MAX;
    CHECK(terminal.emplace() == nullptr);
    CHECK(!terminal.ok());
    CHECK_EQ(terminal.len, UINT32_MAX);
    CHECK_EQ(terminal.last_index(), UINT32_MAX - 1);
    terminal = NodePool<i64, 1>{};
    CHECK(terminal.ok());
    terminal.len = UINT32_MAX;
    CHECK(!terminal.push(7));
    CHECK_EQ(terminal.len, UINT32_MAX);

    NodePool<i64, 1> empty;
    {
        ScopedMemoryFault fault(1);
        CHECK(empty.emplace() == nullptr);
    }
    CHECK(!empty.ok());
    CHECK_EQ(empty.len, 0u);

    NodePool<i64, 1> grown;
    auto* first = grown.emplace();
    REQUIRE(first != nullptr);
    *first = 73;
    bool failed = false;
    {
        ScopedMemoryFault fault(1);
        for ([[maybe_unused]] const auto i :
             ::safecpp::checked_index_range<4096>::constant<4096>()) {
            const auto before = grown.len;
            if (grown.emplace() == nullptr) {
                CHECK_EQ(grown.len, before);
                failed = true;
                break;
            }
        }
    }
    CHECK(failed);
    CHECK(!grown.ok());
    CHECK_EQ(*first, 73);
    CHECK(grown.emplace() == nullptr);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
