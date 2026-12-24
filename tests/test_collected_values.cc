#include "rut/runtime/bytes_concat.h"
#include "rut/runtime/collected_values.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

#include <sys/mman.h>
#include <unistd.h>

using namespace rut;

TEST(collected_values, nested_views_are_owned_before_guarded_input_is_released) {
    struct Inner {
        i32 code;
        Str bytes;
    };
    struct Record {
        bool present;
        Inner inner;
    };
    const i64 page_size = sysconf(_SC_PAGESIZE);
    REQUIRE_GT(page_size, 0);
    const size_t page = test::checked_test_integer<size_t>(page_size);
    const size_t length = test::checked_test_product<size_t>(page, 2u);
    auto* memory = reinterpret_cast<char*>(
        mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(memory != MAP_FAILED);
    REQUIRE_EQ(mprotect(memory + page, page, PROT_NONE), 0);
    char* text = memory + page - 3;
    text[0] = 'a';
    text[1] = '\0';
    text[2] = static_cast<char>(0xff);
    SlicePool pool;
    REQUIRE(pool.init(4));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const i64 offsets[] = {__builtin_offsetof(Record, inner) + __builtin_offsetof(Inner, bytes)};
    auto* values = CollectedValues::create(&arena, sizeof(Record), 2, offsets, 1);
    REQUIRE(values);
    const Record record{true, {42, {text, 3}}};
    REQUIRE(values->append(&record, sizeof(record)));
    REQUIRE_EQ(mprotect(memory, page, PROT_NONE), 0);
    const auto* copied = static_cast<const Record*>(values->get(0, sizeof(record)));
    REQUIRE(copied);
    CHECK(copied->present);
    CHECK_EQ(copied->inner.code, 42);
    CHECK(copied->inner.bytes.eq({"a\0\xff", 3}));
    CHECK(copied->inner.bytes.ptr != text);
    CHECK(values->get(-2147483647 - 1, sizeof(record)) == nullptr);
    CHECK(values->get(2147483647, sizeof(record)) == nullptr);
    arena.destroy();
    pool.destroy();
    CHECK_EQ(munmap(memory, length), 0);
}

TEST(collected_values, signed_dimensions_and_offsets_are_checked) {
    SlicePool pool;
    REQUIRE(pool.init(2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const i64 negative[] = {-1};
    const i64 huge[] = {INT64_MAX};
    CHECK(CollectedValues::create(&arena, -1, 1, nullptr, 0) == nullptr);
    CHECK(CollectedValues::create(&arena, 1, -1, nullptr, 0) == nullptr);
    CHECK(CollectedValues::create(&arena, 1, 1, nullptr, -1) == nullptr);
    CHECK(CollectedValues::create(&arena, sizeof(Str), 1, negative, 1) == nullptr);
    CHECK(CollectedValues::create(&arena, sizeof(Str), 1, huge, 1) == nullptr);
    const i64 offset[] = {0};
    auto* values = CollectedValues::create(&arena, sizeof(Str), 1, offset, 1);
    REQUIRE(values);
    const Str text{"x", 1};
    CHECK_FALSE(values->append(&text, -1));
    CHECK(values->get(INT64_MAX, sizeof(text)) == nullptr);
    CHECK(values->get(0, -1) == nullptr);
    CHECK_EQ(values->count, 0);
    arena.destroy();
    pool.destroy();
}

TEST(collected_values, invalid_signed_leaf_fails_before_allocation_or_publication) {
    SlicePool pool;
    REQUIRE(pool.init(2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const i64 offsets[] = {0};
    auto* values = CollectedValues::create(&arena, sizeof(Str), 2, offsets, 1);
    REQUIRE(values);
    const u64 before = arena.space_used();
    constexpr i64 kInvalidLengths[] = {-1, INT64_MIN};
    for (const i64 invalid : kInvalidLengths) {
        const RawStr value{"x", invalid};
        CHECK_FALSE(values->append(&value, sizeof(value)));
        CHECK_EQ(values->count, 0u);
        CHECK_EQ(arena.space_used(), before);
        CHECK(values->get(0, sizeof(value)) == nullptr);
    }
    const Str empty{nullptr, 0};
    REQUIRE(values->append(&empty, sizeof(empty)));
    CHECK_EQ(values->count, 1u);
    const auto* stored = reinterpret_cast<const Str*>(values->get(0, sizeof(empty)));
    REQUIRE(stored);
    CHECK_EQ(stored->len.value(), 0);
    CHECK(stored->ptr != nullptr);
    arena.destroy();
    pool.destroy();
}

TEST(collected_values, exhausted_pool_never_exposes_a_partly_copied_record) {
    SlicePool pool;
    REQUIRE(pool.init(1));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const i64 offsets[] = {0};
    auto* values = CollectedValues::create(&arena, sizeof(Str), 2, offsets, 1);
    REQUIRE(values);
    char text[8192]{};
    text[0] = 'x';
    const Str value{text, sizeof(text)};
    REQUIRE(values->append(&value, sizeof(value)));
    CHECK_FALSE(values->append(&value, sizeof(value)));
    CHECK_EQ(values->count, 1u);
    CHECK(values->get(1, sizeof(value)) == nullptr);
    const auto* first = static_cast<const Str*>(values->get(0, sizeof(value)));
    REQUIRE(first);
    CHECK_EQ(first->len.value(), sizeof(text));
    CHECK_EQ(first->ptr[0], 'x');
    arena.destroy();
    pool.destroy();
}

TEST(bytes_concat, guarded_binary_views_are_copied_and_limits_fail_closed) {
    const i64 page_size = sysconf(_SC_PAGESIZE);
    REQUIRE_GT(page_size, 0);
    const size_t page = test::checked_test_integer<size_t>(page_size);
    const size_t length = test::checked_test_product<size_t>(page, 2u);
    auto* memory = reinterpret_cast<char*>(
        mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(memory != MAP_FAILED);
    REQUIRE_EQ(mprotect(memory + page, page, PROT_NONE), 0);
    char* tail = memory + page - 2;
    tail[0] = '\0';
    tail[1] = static_cast<char>(0xff);
    SlicePool pool;
    REQUIRE(pool.init(2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    const char* first = concat_bytes(&arena, {"a", 1}, {tail, 2}, 3);
    REQUIRE(first);
    REQUIRE_EQ(mprotect(memory, page, PROT_NONE), 0);
    CHECK((Str{first, 3}.eq({"a\0\xff", 3})));
    const char* second = concat_bytes(&arena, {first, 3}, {first, 3}, 6);
    REQUIRE(second);
    CHECK(
        (Str{second, 6}.eq({"a\0\xff"
                            "a\0\xff",
                            6})));
    CHECK(first != second);
    CHECK(concat_bytes(&arena, {first, 3}, {first, 3}, 5) == nullptr);
    CHECK(concat_bytes(&arena, {nullptr, 1}, {}, 8192) == nullptr);
    CHECK(concat_bytes(&arena, {"x", INT64_MAX}, {}, 8192) == nullptr);
    CHECK(concat_bytes(&arena, {}, {}, 0) == nullptr);
    CHECK(concat_bytes(&arena, {}, {}, 8193) == nullptr);
    CHECK(concat_bytes(&arena, {}, {}, 8192) != nullptr);
    char almost_maximum[8191]{};
    CHECK(concat_bytes(&arena, {almost_maximum, sizeof(almost_maximum)}, {"x", 1}, 8192) !=
          nullptr);
    CHECK(concat_bytes(&arena, {almost_maximum, sizeof(almost_maximum)}, {"xy", 2}, 8192) ==
          nullptr);
    char maximum[8192]{};
    CHECK(concat_bytes(&arena, {maximum, sizeof(maximum)}, {}, 8192) != nullptr);
    CHECK(concat_bytes(&arena, {maximum, sizeof(maximum)}, {"x", 1}, 8192) == nullptr);
    arena.destroy();
    pool.destroy();
    CHECK_EQ(munmap(memory, length), 0);

    SlicePool budget_pool;
    REQUIRE(budget_pool.init(32));
    SliceArena budget_arena;
    REQUIRE(budget_arena.init(&budget_pool));
    REQUIRE(concat_bytes(&budget_arena, {}, {maximum, sizeof(maximum)}, 8192));
    for (::safecpp::range_int<1, 32> i; i < 31; ++i)
        REQUIRE(concat_bytes(&budget_arena, {maximum, sizeof(maximum)}, {}, 8192));
    CHECK_EQ(budget_arena.space_used(), 31u * 8192u);
    REQUIRE(concat_bytes(&budget_arena, {maximum, sizeof(maximum)}, {}, 8192));
    CHECK_EQ(budget_arena.space_used(), 32u * 8192u);
    CHECK(concat_bytes(&budget_arena, {}, {}, 8192) == nullptr);
    budget_arena.destroy();
    budget_pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
