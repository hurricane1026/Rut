#include "rut/common/modular_int.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/string_ops.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
using namespace rut;

TEST(string_ops, trim_is_an_exact_borrowed_ascii_view) {
    const Str values[] = {lit_str(""),
                          lit_str(" \t\n\r\v\f"),
                          lit_str(" a b "),
                          lit_str("\t\0\xff \r"),
                          lit_str("\xc2\xa0 hi \xc2\xa0")};
    const Str expected[] = {lit_str(""),
                            lit_str(""),
                            lit_str("a b"),
                            lit_str("\0\xff"),
                            lit_str("\xc2\xa0 hi \xc2\xa0")};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        const auto result = trim_ascii_string(values[i.index()]);
        CHECK(result.eq(expected[i.index()]));
        CHECK(result.ptr >= values[i.index()].ptr);
        CHECK(result.ptr + result.len.value() <=
              values[i.index()].ptr + values[i.index()].len.value());
    }
    CHECK(trim_ascii_string({}).ptr == nullptr);
    const auto page = test::checked_test_integer<size_t>(sysconf(_SC_PAGESIZE));
    size_t final_test_offset = 0;
    REQUIRE(!sub_overflow(page, 4u, &final_test_offset));
    const auto mapping_size = test::checked_test_product<size_t>(page, 3u);
    void* raw = mmap(nullptr, mapping_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(raw != MAP_FAILED);
    auto* data = reinterpret_cast<char*>(raw) + page;
    REQUIRE_EQ(mprotect(data, page, PROT_READ | PROT_WRITE), 0);
    const size_t positions[] = {0u, final_test_offset};
    for (const auto end : positions) {
        memcpy(data + end, " x \t", 4);
        CHECK(trim_ascii_string({data + end, 4}).eq(lit_str("x")));
    }
    const Str empty = trim_ascii_string({data + page, 0});
    CHECK(empty.ptr == data + page);
    CHECK_EQ(empty.len.value(), 0u);
    memset(data, ' ', page);
    const Str all_space = trim_ascii_string({data, page});
    CHECK(all_space.ptr == data + page);
    CHECK_EQ(all_space.len.value(), 0u);
    const size_t boundary_bytes[] = {0, test::checked_test_difference(page, 1u)};
    for (const auto index : boundary_bytes) {
        data[index] = '\0';
        const Str one_byte = trim_ascii_string({data, page});
        CHECK(one_byte.ptr == data + index);
        CHECK(one_byte.eq(lit_str("\0")));
        data[index] = ' ';
    }
    CHECK_EQ(munmap(raw, mapping_size), 0);
}

TEST(string_ops, all_bytes_case_conversion_and_owned_lifetime) {
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    char input[256];
    for (const auto i : ::safecpp::checked_index_range<256>::constant<256>())
        input[i.index()] = ::rut::test::pattern_char(i.to<unsigned>());
    Str upper, lower;
    REQUIRE(transform_string(&arena, {input, 256}, {}, {}, 0, &upper));
    REQUIRE(transform_string(&arena, {input, 256}, {}, {}, 1, &lower));
    memset(input, 0, sizeof(input));
    for (const auto i : ::safecpp::checked_index_range<256>::constant<256>()) {
        CHECK_EQ(
            byte_value(upper.ptr[i.index()]),
            test::checked_test_sum(i.to<unsigned>(),
                                   i.to<unsigned>() >= 'a' && i.to<unsigned>() <= 'z' ? -32 : 0));
        CHECK_EQ(
            byte_value(lower.ptr[i.index()]),
            test::checked_test_sum(i.to<unsigned>(),
                                   i.to<unsigned>() >= 'A' && i.to<unsigned>() <= 'Z' ? 32 : 0));
    }
    Str empty;
    REQUIRE(transform_string(&arena, {}, {}, {}, 0, &empty));
    CHECK(empty.ptr != nullptr);
    CHECK_EQ(empty.len.value(), 0u);
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_ops, literal_replacement_matches_independent_nonoverlapping_reference) {
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    auto state = ModularBits{791u};
    const auto next = [&]() {
        state = state * ModularBits{1664525u} + ModularBits{1013904223u};
        return state.bits();
    };
    for ([[maybe_unused]] const auto sample :
         ::safecpp::checked_index_range<4096>::constant<4096>()) {
        char text[96], old[12], replacement[12], expected[1200];
        const auto size = remainder_const<sizeof(text)>(next());
        const auto old_size =
            ::rut::test::checked_test_sum(1u, remainder_const<sizeof(old)>(next()));
        const auto new_size = remainder_const<sizeof(replacement)>(next());
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < size; ++i)
            text[i.index()] = ::rut::test::checked_test_integer<char>(remainder_const<4>(next()));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < old_size; ++i)
            old[i.index()] = ::rut::test::checked_test_integer<char>(remainder_const<4>(next()));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < new_size; ++i)
            replacement[i.index()] =
                ::rut::test::checked_test_integer<char>(remainder_const<4>(next()));
        u32 written = 0;
        for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i < size;) {
            size_t remaining = 0;
            REQUIRE(!sub_overflow(size, i.to<unsigned>(), &remaining));
            if (old_size <= remaining && memcmp(text + i.index(), old, old_size) == 0) {
                test::append_test_bytes(expected, written, replacement, new_size);
                if (!i.try_set((i + range_int{old_size}).value())) test::test_arithmetic_failure();
            } else {
                test::append_test_byte(expected, written) = text[i.index()];
                ++i;
            }
        }
        Str output;
        REQUIRE(transform_string(
            &arena, {text, size}, {old, old_size}, {replacement, new_size}, 2, &output));
        CHECK(output.eq({expected, written}));
        memset(text, 'z', sizeof(text));
        CHECK(output.eq({expected, written}));
        arena.reset();
    }
    Str output;
    REQUIRE(transform_string(&arena, lit_str("aaaaa"), lit_str("aa"), lit_str("X"), 2, &output));
    CHECK(output.eq(lit_str("XXa")));
    REQUIRE(transform_string(&arena, lit_str("a\0b\0"), lit_str("\0"), {}, 2, &output));
    CHECK(output.eq(lit_str("ab")));
    arena.destroy();
    pool.destroy();
}

TEST(string_ops, literal_replacement_handles_maximum_needle_and_output) {
    SlicePool pool;
    REQUIRE(pool.init(8, 0, SlicePool::kMaxCachedSlices, 1));
    SliceArena arena;
    REQUIRE(arena.init(&pool));

    char text[kStringInputLimit];
    char needle[kStringNeedleLimit];
    memset(text, 'a', sizeof(text));
    memset(needle, 'a', sizeof(needle));
    needle[sizeof(needle) - 1] = 'b';
    text[sizeof(text) / 2] = 'c';
    text[sizeof(text) - 1] = 'b';
    const auto replacement = lit_str("x\0y");
    constexpr auto kLeading = sizeof(text) - sizeof(needle);
    Str output;
    REQUIRE(transform_string(
        &arena, {text, sizeof(text)}, {needle, sizeof(needle)}, replacement, 2, &output));
    REQUIRE_EQ(output.len.value(),
               ::rut::test::checked_test_sum<unsigned long>(kLeading, replacement.len.value()));
    CHECK_EQ(memcmp(output.ptr, text, kLeading), 0);
    CHECK(Str(output.ptr + kLeading, replacement.len).eq(replacement));
    REQUIRE(transform_string(
        &arena, {needle, sizeof(needle)}, {needle, sizeof(needle)}, {}, 2, &output));
    CHECK(output.ptr != nullptr);
    CHECK_EQ(output.len.value(), 0u);

    // A current bulk block supplies enough contiguous payload for the exact cap.
    REQUIRE(arena.alloc_bulk(kStringOutputLimit) != nullptr);
    const Str long_replacement{text, sizeof(text)};
    REQUIRE(transform_string(&arena, lit_str("aa"), lit_str("a"), long_replacement, 2, &output));
    REQUIRE_EQ(output.len.value(), kStringOutputLimit);
    CHECK_EQ(memcmp(output.ptr, text, sizeof(text)), 0);
    CHECK_EQ(memcmp(output.ptr + sizeof(text), text, sizeof(text)), 0);
    const auto used = arena.space_used();
    CHECK_FALSE(
        transform_string(&arena, lit_str("a!a"), lit_str("a"), long_replacement, 2, &output));
    CHECK(output.ptr == nullptr);
    CHECK_EQ(output.len.value(), 0u);
    CHECK_EQ(arena.space_used(), used);
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_ops, rejects_invalid_inputs_limits_and_storage_without_partial_output) {
    SlicePool pool;
    REQUIRE(pool.init(2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    char bytes[8193];
    memset(bytes, 'a', sizeof(bytes));
    Str output = lit_str("sentinel");
    const auto failure = [&](SliceArena* memory, Str text, Str needle, Str replacement, u32 mode) {
        CHECK_FALSE(transform_string(memory, text, needle, replacement, mode, &output));
        CHECK(output.ptr == nullptr);
        CHECK_EQ(output.len.value(), 0u);
    };
    failure(nullptr, lit_str("x"), {}, {}, 0);
    failure(&arena, {bytes, 8193}, {}, {}, 0);
    failure(&arena, {nullptr, 1}, {}, {}, 0);
    failure(&arena, lit_str("a"), {}, {}, 2);
    failure(&arena, lit_str("a"), {bytes, 257}, {}, 2);
    failure(&arena, lit_str("a"), lit_str("a"), {nullptr, 1}, 2);
    failure(&arena, lit_str("a"), lit_str("a"), {bytes, 8193}, 2);
    failure(&arena, {bytes, 8192}, lit_str("a"), lit_str("xxx"), 2);
    failure(&arena, lit_str("a"), {}, {}, 3);
    CHECK_EQ(arena.space_used(), 0u);
    REQUIRE(transform_string(&arena, {bytes, 8192}, {}, {}, 0, &output));
    REQUIRE_EQ(output.len.value(), 8192u);
    for (const auto i : ::safecpp::checked_index_range<8192>::constant<8192>())
        CHECK_EQ(output.ptr[i.index()], 'A');
    while (arena.alloc(8192)) {
    }
    failure(&arena, {bytes, 8192}, {}, {}, 0);
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_ops, lazy_request_arena_initialization_and_budget_are_bounded) {
    SlicePool pool;
    REQUIRE(pool.init(40));
    SliceArena arena;
    arena.backend.pool = &pool;
    Str output;
    REQUIRE(transform_string(&arena, lit_str("a"), {}, {}, 0, &output));
    CHECK(output.eq(lit_str("A")));
    arena.reset();
    char bytes[8192];
    memset(bytes, 'a', sizeof(bytes));
    while (arena.space_used() <= kStringArenaBudget - sizeof(bytes))
        REQUIRE(arena.alloc(sizeof(bytes)));
    const auto before = arena.space_used();
    CHECK_FALSE(transform_string(&arena, {bytes, sizeof(bytes)}, {}, {}, 0, &output));
    CHECK(output.ptr == nullptr);
    CHECK_EQ(arena.space_used(), before);
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
