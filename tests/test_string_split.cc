#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/string_split.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

using namespace rut;

TEST(string_split, exact_fields_are_owned_and_preserve_empty_and_binary_values) {
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    char input[] = {'|', 'a', '\0', 'b', '|', '|'};
    auto* values = split_string(&arena, {input, sizeof(input)}, lit_str("|"));
    REQUIRE(values);
    REQUIRE_EQ(values->count, 4u);
    CHECK(static_cast<const Str*>(values->get(0, sizeof(Str)))->eq(lit_str("")));
    CHECK(static_cast<const Str*>(values->get(1, sizeof(Str)))->eq(lit_str("a\0b")));
    CHECK(static_cast<const Str*>(values->get(2, sizeof(Str)))->eq(lit_str("")));
    CHECK(static_cast<const Str*>(values->get(3, sizeof(Str)))->eq(lit_str("")));
    memset(input, 'z', sizeof(input));
    CHECK(static_cast<const Str*>(values->get(1, sizeof(Str)))->eq(lit_str("a\0b")));
    CHECK(!values->get(-1, sizeof(Str)));
    CHECK(!values->get(4, sizeof(Str)));
    arena.reset();
    values = split_string(&arena, {}, lit_str("::"));
    REQUIRE(values);
    CHECK_EQ(values->count, 1u);
    CHECK(static_cast<const Str*>(values->get(0, sizeof(Str)))->eq(lit_str("")));
    arena.reset();
    values = split_string(&arena, lit_str("a\0b\0"), lit_str("\0"));
    REQUIRE(values);
    CHECK_EQ(values->count, 3u);
    CHECK(static_cast<const Str*>(values->get(1, sizeof(Str)))->eq(lit_str("b")));
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_split, matches_a_nonoverlapping_reference_on_repetitive_inputs) {
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    auto state = ModularBits{173u};
    const auto kNext = [&]() {
        state = state * ModularBits{1664525u} + ModularBits{1013904223u};
        return state.bits();
    };
    for ([[maybe_unused]] const auto sample :
         ::safecpp::checked_index_range<2048>::constant<2048>()) {
        char text[80];
        char separator[16];
        const auto kLength = remainder_const<sizeof(text)>(kNext());
        const auto kSeparatorLength =
            ::rut::test::checked_test_sum(1u, remainder_const<sizeof(separator)>(kNext()));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kLength; ++i)
            text[i.index()] = ::rut::test::checked_test_integer<char>(
                ::rut::test::checked_test_sum<unsigned int>('a', remainder_const<3u>(kNext())));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kSeparatorLength; ++i)
            separator[i.index()] = ::rut::test::checked_test_integer<char>(
                ::rut::test::checked_test_sum<unsigned int>('a', remainder_const<3u>(kNext())));
        FixedVec<Str, 81> expected;
        u32 start = 0;
        u32 offset = 0;
        while (offset <= kLength &&
               kSeparatorLength <= test::checked_test_difference(kLength, offset)) {
            if (memcmp(text + offset, separator, kSeparatorLength) != 0) {
                test::add_test_count(offset);
                continue;
            }
            REQUIRE(expected.push({text + start, test::checked_test_difference(offset, start)}));
            test::add_test_count(offset, kSeparatorLength);
            start = offset;
        }
        REQUIRE(expected.push({text + start, test::checked_test_difference(kLength, start)}));
        arena.reset();
        auto* values = split_string(&arena, {text, kLength}, {separator, kSeparatorLength});
        if (expected.len > 64) {
            CHECK(!values);
            continue;
        }
        REQUIRE(values);
        CHECK_EQ(values->count, expected.len);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expected.len; ++i)
            CHECK(reinterpret_cast<const Str*>(values->get(i.to<unsigned>(), sizeof(Str)))
                      ->eq(expected[i.index()]));
    }
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_split, rejects_bounds_before_allocating_and_exposes_no_partial_result) {
    SlicePool pool;
    REQUIRE(pool.init(40));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    char text[8193];
    memset(text, 'a', sizeof(text));
    auto* values = split_string(&arena, {text, 8192}, lit_str("|"));
    REQUIRE(values);
    RawStr raw{};
    const void* first_bytes = values->get(0, sizeof(Str));
    REQUIRE(first_bytes);
    __builtin_memcpy(&raw, first_bytes, sizeof(raw));
    Str first{};
    REQUIRE(Str::try_make(raw.ptr, raw.len, &first));
    CHECK_EQ(first.len.value(), 8192u);
    char delimiter[257];
    memset(delimiter, 'x', sizeof(delimiter));
    arena.reset();
    REQUIRE(split_string(&arena, lit_str("a"), {delimiter, 256}));
    arena.reset();
    CHECK(!split_string(&arena, {reinterpret_cast<const char*>(1), 8193}, lit_str("|")));
    CHECK(!split_string(&arena, lit_str("a"), {reinterpret_cast<const char*>(1), 257}));
    CHECK(!split_string(&arena, {nullptr, 1}, lit_str("|")));
    CHECK(!split_string(&arena, lit_str("a"), {}));
    CHECK(!split_string(&arena, lit_str("a"), {nullptr, 1}));
    CHECK_EQ(arena.space_used(), 0u);
    memset(text, '|', 64);
    REQUIRE(split_string(&arena, {text, 63}, lit_str("|")));
    arena.reset();
    CHECK(!split_string(&arena, {text, 64}, lit_str("|")));
    CHECK_EQ(arena.space_used(), 0u);
    CHECK(!split_string(nullptr, lit_str("a"), lit_str("|")));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<32>::constant<32>())
        REQUIRE(arena.alloc(8192));
    CHECK(!split_string(&arena, lit_str("a"), lit_str("|")));
    arena.destroy();
    u8* held[40]{};
    for (auto& item : held) {
        item = pool.alloc();
        REQUIRE(item);
    }
    CHECK(!split_string(&arena, lit_str("a"), lit_str("|")));
    for (auto* item : held) pool.free(item);
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
    REQUIRE(pool.init(1));
    REQUIRE(arena.init(&pool));
    REQUIRE(arena.alloc(8192));
    memset(text, 'a', sizeof(text));
    CHECK(!split_string(&arena, {text, 8192}, lit_str("|")));
    arena.reset();
    REQUIRE(split_string(&arena, lit_str("ok"), lit_str("|")));
    arena.destroy();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(string_split, bounded_spans_need_no_terminator_or_padding) {
    const long page_size = sysconf(_SC_PAGESIZE);
    REQUIRE(page_size > 0);
    const auto kPage = test::checked_test_integer<size_t>(page_size);
    const auto kMappedLength = test::checked_test_product<size_t>(kPage, 4u);
    auto* memory = reinterpret_cast<char*>(
        mmap(nullptr, kMappedLength, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(memory != MAP_FAILED);
    REQUIRE_EQ(mprotect(memory + kPage, kPage, PROT_NONE), 0);
    REQUIRE_EQ(mprotect(memory + test::checked_test_product<size_t>(kPage, 3), kPage, PROT_NONE),
               0);
    char* text = memory + kPage - 7;
    char* separator = memory + test::checked_test_product<size_t>(kPage, 3) - 2;
    // These spans deliberately end at protected pages without a terminator.
    // NOLINTNEXTLINE(bugprone-not-null-terminated-result)
    memcpy(text, "ab::c::", 7);
    // NOLINTNEXTLINE(bugprone-not-null-terminated-result)
    memcpy(separator, "::", 2);
    SlicePool pool;
    REQUIRE(pool.init(4));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    auto* values = split_string(&arena, {text, 7}, {separator, 2});
    REQUIRE(values);
    CHECK_EQ(values->count, 3u);
    CHECK(static_cast<const Str*>(values->get(2, sizeof(Str)))->eq(lit_str("")));
    arena.destroy();
    pool.destroy();
    REQUIRE_EQ(munmap(memory, kMappedLength), 0);
}

TEST(string_split, separator_256_and_prefix_fallback_boundaries) {
    SlicePool pool;
    REQUIRE(pool.init(4));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    char separator[256];
    char input[256];
    memset(separator, 'a', sizeof(separator));
    memset(input, 'a', sizeof(input));
    auto* values = split_string(&arena, {input, sizeof(input)}, {separator, sizeof(separator)});
    REQUIRE(values);
    REQUIRE_EQ(values->count, 2u);
    CHECK_EQ(reinterpret_cast<const Str*>(values->get(0, sizeof(Str)))->len.value(), 0);
    CHECK_EQ(reinterpret_cast<const Str*>(values->get(1, sizeof(Str)))->len.value(), 0);

    separator[255] = 'b';
    input[255] = 'c';
    arena.reset();
    values = split_string(&arena, {input, sizeof(input)}, {separator, sizeof(separator)});
    REQUIRE(values);
    REQUIRE_EQ(values->count, 1u);
    CHECK_EQ(reinterpret_cast<const Str*>(values->get(0, sizeof(Str)))->len.value(), 256);
    arena.destroy();
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
