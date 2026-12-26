#include "rut/runtime/regex_capture.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

using namespace rut;
namespace {
struct MatchArena {
    SlicePool pool;
    SliceArena arena;
    bool init(u32 slices = 16) { return pool.init(slices) && arena.init(&pool); }
    ~MatchArena() {
        arena.destroy();
        pool.destroy();
    }
};
}  // namespace

TEST(regex_capture, first_match_greedy_alternation_and_named_group_ordinals) {
    auto program = capture_regex_compile(lit_str("(?<name>a+)(b|c)?"));
    REQUIRE(program);
    CHECK_EQ(capture_regex_group_count(*program), 2);
    CaptureRegexSpan span;
    const auto kInput = lit_str("xx aaac yy");
    CHECK_EQ(capture_regex_match(*program, kInput, 0, &span), 1);
    CHECK_EQ(span.begin.value(), 3);
    CHECK_EQ(span.length.value(), 4);
    CHECK_EQ(capture_regex_match(*program, kInput, 1, &span), 1);
    CHECK_EQ(span.begin.value(), 3);
    CHECK_EQ(span.length.value(), 3);
    CHECK_EQ(capture_regex_match(*program, kInput, 2, &span), 1);
    CHECK_EQ(span.begin.value(), 6);
    CHECK_EQ(span.length.value(), 1);

    auto greedy = capture_regex_compile(lit_str("^(.*)(a)$"));
    REQUIRE(greedy);
    CHECK_EQ(capture_regex_match(*greedy, lit_str("abaa"), 1, &span), 1);
    CHECK_EQ(span.begin.value(), 0);
    CHECK_EQ(span.length.value(), 3);
}

TEST(regex_capture, missing_optional_and_empty_participation_are_distinct) {
    auto optional = capture_regex_compile(lit_str("^a(b)?$"));
    auto empty = capture_regex_compile(lit_str("^a(b*)$"));
    REQUIRE(optional && empty);
    CaptureRegexSpan span;
    REQUIRE(span.begin.try_set(19));
    REQUIRE(span.length.try_set(20));
    CHECK_EQ(capture_regex_match(*optional, lit_str("a"), 1, &span), 0);
    CHECK_EQ(span.begin.value(), 0);
    CHECK_EQ(span.length.value(), 0);
    CHECK_EQ(capture_regex_match(*empty, lit_str("a"), 1, &span), 1);
    CHECK_EQ(span.begin.value(), 1);
    CHECK_EQ(span.length.value(), 0);
    CHECK_EQ(capture_regex_match(*empty, lit_str("z"), 1, &span), 0);
    CHECK_EQ(span.begin.value(), 0);
}

TEST(regex_capture, input_pattern_and_group_bounds_fail_closed) {
    CHECK(capture_regex_compile(lit_str("(")) == nullptr);
    CHECK(capture_regex_compile(lit_str("()()()()()()()()()")) == nullptr);
    auto program = capture_regex_compile(lit_str("(a)"));
    REQUIRE(program);
    CaptureRegexSpan span;
    char large[8193]{};
    CHECK_EQ(capture_regex_match(*program, {large, sizeof(large)}, 1, &span), 2);
    CHECK_EQ(capture_regex_match(*program, lit_str("a"), 2, &span), 2);
    CHECK_EQ(capture_regex_match(*program, lit_str("a"), 1, &span), 1);
    CHECK_EQ(span.length.value(), 1);
    CHECK_EQ(capture_regex_match(*program, {}, 1, &span), 2);
    CHECK_EQ(span.length.value(), 0);
}

TEST(regex_capture, re2_rejects_backreferences_and_lookaround_at_compile_time) {
    CHECK(capture_regex_compile(lit_str("(a)\\1")) == nullptr);
    CHECK(capture_regex_compile(lit_str("a(?=b)")) == nullptr);
    CHECK(capture_regex_compile(lit_str("a(?!b)")) == nullptr);
}

TEST(regex_capture, ambiguous_failure_is_an_ordinary_nonmatch) {
    auto program = capture_regex_compile(lit_str("^(a+)+$"));
    REQUIRE(program);
    char subject[129];
    __builtin_memset(subject, 'a', sizeof(subject));
    subject[128] = '!';
    CaptureRegexSpan span;
    CHECK_EQ(capture_regex_match(*program, {subject, sizeof(subject)}, 1, &span), 0);
    CHECK_EQ(span.length.value(), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(regex_capture, replacement_preserves_anchor_context_and_literal_bytes) {
    MatchArena memory;
    REQUIRE(memory.init());
    struct Case {
        Str pattern, input, replacement, expected;
    };
    const Case cases[] = {
        {lit_str("/+"), lit_str("//a///b/"), lit_str("$1\\"), lit_str("$1\\a$1\\b$1\\")},
        {lit_str("^a"), lit_str("aaa"), lit_str("X"), lit_str("Xaa")},
        {lit_str("a$"), lit_str("aaa"), lit_str("X"), lit_str("aaX")},
        {lit_str("\\ba"), lit_str("aaa a"), lit_str("X"), lit_str("Xaa X")},
        {lit_str("(?:)"), lit_str("ab"), lit_str("X"), lit_str("XaXbX")},
        {lit_str("a*"), lit_str("ba"), lit_str("X"), lit_str("XbXX")},
        {lit_str("(?:)"), lit_str(""), lit_str("X"), lit_str("X")},
        {lit_str("z+"), lit_str("ab"), lit_str("X"), lit_str("ab")},
        {lit_str("a"), lit_str("a\0a"), lit_str("\0"), lit_str("\0\0\0")},
        {lit_str("(a|b)+"), lit_str("caabbc"), lit_str(""), lit_str("cc")},
    };
    for (const auto& item : cases) {
        auto program = capture_regex_compile(item.pattern);
        REQUIRE(program);
        Str output;
        REQUIRE_EQ(
            capture_regex_replace(*program, memory.arena, item.input, item.replacement, &output),
            1);
        CHECK(output.eq(item.expected));
        CHECK(output.ptr != item.input.ptr);
        memory.arena.reset();
    }
}

TEST(regex_capture, replacement_limits_are_atomic_and_storage_is_owned) {
    MatchArena memory;
    REQUIRE(memory.init(2));
    auto program = capture_regex_compile(lit_str("a"));
    REQUIRE(program);
    char input[8193];
    for (auto& c : input) c = 'a';
    Str output;
    const auto failure = [&](Str subject, Str replacement) {
        CHECK_EQ(capture_regex_replace(*program, memory.arena, subject, replacement, &output), 0);
        CHECK(output.ptr == nullptr);
        CHECK_EQ(output.len.value(), 0u);
        CHECK_EQ(memory.arena.space_used(), 0u);
    };
    failure({input, 65}, lit_str("x"));
    failure({input, 8193}, lit_str("x"));
    failure({nullptr, 1}, lit_str("x"));
    failure(lit_str("a"), {input, 8193});
    failure(lit_str("aaa"), {input, 8192});
    REQUIRE_EQ(capture_regex_replace(*program, memory.arena, {input, 64}, lit_str("b"), &output),
               1);
    CHECK_EQ(output.len.value(), 64u);
    for (auto& c : input) c = 'z';
    for (::safecpp::range_int<0> i; i < output.len.value(); ++i)
        CHECK_EQ(output.ptr[i.index()], 'b');
    SliceArena absent;
    CHECK_EQ(capture_regex_replace(*program, absent, lit_str("a"), {}, &output), 0);
    CHECK(output.ptr == nullptr);
}

TEST(regex_capture, replacement_match_count_boundaries_and_empty_output) {
    auto zero = capture_regex_compile(lit_str("(?:)"));
    auto literal = capture_regex_compile(lit_str("a"));
    REQUIRE(zero && literal);
    MatchArena memory;
    REQUIRE(memory.init(16));
    char subject63[63];
    char subject64[64];
    __builtin_memset(subject63, 'a', sizeof(subject63));
    __builtin_memset(subject64, 'a', sizeof(subject64));
    Str output;
    REQUIRE_EQ(capture_regex_replace(
                   *zero, memory.arena, {subject63, sizeof(subject63)}, lit_str("X"), &output),
               1);
    CHECK_EQ(output.len.value(), 127);
    for (::safecpp::range_int<0> i; i < output.len.value(); ++i)
        CHECK_EQ(output.ptr[i.index()], ::safecpp::remainder_const<2>(i.value()) == 0 ? 'X' : 'a');
    memory.arena.reset();
    CHECK_EQ(capture_regex_replace(
                 *zero, memory.arena, {subject64, sizeof(subject64)}, lit_str("X"), &output),
             0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(memory.arena.space_used(), 0u);
    memory.arena.reset();
    REQUIRE_EQ(capture_regex_replace(
                   *literal, memory.arena, {subject64, sizeof(subject64)}, lit_str("b"), &output),
               1);
    CHECK_EQ(output.len.value(), sizeof(subject64));
    for (::safecpp::range_int<0> i; i < output.len.value(); ++i)
        CHECK_EQ(output.ptr[i.index()], 'b');
    memory.arena.reset();
    const Str empty_subject = lit_str("a");
    const u64 used_before_empty = memory.arena.space_used();
    REQUIRE_EQ(capture_regex_replace(*literal, memory.arena, empty_subject, {}, &output), 1);
    CHECK(output.ptr != nullptr);
    CHECK(output.ptr != empty_subject.ptr);
    CHECK_EQ(output.len.value(), 0u);
    CHECK_EQ(memory.arena.space_used(), test::checked_test_sum<size_t>(used_before_empty, 8));
}

TEST(regex_capture, replacement_output_limit_checks_final_size_and_keeps_segments) {
    auto literal = capture_regex_compile(lit_str("a"));
    REQUIRE(literal);
    static char replacement[8192];
    __builtin_memset(replacement, 'R', sizeof(replacement));
    Str output;
    char two_a[] = {'a', 'a'};
    SlicePool bulk_pool;
    SliceArena bulk_arena;
    REQUIRE(bulk_pool.init(16, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    REQUIRE(bulk_arena.init(&bulk_pool).has_value());
    REQUIRE(bulk_arena.alloc_bulk(16384) != nullptr);
    CHECK_EQ(bulk_arena.space_used(), 16384u);
    REQUIRE_EQ(capture_regex_replace(*literal,
                                     bulk_arena,
                                     {two_a, sizeof(two_a)},
                                     {replacement, sizeof(replacement)},
                                     &output),
               1);
    CHECK_EQ(output.len.value(), 16384u);
    for (::safecpp::range_int<0> i; i < output.len.value(); ++i)
        CHECK_EQ(output.ptr[i.index()], 'R');
    CHECK_EQ(bulk_arena.space_used(), 32768u);
    char three[] = {'x', 'a', 'a'};
    CHECK_EQ(capture_regex_replace(*literal,
                                   bulk_arena,
                                   {three, sizeof(three)},
                                   {replacement, sizeof(replacement)},
                                   &output),
             0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(bulk_arena.space_used(), 32768u);
    bulk_arena.destroy();
    bulk_pool.destroy();
}

TEST(regex_capture, replacement_late_shrink_is_checked_after_complete_scan) {
    auto program = capture_regex_compile(lit_str("a|b+"));
    REQUIRE(program);
    MatchArena memory;
    REQUIRE(memory.init(16));
    static char subject[8192];
    static char replacement[5000];
    subject[0] = 'a';
    subject[1] = 'a';
    __builtin_memset(subject + 2, 'b', sizeof(subject) - 2);
    __builtin_memset(replacement, 'R', sizeof(replacement));
    Str output;
    REQUIRE_EQ(capture_regex_replace(*program,
                                     memory.arena,
                                     {subject, sizeof(subject)},
                                     {replacement, sizeof(replacement)},
                                     &output),
               1);
    CHECK_EQ(output.len.value(), 15000u);
    for (::safecpp::range_int<0> i; i < output.len.value(); ++i)
        CHECK_EQ(output.ptr[i.index()], 'R');
}

TEST(regex_capture, replacement_budget_rejects_empty_output_without_arena_space) {
    SlicePool pool;
    SliceArena arena;
    REQUIRE(pool.init(64).has_value());
    REQUIRE(arena.init(&pool).has_value());
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<32>::constant<32>())
        REQUIRE(arena.alloc(8192) != nullptr);
    CHECK_EQ(arena.space_used(), 262144u);
    auto program = capture_regex_compile(lit_str("a"));
    REQUIRE(program);
    Str output;
    CHECK_EQ(capture_regex_replace(*program, arena, lit_str("a"), {}, &output), 0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(arena.space_used(), 262144u);
    arena.destroy();
    pool.destroy();
}

TEST(regex_capture, replacement_pool_exhaustion_fails_before_output_publish) {
    auto program = capture_regex_compile(lit_str("a"));
    REQUIRE(program);
    MatchArena memory;
    REQUIRE(memory.init(1));
    REQUIRE(memory.arena.alloc(memory.arena.current->remaining()) != nullptr);
    const u64 used = memory.arena.space_used();
    Str output;
    CHECK_EQ(capture_regex_replace(*program, memory.arena, lit_str("a"), lit_str("b"), &output), 0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(memory.arena.space_used(), used);
}
