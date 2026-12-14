#include "rut/runtime/regex_capture.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"

using namespace rut;
namespace {
struct Program {
    void* value;
    explicit Program(Str pattern) : value(capture_regex_compile(pattern)) {}
    ~Program() { capture_regex_destroy(value); }
};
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
    Program program({"(?<name>a+)(b|c)?", 17});
    REQUIRE(program.value);
    CHECK_EQ(capture_regex_group_count(program.value), 2u);
    MatchArena memory;
    REQUIRE(memory.init());
    Str output;
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"xx aaac yy", 10}, 0, &output), 1);
    CHECK(output.eq({"aaac", 4}));
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"xx aaac yy", 10}, 1, &output), 1);
    CHECK(output.eq({"aaa", 3}));
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"xx aaac yy", 10}, 2, &output), 1);
    CHECK(output.eq({"c", 1}));
    Program greedy({"^(.*)(a)$", 9});
    REQUIRE(greedy.value);
    CHECK_EQ(capture_regex_match(greedy.value, memory.arena, {"abaa", 4}, 1, &output), 1);
    CHECK(output.eq({"aba", 3}));
}

TEST(regex_capture, missing_optional_and_empty_participation_are_distinct) {
    Program optional({"^a(b)?$", 7});
    Program empty({"^a(b*)$", 7});
    REQUIRE(optional.value && empty.value);
    MatchArena memory;
    REQUIRE(memory.init());
    Str output;
    CHECK_EQ(capture_regex_match(optional.value, memory.arena, {"a", 1}, 1, &output), 0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(capture_regex_match(empty.value, memory.arena, {"a", 1}, 1, &output), 1);
    CHECK_EQ(output.len.value(), 0u);
    CHECK(output.ptr != nullptr);
    CHECK_EQ(capture_regex_match(empty.value, memory.arena, {"z", 1}, 1, &output), 0);
}

TEST(regex_capture, input_pattern_group_and_connection_bounds_fail_closed) {
    CHECK(capture_regex_compile({"(", 1}) == nullptr);
    CHECK(capture_regex_compile({"()()()()()()()()()", 18}) == nullptr);
    Program program({"(a)", 3});
    REQUIRE(program.value);
    MatchArena memory;
    REQUIRE(memory.init(1));
    Str output;
    char large[8193]{};
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {large, sizeof(large)}, 1, &output),
             2);
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"a", 1}, 2, &output), 2);
    REQUIRE(memory.arena.alloc(memory.arena.current->remaining()) != nullptr);
    // RE2 does not use the request Arena for its internal scratch allocations.
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"a", 1}, 1, &output), 1);
    CHECK(output.eq({"a", 1}));
    memory.arena.backend.pool = nullptr;
    CHECK_EQ(capture_regex_match(program.value, memory.arena, {"a", 1}, 1, &output), 2);
    memory.arena.backend.pool = &memory.pool;
    CHECK(output.ptr == nullptr);
    memory.arena.destroy();
    CHECK_EQ(memory.pool.count - memory.pool.available(), 0u);
}

TEST(regex_capture, re2_rejects_backreferences_and_lookaround_at_compile_time) {
    CHECK(capture_regex_compile({"(a)\\1", 5}) == nullptr);
    CHECK(capture_regex_compile({"a(?=b)", 6}) == nullptr);
    CHECK(capture_regex_compile({"a(?!b)", 6}) == nullptr);
}

TEST(regex_capture, ambiguous_failure_is_an_ordinary_nonmatch) {
    Program program({"^(a+)+$", 7});
    REQUIRE(program.value);
    MatchArena memory;
    REQUIRE(memory.init());
    char subject[129];
    __builtin_memset(subject, 'a', sizeof(subject));
    subject[128] = '!';
    Str output;
    CHECK_EQ(
        capture_regex_match(program.value, memory.arena, {subject, sizeof(subject)}, 1, &output),
        0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(memory.arena.space_used(), 0u);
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
        Program program(item.pattern);
        REQUIRE(program.value);
        Str output;
        REQUIRE_EQ(capture_regex_replace(
                       program.value, memory.arena, item.input, item.replacement, &output),
                   1);
        CHECK(output.eq(item.expected));
        CHECK(output.ptr != item.input.ptr);
        memory.arena.reset();
    }
}

TEST(regex_capture, replacement_limits_are_atomic_and_storage_is_owned) {
    MatchArena memory;
    REQUIRE(memory.init(2));
    Program program(lit_str("a"));
    REQUIRE(program.value);
    char input[8193];
    for (auto& c : input) c = 'a';
    Str output;
    const auto failure = [&](Str subject, Str replacement) {
        CHECK_EQ(capture_regex_replace(program.value, memory.arena, subject, replacement, &output),
                 0);
        CHECK(output.ptr == nullptr);
        CHECK_EQ(output.len.value(), 0u);
        CHECK_EQ(memory.arena.space_used(), 0u);
    };
    failure({input, 65}, lit_str("x"));
    failure({input, 8193}, lit_str("x"));
    failure({nullptr, 1}, lit_str("x"));
    failure(lit_str("a"), {input, 8193});
    failure(lit_str("aaa"), {input, 8192});
    REQUIRE_EQ(
        capture_regex_replace(program.value, memory.arena, {input, 64}, lit_str("b"), &output), 1);
    CHECK_EQ(output.len.value(), 64u);
    for (auto& c : input) c = 'z';
    for (u32 i = 0; i < output.len.value(); ++i) CHECK_EQ(output.ptr[i], 'b');
    SliceArena absent;
    CHECK_EQ(capture_regex_replace(program.value, absent, lit_str("a"), {}, &output), 0);
    CHECK(output.ptr == nullptr);
}

TEST(regex_capture, replacement_match_count_boundaries_and_empty_output) {
    Program zero(lit_str("(?:)"));
    Program literal(lit_str("a"));
    REQUIRE(zero.value && literal.value);
    MatchArena memory;
    REQUIRE(memory.init(16));
    char subject63[63];
    char subject64[64];
    __builtin_memset(subject63, 'a', sizeof(subject63));
    __builtin_memset(subject64, 'a', sizeof(subject64));
    Str output;
    REQUIRE_EQ(capture_regex_replace(
                   zero.value, memory.arena, {subject63, sizeof(subject63)}, lit_str("X"), &output),
               1);
    CHECK_EQ(output.len.value(), 127);
    for (u32 i = 0; i < output.len.value(); ++i) CHECK_EQ(output.ptr[i], i % 2 == 0 ? 'X' : 'a');
    memory.arena.reset();
    CHECK_EQ(capture_regex_replace(
                 zero.value, memory.arena, {subject64, sizeof(subject64)}, lit_str("X"), &output),
             0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(memory.arena.space_used(), 0u);
    memory.arena.reset();
    REQUIRE_EQ(
        capture_regex_replace(
            literal.value, memory.arena, {subject64, sizeof(subject64)}, lit_str("b"), &output),
        1);
    CHECK_EQ(output.len.value(), sizeof(subject64));
    for (u32 i = 0; i < output.len.value(); ++i) CHECK_EQ(output.ptr[i], 'b');
    memory.arena.reset();
    const Str empty_subject = lit_str("a");
    const u64 used_before_empty = memory.arena.space_used();
    REQUIRE_EQ(capture_regex_replace(literal.value, memory.arena, empty_subject, {}, &output), 1);
    CHECK(output.ptr != nullptr);
    CHECK(output.ptr != empty_subject.ptr);
    CHECK_EQ(output.len.value(), 0u);
    CHECK_EQ(memory.arena.space_used(), used_before_empty + 8);
}

TEST(regex_capture, replacement_output_limit_checks_final_size_and_keeps_segments) {
    Program literal(lit_str("a"));
    REQUIRE(literal.value);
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
    REQUIRE_EQ(capture_regex_replace(literal.value,
                                     bulk_arena,
                                     {two_a, sizeof(two_a)},
                                     {replacement, sizeof(replacement)},
                                     &output),
               1);
    CHECK_EQ(output.len.value(), 16384u);
    for (u32 i = 0; i < output.len.value(); ++i) CHECK_EQ(output.ptr[i], 'R');
    CHECK_EQ(bulk_arena.space_used(), 32768u);
    char three[] = {'x', 'a', 'a'};
    CHECK_EQ(capture_regex_replace(literal.value,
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
    Program program(lit_str("a|b+"));
    REQUIRE(program.value);
    MatchArena memory;
    REQUIRE(memory.init(16));
    static char subject[8192];
    static char replacement[5000];
    subject[0] = 'a';
    subject[1] = 'a';
    __builtin_memset(subject + 2, 'b', sizeof(subject) - 2);
    __builtin_memset(replacement, 'R', sizeof(replacement));
    Str output;
    REQUIRE_EQ(capture_regex_replace(program.value,
                                     memory.arena,
                                     {subject, sizeof(subject)},
                                     {replacement, sizeof(replacement)},
                                     &output),
               1);
    CHECK_EQ(output.len.value(), 15000u);
    for (u32 i = 0; i < output.len.value(); ++i) CHECK_EQ(output.ptr[i], 'R');
}

TEST(regex_capture, replacement_budget_rejects_empty_output_without_arena_space) {
    SlicePool pool;
    SliceArena arena;
    REQUIRE(pool.init(64).has_value());
    REQUIRE(arena.init(&pool).has_value());
    for (u32 i = 0; i < 32; ++i) REQUIRE(arena.alloc(8192) != nullptr);
    CHECK_EQ(arena.space_used(), 262144u);
    Program program(lit_str("a"));
    REQUIRE(program.value);
    Str output;
    CHECK_EQ(capture_regex_replace(program.value, arena, lit_str("a"), {}, &output), 0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(arena.space_used(), 262144u);
    arena.destroy();
    pool.destroy();
}

TEST(regex_capture, replacement_pool_exhaustion_fails_before_output_publish) {
    Program program(lit_str("a"));
    REQUIRE(program.value);
    MatchArena memory;
    REQUIRE(memory.init(1));
    REQUIRE(memory.arena.alloc(memory.arena.current->remaining()) != nullptr);
    const u64 used = memory.arena.space_used();
    Str output;
    CHECK_EQ(
        capture_regex_replace(program.value, memory.arena, lit_str("a"), lit_str("b"), &output), 0);
    CHECK(output.ptr == nullptr);
    CHECK_EQ(memory.arena.space_used(), used);
}
