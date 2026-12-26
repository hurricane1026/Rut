#pragma once

// Lightweight test framework — zero stdlib dependency.
//
// Usage:
//   #include "rut/test.h"
//
//   TEST(suite, name) {
//       CHECK(1 + 1 == 2);
//       CHECK_EQ(foo(), 42);
//       REQUIRE(ptr != nullptr);  // stops test on failure
//   }
//
//   struct MyFixture {
//       int value = 1;
//       void SetUp() {}
//       void TearDown() {}
//   };
//
//   TEST_F(MyFixture, uses_state) {
//       CHECK_EQ(self.value, 1);
//   }
//
//   int main(int argc, char** argv) { return rut::test::run_all(argc, argv); }
//
// Filtering:
//   ./test_foo                       # run all
//   ./test_foo timer                 # run tests where suite or name contains "timer"
//   ./test_foo timer.refresh         # run suite "timer", test "refresh"
//   ./test_foo -l                    # list all tests without running
//   ./test_foo --filter=timer,math.addition # allow-list filter
//   ./test_foo --shard-index=0 --shard-count=2
//   ./test_foo --help                # show usage

#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/modular_int.h"
#include "safecpp/range_int.h"
#include "test_output.h"

#include <stdint.h>

namespace rut::test {

// --- Output ---

inline void out(const char* s) {
    testing::write_stdout(s, __builtin_strlen(s));
}

[[noreturn]] inline void test_arithmetic_failure() {
    out("test runner integer overflow\n");
    ::_exit(1);
}

inline void out_int(int v) {
    unsigned magnitude = 0;
    const bool overflow =
        v < 0 ? safecpp::sub_overflow(0, v, &magnitude) : safecpp::add_overflow(v, 0, &magnitude);
    if (overflow) test_arithmetic_failure();
    constexpr char kDigits[] = "0123456789";
    char buffer[sizeof(int) * 3 + 1];
    char* const end = buffer + sizeof(buffer);
    char* cursor = end;
    do {
        *--cursor = kDigits[safecpp::remainder_const<10>(magnitude)];
        magnitude = safecpp::divide_const<10>(magnitude);
    } while (magnitude != 0);
    if (v < 0) *--cursor = '-';
    size_t length = 0;
    if (safecpp::add_overflow(end - cursor, 0, &length)) test_arithmetic_failure();
    testing::write_stdout(cursor, length);
}

inline bool str_starts_with(const char* s, const char* prefix) {
    while (*prefix) {
        if (*s == '\0' || *s != *prefix) return false;
        s++;
        prefix++;
    }
    return true;
}

// --- String helpers (no stdlib) ---

inline bool str_eq(const char* a, const char* b) {
    for (;; a++, b++) {
        if (*a != *b) return false;
        if (*a == '\0') return true;
    }
}

inline bool str_eq_safe(const char* a, const char* b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return str_eq(a, b);
}

inline bool str_contains(const char* haystack, const char* needle) {
    if (!*needle) return true;
    for (; *haystack; ++haystack) {
        const char* value = haystack;
        const char* match = needle;
        while (*match && *value == *match) {
            ++value;
            ++match;
        }
        if (!*match) return true;
    }
    return false;
}

// --- Test registry ---

struct TestCase {
    const char* suite;
    const char* name;
    void (*fn)(TestCase*);
    TestCase* next;
    int checks_passed;
    int checks_failed;
    const char* fail_file;
    int fail_line;
    const char* fail_expr;
    bool skipped;
    const char* skip_reason;
    char external_failure[192]{};
};

inline TestCase* g_head = nullptr;
inline TestCase** g_tail = &g_head;
inline thread_local TestCase* g_current_test_case = nullptr;

// Test byte patterns intentionally include non-ASCII values on signed-char targets.
[[nodiscard]] inline char pattern_char(safecpp::u64 value) {
    const auto octet = safecpp::bounded_remainder<256>(value).to<unsigned char>();
    char result;
    __builtin_memcpy(&result, &octet, sizeof(result));
    return result;
}

template <typename Integer, typename Value>
[[nodiscard]] inline Integer checked_test_integer(Value value) {
    Integer result{};
    if (safecpp::add_overflow(value, 0, &result)) test_arithmetic_failure();
    return result;
}

template <typename Integer = void, typename Left, typename Right>
[[nodiscard]] constexpr auto checked_test_sum(Left a, Right b) {
    if constexpr (__is_same(Integer, void)) {
        return checked_test_sum<Left>(a, b);
    } else {
        Integer result{};
        if (safecpp::add_overflow(a, b, &result)) test_arithmetic_failure();
        return result;
    }
}

template <typename Integer = void, typename Left, typename Right>
[[nodiscard]] constexpr auto checked_test_product(Left a, Right b) {
    if constexpr (__is_same(Integer, void)) {
        return checked_test_product<Left>(a, b);
    } else {
        Integer result{};
        if (safecpp::mul_overflow(a, b, &result)) test_arithmetic_failure();
        return result;
    }
}

template <typename Integer = void, typename Left, typename Right>
[[nodiscard]] constexpr auto checked_test_difference(Left a, Right b) {
    if constexpr (__is_same(Integer, void)) {
        return checked_test_difference<Left>(a, b);
    } else {
        Integer result{};
        if (safecpp::sub_overflow(a, b, &result)) test_arithmetic_failure();
        return result;
    }
}

template <safecpp::i64 Begin, __int128_t End, typename Increment>
constexpr void add_test_count(safecpp::range_int<Begin, End>& counter, Increment increment) {
    safecpp::i64 next{};
    if (safecpp::add_overflow(counter.value(), increment, &next) || !counter.try_set(next))
        test_arithmetic_failure();
}

template <typename Counter, typename Increment = int>
constexpr void add_test_count(Counter& counter, Increment increment = 1) {
    if (!safecpp::try_add_to(&counter, increment)) test_arithmetic_failure();
}

template <typename Counter, typename Decrement = int>
constexpr void subtract_test_count(Counter& counter, Decrement decrement = 1) {
    if (!safecpp::try_subtract_from(&counter, decrement)) test_arithmetic_failure();
}

inline void report_external_failure(const char* file, int line, const char* expr) {
    TestCase* tc = g_current_test_case;
    if (tc == nullptr) return;
    add_test_count(tc->checks_failed);
    tc->fail_file = file;
    tc->fail_line = line;
    char* target = tc->external_failure;
    const char* const last = target + sizeof(tc->external_failure) - 1;
    for (const char* input = expr; target != last && *input;) *target++ = *input++;
    *target = '\0';
    tc->fail_expr = tc->external_failure;
    out("    check: ");
    out(file);
    out(":");
    out_int(line);
    out(" -> ");
    out(expr);
    out("\n");
}

inline void register_test(TestCase* tc) {
    tc->next = nullptr;
    *g_tail = tc;
    g_tail = &tc->next;
}

// --- Check macros ---

#define RUT_TEST_REPORT_FAILURE(kind, expr_str)          \
    do {                                                 \
        ::rut::test::add_test_count(_tc->checks_failed); \
        _tc->fail_file = __FILE__;                       \
        _tc->fail_line = __LINE__;                       \
        _tc->fail_expr = expr_str;                       \
        ::rut::test::out("    ");                        \
        ::rut::test::out(kind);                          \
        ::rut::test::out(": ");                          \
        ::rut::test::out(__FILE__);                      \
        ::rut::test::out(":");                           \
        ::rut::test::out_int(__LINE__);                  \
        ::rut::test::out(" -> ");                        \
        ::rut::test::out(expr_str);                      \
        ::rut::test::out("\n");                          \
    } while (0)

#define CHECK(expr)                                          \
    do {                                                     \
        if (expr) {                                          \
            ::rut::test::add_test_count(_tc->checks_passed); \
        } else {                                             \
            RUT_TEST_REPORT_FAILURE("check", #expr);         \
        }                                                    \
    } while (0)

#define CHECK_EQ(a, b) CHECK((a) == (b))
#define CHECK_NE(a, b) CHECK((a) != (b))
#define CHECK_GT(a, b) CHECK((a) > (b))
#define CHECK_GE(a, b) CHECK((a) >= (b))
#define CHECK_LT(a, b) CHECK((a) < (b))
#define CHECK_LE(a, b) CHECK((a) <= (b))
#define CHECK_TRUE(v) CHECK((v))
#define CHECK_FALSE(v) CHECK(!(v))
#define CHECK_STREQ(a, b) CHECK(::rut::test::str_eq_safe((a), (b)))
#define CHECK_MSG(expr, msg)                                 \
    do {                                                     \
        if (expr) {                                          \
            ::rut::test::add_test_count(_tc->checks_passed); \
        } else {                                             \
            RUT_TEST_REPORT_FAILURE("check", msg);           \
        }                                                    \
    } while (0)

#define REQUIRE(expr)                                        \
    do {                                                     \
        if (expr) {                                          \
            ::rut::test::add_test_count(_tc->checks_passed); \
        } else {                                             \
            RUT_TEST_REPORT_FAILURE("require", #expr);       \
            return;                                          \
        }                                                    \
    } while (0)

#define REQUIRE_EQ(a, b) REQUIRE((a) == (b))
#define REQUIRE_NE(a, b) REQUIRE((a) != (b))
#define REQUIRE_LT(a, b) REQUIRE((a) < (b))
#define REQUIRE_LE(a, b) REQUIRE((a) <= (b))
#define REQUIRE_GT(a, b) REQUIRE((a) > (b))
#define REQUIRE_GE(a, b) REQUIRE((a) >= (b))
#define REQUIRE_TRUE(v) REQUIRE((v))
#define REQUIRE_FALSE(v) REQUIRE(!(v))
#define REQUIRE_STREQ(a, b) REQUIRE(::rut::test::str_eq_safe((a), (b)))
#define REQUIRE_MSG(expr, msg)                               \
    do {                                                     \
        if (expr) {                                          \
            ::rut::test::add_test_count(_tc->checks_passed); \
        } else {                                             \
            RUT_TEST_REPORT_FAILURE("require", msg);         \
            return;                                          \
        }                                                    \
    } while (0)

#define EXPECT(expr) CHECK(expr)
#define EXPECT_EQ(a, b) CHECK_EQ((a), (b))
#define EXPECT_NE(a, b) CHECK_NE((a), (b))
#define EXPECT_GT(a, b) CHECK_GT((a), (b))
#define EXPECT_GE(a, b) CHECK_GE((a), (b))
#define EXPECT_LT(a, b) CHECK_LT((a), (b))
#define EXPECT_LE(a, b) CHECK_LE((a), (b))
#define EXPECT_TRUE(v) CHECK_TRUE(v)
#define EXPECT_FALSE(v) CHECK_FALSE(v)
#define EXPECT_STREQ(a, b) CHECK_STREQ((a), (b))
#define EXPECT_MSG(expr, msg) CHECK_MSG((expr), (msg))

#define ASSERT(expr) REQUIRE(expr)
#define ASSERT_EQ(a, b) REQUIRE_EQ((a), (b))
#define ASSERT_NE(a, b) REQUIRE_NE((a), (b))
#define ASSERT_GT(a, b) REQUIRE_GT((a), (b))
#define ASSERT_GE(a, b) REQUIRE_GE((a), (b))
#define ASSERT_LT(a, b) REQUIRE_LT((a), (b))
#define ASSERT_LE(a, b) REQUIRE_LE((a), (b))
#define ASSERT_TRUE(v) REQUIRE_TRUE(v)
#define ASSERT_FALSE(v) REQUIRE_FALSE(v)
#define ASSERT_STREQ(a, b) REQUIRE_STREQ((a), (b))
#define ASSERT_MSG(expr, msg) REQUIRE_MSG((expr), (msg))

#define FAIL(msg) REQUIRE_MSG(false, msg)

#define SKIP(msg)                       \
    do {                                \
        if (_tc->checks_failed == 0) {  \
            _tc->skipped = true;        \
            _tc->skip_reason = (msg);   \
        } else {                        \
            _tc->skipped = false;       \
            _tc->skip_reason = nullptr; \
        }                               \
        return;                         \
    } while (0)

// --- Test definition ---

#define TEST(suite, name)                                                                          \
    static void test_##suite##_##name(rut::test::TestCase*);                                       \
    static rut::test::TestCase tc_##suite##_##name = {                                             \
        #suite, #name, test_##suite##_##name, nullptr, 0, 0, nullptr, 0, nullptr, false, nullptr}; \
    __attribute__((constructor)) static void reg_##suite##_##name() {                              \
        rut::test::register_test(&tc_##suite##_##name);                                            \
    }                                                                                              \
    static void test_##suite##_##name([[maybe_unused]] rut::test::TestCase* _tc)

#define TEST_F(Suite, name)                                                                        \
    static void test_##Suite##_##name##_impl(Suite& self, rut::test::TestCase* _tc);               \
    static void test_##Suite##_##name(rut::test::TestCase* _tc);                                   \
    static rut::test::TestCase tc_##Suite##_##name = {                                             \
        #Suite, #name, test_##Suite##_##name, nullptr, 0, 0, nullptr, 0, nullptr, false, nullptr}; \
    __attribute__((constructor)) static void reg_##Suite##_##name() {                              \
        rut::test::register_test(&tc_##Suite##_##name);                                            \
    }                                                                                              \
    static void test_##Suite##_##name(rut::test::TestCase* _tc) {                                  \
        Suite self;                                                                                \
        self.SetUp();                                                                              \
        if (!_tc->skipped) {                                                                       \
            test_##Suite##_##name##_impl(self, _tc);                                               \
        }                                                                                          \
        self.TearDown();                                                                           \
    }                                                                                              \
    static void test_##Suite##_##name##_impl(Suite& self, [[maybe_unused]] rut::test::TestCase* _tc)

// --- Filter matching ---
// "timer"         → suite or name contains "timer"
// "timer.refresh" → suite contains "timer" AND name contains "refresh"

struct Filter {
    static constexpr int kMaxFilters = 8;
    static constexpr int kMaxTokenLen = 128;
    const char* suite_filter[kMaxFilters];
    const char* name_filter[kMaxFilters];
    char suite_storage[kMaxFilters][kMaxTokenLen];
    char name_storage[kMaxFilters][kMaxTokenLen];
    int filter_count;

    Filter() { clear(); }

    Filter(const Filter& other) { copy_from(other); }

    Filter& operator=(const Filter& other) {
        if (this != &other) copy_from(other);
        return *this;
    }

    void clear() {
        filter_count = 0;
        for (::safecpp::range_int<0, __int128_t{kMaxFilters} + 1> i; i < kMaxFilters; ++i) {
            suite_filter[i.index()] = nullptr;
            name_filter[i.index()] = nullptr;
            suite_storage[i.index()][0] = '\0';
            name_storage[i.index()][0] = '\0';
        }
    }

    void set_filter(
        int idx, const char* suite, size_t suite_len, const char* name, size_t name_len) {
        if (idx < 0 || idx >= kMaxFilters) return;
        suite_filter[idx] = store_token(suite_storage[idx], suite, suite_len);
        name_filter[idx] = store_token(name_storage[idx], name, name_len);
    }

    static const char* store_token(char (&dest)[kMaxTokenLen], const char* token, size_t length) {
        if (!token) {
            dest[0] = '\0';
            return nullptr;
        }
        constexpr size_t kMaxCopy = kMaxTokenLen - 1;
        const size_t copy_len = length < kMaxCopy ? length : kMaxCopy;
        if (copy_len != 0) __builtin_memcpy(dest, token, copy_len);
        dest[copy_len] = '\0';
        return dest;
    }

    void copy_from(const Filter& other) {
        filter_count = other.filter_count;
        for (::safecpp::range_int<0, __int128_t{kMaxFilters} + 1> i; i < kMaxFilters; ++i) {
            for (::safecpp::range_int<0, __int128_t{kMaxTokenLen} + 1> j; j < kMaxTokenLen; ++j) {
                suite_storage[i.index()][j.index()] = other.suite_storage[i.index()][j.index()];
                name_storage[i.index()][j.index()] = other.name_storage[i.index()][j.index()];
            }
            suite_filter[i.index()] =
                other.suite_filter[i.index()] ? suite_storage[i.index()] : nullptr;
            name_filter[i.index()] =
                other.name_filter[i.index()] ? name_storage[i.index()] : nullptr;
        }
    }

    bool token_match(const char* value, const char* token) const {
        if (!value || !token) return false;

        const char* end = token;
        const char* first_star = nullptr;
        const char* last_star = nullptr;
        safecpp::range_int<0, 3> star_count;
        for (; *end; ++end) {
            if (*end != '*') continue;
            if (!first_star) first_star = end;
            last_star = end;
            if (!star_count.try_set((star_count + safecpp::range_constant<1>()).value()))
                return false;
        }
        if (!first_star) return str_contains(value, token);
        if (token + 1 == end) return true;

        const bool kPrefixStar = first_star == token;
        const bool kSuffixStar = last_star + 1 == end;
        if (!kPrefixStar && !kSuffixStar) return false;
        if (star_count != (kPrefixStar && kSuffixStar ? 2 : 1)) return false;

        if (kPrefixStar && kSuffixStar) {
            char core[kMaxTokenLen];
            size_t interior = 0;
            if (safecpp::add_overflow(last_star - (token + 1), 0, &interior))
                test_arithmetic_failure();
            store_token(core, token + 1, interior);
            return str_contains(value, core);
        }

        if (kPrefixStar) {
            const char* suffix = token + 1;
            const size_t suffix_len = __builtin_strlen(suffix);
            size_t prefix_len = 0;
            if (safecpp::sub_overflow(__builtin_strlen(value), suffix_len, &prefix_len))
                return false;
            return str_eq(suffix, value + prefix_len);
        }

        for (; token != last_star; ++token, ++value)
            if (*token != *value) return false;
        return true;
    }

    bool matches(const TestCase* tc) const {
        if (filter_count == 0) return true;
        for (::safecpp::range_int<0, INT32_MAX + 1LL> i; i < filter_count; ++i) {
            const char* sf = suite_filter[i.index()];
            const char* nf = name_filter[i.index()];
            if (sf && nf) {
                if (token_match(tc->suite, sf) && token_match(tc->name, nf)) return true;
                continue;
            }
            const char* token = sf ? sf : nf;
            if (token_match(tc->suite, token) || token_match(tc->name, token)) return true;
        }
        return false;
    }
};

inline Filter parse_filter(const char* arg) {
    Filter filter;
    if (!arg) return filter;

    const char* start = arg;
    const char* split = nullptr;
    for (const char* cursor = arg; filter.filter_count < Filter::kMaxFilters; ++cursor) {
        if (*cursor == '.' && !split) split = cursor;
        if (*cursor != ',' && *cursor != '\0') continue;

        if (cursor != start) {
            size_t left_length = 0;
            if (split) {
                size_t right_length = 0;
                if (safecpp::add_overflow(split - start, 0, &left_length) ||
                    safecpp::add_overflow(cursor - (split + 1), 0, &right_length))
                    test_arithmetic_failure();
                filter.set_filter(filter.filter_count, start, left_length, split + 1, right_length);
            } else {
                if (safecpp::add_overflow(cursor - start, 0, &left_length))
                    test_arithmetic_failure();
                filter.set_filter(filter.filter_count, nullptr, 0, start, left_length);
            }
            add_test_count(filter.filter_count);
        }
        if (*cursor == '\0') break;
        start = cursor + 1;
        split = nullptr;
    }
    return filter;
}

inline Filter merge_filter(const Filter& a, const Filter& b) {
    Filter merged;
    const Filter* sources[] = {&a, &b};
    for (const Filter* source : sources) {
        for (::safecpp::range_int<0, INT32_MAX + 1LL> i;
             i < source->filter_count && merged.filter_count < Filter::kMaxFilters;
             ++i) {
            const char* sf = source->suite_filter[i.index()];
            const char* nf = source->name_filter[i.index()];
            merged.set_filter(merged.filter_count,
                              sf,
                              sf ? __builtin_strlen(sf) : 0,
                              nf,
                              nf ? __builtin_strlen(nf) : 0);
            add_test_count(merged.filter_count);
        }
    }
    return merged;
}

// --- Deterministic sharding ---
//
// Hash the exact bytes of "suite.name" using 32-bit FNV-1a.  Each char is
// treated as an unsigned byte and multiplication wraps modulo 2^32.

using ShardHash = uint32_t;  // RUT_32BIT: PROTOCOL FNV-1a digests must match CI shard selection.
inline ShardHash test_name_hash(const char* suite, const char* name) {
    safecpp::ModularBits<ShardHash> hash{UINT32_C(2166136261)};
    constexpr safecpp::ModularBits<ShardHash> kPrime{UINT32_C(16777619)};
    const char* parts[] = {suite, ".", name};
    for (const char* part : parts) {
        for (const char* cursor = part; *cursor; ++cursor) {
            const unsigned char value = *cursor;
            hash = (hash ^ safecpp::ModularBits<ShardHash>{value}) * kPrime;
        }
    }
    return hash.bits();
}

struct Shard {
    uint32_t index;
    uint32_t count;
    bool has_index;
    bool has_count;

    bool enabled() const { return has_index && has_count; }

    bool matches(const TestCase* tc) const {
        if (!enabled()) return true;
        decltype(count) partition = 0;
        return safecpp::try_unsigned_remainder(
                   test_name_hash(tc->suite, tc->name), count, &partition) &&
               partition == index;
    }
};

inline bool parse_uint32(const char* value, uint32_t* result) {
    if (!value || !*value) return false;
    uint32_t parsed = 0;
    for (const char* cursor = value; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return false;
        unsigned digit = 0;
        if (safecpp::sub_overflow(*cursor, '0', &digit) ||
            safecpp::mul_overflow(parsed, 10u, &parsed) || !safecpp::try_add_to(&parsed, digit))
            return false;
    }
    *result = parsed;
    return true;
}

inline bool selected(const TestCase* tc, const Filter& filter, const Shard& shard) {
    return filter.matches(tc) && shard.matches(tc);
}

inline int run_all(int argc = 0, char** argv = nullptr) {
    // Parse args
    bool list_only = false;
    bool ask_help = false;
    Filter filter{};
    Shard shard{0, 0, false, false};

    for (::safecpp::range_int<1, INT32_MAX + 1LL> i; i < argc; ++i) {
        if (str_eq(argv[i.index()], "-l") || str_eq(argv[i.index()], "--list")) {
            list_only = true;
        } else if (str_eq(argv[i.index()], "--help") || str_eq(argv[i.index()], "-h")) {
            ask_help = true;
        } else if (str_starts_with(argv[i.index()], "--filter=")) {
            filter = merge_filter(filter, parse_filter(argv[i.index()] + 9));
        } else if (str_starts_with(argv[i.index()], "--shard-index")) {
            if (shard.has_index || !str_starts_with(argv[i.index()], "--shard-index=") ||
                !parse_uint32(argv[i.index()] + 14, &shard.index)) {
                out("error: invalid --shard-index; expected --shard-index=N\n");
                return 2;
            }
            shard.has_index = true;
        } else if (str_starts_with(argv[i.index()], "--shard-count")) {
            if (shard.has_count || !str_starts_with(argv[i.index()], "--shard-count=") ||
                !parse_uint32(argv[i.index()] + 14, &shard.count)) {
                out("error: invalid --shard-count; expected --shard-count=N\n");
                return 2;
            }
            shard.has_count = true;
        } else {
            filter = merge_filter(filter, parse_filter(argv[i.index()]));
        }
    }

    if (shard.has_index != shard.has_count) {
        out("error: --shard-index and --shard-count must be specified together\n");
        return 2;
    }
    if (shard.enabled() && (shard.count == 0 || shard.index >= shard.count)) {
        out("error: shard count must be positive and shard index must be less than count\n");
        return 2;
    }

    if (ask_help) {
        out("Usage: ");
        out(argv[0]);
        out(" [options]\n");
        out("  -h, --help           print this message\n");
        out("  -l, --list           list matching tests and exit\n");
        out("  --filter=<expr>      allow-list filter by suite/name or suite.name\n");
        out("                       comma-separated, e.g. framework.aliases,math.*\n");
        out("  --shard-index=N      zero-based deterministic shard index\n");
        out("  --shard-count=N      positive deterministic shard count (paired with index)\n");
        out("  <expr>               filter by suite/name or suite.name\n");
        return 0;
    }

    // List mode
    if (list_only) {
        for (TestCase* tc = g_head; tc; tc = tc->next) {
            if (selected(tc, filter, shard)) {
                out(tc->suite);
                out(".");
                out(tc->name);
                out("\n");
            }
        }
        return 0;
    }

    // Run
    int total_pass = 0;
    int total_fail = 0;
    int total_skip = 0;
    int total_checks = 0;
    int total_check_fail = 0;
    const char* prev_suite = nullptr;

    for (TestCase* tc = g_head; tc; tc = tc->next) {
        if (!selected(tc, filter, shard)) {
            add_test_count(total_skip);
            continue;
        }

        if (str_starts_with(tc->name, "DISABLED_")) {
            tc->skipped = true;
            tc->skip_reason = "disabled";
        } else {
            tc->skipped = false;
            tc->skip_reason = nullptr;
        }

        // Suite header
        if (!prev_suite || !str_eq(prev_suite, tc->suite)) {
            out("=== ");
            out(tc->suite);
            out(" ===\n");
            prev_suite = tc->suite;
        }

        tc->checks_passed = 0;
        tc->checks_failed = 0;
        tc->fail_file = nullptr;
        tc->fail_line = 0;
        tc->fail_expr = nullptr;
        tc->external_failure[0] = '\0';
        if (!str_starts_with(tc->name, "DISABLED_")) tc->skip_reason = nullptr;

        if (!tc->skipped) {
            out("RUN: ");
            out(tc->suite);
            out(".");
            out(tc->name);
            out("\n");
            g_current_test_case = tc;
            tc->fn(tc);
            g_current_test_case = nullptr;
        }
        add_test_count(total_checks, tc->checks_passed);
        add_test_count(total_check_fail, tc->checks_failed);
        add_test_count(total_checks, tc->checks_failed);

        if (tc->skipped) {
            out("  SKIP: ");
            out(tc->name);
            if (tc->skip_reason) {
                out(" (");
                out(tc->skip_reason);
                out(")");
            }
            out("\n");
            add_test_count(total_skip);
        } else if (tc->checks_failed == 0) {
            out("  PASS: ");
            out(tc->name);
            out("\n");
            add_test_count(total_pass);
        } else {
            out("  FAIL: ");
            out(tc->name);
            if (tc->fail_file) {
                out(" (");
                out(tc->fail_file);
                out(":");
                out_int(tc->fail_line);
                out(": ");
                out(tc->fail_expr);
                out(")");
            }
            out("\n");
            add_test_count(total_fail);
        }
    }

    out("\n");
    out_int(total_pass);
    out(" passed, ");
    out_int(total_fail);
    out(" failed, ");
    out_int(total_checks);
    out(" checks, ");
    out_int(total_check_fail);
    out(" failed checks");
    if (total_skip > 0) {
        out(", ");
        out_int(total_skip);
        out(" skipped");
    }
    out("\n");

    return total_fail > 0 ? 1 : 0;
}

}  // namespace rut::test
