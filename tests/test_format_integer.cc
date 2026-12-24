#include "rut/runtime/format_integer.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/modular_int.h"
#include "test.h"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

using namespace rut;
namespace {
static_assert(kFormatIntegerBufferSize == 20);
static_assert(kWideFormatIntegerBufferSize == 40);

void compare(rut::test::TestCase* _tc, i64 value) {
    char scratch[20];
    memset(scratch, 0x5a, sizeof(scratch));
    char expected[32];
    const int kLength = snprintf(expected, sizeof(expected), "%lld", static_cast<long long>(value));
    const Str kActual = format_integer(value, scratch);
    CHECK(kLength > 0);
    CHECK_EQ(kActual.len.value(), kLength);
    CHECK(kActual.ptr >= scratch && kActual.ptr + kActual.len.value() == scratch + sizeof(scratch));
    CHECK_EQ(memcmp(kActual.ptr, expected, kActual.len.value()), 0);
    for (const char* p = scratch; p < kActual.ptr; ++p) CHECK_EQ(*p, 0x5a);
}
}  // namespace

TEST(format_integer, canonical_decimal_and_signed_limits) {
    const i64 kValues[] = {0,
                           1,
                           -1,
                           9,
                           -9,
                           10,
                           -10,
                           99,
                           -99,
                           100,
                           -100,
                           2147483647LL,
                           -2147483648LL,
                           9223372036854775807LL,
                           -9223372036854775807LL - 1};
    for (i64 value : kValues) compare(_tc, value);
    const i64 kOffsets[] = {-1, 0, 1};
    for (range_int<0, INT64_MAX> power = range_constant<10>(); power <= 1000000000000000000LL;) {
        for (i64 offset : kOffsets) {
            compare(_tc, test::checked_test_sum<i64>(power.value(), offset));
            compare(_tc, test::checked_test_difference<i64>(offset, power.value()));
        }
        if (power == 1000000000000000000LL) break;
        if (!power.try_set(test::checked_test_product<i64>(power.value(), 10)))
            test::test_arithmetic_failure();
    }
    safecpp::ModularBits<u64> state{1048};
    for ([[maybe_unused]] const auto i :
         ::safecpp::checked_index_range<100000>::constant<100000>()) {
        state ^= state.shift_left<13>();
        state ^= state.shift_right<7>();
        state ^= state.shift_left<17>();
        const u64 bits = state.bits();
        i64 value;
        memcpy(&value, &bits, sizeof(value));
        compare(_tc, value);
    }
    for (const auto value : ::safecpp::checked_index_range<100>::constant<100>())
        compare(_tc, value.value());
    for (::safecpp::range_int<100, 201> value; value < 200; ++value) compare(_tc, value.value());
    for (::safecpp::range_int<-200, -99> value = ::safecpp::range_constant<-100>(); value > -200;
         --value)
        compare(_tc, value.value());
}

TEST(format_integer, unsigned_decimal_full_domain_and_tail_canaries) {
    struct Holder {
        char before;
        char buffer[kFormatIntegerBufferSize];
        char after;
    } holder{};
    holder.before = 'L';
    holder.after = 'R';
    struct Case {
        u64 value;
        const char* expected;
    };
    const Case cases[] = {{0, "0"}, {9, "9"}, {10, "10"}, {UINT64_MAX, "18446744073709551615"}};
    for (const Case& test : cases) {
        memset(holder.buffer, 0x5a, sizeof(holder.buffer));
        const Str actual = format_unsigned_integer(test.value, holder.buffer);
        const auto expected_len = strlen(test.expected);
        CHECK_EQ(actual.len.to_u64(), expected_len);
        CHECK_EQ(memcmp(actual.ptr, test.expected, actual.len.value()), 0);
        CHECK(actual.ptr + actual.len.value() == holder.buffer + sizeof(holder.buffer));
        for (const char* p = holder.buffer; p != actual.ptr; ++p) CHECK_EQ(*p, 0x5a);
        CHECK_EQ(holder.before, 'L');
        CHECK_EQ(holder.after, 'R');
    }
}

TEST(format_integer, wide_signed_limits_and_member_canaries) {
    constexpr __int128_t kHigh = __int128_t{1} << 126;
    constexpr __int128_t kMax = kHigh + (kHigh - 1);
    const __int128 kMin = -kMax - 1;
    const char kMaxText[] = "170141183460469231731687303715884105727";
    const char kMinText[] = "-170141183460469231731687303715884105728";
    struct Holder {
        char before;
        char buffer[kWideFormatIntegerBufferSize];
        char after;
    } holder{};
    holder.before = 'L';
    holder.after = 'R';
    auto check = [&](const __int128 value, const char* expected) {
        memset(holder.buffer, 0x5a, sizeof(holder.buffer));
        const Str actual = format_integer_wide(value, holder.buffer);
        const auto expected_len = strlen(expected);
        REQUIRE_EQ(actual.len.to_u64(), expected_len);
        REQUIRE(actual.ptr == holder.buffer + sizeof(holder.buffer) - expected_len);
        CHECK_EQ(__builtin_memcmp(actual.ptr, expected, actual.len.value()), 0);
        for (const char* p = holder.buffer; p != actual.ptr; ++p) CHECK_EQ(*p, 0x5a);
        CHECK_EQ(holder.before, 'L');
        CHECK_EQ(holder.after, 'R');
    };
    check(kMax, kMaxText);
    check(kMin, kMinText);
    check(0, "0");
    check(1, "1");
    check(-1, "-1");
    check(9, "9");
    check(-9, "-9");
    check(10, "10");
    check(-10, "-10");
    check(99, "99");
    check(-99, "-99");
    check(100, "100");
    check(-100, "-100");
    constexpr __int128 kBase = 1'000'000'000'000'000'000;
    constexpr __int128 kBaseSquared = kBase * kBase;
    check(kBase - 1, "999999999999999999");
    check(kBase, "1000000000000000000");
    check(kBase + 1, "1000000000000000001");
    check(-kBase + 1, "-999999999999999999");
    check(-kBase, "-1000000000000000000");
    check(-kBase - 1, "-1000000000000000001");
    check(kBaseSquared - 1, "999999999999999999999999999999999999");
    check(kBaseSquared, "1000000000000000000000000000000000000");
    check(kBaseSquared + 1, "1000000000000000000000000000000000001");
    check(-kBaseSquared + 1, "-999999999999999999999999999999999999");
    check(-kBaseSquared, "-1000000000000000000000000000000000000");
    check(-kBaseSquared - 1, "-1000000000000000000000000000000000001");
    check(kBaseSquared + 2 * kBase + 3, "1000000000000000002000000000000000003");
    check(-kBaseSquared - 2 * kBase - 3, "-1000000000000000002000000000000000003");
}

TEST(format_integer, member_canaries_and_pair_boundaries) {
    struct Holder {
        char before;
        char buffer[kFormatIntegerBufferSize];
        char after;
    } holder{};
    holder.before = 'L';
    holder.after = 'R';
    for (const auto value : ::safecpp::checked_index_range<100>::constant<100>()) {
        __builtin_memset(holder.buffer, 0x5a, sizeof(holder.buffer));
        const Str actual = format_integer(value.value(), holder.buffer);
        CHECK_EQ(actual.len.value(), value.value() < 10 ? 1 : 2);
        CHECK(actual.ptr + actual.len.value() == holder.buffer + sizeof(holder.buffer));
        CHECK_EQ(holder.before, 'L');
        CHECK_EQ(holder.after, 'R');
    }
}

TEST(format_integer, scratch_can_end_at_an_unreadable_page) {
    const long page_result = sysconf(_SC_PAGESIZE);
    REQUIRE_GT(page_result, 0);
    const size_t kPage = test::checked_test_integer<size_t>(page_result);
    const size_t mapped = test::checked_test_product<size_t>(kPage, 2u);
    auto* memory = reinterpret_cast<char*>(
        mmap(nullptr, mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(memory != MAP_FAILED);
    REQUIRE_EQ(mprotect(memory + kPage, kPage, PROT_NONE), 0);
    auto& scratch = *reinterpret_cast<char (*)[20]>(memory + kPage - 20);
    auto& wide_scratch = *reinterpret_cast<char (*)[40]>(memory + kPage - 40);
    const i64 kValues[] = {0, 123, -123, 9223372036854775807LL, -9223372036854775807LL - 1};
    for (i64 value : kValues) {
        memset(memory, 0x5a, kPage);
        const Str kActual = format_integer(value, scratch);
        char expected[32];
        const int kLength =
            snprintf(expected, sizeof(expected), "%lld", static_cast<long long>(value));
        CHECK_EQ(kActual.len.value(), kLength);
        CHECK_EQ(memcmp(kActual.ptr, expected, kActual.len.value()), 0);
        CHECK_EQ(memory[test::checked_test_difference<size_t>(kPage, 21u)], 0x5a);
    }
    constexpr __int128_t kHigh = __int128_t{1} << 126;
    constexpr __int128_t kWideMax = kHigh + (kHigh - 1);
    const __int128 kWideMin = -kWideMax - 1;
    const __int128 kWideValues[] = {0, 123, -123, kWideMax, kWideMin};
    for (const __int128 value : kWideValues) {
        memset(memory, 0x5a, kPage);
        const Str actual = format_integer_wide(value, wide_scratch);
        CHECK(actual.ptr + actual.len.value() == wide_scratch + sizeof(wide_scratch));
        CHECK_EQ(memory[test::checked_test_difference<size_t>(kPage, 41u)], 0x5a);
    }
    CHECK_EQ(munmap(memory, mapped), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
