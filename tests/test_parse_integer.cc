#include "rut/common/http_query.h"
#include "rut/runtime/parse_integer.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

#include <string.h>
#include <sys/mman.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <unistd.h>

using namespace rut;

namespace {
// Independent per-digit cutoff oracle: no length specialization or packed arithmetic.
bool reference(Str text, bool wide, i64& output) {
    if (!text.ptr || text.len.value() <= 0) return false;
    i64 i = 0;
    const bool negative = text.ptr[0] == '-';
    if (negative || text.ptr[0] == '+') test::add_test_count(i);
    if (i == text.len.value()) return false;
    const u64 limit =
        test::checked_test_sum<u64>(wide ? 9223372036854775807ULL : 2147483647ULL, negative);
    u64 value = 0;
    for (; i < text.len.value(); test::add_test_count(i)) {
        const char c = text.ptr[i];
        if (c < '0' || c > '9') return false;
        const auto digit = test::checked_test_difference<u8>(c, '0');
        const auto cutoff = divide_const<10u>(test::checked_test_difference<u64>(limit, digit));
        if (value > cutoff || mul_overflow(value, 10u, &value) || !try_add_to(&value, digit))
            return false;
    }
    i64 result = 0;
    if (negative ? sub_overflow(0, value, &result) : add_overflow(value, 0, &result)) return false;
    output = result;
    return true;
}
void compare(rut::test::TestCase* _tc, Str text) {
    const bool widths[] = {false, true};
    for (bool wide : widths) {
        i64 expected = 123;
        i64 actual = 123;
        const bool valid = reference(text, wide, expected);
        CHECK_EQ(wide ? parse_integer<true>(text, &actual) : parse_integer<false>(text, &actual),
                 valid);
        CHECK_EQ(actual, expected);
        actual = 123;
        CHECK_EQ(wide ? parse_integer64(text, &actual) : parse_integer32(text, &actual), valid);
        CHECK_EQ(actual, expected);
    }
}
}  // namespace

TEST(parse_integer, strict_decimal_contract_and_signed_boundaries) {
    const Str cases[] = {lit_str(""),
                         lit_str("0"),
                         lit_str("+0"),
                         lit_str("-0"),
                         lit_str("42"),
                         lit_str("-42"),
                         lit_str("+42"),
                         lit_str("0000042"),
                         lit_str("2147483647"),
                         lit_str("2147483648"),
                         lit_str("-2147483648"),
                         lit_str("-2147483649"),
                         lit_str("9223372036854775807"),
                         lit_str("9223372036854775808"),
                         lit_str("-9223372036854775808"),
                         lit_str("-9223372036854775809"),
                         lit_str("18446744073709551615"),
                         lit_str("+"),
                         lit_str("-"),
                         lit_str("++1"),
                         lit_str("--1"),
                         lit_str("1.0"),
                         lit_str("1e2"),
                         lit_str("0x10"),
                         lit_str(" 42"),
                         lit_str("42 "),
                         lit_str("42\r\n"),
                         lit_str("4\0"),
                         lit_str("４２"),
                         lit_str("99999999"),
                         lit_str("100000000"),
                         lit_str("123456789012"),
                         lit_str("00000000000000000000000000000000000000000000000042"),
                         lit_str("-00000000000000000000000000000000000000000000000000"),
                         lit_str("0000000000000000000000000000000000000000000000000x")};
    for (const auto text : cases) compare(_tc, text);
    compare(_tc, {nullptr, 0});
    compare(_tc, {nullptr, 20});
    i64 value = 0;
    CHECK(parse_integer<false>(lit_str("-2147483648"), &value));
    CHECK_EQ(value, -2147483648LL);
    CHECK_FALSE(parse_integer<false>(lit_str("2147483648"), &value));
    CHECK_EQ(value, -2147483648LL);
    CHECK(parse_integer<true>(lit_str("-9223372036854775808"), &value));
    CHECK_EQ(value, (-9223372036854775807LL - 1));
}

TEST(parse_integer, packed_digits_match_cutoff_oracle) {
    char text[160];
    for (const auto number : ::safecpp::checked_index_range<10000>::constant<10000>()) {
        unsigned n = number.to<unsigned>();
        for (range_int<0, 5> j = range_constant<4>(); j != 0;) {
            j = j.max(range_constant<1>()) - range_constant<1>();
            text[j.index()] = test::checked_test_sum<char>('0', remainder_const<10u>(n));
            n = divide_const<10>(n);
        }
        compare(_tc, {text, 4});
        memcpy(text + 4, "1234", 4);
        compare(_tc, {text, 8});
    }
    const Str bases[] = {lit_str("12345678"),
                         lit_str("123456789012"),
                         lit_str("1234567890123456"),
                         lit_str("1234567890123456789")};
    const u64 high_bit_words[] = {u64{1} << 63, UINT64_MAX, 0x8030303030303030ULL};
    char high_bit_bytes[sizeof(u64)];
    for (const u64 word : high_bit_words) {
        memcpy(high_bit_bytes, &word, sizeof(high_bit_bytes));
        compare(_tc, {high_bit_bytes, sizeof(high_bit_bytes)});
    }
    for (const auto base : bases) {
        memcpy(text, base.ptr, base.len.value());
        for (::safecpp::range_int<0> i; i < base.len.value(); ++i) {
            for (const auto byte : ::safecpp::checked_index_range<256>::constant<256>()) {
                text[i.index()] = ::rut::test::pattern_char(byte.to<unsigned>());
                compare(_tc, {text, base.len.value()});
            }
            text[i.index()] = base.ptr[i.index()];
        }
    }
    ModularBits<u64> random{0x937bf093d28e1f3bULL};
    const auto next = [&] {
        random ^= random.shift_left<13>();
        random ^= random.shift_right<7>();
        random ^= random.shift_left<17>();
        return random.bits();
    };
    for (::safecpp::range_int<0, 40001> trial; trial < 40000; ++trial) {
        const auto length = remainder_const<sizeof(text)>(next());
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < length; ++i) {
            const u64 bits = next();
            if (remainder_const<3>(trial.to<unsigned>())) {
                text[i.index()] = test::checked_test_sum<char>('0', remainder_const<10u>(bits));
            } else {
                const u8 byte = test::checked_test_integer<u8>(bits & 255u);
                __builtin_memcpy(text + i.to<unsigned>(), &byte, sizeof(byte));
            }
        }
        if (length && remainder_const<4>(trial.to<unsigned>()) == 0)
            text[0] = remainder_const<8>(trial.to<unsigned>()) ? '+' : '-';
        compare(_tc, {text, length});
    }
}

TEST(parse_integer, spans_can_end_at_an_unreadable_page) {
    const long page_result = sysconf(_SC_PAGESIZE);
    REQUIRE_GT(page_result, 0);
    const size_t page = test::checked_test_integer<size_t>(page_result);
    const auto mapped = test::checked_test_product<size_t>(page, 2u);
    void* mapping =
        mmap(nullptr, mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(mapping != MAP_FAILED);
    char* end = reinterpret_cast<char*>(mapping) + page;
    REQUIRE_EQ(mprotect(end, page, PROT_NONE), 0);
    for (::safecpp::range_int<0, 129> length; length < 128; ++length) {
        char* data = end - length.to<unsigned>();
        memset(data, '1', length.to<unsigned>());
        compare(_tc, {data, length.to<unsigned>()});
        memset(data, '0', length.to<unsigned>());
        compare(_tc, {data, length.to<unsigned>()});
        if (length.to<unsigned>()) {
            data[0] = '-';
            compare(_tc, {data, length.to<unsigned>()});
        }
    }
    CHECK_EQ(munmap(mapping, mapped), 0);
}

TEST(parse_integer, wide_span_length_is_not_truncated_before_validation) {
    const size_t length = size_t{UINT32_MAX} + 2;
    constexpr i64 text_length = i64{UINT32_MAX} + 2;
    void* mapping =
        mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(mapping != MAP_FAILED);
    char* data = ::new (mapping) char[length];
    data[0] = '7';
    data[1] = 'x';
    const Str wide{data, text_length};
    for (const auto mode : ::safecpp::checked_index_range<2>::constant<2>()) {
        const bool is_wide = mode.to<unsigned>() != 0;
        i64 output = 123;
        const bool parsed =
            is_wide ? parse_integer<true>(wide, &output) : parse_integer<false>(wide, &output);
        CHECK_FALSE(parsed);
        CHECK_EQ(output, 123);
    }
    i64 output = 123;
    CHECK_FALSE(parse_integer32(wide, &output));
    CHECK_EQ(output, 123);
    CHECK_FALSE(parse_integer64(wide, &output));
    CHECK_EQ(output, 123);
    CHECK_EQ(munmap(mapping, length), 0);
}

#ifdef __linux__
TEST(parse_integer, wide_leading_zero_span_preserves_i64_length) {
    constexpr size_t kChunk = 4 * 1024 * 1024;
    constexpr size_t kLength = size_t{UINT32_MAX} + 2;
    const long page_result = sysconf(_SC_PAGESIZE);
    REQUIRE(page_result > 0);
    const size_t page = range_int{page_result}.max(range_int<0, 1>{}).to_u64();
    const size_t rounded =
        test::checked_test_sum<size_t>(kLength, test::checked_test_difference<size_t>(page, 1u));
    size_t pages = 0;
    REQUIRE(safecpp::try_unsigned_divide(rounded, page, &pages));
    const size_t mapped = test::checked_test_product<size_t>(pages, page);
    const long fd_result = syscall(SYS_memfd_create, "rut-parser-wide-test", 0);
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_fd;
    REQUIRE(bounded_fd.try_set(fd_result));
    const int fd = bounded_fd.to<i32>();
    REQUIRE_EQ(ftruncate(fd, kChunk), 0);
    void* source = mmap(nullptr, kChunk, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(source != MAP_FAILED);
    memset(source, '0', kChunk);
    void* reserved = mmap(nullptr, mapped, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(reserved != MAP_FAILED);
    char* region = reinterpret_cast<char*>(reserved);
    size_t offset = 0;
    size_t remaining = mapped;
    while (remaining >= kChunk) {
        REQUIRE(mmap(region + offset, kChunk, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0) !=
                MAP_FAILED);
        test::add_test_count(offset, kChunk);
        test::subtract_test_count(remaining, kChunk);
    }
    REQUIRE(mmap(region + offset,
                 remaining,
                 PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                 -1,
                 0) != MAP_FAILED);
    memset(region + offset, '0', remaining);
    region[kLength - 1] = '1';
    i64 output = 99;
    CHECK(parse_integer<true>({region, i64{UINT32_MAX} + 2}, &output));
    CHECK_EQ(output, 1);
    CHECK(http_query_name_valid({region, i64{UINT32_MAX} + 2}));
    region[kLength - 1] = '&';
    CHECK_FALSE(http_query_name_valid({region, i64{UINT32_MAX} + 2}));
    CHECK_EQ(munmap(region, mapped), 0);
    CHECK_EQ(munmap(source, kChunk), 0);
    CHECK_EQ(close(fd), 0);
}
#endif

TEST(parse_integer, query_name_single_byte_boundaries) {
    const char ordinary[] = {'a'};
    const char illegal[] = {'&'};
    CHECK(http_query_name_valid({ordinary, StrLength::constant<1>()}));
    CHECK_FALSE(http_query_name_valid({illegal, StrLength::constant<1>()}));
}

TEST(parse_integer, malformed_lengths_fail_before_access) {
    i64 output = 123;
    CHECK_EQ(output, 123);
    CHECK_FALSE(parse_integer<true>(lit_str("1"), nullptr));
    CHECK_EQ(output, 123);
}

int main(int argc, char** argv) {
    rut::test::out("Integer parser architecture: ");
    rut::test::out(parse_integer_arch());
    rut::test::out("\n");
    return rut::test::run_all(argc, argv);
}
