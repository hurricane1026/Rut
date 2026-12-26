// See docs/parse-integers.md for standalone per-ISA builds.
// CSV: corpus, implementation, best ns/call (five trials), consumed checksum.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/integer_conversion.h"
#include "rut/runtime/parse_integer.h"
#include "safecpp/checked_index_range.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct Entry {
    char text[160];
    uint32_t len;
};
static Entry entries[4096];
static uint64_t random_state = 0x123456789abcdef;
static uint64_t rng() {
    rut::ModularBits<uint64_t> state{random_state};
    state = state ^ state.shift_left<13>();
    state = state ^ state.shift_right<7>();
    state = state ^ state.shift_left<17>();
    random_state = state.bits();
    return random_state;
}
template <bool Wide>
static constexpr uint64_t magnitude_limit(bool negative) {
    if constexpr (Wide) return negative ? 9223372036854775808ULL : 9223372036854775807ULL;
    return negative ? 2147483648ULL : 2147483647ULL;
}
template <bool Wide>
static bool finish(uint64_t n, bool negative, int64_t* result) {
    const uint64_t limit = magnitude_limit<Wide>(negative);
    if (n > limit) return false;
    return rut::try_signed_magnitude(n, negative, result);
}
template <bool Wide>
__attribute__((noinline)) static bool scalar(const char* p, uint32_t len, int64_t* result) {
    if (!len) return false;
    bool negative = *p == '-';
    if (negative || *p == '+') {
        if (!rut::try_subtract_from(&len, 1u) || len == 0) return false;
        ++p;
    }
    uint64_t n = 0;
    const uint64_t limit = magnitude_limit<Wide>(negative);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < len; ++i) {
        unsigned digit = 0;
        if (rut::sub_overflow(rut::byte_value(p[i.index()]), '0', &digit) || digit > 9 ||
            rut::mul_overflow(n, 10u, &n) || !rut::try_add_to(&n, digit) || n > limit)
            return false;
    }
    return finish<Wide>(n, negative, result);
}
template <bool Wide>
__attribute__((noinline)) static bool parse(const char* data, uint32_t length, int64_t* value) {
    return rut::parse_integer<Wide>({data, length}, value);
}
template <bool Wide>
__attribute__((noinline)) static bool selected(const char* data, uint32_t length, int64_t* value) {
    if constexpr (Wide) return rut::parse_integer64({data, length}, value);
    return rut::parse_integer32({data, length}, value);
}
static double now() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const double seconds = ts.tv_sec;
    const double nanos = ts.tv_nsec;
    return seconds + nanos * 1e-9;
}
int main() {
    using Fn = bool (*)(const char*, uint32_t, int64_t*);
    const bool widths[] = {false, true};
    for (bool wide : widths) {
        random_state = 0x123456789abcdef;
        Fn functions[] = {wide ? scalar<true> : scalar<false>,
                          wide ? parse<true> : parse<false>,
                          wide ? selected<true> : selected<false>};
        const char* names[] = {"scalar_cutoff", "portable_swar", rut::parse_integer_arch()};
        const char* sets[] = {
            "short_1_3", "i32_8_10", "i64_16_19", "mixed_1_19", "malformed", "leading_zeros"};
        for (const auto set : ::safecpp::checked_index_range<6>::constant<6>()) {
            for (auto& e : entries) {
                uint64_t value = rut::shift_right_bits<1>(rng());
                if (set.to<unsigned>() == 0) value = rut::remainder_const<1000>(value);
                if (set.to<unsigned>() == 1)
                    value = (::rut::range_constant<10000000>() +
                             ::rut::bounded_remainder<2137483648ULL>(value))
                                .to_u64();
                if (set.to<unsigned>() == 2)
                    value = (::rut::range_constant<1000000000000000ULL>() +
                             ::rut::bounded_remainder<9222372036854775808ULL>(value))
                                .to_u64();
                if (set.to<unsigned>() == 3) {
                    const auto digits =
                        rut::bounded_remainder<19>(rng()) + rut::range_constant<1>();
                    uint64_t scale = 1;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < digits.value(); ++i)
                        if (rut::mul_overflow(scale, 10u, &scale)) return 1;
                    if (!safecpp::try_unsigned_remainder(value, scale, &value)) return 1;
                }
                bool neg = rut::remainder_const<4>(rng()) == 0;
                int count =
                    snprintf(e.text, sizeof(e.text), "%s%" PRIu64 "", neg ? "-" : "", value);
                rut::range_int<0, sizeof(Entry::text)> length;
                if (!length.try_set(count)) return 1;
                e.len = length.to<decltype(e.len)>();
                if (set.to<unsigned>() == 4) {
                    const char* bad[] = {"",
                                         "+",
                                         "-",
                                         " 123",
                                         "123 ",
                                         "12x34",
                                         "123\r\n",
                                         "9223372036854775808",
                                         "-9223372036854775809",
                                         "1.0",
                                         "--1",
                                         "+-1",
                                         "123e4"};
                    const char* text =
                        rut::bounded_remainder<sizeof(bad) / sizeof(bad[0])>(rng()).at(bad);
                    if (!length.try_set(strlen(text))) return 1;
                    e.len = length.to<decltype(e.len)>();
                    memcpy(e.text, text, e.len);
                }
                if (set.to<unsigned>() == 5) {
                    const auto len = rut::range_constant<8>() + rut::bounded_remainder<120>(rng());
                    e.len = len.to<decltype(e.len)>();
                    memset(e.text, '0', e.len);
                    (len - rut::range_constant<1>()).at(e.text) =
                        (rut::range_int<'1', '2'>{} + rut::bounded_remainder<9>(rng()))
                            .to<rut::i8>();
                }
            }
            for (auto& e : entries) {
                int64_t expected = 0;
                bool ok = functions[0](e.text, e.len, &expected);
                for (auto f : functions) {
                    int64_t actual = 0;
                    bool got = f(e.text, e.len, &actual);
                    if (got != ok || (got && actual != expected)) {
                        fprintf(stderr,
                                "mismatch set=%u text=%.*s\n",
                                set.to<unsigned>(),
                                e.len,
                                e.text);
                        return 1;
                    }
                }
            }
            for (const auto which : ::safecpp::checked_index_range<3>::constant<3>()) {
                double best = 1e10;
                uint64_t checksum = 0;
                for ([[maybe_unused]] const auto trial :
                     ::safecpp::checked_index_range<5>::constant<5>()) {
                    double start = now();
                    for ([[maybe_unused]] const auto repeat :
                         ::safecpp::checked_index_range<512>::constant<512>())
                        for (auto& e : entries) {
                            int64_t value = 0;
                            bool ok = functions[which.index()](e.text, e.len, &value);
                            // Negative values contribute modulo 2^64 to the checksum.
                            checksum = (rut::ModularBits<uint64_t>{checksum} +
                                        rut::ModularBits<uint64_t>{
                                            __builtin_bit_cast(uint64_t, ok ? value : int64_t{13})})
                                           .bits();
                        }
                    double elapsed = now() - start;
                    if (elapsed < best) best = elapsed;
                }
                printf("%u,%s,%s,%.3f,%" PRIu64 "\n",
                       wide ? 64u : 32u,
                       sets[set.index()],
                       names[which.index()],
                       best * 1e9 / (512 * 4096),
                       checksum);
            }
        }
    }
}
