#include "safecpp/range_int.h"

#include <stdio.h>
#include <stdlib.h>

using namespace safecpp;

namespace {

#define EXPECT(expr)                                                                               \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "%d: %s\n", __LINE__, #expr);                                          \
            abort();                                                                               \
        }                                                                                          \
    } while (false)

constexpr bool unsigned_abi_conversion_checks() {
    unsigned int narrow = 17;
    range_int<-1, 2> signed_value;
    if (signed_value.try_to_unsigned(&narrow) || narrow != 17)
        return false;
    if (!signed_value.try_set(1) || !signed_value.try_to_unsigned(&narrow) || narrow != 1)
        return false;
    range_int<0> wide;
    if (!wide.try_set(UINT32_MAX) || !wide.try_to_unsigned(&narrow) || narrow != UINT32_MAX)
        return false;
    const auto above_u32 = range_int{UINT32_MAX} + range_int<1, 2>{};
    if (!wide.try_set(above_u32.value()))
        return false;
    if (wide.try_to_unsigned(&narrow) || narrow != UINT32_MAX)
        return false;
    unsigned long long large = 0;
    return wide.try_to_unsigned(&large) && large == (1ULL << 32);
}
static_assert(unsigned_abi_conversion_checks());

static_assert([] {
    range_int<0, 8> length;
    if (!length.try_set(size_t{7}))
        return false;
    return !length.try_set(SIZE_MAX) && length == size_t{7};
}());

static_assert(__is_same(decltype(range_constant<-7>()), range_int<-7, -6>));
static_assert(__is_same(decltype(range_constant<0>()), range_int<0, 1>));
static_assert(__is_same(decltype(range_constant<INT64_MAX>()),
                        range_int<INT64_MAX, kI64ExclusiveEnd>));
static_assert(range_constant<42>().value() == 42);
static_assert((range_constant<-7>() + range_constant<42>()).value() == 35);
static_assert(range_constant<INT64_MAX>().value() == INT64_MAX);

template <i64 Alignment, typename T>
concept CanAlignUp = requires(T value) { align_up<Alignment>(value); };

static_assert(CanAlignUp<1, range_int<0>>);
static_assert(CanAlignUp<3, range_int<0, kI64ExclusiveEnd - 2>>);
static_assert(!CanAlignUp<0, range_int<0>>);
static_assert(!CanAlignUp<-1, range_int<0>>);
static_assert(!CanAlignUp<INT64_MIN, range_int<0>>);
static_assert(!CanAlignUp<3, range_int<-1, 10>>);
static_assert(!CanAlignUp<3, range_int<0, kI64ExclusiveEnd - 1>>);
static_assert(align_up<3>(range_int<0, 1>{}).value() == 0);
static_assert(align_up<3>(range_int<3, 4>{}).value() == 3);
static_assert(align_up<3>(range_int<4, 5>{}).value() == 6);
static_assert(align_up<8>(range_int<INT64_MAX - 7, INT64_MAX - 6>{}).value() == INT64_MAX - 7);

template <typename Destination, typename Value, typename Limit>
concept CanSetAtMost = requires(Destination destination, Value value, Limit limit) {
    destination.try_set_at_most(value, limit);
};
static_assert(CanSetAtMost<range_int<0, 11>, range_int<0, 21>, range_int<0, 11>>);
static_assert(!CanSetAtMost<range_int<0, 11>, range_int<-1, 21>, range_int<0, 11>>);
static_assert(!CanSetAtMost<range_int<0, 11>, range_int<0, 21>, range_int<0, 12>>);

constexpr bool bounded_limit_set_checks() {
    range_int<0, 11> result;
    if (!result.try_set(7))
        return false;
    range_int<0, 21> value;
    if (!value.try_set(8))
        return false;
    if (result.try_set_at_most(value, range_int<6, 7>{}))
        return false;
    if (result.value() != 7)
        return false;
    if (result.try_set_at_most(range_int<8, 10>{}, range_int<0, 8>{}))
        return false;
    if (result.value() != 7)
        return false;
    if (!result.try_set_at_most(range_int<3, 5>{}, range_int<4, 7>{}))
        return false;
    if (result.value() != 3)
        return false;
    if (!value.try_set(6))
        return false;
    if (!result.try_set_at_most(value, range_int<6, 7>{}))
        return false;
    return result.value() == 6;
}
static_assert(bounded_limit_set_checks());

// 4-byte compact storage (`range_u32`, `range_i32`, `range_int<..., Storage>`) checks.
static_assert(sizeof(range_u32<0, (i64{1} << 31)>) == 4);
static_assert(sizeof(range_i32<0, (i64{1} << 31)>) == 4);
static_assert(sizeof(range_u32<0>) == 4);
static_assert(sizeof(range_i32<INT32_MIN>) == 4);
static_assert(sizeof(range_int<0, 16, u8>) == 1);
static_assert(__is_trivially_copyable(range_u32<0, (i64{1} << 31)>));
static_assert(__is_trivially_copyable(range_i32<0, (i64{1} << 31)>));

constexpr bool compact_range_int_checks() {
    constexpr i64 kMaxLen = (i64{1} << 31) - 1;
    range_u32<0, kMaxLen + 1> sz;
    range_u32<0, kMaxLen + 1> cap;
    if (sz.value() != 0 || cap.value() != 0)
        return false;
    if (!cap.try_set(u32{1024}) || !sz.try_set_at_most(range_u32<0, kMaxLen + 1>(u16{512}), cap))
        return false;
    if (sz.to<u32>() != 512u || cap.to<u32>() != 1024u)
        return false;
    if (sz > cap || !(sz < cap) || sz == cap)
        return false;
    const auto sum = sz + range_u32<0, kMaxLen + 1>(u16{256});
    const auto diff = cap - sz;
    if (sum.value() != 768 || diff.value() != 512)
        return false;
    range_int<0, kMaxLen + 1> wide = sz;
    range_u32<0, kMaxLen + 1> narrow = wide;
    if (narrow != sz || !narrow.try_increment() || narrow.value() != 513)
        return false;
    if (!narrow.try_decrement() || narrow.value() != 512)
        return false;
    if (sz.try_set(kMaxLen + 1) || sz.try_set(-1))
        return false;
    range_i32<-100, 100> signed32;
    if (!signed32.try_set(-42) || signed32.to<i32>() != -42)
        return false;
    if (align_up<8>(sz).value() != 512)
        return false;
    return true;
}
static_assert(compact_range_int_checks());

void align_up_checks_admission_before_rounding() {
    range_int<0, kI64ExclusiveEnd - 4095> input;
    EXPECT(input.try_set(INT64_MAX - 4095));
    EXPECT(align_up<4096>(input).value() == INT64_MAX - 4095);
    EXPECT(!input.try_set(INT64_MAX - 4094));
    EXPECT(input.value() == INT64_MAX - 4095);
    EXPECT(!input.try_set(-1));
    EXPECT(input.value() == INT64_MAX - 4095);
    EXPECT(input.try_set(4097));
    EXPECT(align_up<4096>(input).value() == 8192);
}

template <class T>
concept IndexFour = requires(T index, int (&values)[4]) { index.at(values); };
static_assert(IndexFour<range_int<0, 4>>);
static_assert(!IndexFour<range_int<-1, 4>>);
static_assert(!IndexFour<range_int<0, 5>>);

template <class A, class B>
concept CanMultiply = requires(A a, B b) { a * b; };
using MinusOne = range_int<-1, 0>;
static_assert(CanMultiply<range_int<INT64_MIN + 1, 0>, MinusOne>);
static_assert(!CanMultiply<range_int<INT64_MIN, 0>, MinusOne>);
static_assert(!CanMultiply<range_int<0, kI64ExclusiveEnd>, range_int<2, 3>>);

void exhaustive_small_domain() {
    // Native int arithmetic is exact for every pair of signed 8-bit values.
    range_int<-128, 128> x, y;
    for (int a = -129; a <= 128; ++a) {
        const auto before = x.value();
        if (a < -128 || a > 127) {
            EXPECT(!x.try_set(a));
            EXPECT(x.value() == before);
            continue;
        }
        EXPECT(x.try_set(a));
        auto up = x;
        auto down = x;
        EXPECT(up.try_increment() == (a < 127));
        EXPECT(up.value() == (a < 127 ? a + 1 : a));
        EXPECT(down.try_decrement() == (a > -128));
        EXPECT(down.value() == (a > -128 ? a - 1 : a));
        for (int b = -128; b <= 127; ++b) {
            EXPECT(y.try_set(b));
            EXPECT((x + y).value() == a + b);
            EXPECT((x - y).value() == a - b);
            EXPECT((x * y).value() == a * b);
        }
    }
}
} // namespace

int main() {
    align_up_checks_admission_before_rounding();
    exhaustive_small_domain();
}
