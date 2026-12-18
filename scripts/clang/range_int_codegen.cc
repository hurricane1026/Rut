#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"

using namespace rut;

#ifdef RUT_USE_RANGE_INT
using Signed = range_int<-100, 100>;
using Small = range_int<3, 10>;
using Negative = range_int<INT64_MIN, 0>;
using Positive = range_int<1>;
using Nonnegative = range_int<0>;
using Full = range_int<INT64_MIN>;
using U16 = decltype(range_int(u16{}));
using U32 = decltype(range_int(u32{}));
using Index = range_int<0, 4>;

static_assert(sizeof(Signed) == sizeof(i64));
static_assert(alignof(Signed) == alignof(i64));
static_assert(__is_trivially_copyable(Signed));
#else
using Signed = i64;
using Small = i64;
using Negative = i64;
using Positive = i64;
using Nonnegative = i64;
using Full = i64;
using U16 = i64;
using U32 = i64;
using Index = i64;
#endif

extern "C" {

Signed compare_default() {
#ifdef RUT_USE_RANGE_INT
    return Signed{};
#else
    return -100;
#endif
}

Signed compare_constant() {
#ifdef RUT_USE_RANGE_INT
    return Signed::constant<-17>();
#else
    return -17;
#endif
}

Full compare_widen(Signed value) {
    return value;
}

U16 compare_from_u16(u16 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

U32 compare_from_u32(u32 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

Full compare_from_i8(i8 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

Full compare_from_u8(u8 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

Full compare_from_i16(i16 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

Full compare_from_i32(i32 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

Full compare_from_i64(i64 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value);
#else
    return value;
#endif
}

i64 compare_value(Signed value) {
#ifdef RUT_USE_RANGE_INT
    return value.value();
#else
    return value;
#endif
}

bool compare_signed_less(i64 left, i64 right) {
#ifdef RUT_USE_RANGE_INT
    return range_int(left) < right;
#else
    return left < right;
#endif
}

bool compare_mixed_u64(u64 left, i64 right) {
#ifdef RUT_USE_RANGE_INT
    range_int<0> bounded;
    return bounded.try_set(left) && bounded < right;
#else
    return left <= u64{INT64_MAX} && __int128_t{left} < __int128_t{right};
#endif
}

bool compare_mixed_u64_reversed(u64 left, i64 right) {
#ifdef RUT_USE_RANGE_INT
    range_int<0> bounded;
    return bounded.try_set(left) && right > bounded;
#else
    return left <= u64{INT64_MAX} && __int128_t{left} < __int128_t{right};
#endif
}

bool compare_full_u64_less(i64 left, u64 right) {
#ifdef RUT_USE_RANGE_INT
    const Full value{left};
    return value < right;
#else
    return __int128_t{left} < __int128_t{right};
#endif
}

bool compare_full_u64_equal(i64 left, u64 right) {
#ifdef RUT_USE_RANGE_INT
    const Full value{left};
    return value == right;
#else
    return __int128_t{left} == __int128_t{right};
#endif
}

u64 compare_to_u64(Nonnegative value) {
#ifdef RUT_USE_RANGE_INT
    return value.to_u64();
#else
    return static_cast<u64>(value);
#endif
}

Full compare_add(Signed left, Small right) {
    return left + right;
}

Full compare_subtract(Signed left, Small right) {
    return left - right;
}

Full compare_multiply(Signed left, Small right) {
    return left * right;
}

bool compare_checked_add(i64 left, i64 right, i64* out) {
#ifdef RUT_USE_RANGE_INT
    return add_overflow(left, right, out);
#else
    return __builtin_add_overflow(left, right, out);
#endif
}

bool compare_checked_subtract(u64 left, u64 right, u64* out) {
#ifdef RUT_USE_RANGE_INT
    return sub_overflow(left, right, out);
#else
    return __builtin_sub_overflow(left, right, out);
#endif
}

bool compare_checked_multiply(i32 left, i32 right, i32* out) {
#ifdef RUT_USE_RANGE_INT
    return mul_overflow(left, right, out);
#else
    return __builtin_mul_overflow(left, right, out);
#endif
}

u32 compare_wrapping_add(u32 left, u32 right) {
#ifdef RUT_USE_RANGE_INT
    return (ModularBits{left} + ModularBits{right}).bits();
#else
    return left + right;
#endif
}

u64 compare_wrapping_sub(u64 left, u64 right) {
#ifdef RUT_USE_RANGE_INT
    return (ModularBits<u64>{left} - ModularBits<u64>{right}).bits();
#else
    return left - right;
#endif
}

u64 compare_wrapping_multiply(u64 left, u64 right) {
#ifdef RUT_USE_RANGE_INT
    return (ModularBits<u64>{left} * ModularBits<u64>{right}).bits();
#else
    return left * right;
#endif
}

u64 compare_wrap_seq_advance(u64 seq, u64 delta) {
#ifdef RUT_USE_RANGE_INT
    return wrap_seq<ClockSeqTag>(seq).next(delta).raw();
#else
    return seq + delta;
#endif
}

u64 compare_telemetry_counter_inc(u64 count, u64 delta) {
#ifdef RUT_USE_RANGE_INT
    return TelemetryCounter<u64>{count}.plus(delta).raw();
#else
    return count + delta;
#endif
}

u32 compare_proven_narrow(u16 left, u16 right) {
#ifdef RUT_USE_RANGE_INT
    return (range_int(left) + range_int(right)).to<u32>();
#else
    return u32{left} + u32{right};
#endif
}

i64 compare_proven_index(u16 position) {
#ifdef RUT_USE_RANGE_INT
    return range_int(position).index();
#else
    return position;
#endif
}

Full compare_scale(Signed value) {
#ifdef RUT_USE_RANGE_INT
    return value.scaled_by<8>();
#else
    return value * 8;
#endif
}

Full compare_scale_zero(Full value) {
#ifdef RUT_USE_RANGE_INT
    return value.scaled_by<0>();
#else
    return value * 0;
#endif
}

const i64* compare_at(Index index, const i64 (&values)[4]) {
#ifdef RUT_USE_RANGE_INT
    return &index.at(values);
#else
    return &values[index];
#endif
}

i64 compare_remainder(u64 value) {
#ifdef RUT_USE_RANGE_INT
    return bounded_remainder<10>(value).value();
#else
    return static_cast<i64>(value % 10);
#endif
}

i64 compare_remainder_power_of_two(u64 value) {
#ifdef RUT_USE_RANGE_INT
    return bounded_remainder<(u64{1} << 63)>(value).value();
#else
    return static_cast<i64>(value % (u64{1} << 63));
#endif
}

i64 compare_quotient(u64 value) {
#ifdef RUT_USE_RANGE_INT
    return bounded_quotient<1'000'000>(value).value();
#else
    return static_cast<i64>(value / 1'000'000);
#endif
}

i64 compare_quotient_power_of_two(u64 value) {
#ifdef RUT_USE_RANGE_INT
    return bounded_quotient<2>(value).value();
#else
    return static_cast<i64>(value / 2);
#endif
}

i64 compare_leading_zeros(u64 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int<0, 65>::count_leading_zeros(value).value();
#else
    return value == 0 ? 64 : __builtin_clzll(value);
#endif
}

bool compare_try_set_i64(i64 value, Signed* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    if (value < -100 || value >= 100) return false;
    *out = value;
    return true;
#endif
}

bool compare_try_set_lower_bound(i64 value, Positive* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    if (value < 1) return false;
    *out = value;
    return true;
#endif
}

bool compare_try_set_upper_bound(i64 value, Negative* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    if (value >= 0) return false;
    *out = value;
    return true;
#endif
}

bool compare_try_set_full(i64 value, Full* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    *out = value;
    return true;
#endif
}

bool compare_try_set_u64(u64 value, Small* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    if (value >= 10) return false;
    if (value < 3) return false;
    *out = static_cast<i64>(value);
    return true;
#endif
}

bool compare_try_set_nonnegative(u64 value, Nonnegative* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    if (value > u64{INT64_MAX}) return false;
    *out = static_cast<i64>(value);
    return true;
#endif
}

bool compare_try_set_negative([[maybe_unused]] u64 value, [[maybe_unused]] Negative* out) {
#ifdef RUT_USE_RANGE_INT
    return out->try_set(value);
#else
    return false;
#endif
}

bool compare_try_to_i64(Full value, i64* out) {
#ifdef RUT_USE_RANGE_INT
    return value.try_to_signed(out);
#else
    *out = value;
    return true;
#endif
}

bool compare_try_to_i32_proven(Signed value, i32* out) {
#ifdef RUT_USE_RANGE_INT
    return value.try_to_signed(out);
#else
    *out = static_cast<i32>(value);
    return true;
#endif
}

bool compare_try_to_i32_checked(Full value, i32* out) {
#ifdef RUT_USE_RANGE_INT
    return value.try_to_signed(out);
#else
    i32 converted;
    if (__builtin_add_overflow(value, 0, &converted)) return false;
    *out = converted;
    return true;
#endif
}

void compare_copy(Signed* out, const Signed& value) {
    *out = value;
}

bool compare_checked_alignment(u64 value, i64* out) {
#ifdef RUT_USE_RANGE_INT
    range_int<0, kI64ExclusiveEnd - 7> input;
    if (!input.try_set(value)) return false;
    const auto padded = input + range_int<7, 8>::constant<7>();
    *out = padded.value() / 8 * 8;
#else
    if (value > u64{INT64_MAX - 7}) return false;
    *out = (static_cast<i64>(value) + 7) / 8 * 8;
#endif
    return true;
}

i64 compare_pack_fields(u16 status, u16 body, u16 headers) {
#ifdef RUT_USE_RANGE_INT
    using Packed = range_int<0, u64{1} << 48>;
    const Packed packed = range_int(status) + range_int(body).scaled_by<(u64{1} << 16)>() +
                          range_int(headers).scaled_by<(u64{1} << 32)>();
    return packed.value();
#else
    const u32 low = u32{status} | (u32{body} << 16);
    return i64{headers} * (i64{1} << 32) + low;
#endif
}

u64 compare_accumulate(const u32* values, u32 size) {
    u64 total = 0;
    for (u32 i = 0; i < size; ++i) {
#ifdef RUT_USE_RANGE_INT
        total += (range_int(values[i]).scaled_by<4>() + U16::constant<7>()).to_u64();
#else
        total += static_cast<u64>(i64{values[i]} * 4 + 7);
#endif
    }
    return total;
}

u64 compare_checked_accumulate(const u64* values, u32 size) {
    u64 total = 0;
    for (u32 i = 0; i < size; ++i) {
#ifdef RUT_USE_RANGE_INT
        range_int<3, 100> value;
        if (value.try_set(values[i])) total += value.to_u64();
#else
        const u64 value = values[i];
        if (value >= 3 && value < 100) total += value;
#endif
    }
    return total;
}

u32 compare_min_for_narrowing(u32 used, u32 count, u32 capacity) {
#ifdef RUT_USE_RANGE_INT
    return (range_int(used) + range_int(count)).min(range_int(capacity)).to<u32>();
#else
    const i64 end = i64{used} + count;
    return static_cast<u32>(end < capacity ? end : capacity);
#endif
}

u32 compare_max_for_narrowing(u32 used, u32 consumed) {
#ifdef RUT_USE_RANGE_INT
    return (range_int(used) - range_int(consumed)).max(range_int<0, 1>{}).to<u32>();
#else
    const i64 remaining = i64{used} - consumed;
    return static_cast<u32>(remaining > 0 ? remaining : 0);
#endif
}

bool compare_narrow_to_u32(i64 value, u32* out) {
#ifdef RUT_USE_RANGE_INT
    return range_int(value).to(out);
#else
    if (value < 0 || value > UINT32_MAX) return false;
    *out = static_cast<u32>(value);
    return true;
#endif
}

u32 compare_divided_by_for_narrowing(u32 value) {
#ifdef RUT_USE_RANGE_INT
    return (range_int(value) + range_int<999, 1000>{}).divided_by<1000>().to<u32>();
#else
    return static_cast<u32>((i64{value} + 999) / 1000);
#endif
}

}  // extern "C"

// Native ABI/storage boundaries retain the previous width and bit patterns.
extern "C" {
i64 compare_native_sink_u32(u32 value) {
#ifdef RUT_USE_RANGE_INT
    return range_int{value}.to<i64>();
#else
    return i64{value};
#endif
}
i64 compare_native_sink_char(char value) {
#ifdef RUT_USE_RANGE_INT
    return range_int{value}.to<i64>();
#else
    return i64{value};
#endif
}
const u8* compare_native_sink_offset(const u8* bytes, u32 offset) {
#ifdef RUT_USE_RANGE_INT
    return bytes + range_int{offset}.index();
#else
    return bytes + i64{offset};
#endif
}
u32 compare_native_sink_wrapped_sum(u32 left, u32 right) {
#ifdef RUT_USE_RANGE_INT
    return u32(range_int{left}.to<i64>() + range_int{right}.to<i64>());
#else
    return static_cast<u32>(i64{left} + i64{right});
#endif
}
u32 compare_native_sink_wrapped_difference(u32 left, u32 right) {
#ifdef RUT_USE_RANGE_INT
    return u32(range_int{left}.to<i64>() - range_int{right}.to<i64>());
#else
    return static_cast<u32>(i64{left} - i64{right});
#endif
}
}
