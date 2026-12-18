#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "test.h"

namespace {

using namespace rut;

struct CustomTagA {};
struct CustomTagB {};

// Zero-overhead layout and trivial-copyability guarantees.
static_assert(sizeof(ModularBits<u64>) == sizeof(u64) && alignof(ModularBits<u64>) == alignof(u64));
static_assert(__is_trivially_copyable(ModularBits<u64>));
static_assert(sizeof(WrapSeq<ClockSeqTag, u64>) == sizeof(u64));
static_assert(__is_trivially_copyable(WrapSeq<ClockSeqTag, u64>));
static_assert(sizeof(TelemetryCounter<u64>) == sizeof(u64));
static_assert(__is_trivially_copyable(TelemetryCounter<u64>));

// Compile-time misuse prevention:
// 1. Signed integers cannot instantiate modular wrappers.
template <typename T>
concept CanFormModularBits = requires(T v) { ModularBits<T>{v}; };
static_assert(!CanFormModularBits<i64>);
static_assert(!CanFormModularBits<int>);
static_assert(CanFormModularBits<u8> && CanFormModularBits<u16> && CanFormModularBits<u64>);

// 2. No implicit conversion to raw integers (prevents leaking into lengths/indices/offsets).
template <typename From, typename To>
concept ImplicitlyConvertible = requires(From v) { [](To) {}(v); };
static_assert(!ImplicitlyConvertible<ModularBits<u64>, u64>);
static_assert(!ImplicitlyConvertible<ModularBits<u64>, i64>);
static_assert(!ImplicitlyConvertible<WrapSeq<ClockSeqTag, u64>, u64>);
static_assert(!ImplicitlyConvertible<TelemetryCounter<u64>, u64>);

// 3. Cross-tag WrapSeq operations fail to compile.
template <typename A, typename B>
concept CanMeasureDistance = requires(A a, B b) { a.distance_since(b); };
static_assert(CanMeasureDistance<WrapSeq<CustomTagA, u64>, WrapSeq<CustomTagA, u64>>);
static_assert(!CanMeasureDistance<WrapSeq<CustomTagA, u64>, WrapSeq<CustomTagB, u64>>);

// 4. WrapSeq disallows multiplication and shifts; TelemetryCounter disallows
// subtraction/mul/shifts.
template <typename T>
concept HasMul = requires(T a, T b) { a * b; };
template <typename T>
concept HasSub = requires(T a, T b) { a - b; };
template <typename T>
concept HasShiftLeft = requires(T a) { a.template shift_left<1>(); };
static_assert(HasMul<ModularBits<u64>> && HasSub<ModularBits<u64>> &&
              HasShiftLeft<ModularBits<u64>>);
static_assert(!HasMul<WrapSeq<ClockSeqTag, u64>> && !HasShiftLeft<WrapSeq<ClockSeqTag, u64>>);
static_assert(!HasMul<TelemetryCounter<u64>> && !HasSub<TelemetryCounter<u64>> &&
              !HasShiftLeft<TelemetryCounter<u64>>);

// 5. Out-of-width shifts are rejected at compile time.
template <typename T, unsigned Shift>
concept SupportsStaticShift = requires(T v) { v.template shift_left<Shift>(); };
static_assert(SupportsStaticShift<ModularBits<u8>, 7> && !SupportsStaticShift<ModularBits<u8>, 8>);
static_assert(SupportsStaticShift<ModularBits<u64>, 63> &&
              !SupportsStaticShift<ModularBits<u64>, 64>);

template <typename T, typename Dist>
concept SupportsDynamicShift = requires(T v, Dist d) { v.shift_left(d); };
static_assert(SupportsDynamicShift<ModularBits<u64>, range_int<0, 64>>);
static_assert(!SupportsDynamicShift<ModularBits<u64>, range_int<0, 65>>);
static_assert(!SupportsDynamicShift<ModularBits<u64>, range_int<-1, 64>>);

// 6. Constexpr modular semantics.
static_assert((ModularBits{UINT64_MAX} + ModularBits{u64{1}}).bits() == 0);
static_assert((ModularBits{u64{0}} - ModularBits{u64{1}}).bits() == UINT64_MAX);
static_assert(ModularBits{u8{0x80}}.shift_left<1>().bits() == 0);
static_assert((~ModularBits{u8{0x0f}}).bits() == 0xf0);
static_assert(wrap_seq<ClockSeqTag>(UINT64_MAX).next().raw() == 0);
static_assert(wrap_seq<ClockSeqTag>(u64{3}).distance_since(wrap_seq<ClockSeqTag>(UINT64_MAX)) == 4);
static_assert(TelemetryCounter{UINT64_MAX}.plus().raw() == 0);

TEST(modular_int, modular_bits_mixing_and_shifts) {
    auto state = ModularBits{u64{0x9E3779B97F4A7C15ull}};
    state ^= state.shift_left<13>();
    state ^= state.shift_right<7>();
    state *= ModularBits{u64{0xBF58476D1CE4E5B9ull}};
    CHECK(state.bits() != 0);

    range_int<0, 64> shift;
    CHECK(shift.try_set(1));
    CHECK_EQ(ModularBits{UINT64_MAX}.shift_left(shift).bits(), UINT64_MAX - 1);
}

TEST(modular_int, wrap_seq_advance_and_distance) {
    auto seq = wrap_seq<GenerationSeqTag>(UINT64_MAX - 1);
    const auto start = seq;
    seq.advance();
    CHECK_EQ(seq.raw(), UINT64_MAX);
    seq.advance(3);
    CHECK_EQ(seq.raw(), u64{2});
    CHECK_EQ(seq.distance_since(start), u64{4});
    seq.retreat(3);
    CHECK_EQ(seq.raw(), UINT64_MAX);
}

TEST(modular_int, telemetry_counter_monotonic_and_clamped_decrement) {
    TelemetryCounter<u64> c{UINT64_MAX};
    c.inc();
    CHECK_EQ(c.raw(), u64{0});
    c.inc(5);
    CHECK_EQ(c.raw(), u64{5});

    u64 active = 2;
    TelemetryCounter<u64>::increment(&active);
    CHECK_EQ(active, u64{3});
    TelemetryCounter<u64>::decrement_clamped(&active, 2);
    CHECK_EQ(active, u64{1});
    TelemetryCounter<u64>::decrement_clamped(&active, 5);
    CHECK_EQ(active, u64{0});
}

}  // namespace

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
