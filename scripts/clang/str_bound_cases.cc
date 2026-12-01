// clang-format off
#include "rut/common/types.h"
using namespace rut;
using size_type = decltype(sizeof(0));

bool original(Str value, u32 cap) {
    return value.len.value() > cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool renamed_reversed(Str text, size_type limit) {
    return limit < text.len.index(); // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool scalar_cast(Str text, u32 cap) {
    return text.len.value() <= static_cast<i64>(cap); // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool aliases(Str text, u32 limit) {
    auto first = limit;
    auto second = first;
    auto length = text.len.value();
    return second >= length; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool length_parameter(StrLength length, u32 cap) {
    return length.value() < cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool signed_bound(Str value, i64 cap) { return value.len.value() <= cap; }
bool constant_bound(Str value) { constexpr u32 cap = 4096; return value.len.value() <= cap; }
bool protocol(u32 length, u32 cap) { return length <= cap; }
bool checked(Str value, u32 cap) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked_cap;
    if (!checked_cap.try_set(cap)) return false;
    return value.len.value() <= checked_cap.value();
}
template <typename T>
bool templated(Str value, T limit) {
    return value.len.value() < limit; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
template bool templated<u32>(Str, u32);
template bool templated<i64>(Str, i64);
bool reassigned_cap(Str text, u32 cap) {
    u32 value = 0;
    value = cap;
    return text.len.value() <= value; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool reassigned_length(Str text, u32 cap) {
    i64 value = 0;
    value = text.len.value();
    return value <= cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
struct Callable { i64 operator()() const { return 0; } };
bool non_identifier_method(Str text, u32 cap, Callable call) {
    return text.len.value() + call() < cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool repeated_aliases(Str text, u32 cap) {
    u32 a = 0, b = 0;
    a = cap;
    b = a;
    const bool first = text.len.value() < a; // expected-warning {{Str length bounds must use signed or checked range integers}}
    const bool second = b >= text.len.value(); // expected-warning {{Str length bounds must use signed or checked range integers}}
    return first && second;
}
bool local_cursor(Str text) {
    u32 cursor = 0;
    return cursor < text.len.value(); // expected-warning {{Str length bounds must use signed or checked range integers}}
}
struct PhysicalField { u32 amount; };
bool unsigned_field(Str text, const PhysicalField& field) {
    return text.len.value() > field.amount; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool runtime_const_alias(Str text, u32 input) {
    const u32 bound = input;
    return text.len.value() > bound; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool constexpr_alias(Str text) {
    constexpr u32 bound = 4096;
    return text.len.value() > bound;
}
i64 opaque_hash(const char*, i64);
bool opaque_result(Str text, u32 cap) { return opaque_hash(text.ptr, text.len.value()) < cap; }
bool loaded_byte(Str text, u32 cap) { return text.ptr[text.len.value()] < cap; }
bool conditional_predicate(Str text, u32 cap, i64 a, i64 b) {
    return (text.len.value() > 0 ? a : b) < cap;
}
bool conditional_length(Str text, i64 other, u32 cap, bool pick) {
    return (pick ? text.len.value() : other) < cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool arithmetic_length(Str text, u32 cap) {
    return text.len.value() + 1 < cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool checked_alias(Str text, u32 cap) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked_cap;
    if (!checked_cap.try_set(cap)) return false;
    const u32 safe = checked_cap.to<u32>();
    return text.len.value() < safe;
}
u32 opaque_bound();
bool returned_bound(Str text) {
    return text.len.value() < opaque_bound(); // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool unrelated_range(range_int<0> length, u32 cap) {
    return length.value() < cap;
}
bool pointer_difference(Str text, const char* start, u32 cap) {
    const char* end = start + text.len.value();
    return end - start < cap;
}
bool local_length_alias(Str text, u32 cap) {
    StrLength length = text.len;
    return length.value() < cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool direct_length(Str text, u32 cap) {
    return text.len > cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool direct_length_reversed(Str text, u32 cap) {
    return cap < text.len; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool direct_alias_length(StrLength length, u32 cap) {
    return length > cap; // expected-warning {{Str length bounds must use signed or checked range integers}}
}
bool generic_range_comparison(range_int<0> length, u32 cap) { return length > cap; }
bool direct_checked_bound(Str text, u32 cap) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked;
    if (!checked.try_set(cap)) return false;
    return text.len < checked.to<u32>();
}
bool direct_length_signed(Str text, i64 cap) { return text.len < cap; }
bool direct_length_constant(Str text) { return text.len < 12u; }
// clang-format on

u32 narrow_sink(u32 value);
u32 str_narrow_local(Str s) {
    u32 value =
        s.len.value();  // expected-warning {{Str length narrowing requires checked conversion}}
    return value;
}
u32 str_narrow_argument(Str s) {
    return narrow_sink(
        s.len.value());  // expected-warning {{Str length narrowing requires checked conversion}}
}
u32 str_narrow_return(Str s) {
    return s.len.value();  // expected-warning {{Str length narrowing requires checked conversion}}
}
u32 str_narrow_explicit(Str s) {
    return static_cast<u32>(
        s.len.value());  // expected-warning {{Str length narrowing requires checked conversion}}
}
u32 str_narrow_alias(Str s) {
    i64 alias = s.len.value();
    return alias;  // expected-warning {{Str length narrowing requires checked conversion}}
}
u64 str_wide_output(Str s) {
    return s.len.value();
}
bool str_boolean_output(Str s) {
    return s.len.value();
}
u32 str_checked_output(Str s) {
    u32 out = 0;
    if (!s.len.to(&out)) return 0;
    return out;
}
u32 generic_range_output(range_int<0> n) {
    u32 out = 0;
    return n.to(&out) ? out : 0;
}
u32 str_narrow_assignment(Str s) {
    u32 out = 0;
    out = s.len.value();  // expected-warning {{Str length narrowing requires checked conversion}}
    return out;
}
template <typename T>
T str_narrow_template(Str s) {
    return s.len.value();  // expected-warning {{Str length narrowing requires checked conversion}}
}
template u32 str_narrow_template<u32>(Str);
u32 str_narrow_arithmetic(Str s) {
    return s.len.value() +
           1;  // expected-warning@-1 {{Str length narrowing requires checked conversion}}
}
u32 str_narrow_reference_alias(Str s) {
    const i64& alias = s.len.value();
    return alias;  // expected-warning {{Str length narrowing requires checked conversion}}
}
i32 str_narrow_signed(Str s) {
    return s.len.value();  // expected-warning {{Str length narrowing requires checked conversion}}
}
u32 str_narrow_functional(Str s) {
    return u32(
        s.len.value());  // expected-warning {{Str length narrowing requires checked conversion}}
}
i64 str_signed_wide_output(Str s) {
    return s.len.value();
}
