// clang-format off
// Checked narrow radix-state recurrence and value-flow controls.
#include "rut/common/range_int.h"

#include <sys/uio.h>
using namespace rut;

template <class T>
bool decimal(T* value, range_int<0, 10> digit) {
    return (range_int{*value}.template scaled_by<10>() + digit)
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
        .to(value);
}
bool decimal32(u32* value) {
    return decimal(value, range_int<0, 10>{});
}

bool prefix_alias(u32* raw, char c) {
    u32* alias = raw;
    range_int<0, 6554> prefix;
    range_int<'0', '9' + 1> digit;
    if (!prefix.try_set(*alias) || !digit.try_set(u8(c))) return false;
    const auto next = prefix.scaled_by<10>() + (digit - range_int<'0', '0' + 1>{});
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
    *alias = next.to<u32>();
    return true;
}
bool raw_local(u32 raw, char c) {
    range_int<0, 6554> prefix;
    range_int<'0', '9' + 1> digit;
    if (!prefix.try_set(raw) || !digit.try_set(u8(c))) return false;
    const auto next = prefix.scaled_by<10>() + (digit - range_int<'0', '0' + 1>{});
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
    return next.to(
        &raw);
}
bool rebound(u32 a, u32 b) {
    u32* p = &a;
    p = &b;
    return (range_int{a}.scaled_by<10>() + range_int<0, 10>{}).to(p);
}

struct Slot {
    u32 number;
};
bool field_update(Slot& slot) {
    return (range_int{slot.number}.scaled_by<10>() + range_int<0, 10>{})
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
        .to(&slot.number);
}
bool different_fields(Slot& a, Slot& b) {
    return (range_int{a.number}.scaled_by<10>() + range_int<0, 10>{}).to(&b.number);
}

constexpr auto decimal_step(u16 value) {
    return range_int{value}.scaled_by<10>() + range_int<0, 10>{};
}
bool helper_return(u16* p) {
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
    return decimal_step(*p).to(
        p);
}
bool saturating(u16* p) {
    const auto next = range_int{*p}.scaled_by<10>() + range_int<0, 10>{};
    return next.min(range_int<65535, 65536>{})
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
        .to(p);
}
bool checked_physical(range_int<0, 65536> value, u16* out) {
    return value.to(out);
}
bool full_width(u64* value, u64 digit) {
    if (*value > (UINT64_MAX - digit) / 10) return false;
    *value = *value * 10 + digit;
    return true;
}
struct Lookalike {
    template <int>
    Lookalike scaled_by() const {
        return {};
    }
    bool to(u32*) const { return true; }
};
bool unrelated(u32* value) {
    return Lookalike{}.scaled_by<10>().to(value);
}

bool scalar_parameter(u16 raw) {
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
    raw = (range_int{raw}.scaled_by<10>() + range_int<0, 10>{})
              .to<u32>();
    return raw != 0;
}
bool independent_scaling(u16 raw, u16 other) {
    return (range_int{raw} + range_int{other}.scaled_by<10>()).to(&raw);
}
bool after_write(u32* raw) {
    range_int<0, 6554> prefix;
    const auto next = prefix.scaled_by<10>() + range_int<0, 10>{};
    *raw = next.to<u32>();
    return prefix.try_set(*raw);
}
bool reset_prefix(u32* raw) {
    range_int<0, 6554> prefix;
    if (!prefix.try_set(*raw)) return false;
    prefix = {};
    *raw = (prefix.scaled_by<10>() + range_int<0, 10>{}).to<u32>();
    return true;
}
bool two_origins(u32* a, u32* b) {
    range_int<0, 6554> prefix;
    if (!prefix.try_set(*a) || !prefix.try_set(*b)) return false;
    *a = (prefix.scaled_by<10>() + range_int<0, 10>{}).to<u32>();
    return true;
}

struct SelfSlot {
    u16 number;
    bool update() {
        return (range_int{number}.scaled_by<10>() + range_int<0, 10>{})
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
            .to(&number);
    }
    bool other(SelfSlot& dst) {
        return (range_int{number}.scaled_by<10>() + range_int<0, 10>{}).to(&dst.number);
    }
};

bool stale_initializer(u16 raw) {
    auto prefix = range_int{raw};
    prefix = range_int{u16{0}};
    return prefix.scaled_by<10>().to(&raw);
}
bool reset_by_try_set(u32* raw) {
    range_int<0, 6554> prefix;
    if (!prefix.try_set(*raw) || !prefix.try_set(0)) return false;
    *raw = (prefix.scaled_by<10>() + range_int<0, 10>{}).to<u32>();
    return true;
}

u16 opaque(u16);
bool unrelated_condition(u16 raw) {
    auto selected = raw ? u16{1} : u16{2};
    return range_int{selected}.scaled_by<10>().to(&raw);
}
bool opaque_return(u16 raw) {
    return range_int{opaque(raw)}.scaled_by<10>().to(&raw);
}

bool aligned_capacity(u32* used, u32 bytes) {
    const auto padded = range_int{*used} + range_int<15, 16>{};
    const auto blocks = padded.divided_by<16>();
    const auto aligned = blocks.scaled_by<16>();
    return (aligned + range_int{bytes}).to(used);
}
bool hex_counter(u16* value) {
    return (range_int{*value}.scaled_by<16>() + range_int<0, 16>{})
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
        .to(value);
}

bool stale_increment(u16 raw) {
    u16 copy = raw;
    ++copy;
    return range_int{copy}.scaled_by<10>().to(&raw);
}
bool alias_to_original(u32* raw) {
    u32* const alias = raw;
    range_int<0, 6554> prefix;
    if (!prefix.try_set(*alias)) return false;
    // expected-warning@+1 {{Narrow radix accumulator requires checked range storage}}
    *raw = (prefix.scaled_by<10>() + range_int<0, 10>{})
               .to<u32>();
    return true;
}

void mutate_ref(u16&);
void mutate_ptr(u16*);
bool reset_ref(u16 raw) {
    u16 copy = raw;
    mutate_ref(copy);
    return range_int{copy}.scaled_by<10>().to(&raw);
}
bool reset_ptr(u16 raw) {
    u16 copy = raw;
    mutate_ptr(&copy);
    return range_int{copy}.scaled_by<10>().to(&raw);
}
bool reset_target(u16 raw) {
    auto prefix = range_int{raw};
    mutate_ptr(&raw);
    return prefix.scaled_by<10>().to(&raw);
}

bool stale_target_deref(u32* raw) {
    range_int<0, 6554> prefix;
    if (!prefix.try_set(*raw)) return false;
    *raw = 0;
    *raw = (prefix.scaled_by<10>() + range_int<0, 10>{}).to<u32>();
    return true;
}

// clang-format on
