#include "arithmetic_flow_cases.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "system_integer_macro.h"

using namespace rut;

int signed_add(int a, int b) {
    return a + b;  // expected-warning {{integer arithmetic needs a range proof}}
}

unsigned unsigned_sub(unsigned a, unsigned b) {
    return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
}

unsigned compound_product(unsigned a, unsigned b) {
    a *= b;  // expected-warning {{integer arithmetic needs a range proof}}
    return a;
}

unsigned char narrow_assignment(unsigned char a) {
    a += 1;  // expected-warning {{integer arithmetic needs a range proof}}
    return a;
}

int decrement(int a) {
    return --a;  // expected-warning {{integer arithmetic needs a range proof}}
}

int negate(int a) {
    return -a;  // expected-warning {{integer arithmetic needs a range proof}}
}

int division(int a, int b) {
    return a / b;  // expected-warning {{integer arithmetic needs a range proof}}
}

int remainder(int a) {
    return a % -1;  // expected-warning {{integer arithmetic needs a range proof}}
}

int shift(int a, int b) {
    return a >> b;  // expected-warning {{integer arithmetic needs a range proof}}
}

i64 safe_product(i32 a, i32 b) {
    return (range_int(a) * range_int(b)).value();
}

i64 safe_native(i32 a, i32 b) {
    return i64{a} * i64{b};
}

int safe_constants() {
    return (10 - 2) * 3 + 2;
}

i32 safe_nested(u8 a, u8 b) {
    return (a + b) * 10 + 9;
}

u8 narrowed_safe(u8 a) {
    return (a & 127) * 2;
}

u8 narrowed_overflow(u8 a, u8 b) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return static_cast<u8>(a + b);
}

u8 narrowed_underflow(u8 a, u8 b) {
    return a - b;  // expected-warning {{integer arithmetic result may not fit the destination}}
}

int negative_path_index(const int* data, u32 length) {
    if (length < 2 || length > 255) return 0;
    const auto last = range_int(length) - range_int<1, 2>{};
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return data[last.value()];
}

int negative_index_through_alias(const int* data, range_int<-1, 5> index) {
    const auto at = index.value();
    // expected-warning@+2 {{use range_int::index() or at() for array indexing}}
    // expected-warning@+1 {{narrow a range_int with a range-checked conversion}}
    return data[static_cast<u32>(at)];
}

int negative_index_through_unmodified_local(const int* data, range_int<-1, 5> index) {
    auto at = index.value();
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return data[at];
}

int range_value_still_requires_index(const int* data, range_int<0, 4> index) {
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return data[index.value() & 3];
}

int proven_array_access(const int (&data)[4], range_int<0, 4> index) {
    return index.at(data);
}

int proven_path_index(const int* data, u32 length) {
    range_int<2, 256> validated;
    if (!validated.try_set(length)) return 0;
    const auto last = validated - range_int<1, 2>{};
    const auto at = last.index();
    return data[at];
}

template <typename T>
concept CanIndex = requires(T value) { value.index(); };

static_assert(CanIndex<range_int<0, 5>>);
static_assert(CanIndex<range_int<1, 255>>);
static_assert(!CanIndex<range_int<-1, 255>>);
static_assert(range_int<0, 5>::constant<3>().index() == 3);

struct Indices {
    int operator[](i64 index) const;
    int operator[](i64 row, i64 column) const;
};

int negative_overloaded_index(const Indices& values, range_int<-1, 5> index) {
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return values[index.value()];
}

int explicit_overloaded_index(const Indices& values, range_int<0, 5> index) {
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return values.operator[](index.value());
}

int multidimensional_index(const Indices& values, range_int<0, 5> row, range_int<0, 3> column) {
    // expected-warning@+1 {{use range_int::index() or at() for array indexing}}
    return values[row.index(), column.value()];
}

void bounded_loop(unsigned end) {
    for (unsigned i = 0; i < end; ++i) {
    }
}

void unbounded_loop(unsigned long long end) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (unsigned i = 0; i < end; ++i) {
    }
}

void changed_loop(unsigned end) {
    for (unsigned i = 0; i < end;
         ++i)  // expected-warning {{integer arithmetic needs a range proof}}
        i = ~0u;
}

template <typename T>
concept CanMultiply = requires(T a) { a * a; };

template <typename T>
concept CanNarrowToByte = requires(T value) { value.template to<u8>(); };

static_assert(CanNarrowToByte<range_int<0, 256>>);
static_assert(!CanNarrowToByte<range_int<-1, 256>>);
static_assert(!CanNarrowToByte<range_int<0, 257>>);
static_assert(CanMultiply<range_int<-100, 100>>);
static_assert((ModularBits{UINT32_MAX} + ModularBits{1u}).bits() == 0);
static_assert((ModularBits<u64>{u64{0}} - ModularBits<u64>{u64{1}}).bits() == UINT64_MAX);
static_assert(wrap_seq<ClockSeqTag>(UINT64_MAX).next().raw() == 0);
static_assert(TelemetryCounter<u64>{UINT64_MAX}.plus(1).raw() == 0);
static_assert(!CanMultiply<range_int<INT64_MIN>>);
static_assert((range_int<-3, 8>::constant<-3>() * range_int<-6, 3>::constant<-6>()).value() == 18);
static_assert(__is_same(decltype(range_int<-3, 8>{} * range_int<-6, 3>{}), range_int<-42, 19>));

static_assert([] {
    int out = 0;
    if (add_overflow(20, 22, &out) || out != 42) return false;
    if (!mul_overflow(1u << 31, 2, &out) || out != 0) return false;
    unsigned count = 0;
    return sub_overflow(0u, 1u, &count) && count == ~0u;
}());

u32 unchecked_range_conversion(u32 used, u32 written) {
    // expected-warning@+1 {{narrow a range_int with a range-checked conversion}}
    return static_cast<u32>((range_int(used) + range_int(written)).value());
}

u32 proven_range_conversion(u32 used, u32 written, u32 capacity) {
    return (range_int(used) + range_int(written)).min(range_int(capacity)).to<u32>();
}

static_assert(__is_same(decltype(range_int<-8, 2>{}.min(range_int<4, 10>{})), range_int<-8, 2>));
static_assert(__is_same(decltype(range_int<-8, 2>{}.max(range_int<4, 10>{})), range_int<4, 10>));
static_assert(range_int<-8, 2>::constant<1>().min(range_int<-2, 10>::constant<-2>()).value() == -2);
static_assert(range_int<-8, 2>::constant<1>().max(range_int<-2, 10>::constant<-2>()).value() == 1);

u32 unchecked_range_conversion_through_alias(range_int<0, 10> source) {
    const auto value = source.value();
    // expected-warning@+1 {{narrow a range_int with a range-checked conversion}}
    return u32(value);
}

static_assert([] {
    u8 result = 17;
    if (range_int(u16{256}).to(&result) || result != 17) return false;
    if (range_int(i16{-1}).to(&result) || result != 17) return false;
    return range_int(u16{255}).to(&result) && result == 255;
}());
static_assert((range_int(u32{UINT32_MAX}) + range_int<999, 1000>{}).divided_by<1000>().to<u32>() ==
              4294968);
static_assert(range_int<-10, 10>::constant<-9>().divided_by<2>().value() == -4);

// A guarded step is safe when its reachable value, including the final step,
// fits the counter's native storage. The initial value need not be constant.
void inclusive_small_bound(u8 end, i64 start) {
    for (i64 i = start; i <= end; ++i) {
    }
}

void descending_small_bound(i8 end, i64 start) {
    for (i64 i = start; i >= end; --i) {
    }
}

void inclusive_byte_endpoint() {
    for (u8 i = 0; i <= 254; ++i) {
    }
}

void strict_byte_endpoint() {
    for (u8 i = 0; i < 255; ++i) {
    }
}

void overflowing_byte_endpoint() {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (u8 i = 0; i <= 255; ++i) {
    }
}

void nonzero_unsigned_lower_bound(unsigned start) {
    for (unsigned i = start; i >= 1; --i) {
    }
}

void zero_unsigned_lower_bound(unsigned start) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (unsigned i = start; i >= 0; --i) {
    }
}

void overflowing_signed_endpoints() {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i <= INT64_MAX; ++i) {
    }
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i >= INT64_MIN; --i) {
    }
}

void range_bound_direct(range_int<0, 256> end) {
    for (i64 i = 0; i <= end; ++i) {
    }
}

void range_bound_reversed(range_int<0, 256> end) {
    for (i64 i = 0; end >= i; i++) {
    }
}

void range_bound_descending(range_int<-128, 128> end, i64 start) {
    for (i64 i = start; i >= end; i--) {
    }
}

void range_value_bound(range_int<0, 256> end) {
    for (i64 i = 0; i <= end.value(); ++i) {
    }
}

void compact_range_u32_bound(range_u32<0, (i64{1} << 31)> size, range_u32<0, (i64{1} << 31)> cap) {
    for (i64 i = 0; i < size.value(); ++i) {
    }
    const auto sum = size + cap;
    (void)sum;
}

void range_converted_bound(range_int<0, 256> end) {
    for (u16 i = 0; i <= end.to<u16>(); ++i) {
    }
}

void stable_range_bound_alias(range_int<0, 256> end) {
    auto limit = end.value();
    for (i64 i = 0; i <= limit; ++i) {
    }
}

void unstable_range_bound_alias(range_int<0, 256> end) {
    auto limit = end.value();
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i <= limit; ++i) {
        limit = INT64_MAX;
    }
}

void inclusive_full_width_range(range_int<0> end) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i <= end.value(); ++i) {
    }
}

void unsigned_counter_with_signed_range(range_int<0> end) {
    for (u64 i = 0; i <= end; ++i) {
    }
}

void signed_counter_with_unsigned_bound(unsigned end) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (int i = -1; i < end; ++i) {
    }
}

void guarded_standalone_steps(i64 up, i64 down, u8 end) {
    if (up <= end) ++up;
    if (down >= -128) --down;
}

void guarded_else_step(i64 n) {
    if (n >= INT64_MAX) {
    } else
        ++n;
}

void negated_guard_step(i64 n, u8 end) {
    if (!(n > end)) n++;
}

void conjunctive_guard_step(i64 n, u8 end, bool ready) {
    if (ready && n <= end) ++n;
}

void disjunctive_guard_step(i64 n, u8 end, bool ready) {
    if (ready || n <= end) ++n;  // expected-warning {{integer arithmetic needs a range proof}}
}

void unchecked_second_step(i64 n, u8 end) {
    if (n <= end) {
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void guarded_while_step(i64 n, u8 end) {
    while (n <= end) {
        ++n;
    }
}

void guarded_while_decrement(i64 n) {
    while (n > INT64_MIN) --n;
}

void inclusive_while_decrement(i64 n) {
    while (n >= INT64_MIN) --n;  // expected-warning {{integer arithmetic needs a range proof}}
}

void postcondition_is_too_late(i64 n) {
    do {
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    } while (n < 10);
}

void outer_guard_does_not_bound_each_iteration(i64 n, bool ready) {
    if (n < 10) {
        while (ready) ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void step_in_condition_is_not_guarded(i64 n, u8 end) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    while (n++ < end) {
    }
}

void escape_counter(i64*);
void escape_counter_reference(i64&);
void mutate_escaped_counter();

void escaped_counter_before_guard(i64 n, u8 end) {
    escape_counter(&n);
    if (n <= end) {
        mutate_escaped_counter();
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void escaped_prefix_result(i64 n, u8 end) {
    while (n <= end) {
        mutate_escaped_counter();
        escape_counter_reference(
            ++n);  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void captured_counter_before_guard(i64 n, u8 end) {
    auto change = [&n] { n = INT64_MAX; };
    if (n <= end) {
        change();
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void escaped_bound_before_guard(range_int<0, 256> end) {
    auto limit = end.value();
    escape_counter(&limit);
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i <= limit; ++i) {
        mutate_escaped_counter();
    }
}

struct UntrustedComparison {
    int operator<=>(i64) const;
};

void arbitrary_overload_is_not_a_range_proof(UntrustedComparison end) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i < end; ++i) {
    }
}

void native_storage_with_smaller_initial_range(u8 input) {
    i64 up = input;
    ++up;
    i64 down = input;
    --down;
}

void range_storage_extracted_once(range_int<1, 255> input) {
    u8 up = input.to<u8>();
    ++up;
    u8 down = input.to<u8>();
    --down;
}

void native_storage_with_full_initial_range(u8 input) {
    u8 up = input;
    ++up;  // expected-warning {{integer arithmetic needs a range proof}}
    u8 down = input;
    --down;  // expected-warning {{integer arithmetic needs a range proof}}
}

void default_parameter_is_not_a_proof(i64 n = 0) {
    ++n;  // expected-warning {{integer arithmetic needs a range proof}}
}

void default_parameter_bound_is_not_a_proof(i64 n, const i64 bound = 0) {
    if (n <= bound) ++n;  // expected-warning {{integer arithmetic needs a range proof}}
}

void default_parameter_loop_bound_is_not_a_proof(const i64 bound = 0) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (i64 i = 0; i <= bound; ++i) {
    }
}

void endpoint_inequality_steps(i64 up, i64 down) {
    if (up != INT64_MAX) ++up;
    if (down != INT64_MIN) --down;
}

void nonendpoint_inequality_step(i64 n) {
    if (n != 10) ++n;  // expected-warning {{integer arithmetic needs a range proof}}
}

void mutated_guard_condition(i64 n, u8 end) {
    if (n <= end && (n = INT64_MAX, true)) {
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void proper_subrange_still_touches_wrong_endpoint(range_int<0, 255> low, range_int<1, 256> high) {
    u8 down = low.to<u8>();
    --down;  // expected-warning {{integer arithmetic needs a range proof}}
    u8 up = high.to<u8>();
    ++up;  // expected-warning {{integer arithmetic needs a range proof}}
}

template <unsigned Capacity>
void template_capacity_strict() {
    for (unsigned i = 0; i < Capacity; ++i) {
    }
}
template void template_capacity_strict<32>();

template <unsigned Capacity>
void template_capacity_widened() {
    for (i64 i = 0; i <= Capacity; ++i) {
    }
}
template void template_capacity_widened<32>();

template <unsigned Capacity>
void template_capacity_inclusive_may_overflow() {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (unsigned i = 0; i <= Capacity; ++i) {
    }
}

void backward_jump_repeats_initializer_step(bool repeat) {
    i64 n = 0;
again:
    ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    if (repeat) goto again;
}

void backward_jump_bypasses_guard(i64 n, bool repeat) {
    if (n < 10) {
    again:
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
        if (repeat) goto again;
    }
}

void indirect_jump_repeats_step(bool repeat) {
    i64 n = 0;
    void* target = &&again;
again:
    ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    if (repeat) goto* target;
}

void asm_jump_repeats_step() {
    i64 n = 0;
again:
    ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    asm goto("" : : : : again);
}

void switch_dispatch_bypasses_guard(i64 n, int choice) {
    switch (choice) {
        if (n < 10) {
            case 0:
                ++n;  // expected-warning {{integer arithmetic needs a range proof}}
                break;
        }
    }
}

void switch_inside_guard_preserves_bound(i64 n, int choice) {
    if (n < 10) {
        switch (choice) {
            case 0:
                ++n;
                break;
        }
    }
}

void guard_inside_case_preserves_bound(i64 n, int choice) {
    switch (choice) {
        case 0:
            if (n < 10) ++n;
            break;
    }
}

void early_exit_while_steps(i64 up, i64 down, bool ready) {
    while (ready) {
        if (up == INT64_MAX) break;
        ++up;
    }
    while (ready) {
        if (down == INT64_MIN) return;
        --down;
    }
}

void early_continue_for_steps(i64 n, bool ready) {
    for (; ready;) {
        if (n == INT64_MAX) continue;
        ++n;
    }
}

void early_exit_else_step(i64 n, bool ready) {
    while (ready) {
        if (n < INT64_MAX) {
        } else {
            break;
        }
        ++n;
    }
}

void nonterminating_guard_does_not_prove_step(i64 n, bool ready) {
    while (ready) {
        if (n == INT64_MAX) ready = false;
        ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void early_guard_does_not_cross_nested_loop(i64 n, bool ready) {
    while (ready) {
        if (n == INT64_MAX) break;
        while (ready) ++n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void continue_does_not_guard_for_increment(i64 n, bool ready) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    for (; ready; ++n) {
        if (n == INT64_MAX) continue;
    }
}

void early_exit_guard_with_mutation(i64 n, bool ready) {
    while (ready) {
        if (n == INT64_MAX) break;
        {
            n = INT64_MAX;
            ++n;  // expected-warning {{integer arithmetic needs a range proof}}
        }
    }
}

void enclosing_if_inside_loops(i64 up, i64 down, bool ready) {
    while (ready) {
        if (up < INT64_MAX) ++up;
    }
    for (; ready;) {
        if (down > INT64_MIN) --down;
    }
}

void inclusive_endpoint_if_inside_loops(i64 up, i64 down, bool ready) {
    while (ready) {
        if (up <= INT64_MAX) ++up;  // expected-warning {{integer arithmetic needs a range proof}}
    }
    for (; ready;) {
        if (down >= INT64_MIN)
            --down;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void guarded_compound_constants(i64 up, i64 down, bool ready) {
    for (; up <= INT64_MAX - 4; up += 4) {
    }
    while (down >= INT64_MIN + 4) down -= 4;
    while (ready) {
        if (up > INT64_MAX - 4) break;
        up += 4;
    }
}

void guarded_negative_compound(i64 n) {
    if (n >= INT64_MIN + 4) n += -4;
    if (n <= INT64_MAX - 4) n -= -4;
}

void guarded_compound_range(i64 n, range_int<-4, 5> amount) {
    if (n >= INT64_MIN + 4 && n <= INT64_MAX - 4) n += amount.value();
}

void guarded_unsigned_compound(u8 n) {
    if (n <= 251) n += 4;
    if (n >= 4) n -= 4;
}

void compound_boundary_errors(u8 up, u8 down, i64 wide) {
    if (up <= 252) up += 4;           // expected-warning {{integer arithmetic needs a range proof}}
    if (down >= 3) down -= 4;         // expected-warning {{integer arithmetic needs a range proof}}
    if (wide < INT64_MAX) wide += 4;  // expected-warning {{integer arithmetic needs a range proof}}
}

void compound_mixed_sign_conversion(int n, unsigned amount) {
    if (n < 10) n += amount;  // expected-warning {{integer arithmetic needs a range proof}}
}

void compound_multiple_writes(i64 n, bool ready) {
    while (n <= INT64_MAX - 4) {
        n += 4;  // expected-warning {{integer arithmetic needs a range proof}}
        ++n;     // expected-warning {{integer arithmetic needs a range proof}}
    }
    if (n <= INT64_MAX - 4) {
        while (ready) n += 4;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void escaped_compound(i64 n) {
    escape_counter(&n);
    if (n <= INT64_MAX - 4) {
        mutate_escaped_counter();
        n += 4;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void compound_promoted_writeback(u8 n) {
    if (n < 255) n += 2;  // expected-warning {{integer arithmetic needs a range proof}}
}

void compound_one_time_initializer(u8 input) {
    i64 n = input;
    n += 4;
}

void relational_subtract(u8 remaining, u8 amount, bool ready) {
    while (ready) {
        if (remaining >= amount) remaining -= amount;
    }
}

void relational_early_exit_subtract(i64 remaining, u8 amount, bool ready) {
    while (ready) {
        if (remaining < amount) break;
        remaining -= amount;
    }
}

void relational_reversed_subtract(i64 remaining, u8 amount) {
    if (amount <= remaining) remaining -= amount;
}

void relational_mutated_amount(u8 remaining, u8 amount) {
    if (remaining >= amount) {
        amount = 255;
        remaining -= amount;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

void relational_signed_amount(i64 remaining, i64 amount) {
    if (remaining >= amount)
        remaining -= amount;  // expected-warning {{integer arithmetic needs a range proof}}
}

void relational_off_by_one(u8 remaining, u8 amount) {
    if (remaining < amount)
        remaining -= amount;  // expected-warning {{integer arithmetic needs a range proof}}
}

void repeated_lambda_captured_updates(bool ready) {
    i64 total = 0;
    auto append = [&] {
        total += 4;  // expected-warning {{integer arithmetic needs a range proof}}
    };
    while (ready) append();
    i64 steps = 0;
    auto next = [&] {
        ++steps;  // expected-warning {{integer arithmetic needs a range proof}}
    };
    while (ready) next();
}

void mutable_outer_alias_is_not_stable(range_int<0, 10> input, i64 n) {
    i64 bound = input.value();
    auto update = [&bound](i64 counter) {
        if (counter <= bound)
            counter += 4;  // expected-warning {{integer arithmetic needs a range proof}}
    };
    bound = INT64_MAX;
    update(n);
}

i64 guarded_signed_negation(i64 n) {
    if (n != INT64_MIN) return -n;
    return 0;
}

i64 early_exit_signed_negation(i64 n) {
    if (n == INT64_MIN) return 0;
    return -n;
}

i64 wrong_guard_signed_negation(i64 n) {
    if (n != INT64_MAX) return -n;  // expected-warning {{integer arithmetic needs a range proof}}
    return 0;
}

u64 unsigned_modular_negation(u64 n) {
    return -n;  // expected-warning {{integer arithmetic needs a range proof}}
}

u64 zero_unsigned_negation(u64 n) {
    if (n == 0) return -n;
    return 0;
}

u64 nonzero_unsigned_negation(u64 n) {
    if (n != 0) return -n;  // expected-warning {{integer arithmetic needs a range proof}}
    return 0;
}

int promoted_byte_negation(u8 n) {
    return -n;
}

int promoted_signed_byte_negation(i8 n) {
    return -n;
}

i64 widened_unsigned_negation(unsigned n) {
    return -i64{n};
}

u64 unsigned_negation_before_widening(unsigned n) {
    return -n;  // expected-warning {{integer arithmetic needs a range proof}}
}

i64 bounded_range_negation(range_int<-100, 101> n) {
    return -n.value();
}

i64 stable_alias_negation(u8 input) {
    i64 n = input;
    return -n;
}

i64 mutated_negation_guard(i64 n) {
    if (n != INT64_MIN) {
        n = INT64_MIN;
        return -n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
    return 0;
}

void escaped_negation_guard(i64 n) {
    escape_counter(&n);
    if (n != INT64_MIN) {
        mutate_escaped_counter();
        (void)-n;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}

struct WidePair {
    __int128 lo;
    __int128 hi;
};
constexpr __int128 kWideMin = -(__int128{1} << 126) - (__int128{1} << 126);

__int128 ordered_member_negation(WidePair pair) {
    if (pair.lo > pair.hi) return 0;
    if (pair.lo == kWideMin) return 0;
    return -pair.hi;
}

__int128 missing_member_order(WidePair pair) {
    if (pair.lo == kWideMin) return 0;
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}

__int128 reversed_member_order(WidePair pair) {
    if (pair.lo < pair.hi) return 0;
    if (pair.lo == kWideMin) return 0;
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}

__int128 member_else_negation(WidePair pair) {
    if (pair.hi == kWideMin)
        return 0;
    else
        return -pair.hi;
}

__int128 derived_member_absolute(WidePair pair) {
    if (pair.lo > pair.hi) return 0;
    if (pair.lo == kWideMin) return 0;
    const __int128 a = pair.lo < 0 ? -pair.lo : pair.lo;
    const __int128 b = pair.hi < 0 ? -pair.hi : pair.hi;
    const __int128 largest = a > b ? a : b;
    return -largest;
}

__int128 finite_assignments(WidePair pair) {
    if (pair.lo > pair.hi || pair.lo == kWideMin) return 0;
    __int128 result = 0;
    if (pair.lo < 0)
        result = -pair.lo;
    else
        result = pair.hi;
    return -result;
}

__int128 assignment_includes_minimum(bool choose) {
    __int128 result = 0;
    if (choose) result = kWideMin;
    return -result;  // expected-warning {{integer arithmetic needs a range proof}}
}

void escape_pair(WidePair*);
__int128 escaped_member(WidePair pair) {
    escape_pair(&pair);
    if (pair.hi != kWideMin) {
        mutate_escaped_counter();
        return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
    }
    return 0;
}

void escape_sibling(__int128*);
__int128 escaped_sibling_member(WidePair pair) {
    if (pair.hi == kWideMin) return 0;
    escape_sibling(&pair.lo);
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}

__int128 mutated_member(WidePair pair) {
    if (pair.hi != kWideMin) {
        pair.hi = kWideMin;
        return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
    }
    return 0;
}

__int128 reference_member(WidePair& pair) {
    if (pair.hi != kWideMin)
        return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
    return 0;
}

__int128 constant_return_values(bool choose) {
    if (choose) return -10;
    return 10;
}
__int128 bounded_return_negation(bool choose) {
    const auto result = constant_return_values(choose);
    return -result;
}

__int128 unknown_return_value(__int128 n) {
    return n;
}
__int128 unknown_return_negation(__int128 n) {
    const auto result = unknown_return_value(n);
    return -result;  // expected-warning {{integer arithmetic needs a range proof}}
}

__int128 jump_bypasses_member_guard(WidePair pair, bool jump) {
    if (jump) goto unchecked_member;
    if (pair.hi == kWideMin) return 0;
unchecked_member:
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}

union AliasedPair {
    __int128 value;
    __int128 other;
};
__int128 union_alias(AliasedPair pair) {
    if (pair.value == kWideMin) return 0;
    pair.other = kWideMin;
    return -pair.value;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 captured_member(WidePair pair) {
    auto mutate = [&pair] { pair.hi = kWideMin; };
    if (pair.hi == kWideMin) return 0;
    mutate();
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 asm_member(WidePair pair) {
    if (pair.hi == kWideMin) return 0;
    asm volatile("" : "+m"(pair.hi));
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 mixed_signed_guard(WidePair pair, unsigned __int128 bound) {
    if (pair.hi < bound)
        return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
    return 0;
}

struct BorrowedWide {
    __int128& value;
};
void mutate_borrow(BorrowedWide);
__int128 aggregate_reference_escape(WidePair pair) {
    BorrowedWide borrowed{pair.hi};
    if (pair.hi == kWideMin) return 0;
    mutate_borrow(borrowed);
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 conditional_reference_escape(WidePair pair, bool choose) {
    auto& alias = choose ? pair.hi : pair.lo;
    if (pair.hi == kWideMin) return 0;
    alias = kWideMin;
    return -pair.hi;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 array_value_copy(WidePair pair) {
    const __int128 values[]{pair.lo, pair.hi};
    (void)values;
    if (pair.lo > pair.hi || pair.lo == kWideMin) return 0;
    return -pair.hi;
}

void mutate_published_record();
struct PublishingRecord {
    __int128 value;
    PublishingRecord();  // A constructor can publish this before the call.
};
__int128 constructor_escape(PublishingRecord record) {
    if (record.value == kWideMin) return 0;
    mutate_published_record();
    return -record.value;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 publish_record(void*);
struct PublishingInitializer {
    __int128 value = publish_record(this);
};
__int128 initializer_escape(PublishingInitializer record) {
    if (record.value == kWideMin) return 0;
    mutate_published_record();
    return -record.value;  // expected-warning {{integer arithmetic needs a range proof}}
}

enum class GuardWidth { Small, Wide, Full };
constexpr unsigned guard_width(GuardWidth kind) {
    switch (kind) {
        case GuardWidth::Small:
            return 8;
        case GuardWidth::Wide:
            return 64;
        case GuardWidth::Full:
            return 128;
    }
    return 0;
}
__int128 guarded_shift_negation(GuardWidth kind) {
    const auto bits = guard_width(kind);
    if (!bits) return 0;
    if (bits == 128) return 0;
    // Only the shift is still outside this binary +/- inference.
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    const auto limit = __int128{1} << (bits - 1);
    return -limit;
}

i64 guarded_span_difference(i64 used, i64 len) {
    if (len < 0 || used < len) return 0;
    return used - len;
}
i64 missing_span_nonnegative(i64 used, i64 len) {
    if (used < len) return 0;
    return used - len;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 ordered_unsigned_difference(u64 used, u64 len) {
    if (used < len) return 0;
    return used - len;
}
u64 reversed_unsigned_difference(u64 used, u64 len) {
    if (len > used) return 0;
    return used - len;
}
u64 unsigned_wrong_order(u64 used, u64 len) {
    if (used > len) return 0;
    return used - len;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 short_circuit_difference(u64 used, u64 len) {
    return used >= len && used - len > 5;
}
u64 unsigned_ordered_choice(u64 used, u64 len) {
    return used >= len ? used - len : len - used;
}
i64 bounded_signed_sum(i64 a, i64 b) {
    if (a < 0 || a > 100 || b < 0 || b > 200) return 0;
    return a + b;
}
u64 guarded_unsigned_sum(u64 a, u64 b) {
    if (a > UINT64_MAX - b) return 0;
    return a + b;
}
u64 commuted_unsigned_sum(u64 a, u64 b) {
    if (UINT64_MAX - a < b) return 0;
    return a + b;
}
i64 guarded_positive_signed_sum(i64 a, i64 b) {
    if (a < 0 || b < 0) return 0;
    if (a > INT64_MAX - b) return 0;
    return a + b;
}
i64 guarded_negative_signed_sum(i64 a, i64 b) {
    if (a > 0 || b > 0) return 0;
    if (a < INT64_MIN - b) return 0;
    return a + b;
}
i64 signed_subtract_positive(i64 a, i64 b) {
    if (b < 0) return 0;
    if (a < INT64_MIN + b) return 0;
    return a - b;
}
i64 signed_subtract_negative(i64 a, i64 b) {
    if (b > 0) return 0;
    if (a > INT64_MAX + b) return 0;
    return a - b;
}
u64 unsafe_guard_sum(u64 a, u64 b) {
    if (a + b < a) return 0;  // expected-warning {{integer arithmetic needs a range proof}}
    return a + b;             // expected-warning {{integer arithmetic needs a range proof}}
}
i64 overflowing_headroom(i64 a, i64 b) {
    if (a > INT64_MAX - b) return 0;  // expected-warning {{integer arithmetic needs a range proof}}
    return a + b;                     // expected-warning {{integer arithmetic needs a range proof}}
}
u64 underflowing_headroom(u64 a, u64 b) {
    if (a < 0ULL - b) return 0;  // expected-warning {{integer arithmetic needs a range proof}}
    return a + b;                // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 overflow_before_widen(i64 a, i64 b) {
    if (a < 0 || b < 0) return 0;
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    return static_cast<__int128>(a + b);
}
u64 wrong_signed_comparison(i64 a, u64 b) {
    if (a >= b) return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
    return 0;
}
void alter_u64(u64*);
u64 escaped_ordered_difference(u64 a, u64 b) {
    if (a < b) return 0;
    alter_u64(&a);
    return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 mutated_ordered_difference(u64 a, u64 b) {
    if (a < b) return 0;
    a = 0;
    return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 jump_over_order(u64 a, u64 b, bool jump) {
    if (jump) goto unchecked_difference;
    if (a < b) return 0;
unchecked_difference:
    return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 asm_after_order(u64 a, u64 b) {
    if (a < b) return 0;
    asm volatile("" : "+r"(a));
    return a - b;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 repeated_alias_writes(i64 n) {
    i64 result = 0;
    if (n > 0) result = n;
    return result + 1;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 bounded_assignments(i64 n) {
    i64 result = 0;
    if (n > 0 && n < 100) result = n;
    return result + 1;
}
struct UnsignedPair {
    u64 lo;
    u64 hi;
};
u64 ordered_fields(UnsignedPair pair) {
    if (pair.lo > pair.hi) return 0;
    return pair.hi - pair.lo;
}
u64 aliased_fields(UnsignedPair& pair) {
    if (pair.lo > pair.hi) return 0;
    return pair.hi - pair.lo;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 range_getter_sum(range_int<0, 10> a, range_int<0, 100> b) {
    return a.value() + b.value();
}

// The operation is concrete even before a dependent initializer is resolved.
template <typename Source>
i64 dependent_binary_initializer(Source source) {
    i64 count = source.size();
    return count + 1;  // expected-warning {{integer arithmetic needs a range proof}}
}
template <typename Source>
i64 dependent_negation_initializer(Source source) {
    i64 count = source.size();
    return -count;  // expected-warning {{integer arithmetic needs a range proof}}
}

__int128 wide_guarded_difference(__int128 used, __int128 len) {
    if (len < 0 || used < len) return 0;
    return used - len;
}
__int128 wide_order_without_sign(__int128 used, __int128 len) {
    if (used < len) return 0;
    return used - len;  // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned __int128 wide_unsigned_sum(unsigned __int128 a, unsigned __int128 b) {
    constexpr auto kMaximum = ~static_cast<unsigned __int128>(0);
    if (a > kMaximum - b) return 0;
    return a + b;
}
unsigned __int128 wide_unchecked_sum(unsigned __int128 a, unsigned __int128 b) {
    return a + b;  // expected-warning {{integer arithmetic needs a range proof}}
}
__int128 wide_lower_difference(__int128 a, __int128 b) {
    if (b < 0) return 0;
    if (a < kWideMin + b) return 0;
    return a - b;
}
__int128 wide_guard_does_not_bound_result(__int128 a, __int128 b) {
    if (b > 0) return 0;
    if (a < kWideMin + b) return 0;  // expected-warning {{integer arithmetic needs a range proof}}
    return a - b;                    // expected-warning {{integer arithmetic needs a range proof}}
}

u64 bounded_unsigned_shift(range_int<0, 64> count) {
    return u64{1} << count.value();
}
u64 bounded_unsigned_right_shift(u64 bits, range_int<0, 64> count) {
    return bits >> count.index();
}
u64 bounded_converted_shift(range_int<0, 64> count) {
    return u64{1} << count.to<i64>();
}
u64 bounded_unsigned_getter_shift(range_int<0, 64> count) {
    return u64{1} << count.to_u64();
}
u64 negative_range_shift(range_int<-1, 64> count) {
    return u64{1} << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 range_shift_includes_width(range_int<0, 65> count) {
    return u64{1} << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 range_right_shift_includes_width(u64 bits, range_int<0, 65> count) {
    return bits >> count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 bounded_signed_shift(range_int<0, 63> count) {
    return i64{1} << count.value();
}
i64 signed_shift_result_overflows(range_int<0, 64> count) {
    return i64{1} << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
static_assert(sizeof(unsigned) * __CHAR_BIT__ == 32);
unsigned bounded_32bit_shift(range_int<0, 32> count) {
    return unsigned{1} << count.value();
}
unsigned shift_uses_actual_lhs_width(range_int<0, 33> count) {
    return unsigned{1}
           << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 shift_range_value_can_overflow(range_int<0, 3> input, range_int<0, 64> count) {
    return input.to_u64()
           << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 shift_range_value_fits(range_int<0, 2> input, range_int<0, 64> count) {
    return input.to_u64() << count.value();
}
struct UnboundedRangeLikeGetter {
    i64 value() const;
};
u64 similar_getter_is_not_a_proof(UnboundedRangeLikeGetter count) {
    return u64{1} << count.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 getter_product_fits(range_int<0, 65536> a, range_int<0, 65536> b) {
    return a.value() * b.value();
}
i64 getter_product_overflows(range_int<0> a) {
    return a.value() * 2;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 getter_divisor_cannot_be_zero(i64 value, range_int<1, 10> divisor) {
    return value / divisor.value();
}
i64 getter_divisor_may_be_zero(i64 value, range_int<0, 10> divisor) {
    return value / divisor.value();  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 getter_division_min_by_negative_one(range_int<INT64_MIN, 0> value, range_int<-1, 0> divisor) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    return value.value() / divisor.value();
}
i64 getter_remainder_min_by_negative_one(range_int<INT64_MIN, 0> value, range_int<-1, 0> divisor) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    return value.value() % divisor.value();
}

// Const captures, wide shifts and dominating division guards.
using I128 = __int128;
I128 typed_high_half(range_int<0, kI64ExclusiveEnd> high, u64 low) {
    const I128 upper = high.value();
    const I128 lower = low;
    return (upper << 64) + lower;
}
I128 oversized_high_half(range_int<0, kI64ExclusiveEnd> high) {
    const I128 upper = high.value();
    return upper << 65;  // expected-warning {{integer arithmetic needs a range proof}}
}
I128 safe_negation(range_int<0, 64> shift) {
    const I128 limit = I128{1} << shift.value();
    return -limit;
}
I128 overflowing_shift(range_int<0, 128> shift) {
    const I128 limit =
        I128{1} << shift.value();  // expected-warning {{integer arithmetic needs a range proof}}
    return -limit;                 // expected-warning {{integer arithmetic needs a range proof}}
}
i64 const_capture(range_int<0, 256> number) {
    const i64 first = number.value();
    const i64 second = first;
    return second << 8;
}
i64 mutable_capture(range_int<0, 256> number) {
    i64 value = number.value();
    value = INT64_MAX;
    return value << 8;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 reference_alias(i64& original) {
    const i64& alias = original;
    original = INT64_MAX;
    return alias << 8;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 narrowing_before_shift(range_int<0, 1024> number) {
    const signed char small = number.value();
    return small << 31;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 guarded_division(i64 x, i64 y) {
    if (y == 0) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;
}
i64 guarded_modulo(i64 x, i64 y) {
    if (!y) return 0;
    if (-1 == y && INT64_MIN == x) return 0;
    return x % y;
}
i64 positive_divisor(i64 x, i64 y) {
    if (y <= 0) return 0;
    return x / y;
}
i64 guard_mutated(i64 x, i64 y) {
    if (!y) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    y = 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 wrong_minimum(i64 x, i64 y) {
    if (!y) return 0;
    if (x == INT32_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 partial_zero_guard(i64 x, i64 y) {
    if (y == 0 && x == 17) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 wrong_pair_operator(i64 x, i64 y) {
    if (!y) return 0;
    if (x != INT64_MIN || y != -1) return x / y;  // the exceptional pair is excluded
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
extern void change_value(i64*);
i64 escaped_divisor(i64 x, i64 y) {
    if (!y) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    change_value(&y);
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 continue_guard(i64 x, i64 y) {
    for (int i = 0; i < 2; ++i) {
        if (y == 0) continue;
        if (x == INT64_MIN && y == -1) return 0;
        return x / y;
    }
    return 0;
}
i64 nested_continue_does_not_dominate(i64 x, i64 y) {
    for (int i = 0; i < 2; ++i) {
        if (y == 0) continue;
    }
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 narrowed_pair_guard(i64 x, i64 y) {
    if (!y) return 0;
    if (static_cast<int>(x) == INT_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 wrong_zero_value(i64 x, i64 y) {
    if (y == 1) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 guarded_only_in_branch(i64 x, i64 y, bool flag) {
    if (flag) {
        if (!y) return 0;
    }
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 volatile_divisor(i64 x, i64 input) {
    volatile i64 y = input;
    if (!y) return 0;
    if (x == INT64_MIN && y == -1) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 branch_disjunction(i64 x, i64 y) {
    if (y && (x != INT64_MIN || y != -1)) return x / y;
    return 0;
}
u64 unsigned_division(u64 x, u64 y) {
    if (!y) return 0;
    return x / y;
}
using FixtureI32 = i32;  // RUT_32BIT: ABI fixture for signed 32-bit native arithmetic
FixtureI32 signed32_division(FixtureI32 x, FixtureI32 y) {
    if (!y) return 0;
    if (x == INT32_MIN && y == -1) return 0;
    return x / y;
}
i64 narrowed_const_negation(range_int<0, kI64ExclusiveEnd> input) {
    const FixtureI32 value = input.value();
    return -value;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 volatile_capture(range_int<0, 256> input) {
    const volatile i64 value = input.value();
    return value << 8;  // expected-warning {{integer arithmetic needs a range proof}}
}

// A stable guard may exclude either exceptional operand independently.
i64 divisor_minus_one_excluded(i64 x, i64 y) {
    if (!y || y == -1) return 0;
    return x / y;
}
i64 divisor_interior_hole_remainder(i64 x, i64 y) {
    if (!(y != 0 && y != -1)) return 0;
    return x % y;
}
i64 numerator_minimum_excluded(i64 x, i64 y) {
    if (!y || x == INT64_MIN) return 0;
    return x / y;
}
i64 wrong_excluded_divisor(i64 x, i64 y) {
    if (!y || y == -2) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 wrong_excluded_numerator(i64 x, i64 y) {
    if (!y || x == INT64_MIN + 1) return 0;
    return x % y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 mutated_excluded_numerator(i64 x, i64 y) {
    if (!y || x == INT64_MIN) return 0;
    x = INT64_MIN;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 partial_exclusion(i64 x, i64 y, bool flag) {
    if (!y) return 0;
    if (y == -1 && flag) return 0;
    return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
}
i64 continue_excluded_divisor(i64 x, i64 y) {
    for (int i = 0; i < 2; ++i) {
        if (!y || y == -1) continue;
        return x / y;
    }
    return 0;
}
template <typename T>
T stable_template_division(T x, T y) {
    if (y == 0 || y == -1) return 0;
    return x / y;
}
i64 instantiate_stable_division(i64 x, i64 y) {
    return stable_template_division(x, y);
}
I128 instantiate_stable_wide_division(I128 x, I128 y) {
    return stable_template_division(x, y);
}

i64 braced_switch_division(i64 x, i64 y, i64 choice) {
    switch (choice) {
        case 0:
        case 1: {
            if (!y || y == -1) return 0;
            return x / y;
        }
        default:
            return 0;
    }
}
i64 switch_label_bypasses_zero_exclusion(i64 x, i64 y, i64 choice) {
    switch (choice) {
        case 0:
            if (!y) return 0;
        case 1:
            if (y == -1) return 0;
            return x / y;  // expected-warning {{integer arithmetic needs a range proof}}
        default:
            return 0;
    }
}

struct GuardedMember {
    u64 unsigned_count;
    i64 signed_count;
    volatile u64 volatile_count;
    void decrement() {
        if (unsigned_count > 0) unsigned_count--;
        if (0 < signed_count) {
            --signed_count;
        }
        if (signed_count > 0ULL)
            signed_count--;  // expected-warning {{integer arithmetic needs a range proof}}
        if (volatile_count > 0) {
            // expected-warning@+1 {{deprecated}}
            volatile_count--;  // expected-warning {{integer arithmetic needs a range proof}}
        }
    }
};
struct MemberOuter {
    GuardedMember inner;
    GuardedMember* pointer;
};
void direct_member_guards(GuardedMember* value, MemberOuter& nested) {
    if (value->unsigned_count > 0) value->unsigned_count--;
    if (nested.inner.unsigned_count > 0) {
        {
            --nested.inner.unsigned_count;
        }
    }
    if (nested.pointer->signed_count > 0) --nested.pointer->signed_count;
}
void wrong_member_guards(GuardedMember* a, GuardedMember* b) {
    if (a->unsigned_count > 0)
        b->unsigned_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    if (a->unsigned_count > 0)
        a->signed_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    if (a->signed_count != 0)
        a->signed_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    if (a->unsigned_count > 0) {
        a->unsigned_count = 0;
        a->unsigned_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    }
    if (a->unsigned_count > 0) {
        b = a;
        b->unsigned_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    }
}
GuardedMember* opaque_member();
void unstable_member_guards(GuardedMember* input) {
    GuardedMember* volatile pointer = input;
    if (pointer->unsigned_count > 0)
        pointer->unsigned_count--;  // expected-warning {{integer arithmetic needs a range proof}}
    if (opaque_member()->unsigned_count > 0)
        opaque_member()
            ->unsigned_count--;  // expected-warning {{integer arithmetic needs a range proof}}
}
struct MemberBase {
    u64 count;
};
struct MemberLeft : MemberBase {};
struct MemberRight : MemberBase {};
struct MemberDiamond : MemberLeft, MemberRight {
    void mismatched_subobjects() {
        if (MemberLeft::count > 0)
            --MemberRight::count;  // expected-warning {{integer arithmetic needs a range proof}}
        if (MemberLeft::count > 0) --MemberLeft::count;
    }
};

enum class ByteOrdinal : unsigned char { First = 0, Last = 255 };
enum class WideOrdinal : unsigned long long { First = 0 };
enum class SignedOrdinal : signed char { First = -1, Last = 127 };
u64 byte_ordinal_pack(ByteOrdinal ordinal) {
    return static_cast<u64>(ordinal) << 56;
}
u64 wide_ordinal_pack(WideOrdinal ordinal) {
    return static_cast<u64>(ordinal)
           << 56;  // expected-warning {{integer arithmetic needs a range proof}}
}
u64 signed_ordinal_pack(SignedOrdinal ordinal) {
    return static_cast<u64>(ordinal)
           << 56;  // expected-warning {{integer arithmetic needs a range proof}}
}

u32 checked_fixture_scale(u32 bytes) {
    if (bytes > 0xffffffffu / 4) return 0;
    return bytes * 4;
}

int checked_fixture_bipolar_product(int a, int b) {
    if (a < -500 || a > 500 || b < -2000 || b > 2000) return 0;
    return a * b;
}

int checked_fixture_wider_product(int a, int b) {
    if (a < -50'000 || a > 50'000 || b < -50'000 || b > 50'000) return 0;
    return a * b;  // expected-warning {{integer arithmetic needs a range proof}}
}

u32 checked_fixture_one_sided_product(u32 bounded, u32 unknown) {
    if (bounded > 100) return 0;
    return bounded * unknown;  // expected-warning {{integer arithmetic needs a range proof}}
}

void replace_fixture_scale(u32&);
u32 checked_fixture_aliased_product(u32 bytes) {
    if (bytes > 0xffffffffu / 4) return 0;
    replace_fixture_scale(bytes);
    return bytes * 4;  // expected-warning {{integer arithmetic needs a range proof}}
}

// A well-defined operation may still lose bits at the destination.
u8 exact_high_byte(u16 word) {
    return word >> 8;
}
u8 truncated_high_byte(u16 word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word >> 7;
}
u8 truncated_left_byte(u8 word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word << 1;
}
u8 exact_unsigned_quotient(u16 word) {
    return word / 256;
}
u8 large_unsigned_quotient(u16 word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word / 255;
}
signed char exact_negative_quotient(signed char word) {
    return word / -2;
}
signed char large_negative_quotient(signed char word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word / -1;
}
signed char exact_signed_remainder(int word) {
    return word % -128;
}
u8 negative_remainder(int word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word % 10;
}
u8 exact_unsigned_remainder(u64 word) {
    return word % 256;
}
u8 large_unsigned_remainder(u64 word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return word % 257;
}

signed char unary_negative_fits(unsigned char value) {
    return -(value % 128);
}
signed char unary_negative_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value;
}
unsigned char unary_negative_unsigned(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value;
}
unsigned char postfix_increment_same_width(unsigned char value) {
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned char prefix_increment_same_width(unsigned char value) {
    return ++value;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char postfix_increment_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char prefix_increment_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return ++value;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char postfix_decrement_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value--;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char prefix_decrement_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return --value;  // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned char postfix_boundary(unsigned short value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char nested_negative_fits(unsigned char value) {
    return -(value % 128) + 0;
}
signed char nested_negative_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value + 0;
}
unsigned char unsigned_negation_fallback(unsigned value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char negated_minimum(signed char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value;
}
short widened_negation(signed char value) {
    return -value;
}
signed char promoted_negation(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return +(-value);
}
unsigned char promoted_byte(unsigned char value) {
    return +value;
}
signed char promoted_postfix(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return +(value++);  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char guarded_negation(unsigned char value) {
    if (value < 129) return -value;
    return 0;
}
signed char insufficient_negation_guard(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    if (value < 130) return -value;
    return 0;
}

unsigned system_all_ones() {
    return SYSTEM_ALL_ONES;
}
unsigned caller_literal() {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return SYSTEM_NEGATE(1);
}
unsigned caller_cast() {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return static_cast<unsigned>(SYSTEM_NEGATIVE_ONE);
}
unsigned application_all_ones() {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return (unsigned)-1;
}

template <typename T>
unsigned char flow_from_template(T input) {
    const auto result = input / 2;
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return result;
}
template unsigned char flow_from_template<unsigned>(unsigned);

unsigned char flow_list_capture(unsigned input) {
    const unsigned quotient{input / 2};
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return quotient;
}

unsigned char flow_list_capture_fits(unsigned input) {
    const unsigned remainder{input % 256};
    return remainder;
}

struct FlowCleanup {
    ~FlowCleanup();
};

unsigned char flow_with_cleanup(unsigned x) {
    const auto result = ((void)FlowCleanup{}, x / 2);
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return result;
}

unsigned char flow_with_cleanup_fits(unsigned x) {
    const auto result = ((void)FlowCleanup{}, x % 256);
    return result;
}
