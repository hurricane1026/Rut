#include "arithmetic_flow_cases.h"
#include "system_integer_macro.h"

// C comparisons yield int, and cleanup goto exits do not re-enter loop bodies.
void c_outgoing_cleanup(unsigned* out, int stop) {
    for (unsigned i = 0; i < 64; ++i) {
        *out = i;
        if (stop) goto cleanup;
    }
cleanup:
    return;
}
void c_while_cleanup(unsigned* out, int stop) {
    unsigned i = 0;
    while (i < 64) {
        *out = i;
        if (stop) goto cleanup;
        ++i;
    }
cleanup:
    return;
}
void c_incoming_jump(int enter) {
    unsigned i = ~0u;
    if (enter) goto inside;
    for (; i < 64; ++i) { // expected-warning {{integer arithmetic needs a range proof}}
inside:
        (void)0;
    }
}
void c_body_mutation(int stop) {
    for (unsigned i = 0; i < 64; ++i) { // expected-warning {{integer arithmetic needs a range proof}}
        i = ~0u;
        if (stop) goto cleanup;
    }
cleanup:
    return;
}
void c_outer_switch_entry(unsigned choice) {
    unsigned i = ~0u;
    switch (choice) {
        case 0:
            for (; i < 64; ++i) { // expected-warning {{integer arithmetic needs a range proof}}
                case 1:
                    (void)0;
            }
    }
}
unsigned long long c_unsigned_modulo_shift(unsigned long long value) {
    return 1ULL << (value % 64ULL);
}
unsigned long long c_oversized_modulo_shift(unsigned long long value) {
    return 1ULL << (value % 65ULL); // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned long long c_signed_modulo_shift(long long value) {
    return 1ULL << (value % 64); // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned long long c_dynamic_modulo_shift(unsigned long long value, unsigned long long divisor) {
    if (!divisor) return 0;
    return 1ULL << (value % divisor); // expected-warning {{integer arithmetic needs a range proof}}
}
int c_boolean_table_index(int first, int second) {
    const int index = (first != 0) | ((second != 0) << 1);
    return index - 1;
}
unsigned c_or_upper_bound(unsigned a, unsigned b) {
    return ((a % 5u) | (b % 5u)) + (~0u - 4u); // expected-warning {{integer arithmetic needs a range proof}}
}
int c_signed_or_upper_bound(int a, int b) {
    return (a | b) + 1; // expected-warning {{integer arithmetic needs a range proof}}
}

int c_negative_shift_operand(signed char input) {
    // expected-warning@+1 {{integer arithmetic needs a range proof}}
    return input << 1;
}
int c_positive_shift_operand(unsigned char input) {
    return input << 1;
}
unsigned char c_exact_byte(unsigned short input) {
    return input >> 8;
}
unsigned char c_truncated_byte(unsigned short input) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return input >> 7;
}

signed char c_unary_negative_fits(unsigned char value) {
    return -(value % 128);
}
signed char c_unary_negative_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value;
}
unsigned char c_postfix_increment_same_width(unsigned char value) {
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned char c_prefix_increment_same_width(unsigned char value) {
    return ++value;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char c_postfix_increment_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char c_prefix_increment_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return ++value;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char c_postfix_decrement_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value--;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char c_prefix_decrement_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return --value;  // expected-warning {{integer arithmetic needs a range proof}}
}
unsigned char c_postfix_boundary(unsigned short value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value++;  // expected-warning {{integer arithmetic needs a range proof}}
}
signed char c_nested_negative_fits(unsigned char value) {
    return -(value % 128) + 0;
}
signed char c_nested_negative_narrows(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return -value + 0;
}
unsigned char c_unsigned_negation_fallback(unsigned value) {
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

unsigned system_all_ones(void) {
    return SYSTEM_ALL_ONES;
}
unsigned caller_literal(void) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return SYSTEM_NEGATE(1);
}
unsigned caller_negation(unsigned char value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return SYSTEM_CAST(-value);
}
unsigned application_all_ones(void) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return (unsigned)-1;
}
