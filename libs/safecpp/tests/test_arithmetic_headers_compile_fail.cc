#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/modular_int.h"

using namespace safecpp;

void reject_modular_misuse(ModularBits<u32> a, ModularBits<u64> b) {
    // expected-error@+1 {{no viable conversion from 'ModularBits<u32>'}}
    u32 raw = a;
    (void)raw;
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(a + b);
    // expected-error@+1 {{invalid operands to binary expression}}
    (void)(a + 1u);
}

void reject_invalid_index_range_cap() {
    // expected-error@* {{static assertion failed}}
    checked_index_range<0> zero_cap;
    (void)zero_cap;
}

void reject_unchecked_nodiscard(i64 a, i64 b, i64* out, const char* p) {
    // expected-error@+1 {{ignoring return value}}
    add_overflow(a, b, out);
    // expected-error@+1 {{ignoring return value}}
    sub_overflow(a, b, out);
    // expected-error@+1 {{ignoring return value}}
    mul_overflow(a, b, out);
    // expected-error@+1 {{ignoring return value}}
    try_signed_magnitude(1, false, out);
    // expected-error@+1 {{ignoring return value}}
    byte_span_within(p, i64{8}, p, i64{4});
}
