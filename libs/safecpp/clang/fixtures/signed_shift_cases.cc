// In C++20 a signed right shift rounds toward negative infinity.
// Earlier standards leave it implementation-defined.
signed char exact_signed_byte(short value) {
#if __cplusplus < 202002L
    // expected-warning@+2 {{integer arithmetic result may not fit the destination}}
#endif
    return value >> 8;
}

signed char truncated_signed_byte(short value) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return value >> 7;
}

int widened_left_shift(signed char value) {
#if __cplusplus < 202002L
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
#endif
    return value << 1;
}
