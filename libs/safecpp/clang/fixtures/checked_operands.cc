// Strict mode also diagnoses native operations with provably safe counts.
// The normal range diagnostics still apply independently.
unsigned dynamic(unsigned word, unsigned count) {
    const unsigned shift = count & 31u;
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    word >>= shift;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    word <<= shift;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    word /= count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    word %= count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    const auto q = word / count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    const auto r = word % count;
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    return (q | r) >> shift;
}

unsigned constants(unsigned word) {
    constexpr unsigned divisor = 4;
    return ((word >> 3) / divisor) % 2;
}

template <typename T>
T shift_one(T count) {
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    return T{1} << (count & 7u);
}

unsigned instantiate(unsigned count) {
    return shift_one(count);
}

#define EXTRACT(word, offset) ((word) >> ((offset) & 31u))
unsigned in_macro(unsigned word, unsigned offset) {
    // expected-warning@+1 {{use a checked operation for dynamic shifts and divisors}}
    return EXTRACT(word, offset);
}
