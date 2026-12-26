// Strict mode also diagnoses native operations with provably safe counts.
// The normal range diagnostics still apply independently.
unsigned dynamic(unsigned word, unsigned count) {
    const unsigned shift = count & 31u;
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    word >>= shift;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    word <<= shift;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    word /= count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    word %= count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    const auto q = word / count;
    // expected-warning@+2 {{integer arithmetic needs a range proof}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    const auto r = word % count;
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    return (q | r) >> shift;
}

unsigned constants(unsigned word) {
    constexpr unsigned divisor = 4;
    constexpr unsigned compile_time = ((1024u >> 3u) / divisor) % 2u;
    // expected-warning@+3 {{use a checked operation for shifts and divisors}}
    // expected-warning@+2 {{use a checked operation for shifts and divisors}}
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    return (((word >> 3) / divisor) % 2) | compile_time;
}

template <typename T>
T shift_one(T count) {
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    return T{1} << (count & 7u);
}

unsigned instantiate(unsigned count) {
    return shift_one(count);
}

#define EXTRACT(word, offset) ((word) >> ((offset) & 31u))
unsigned in_macro(unsigned word, unsigned offset) {
    // expected-warning@+1 {{use a checked operation for shifts and divisors}}
    return EXTRACT(word, offset);
}
