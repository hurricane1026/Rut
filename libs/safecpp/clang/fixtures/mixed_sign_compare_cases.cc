#include "rut/common/range_int.h"

namespace rut {

using WireLength = u32;  // RUT_32BIT: PROTOCOL wire packet length for comparison fixture.

struct Packet {
    WireLength method_length = 0;
    u16 header_count = 0;
};

bool rejected_loops(const u8* data, WireLength len, const Packet& pkt) {
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    for (i64 i = 0; i < len; i++) {
        if (data[i] == ' ') return true;
    }
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    for (i64 i = 0; i < pkt.method_length; i++) {
        if (data[i] == 'G') return true;
    }
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    for (i64 i = 0; i <= pkt.header_count; i++) {
        if (i == 0) continue;
    }
    return false;
}

bool rejected_comparisons(i64 signed_val, WireLength unsigned_val, u64 wide_unsigned) {
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    if (signed_val == unsigned_val) return true;
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    if (unsigned_val != signed_val) return true;
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    if (signed_val < wide_unsigned) return true;
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    if (unsigned_val == -1) return true;
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    if (signed_val < 10u) return true;
    return false;
}

bool accepted_comparisons(const u8* data, i64 len, WireLength raw_len, const Packet& pkt) {
    for (i64 i = 0; i < len; i++) {
        if (data[i] == ' ' || data[i] == 0) return true;
    }
    const i64 bound = range_int{pkt.method_length}.value();
    for (i64 i = 0; i < bound; i++) {
        if (data[i] == 'A') return true;
    }
    if (raw_len == 0 || raw_len < 16 || 0 < raw_len) return true;
    if (len == 0 || len < -1 || len >= 16) return true;
    if (raw_len == pkt.method_length) return true;
    const i64 widened = range_int{raw_len}.value();
    if (len < widened) return true;
    return false;
}

template <typename T>
bool template_mixed(i64 a, T b) {
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    return a < b;
}

bool instantiate_template(i64 a, WireLength b) {
    return template_mixed(a, b);
}

bool rejected_relational_and_lambda(i64 s, u64 u, u16 s16) {
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    bool r1 = (s > u);
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    bool r2 = (u <= s);
    // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
    bool r3 = (s >= s16);
    auto cmp = [s, u]() {
        // expected-warning@+1 {{mixed signed and unsigned integer comparison}}
        return s != u;
    };
    return r1 || r2 || r3 || cmp();
}

bool accepted_same_signedness_and_constexpr(i64 s, u64 u, u16 a16, u16 b16) {
    if (a16 < b16 || a16 == 0) return true;
    if (u >= 0u && u < 100u) return true;
    if constexpr (sizeof(i64) == 8) {
        return s >= -10 && s <= 10;
    }
    return false;
}

}  // namespace rut
