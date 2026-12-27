#include "safecpp/initialized_memory.h"

namespace initialized_tests {
using Byte = unsigned char;
void consume(const Byte* bytes SAFECPP_READS, int count);

Byte joined(bool condition) {
    SAFECPP_TRACK_INIT Byte bytes[4];
    consume(bytes, 0);
    if (condition)
        bytes[0] = 1;
    else
        bytes[0] = 2;
    bytes[1] = bytes[0];
    consume(bytes, 2);
    return bytes[1];
}

void sparse(bool condition) {
    SAFECPP_TRACK_INIT Byte bytes[4];
    bytes[2] = 3;
    if (condition) bytes[0] = 4;
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(bytes, 1);
    bytes[0] = bytes[2];
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(bytes, 3);
    bytes[1] = 2;
    consume(bytes, 3);
}

void early(bool condition) {
    SAFECPP_TRACK_INIT char data[4]{};
    if (condition) return;
    SAFECPP_TRACK_INIT Byte bytes[1];
    bytes[0] = data[3];
    consume(bytes, sizeof(bytes));
}

void repeat(int n) {
    SAFECPP_TRACK_INIT Byte outside[2];
    while (n-- > 0) {
        SAFECPP_TRACK_INIT Byte local[2];
        // expected-warning@+1 {{read of byte range not initialized on every path}}
        local[0] = local[0];
        outside[0] = 1;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(outside, 1);
}

void unsupported(int n) {
    SAFECPP_TRACK_INIT Byte bytes[2];
    // expected-warning@+1 {{cannot prove access}}
    consume(bytes, n);
    // expected-warning@+1 {{cannot prove access}}
    consume(bytes, 3);
    // expected-warning@+1 {{cannot prove access}}
    bytes[n] = 0;
    // expected-warning@+1 {{raw pointer alias of tracked storage}}
    auto* alias = bytes;
    // expected-warning@+1 {{cannot prove access}}
    auto& ref = bytes[0];
}
} // namespace initialized_tests
