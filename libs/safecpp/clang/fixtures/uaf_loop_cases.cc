#include "safecpp/initialized_memory.h"
#include <span>

namespace loop_tests {
using Byte = unsigned char;
void emit(const Byte* p SAFECPP_READS, unsigned length);

void fill_and_copy(bool flag) {
    SAFECPP_TRACK_INIT Byte row[16];
    SAFECPP_TRACK_INIT Byte out[16];
    std::span view(row);
    for (unsigned i = 0; i < sizeof(row); ++i) {
        if (flag) view[i] = 1;
        else row[i] = 2;
        out[i] = row[i];
    }
    emit(row, 16);
    emit(out, 16);
    for (int i = 0; i != 16; i++) out[i] = row[i];
}

void window() {
    SAFECPP_TRACK_INIT Byte frame[8];
    std::span<Byte> full(frame);
    auto body = full.subspan(2, 6);
    for (unsigned i = 0; i < body.size(); ++i) body[i] = 3;
    emit(body.data(), body.size());
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(frame, 8);
    frame[0] = 4;
    for (int i = 1; i <= 1; ++i) frame[i] = 5;
    emit(frame, 8);
}

void partial(bool flag) {
    SAFECPP_TRACK_INIT Byte a[8];
    for (int i = 0; i < 7; i++) a[i] = 1;
    emit(a, 7);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 8);
    for (int i = 0; i < 8; ++i) {
        if (flag) continue;
        a[i] = 2;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 8);
    for (int i = 0; i < 8; ++i) {
        a[i] = 2;
        if (flag) break;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 8);
    for (int i = 0; i < 8; ++i) {
        if (flag) return;
        a[i] = 2;
        if (flag) continue;
    }
    emit(a, 8);
}

void paths(bool flag) {
    SAFECPP_TRACK_INIT Byte a[4];
    for (int i = 0; i < 4; ++i) {
        if (flag) a[i] = 1;
        // expected-warning@+1 {{read of byte range not initialized on every path}}
        Byte before = a[i];
        // expected-warning@+1 {{read of byte range not initialized on every path}}
        emit(a, 4);
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 4);
    for (int i = 0; i < 0; ++i) a[i] = 0;
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 1);
}

void reject(unsigned n) {
    SAFECPP_TRACK_INIT Byte a[256];
    // expected-warning@+1 {{cannot prove access}}
    for (int i = 0; i <= 256; ++i) a[i] = 0;
    // expected-warning@+1 {{cannot prove access}}
    for (Byte i = 0; i < 256; ++i) a[i] = 1; // expected-warning {{always true}}
    // expected-warning@+1 {{cannot prove access}}
    for (unsigned i = 0; i < n; ++i) a[i] = 0;
    for (int i = 0; i < 256; i++) {
        // expected-warning@+1 {{cannot prove access}}
        a[i] = 2;
        ++i;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(a, 256);
}
void bounded_count(Byte n, Byte other, bool skip) {
    SAFECPP_TRACK_INIT Byte buffer[256];
    for (unsigned i = 0; i < n; ++i) buffer[i] = 7;
    emit(buffer, n);
    // The bound might be zero.
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(buffer, 1);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(buffer, other);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(buffer, n + 1);

    SAFECPP_TRACK_INIT Byte partial[256];
    for (unsigned i = 0; i < n; ++i) {
        if (skip) break;
        partial[i] = 7;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(partial, n);
}

void changed_count(Byte n) {
    SAFECPP_TRACK_INIT Byte buffer[256];
    // expected-warning@+1 {{cannot prove access}}
    for (unsigned i = 0; i < n; ++i) buffer[i] = 1;
    n = 17;
    // expected-warning@+1 {{cannot prove access}}
    emit(buffer, n);
}

void too_small(Byte n) {
    SAFECPP_TRACK_INIT Byte buffer[254];
    // expected-warning@+1 {{cannot prove access}}
    for (unsigned i = 0; i < n; ++i) buffer[i] = 1;
}

void nested_and_constexpr_loops(bool flag) {
    SAFECPP_TRACK_INIT Byte linear[8];
    if constexpr (true) {
        for (unsigned i = 0; i < 8; ++i) {
            linear[i] = 1;
        }
    }
    emit(linear, 8);

    // Non-linear computed index expression must fail closed conservatively.
    SAFECPP_TRACK_INIT Byte grid[8];
    for (unsigned r = 0; r < 2; ++r) {
        for (unsigned c = 0; c < 4; ++c) {
            // expected-warning@+1 {{cannot prove access}}
            grid[r * 4 + c] = 1;
        }
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(grid, 8);

    SAFECPP_TRACK_INIT Byte cond_buf[4];
    for (unsigned i = 0; i < 4; ++i) {
        if (flag) {
            cond_buf[i] = 1;
        } else {
            cond_buf[i] = 2;
        }
    }
    emit(cond_buf, 4);

    SAFECPP_TRACK_INIT Byte bad_skip[4];
    for (unsigned i = 0; i < 4; ++i) {
        if (i == 2) continue;
        bad_skip[i] = 3;
    }
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(bad_skip, 4);
}
}  // namespace loop_tests
