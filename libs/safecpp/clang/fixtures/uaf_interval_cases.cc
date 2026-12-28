#include "safecpp/initialized_memory.h"
#include <cstring>
#include <span>

namespace interval_tests {
using Byte = unsigned char;
void emit(const Byte* data SAFECPP_READS, size_t count);

void sparse(bool flag) {
    SAFECPP_TRACK_INIT Byte data[16];
    std::memset(std::span{data}.subspan(4).data(), 0, 4);
    std::memset(data, 0, 3);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(data, 8);
    data[3] = 0;
    emit(data, 8);
    if (flag) std::memset(std::span{data}.subspan(8).data(), 0, 8);
    else std::memset(std::span{data}.subspan(6).data(), 0, 6);
    emit(data, 12);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(std::span{data}.subspan(12).data(), 1);
    std::memset(std::span{data}.subspan(16).data(), 0, 0);
    emit(std::span{data}.subspan(16).data(), 0);
    // expected-warning@+1 {{cannot prove access}}
    emit(std::span{data}.subspan(17).data(), 0);
}

void copy() {
    SAFECPP_TRACK_INIT Byte a[12], b[12];
    std::memcpy(a, "abcd", 4);
    __builtin_memcpy(std::span{b}.subspan(2).data(), std::span{a}.subspan(1).data(), 3);
    emit(std::span{b}.subspan(2).data(), 3);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    std::memcpy(b, a, 5);
    // A rejected copy cannot provide a proof.
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(b, 1);
    // expected-warning@+1 {{cannot prove memcpy ranges are disjoint}}
    std::memcpy(std::span{a}.subspan(1).data(), a, 4);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    std::memmove(std::span{a}.subspan(1).data(), a, 5);
    std::memmove(std::span{a}.subspan(1).data(), a, 4);
    emit(a, 5);
    __builtin_memmove(a, std::span{a}.subspan(1).data(), 4);
    std::memcpy(std::span{a}.subspan(5).data(), a, 5);
    emit(a, 10);
}

void guarded(size_t n, size_t m, bool choose) {
    SAFECPP_TRACK_INIT Byte src[64];
    SAFECPP_TRACK_INIT Byte dst[80];
    auto payload = std::span{dst}.subspan<8>();
    if (n > sizeof(src)) return;
    if (choose) std::memset(src, 0, n);
    else __builtin_memset(src, 1, sizeof(src));
    std::memcpy(payload.data(), src, n);
    emit(payload.data(), n);
    if (n >= 4) emit(payload.data(), 4);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(payload.data(), 1);
    if (m > n) return;
    emit(payload.data(), m);
    std::memmove(dst, payload.data(), m);
    emit(dst, m);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(dst, n);
}

void signed_size(int n) {
    SAFECPP_TRACK_INIT Byte data[32];
    if (n > 32) return;
    // expected-warning@+1 {{cannot prove access}}
    std::memset(data, 0, n);
    if (n < 0) return;
    std::memset(data, 0, n);
    emit(data, n);
}

void spans(size_t n) {
    SAFECPP_TRACK_INIT Byte payload[64];
    auto src = std::span{payload}.first<16>();
    auto dst = std::span{payload}.last(16);
    __builtin_memset(src.data(), 0, src.size_bytes());
    std::memcpy(dst.data(), src.data(), src.size());
    emit(dst.data(), dst.size());
    // expected-warning@+1 {{cannot prove copy destination bounds}}
    std::memcpy(dst.data(), src.data(), n);
    if (n > dst.size()) return;
    std::memcpy(dst.data(), src.data(), n);
}

void loops(size_t n) {
    SAFECPP_TRACK_INIT Byte a[32], b[32];
    if (n > sizeof(a)) return;
    for (size_t i = 0; i < n; ++i) a[i] = 7;
    std::memcpy(b, a, n);
    emit(b, n);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(b, sizeof(b));
}

void uncertain(const Byte* external, size_t n, bool flag) {
    SAFECPP_TRACK_INIT Byte data[8];
    // expected-warning@+1 {{cannot prove initialized copy source}}
    std::memcpy(data, external, 4);
    if (flag && n > sizeof(data)) return;
    // expected-warning@+1 {{cannot prove access}}
    std::memset(data, 0, n);
    // expected-warning@+1 {{cannot prove access}}
    auto* alias = std::memset(data, 0, 4);
}

size_t length();
void send_short(const Byte* data SAFECPP_READS, unsigned char n);
void local() {
    const size_t count = length();
    SAFECPP_TRACK_INIT Byte bytes[512];
    if (sizeof(bytes) < count) return;
    std::memset(bytes, 0, count);
    // expected-warning@+1 {{cannot prove access}}
    send_short(bytes, count);
    if (count <= 255) send_short(bytes, count);
}

void mutation(size_t n) {
    SAFECPP_TRACK_INIT Byte bytes[16];
    if (n > 16) return;
    // expected-warning@+1 {{cannot prove access}}
    std::memset(bytes, 0, n);
    n = 16;
    // expected-warning@+1 {{cannot prove access}}
    emit(bytes, n);
}

void different_paths(size_t n, bool choose) {
    SAFECPP_TRACK_INIT Byte data[64];
    if (choose) {
        if (n > 16) return;
        std::memset(data, 0, 16);
    } else {
        if (n > 32) return;
        std::memset(data, 0, n);
    }
    emit(data, n);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    emit(data, 17);
    // expected-warning@+1 {{cannot prove access}}
    std::memset(std::span{data}.subspan(33).data(), 1, n);
}
}  // namespace interval_tests
