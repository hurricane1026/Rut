#include "safecpp/initialized_memory.h"
#include <array>
#include <span>

namespace span_tests {
using Byte = unsigned char;
void consume(const Byte* bytes SAFECPP_READS, unsigned count);

void shared(bool flag) {
    SAFECPP_TRACK_INIT Byte bytes[8];
    std::span full{bytes};
    std::span<const Byte> read_only = full;
    auto window = full.subspan<2, 4>();
    auto overlap = read_only.subspan(3, 2);
    if (flag) window[1] = 1;
    else bytes[3] = 2;
    full[4] = bytes[3];
    consume(overlap.data(), overlap.size());
    bytes[0] = read_only[3];
    bytes[1] = window[2];
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(window.data(), window.size_bytes());
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    bytes[7] = read_only[2];
}

void nested() {
    SAFECPP_TRACK_INIT Byte bytes[8];
    auto tail = std::span{bytes}.last(5);
    auto sub = tail.subspan<1>().first<2>();
    auto copy = sub;
    copy[0] = 1;
    bytes[5] = 2;
    consume(sub.data(), sub.size());
    consume(copy.data(), 2);
    auto end = tail.subspan(5);
    consume(end.data(), end.size());
    // expected-warning@+1 {{cannot prove access}}
    copy[2] = 3;
    // expected-warning@+1 {{cannot prove access}}
    consume(sub.data(), 3);
    // expected-warning@+1 {{cannot prove access}}
    end[0] = 4;
}

void endpoints() {
    SAFECPP_TRACK_INIT Byte bytes[6];
    auto window = std::span{bytes}.subspan(1, 3);
    window.front() = 7;
    window.back() = bytes[1];
    bytes[4] = window.back();
    bytes[5] = window.last<1>().front();
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    bytes[0] = window[1];
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(window.data(), window.size_bytes());
    // expected-warning@+1 {{cannot prove access}}
    bytes[0] = window.first<0>().front();
}

void alias_paths(bool flag) {
    SAFECPP_TRACK_INIT Byte bytes[6];
    std::span<Byte> full(bytes);
    auto prefix = full.first(3);
    auto suffix = full.last<3>();
    if (flag) prefix[0] = 0;
    else suffix[0] = 1;
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(bytes, 1);
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(suffix.data(), 1);
}

void pointer_gate(unsigned n) {
    SAFECPP_TRACK_INIT Byte bytes[8]{};
    SAFECPP_TRACK_INIT std::array<Byte, 8> fixed{};
    auto view = std::span{bytes}.subspan<2>();
    consume(view.subspan<1>().data(), 2);
    view[0] = fixed[1];
    // expected-warning@+1 {{pointer arithmetic on tracked storage}}
    consume(bytes + 1, 2);
    // expected-warning@+1 {{pointer arithmetic on tracked storage}}
    consume(1 + bytes, 2);
    // expected-warning@+1 {{pointer arithmetic on tracked storage}}
    consume(view.data() + n, 1);
    // expected-warning@+1 {{pointer arithmetic on tracked storage}}
    consume(fixed.data() - 0, 2);
    // expected-warning@+1 {{pointer arithmetic on tracked storage}}
    std::span<Byte> reconstructed(bytes + 1, 3);
    // expected-warning@+1 {{index the tracked array or std::span directly}}
    bytes[0] = view.data()[1];
    // expected-warning@+1 {{index the tracked array or std::span directly}}
    fixed.data()[0] = 1;
    // expected-warning@+1 {{raw pointer alias of tracked storage}}
    const Byte* alias = fixed.data();
    Byte* assigned;
    // expected-warning@+1 {{cannot prove access}}
    assigned = view.data();
}

void bounds(unsigned n) {
    SAFECPP_TRACK_INIT Byte bytes[8]{};
    std::span<Byte> full(bytes, 4);
    // expected-warning@+1 {{cannot prove access}}
    auto oversized = full.subspan(3, 2);
    // expected-warning@+1 {{cannot prove access}}
    auto dynamic = full.subspan(n);
    // expected-warning@+1 {{raw pointer alias of tracked storage}}
    auto* escape = full.data();
    // expected-warning@+1 {{cannot prove access}}
    full = {};
    // expected-warning@+1 {{tracked byte array cannot escape into a lambda}}
    auto callback = [&full] { return full[0]; };
}

void exact_boundary_and_const_spans() {
    SAFECPP_TRACK_INIT Byte bytes[8];
    std::span<Byte, 8> fixed(bytes);
    auto head = fixed.first<4>();
    auto tail = fixed.last<4>();
    for (unsigned i = 0; i < 4; ++i) head[i] = static_cast<Byte>(i);
    // Zero-length subspan at exact end is allowed.
    auto empty_end = fixed.subspan<8, 0>();
    consume(empty_end.data(), empty_end.size());
    std::span<const Byte, 4> chead = head;
    consume(chead.data(), chead.size());
    // Tail is still uninitialized.
    // expected-warning@+1 {{read of byte range not initialized on every path}}
    consume(tail.data(), tail.size());
    for (unsigned i = 0; i < 4; ++i) tail[i] = 9;
    consume(fixed.data(), fixed.size());
}
}  // namespace span_tests
