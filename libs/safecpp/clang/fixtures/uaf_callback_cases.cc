#include "safecpp/initialized_memory.h"
#include <span>

namespace callback_tests {
using Byte = unsigned char;
using Writer = int (*)(void*, void*, size_t);
void emit(const Byte* bytes SAFECPP_READS, size_t count);
int fetch(void* context, void* dst SAFECPP_WRITES_RETURN, size_t capacity);
size_t encode(Byte* dst SAFECPP_WRITES_RETURN, size_t capacity);

void direct(void* context) {
    SAFECPP_TRACK_INIT Byte data[16];
    auto n = fetch(context, data, sizeof data);
    // expected-warning@+1 {{cannot prove access}}
    emit(data, n);
    if (n < 0) return;
    emit(data, n);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 1);
    if (n > 0) emit(data, 1);
}

void indirect(Writer write SAFECPP_WRITER(1), void* ctx, size_t limit) {
    SAFECPP_TRACK_INIT Byte data[20];
    auto payload = std::span{data}.subspan<4>();
    if (limit > payload.size()) return;
    auto n = write(ctx, payload.data(), limit);
    if (n <= 0) return;
    emit(payload.data(), n);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(payload.data(), limit);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 1);
}

void invalid(Writer unknown, size_t cap) {
    SAFECPP_TRACK_INIT Byte data[16];
    // expected-warning@+1 {{cannot prove access}}
    auto n = unknown(nullptr, data, 16);
    // expected-warning@+1 {{cannot prove writer capacity}}
    auto m = encode(data, cap);
    // expected-warning@+1 {{cannot prove access}}
    auto k = encode(data, 17);
    // expected-warning@+1 {{cannot prove access}}
    unsigned char truncated = encode(data, 16);
    // expected-warning@+1 {{cannot prove access}}
    fetch(nullptr, data, 16);
}

void set_first(Byte* dst) { dst[0] = 1; }
void stable() {
    SAFECPP_TRACK_INIT Byte data[8];
    auto write = &set_first;
    write(data);
    emit(data, 1);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 2);
    auto cb = &encode;
    auto n = cb(data, sizeof data);
    emit(data, n);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 1);
}

void completion(void* ctx, const Byte* data SAFECPP_INITIALIZED, size_t n) {
    emit(data, n);
    std::span input{data, n};
    emit(input.data(), input.size());
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(input.data(), 1);
    if (input.size() < 2) return;
    emit(input.data(), 2);
    auto b = input[1];
    // expected-warning@+1 {{read of byte range not initialized}}
    auto c = input[2];
}

void signed_completion(const Byte* data SAFECPP_INITIALIZED, int n) {
    // expected-warning@+1 {{cannot prove access}}
    emit(data, n);
    if (n <= 0) return;
    std::span<const Byte> input(data, n);
    emit(input.data(), input.size());
    auto first = input.front();
    for (size_t i = 0; i < input.size(); ++i) {
        auto value = input[i];
    }
    if (input.size() < 4) return;
    auto header = input.first<4>();
    emit(header.data(), header.size());
    // expected-warning@+1 {{raw pointer alias}}
    auto p = input.data();
}

void wrong_size(const Byte* data SAFECPP_INITIALIZED, size_t n, size_t m) {
    // expected-warning@+1 {{cannot prove access}}
    std::span wrong{data, m};
    if (m <= n) emit(data, m);
}

void schedule(Byte*, size_t, void (*)(void*, const Byte*, size_t));
void lambda_completion() {
    auto cb = [](const Byte* data SAFECPP_INITIALIZED, size_t n) {
        emit(data, n);
        // expected-warning@+1 {{read of byte range not initialized}}
        emit(data, 1);
    };
}

void submission() {
    SAFECPP_TRACK_INIT Byte data[16];
    // expected-warning@+1 {{cannot prove access}}
    schedule(data, sizeof data, completion);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 1);
}

void lambda_writes() {
    SAFECPP_TRACK_INIT Byte data[8];
    auto init = [](std::span<Byte> dst) {
        dst[0] = 3;
        dst[1] = 4;
    };
    auto prefix = std::span{data}.first(4);
    init(prefix);
    emit(data, 2);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 3);
    auto fill = [](Byte* dst) { dst[0] = 1; };
    fill(std::span{data}.subspan<2>().data());
    emit(data, 3);
    // expected-warning@+1 {{cannot prove access}}
    init(prefix.first(1));
}

void replace_slice(Writer write SAFECPP_WRITER(1)) {
    SAFECPP_TRACK_INIT Byte frame[20]{};
    auto payload = std::span{frame}.subspan<4, 12>();
    auto n = write(nullptr, payload.data(), payload.size());
    emit(frame, 4);
    emit(std::span{frame}.last<4>().data(), 4);
    if (n < 0) return;
    emit(payload.data(), n);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(payload.data(), payload.size());
}

void on_void(const void* src SAFECPP_INITIALIZED, size_t length) {
    auto bytes = std::span{static_cast<const Byte*>(src), length};
    emit(bytes.data(), length);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(bytes.data(), 1);
}

void invoke() {
    SAFECPP_TRACK_INIT Byte buf[2];
    buf[0] = 3;
    completion(nullptr, buf, 1);
    // expected-warning@+1 {{read of byte range not initialized}}
    completion(nullptr, buf, 2);
}

void signed_span(const Byte* src SAFECPP_INITIALIZED, int n) {
    // expected-warning@+1 {{cannot prove nonnegative callback span length}}
    std::span<const Byte> bytes(src, n);
}

void changing(const Byte* src SAFECPP_INITIALIZED, size_t n) { // expected-warning {{SAFECPP_INITIALIZED requires}}
    n++;
    emit(src, n);
}

using Reader SAFECPP_WRITER(0) = int (*)(Byte*, size_t);
struct Api {
    Writer receive SAFECPP_WRITER(1);
};

void bindings(Reader read_bytes, Api* api) {
    SAFECPP_TRACK_INIT Byte buf[8];
    auto n = (*read_bytes)(buf, 8);
    if (n < 0) return;
    emit(buf, n);
    auto m = api->receive(nullptr, buf, 8);
    if (m < 0) return;
    emit(buf, m);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(buf, n);
}

void abi_input(void* data SAFECPP_INITIALIZED, size_t n) {
    auto bytes = std::span{static_cast<Byte*>(data), n};
    // expected-warning@+1 {{read of byte range not initialized}}
    auto unchecked = bytes.first<2>();
    if (n < 4) return;
    auto field = bytes.subspan<2, 2>();
    emit(field.data(), field.size());
    // expected-warning@+1 {{cannot prove access}}
    bytes[0] = 1;
    // expected-warning@+1 {{cannot prove access}}
    auto m = encode(bytes.data(), 2);
}
}  // namespace callback_tests
