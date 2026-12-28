#include "safecpp/initialized_memory.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <span>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace input_tests {
using Byte = unsigned char;
void emit(const Byte* data SAFECPP_READS, size_t count);
void text(const char* data SAFECPP_READS, size_t count);

void records(Byte tag) {
    SAFECPP_TRACK_INIT Byte packet[4]{};
    std::span view{packet};
    emit(packet, 4);
    emit(packet, 4);
    SAFECPP_RESET_INIT(packet);
    packet[0] = tag;
    emit(view.data(), 1);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(view.data(), 2);
    std::fill_n(view.data(), 4, tag);
    emit(packet, 4);
}

void algorithms(Byte tag) {
    SAFECPP_TRACK_INIT std::array<Byte, 4> first;
    SAFECPP_TRACK_INIT std::array<Byte, 4> second;
    first.fill(tag);
    std::copy_n(first.begin(), 3, second.begin());
    emit(second.data(), 3);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(second.data(), 4);
    std::array<Byte, 2> untracked;
    // expected-warning@+1 {{cannot prove initialized copy source}}
    std::copy_n(untracked.data(), 2, second.data());
}

void fill_source() {
    SAFECPP_TRACK_INIT std::array<Byte, 4> bytes;
    Byte value;
    // expected-warning@+1 {{read of byte range not initialized}}
    bytes.fill(value);
    // expected-warning@+1 {{read of byte range not initialized}}
    std::fill_n(bytes.data(), 2, value);
}

struct Message {
    SAFECPP_TRACK_INIT Byte head[2];
    SAFECPP_TRACK_INIT Byte payload[2];
};

void fields(Byte tag) {
    Message a, b;
    a.head[0] = tag;
    a.head[1] = tag;
    emit(a.head, 2);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(a.payload, 1);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(b.head, 1);
    Message zero{};
    emit(zero.payload, 2);
}

#if defined(__unix__) || defined(__APPLE__)
void aggregate_short_read(int fd) {
    Message message{};
    std::span payload{message.payload};
    auto n = ::read(fd, message.payload, sizeof message.payload);
    if (n < 0) return;
    emit(message.head, sizeof message.head);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(payload.data(), payload.size());
}

struct RuntimeMessage {
    unsigned : 3;
    SAFECPP_TRACK_INIT Byte payload[2];
    int sequence;
};

void aggregate_runtime(int sequence) {
    RuntimeMessage message{{1, 2}, sequence};
    emit(message.payload, 2);
}
#endif

void scalars(bool flag, Byte tag) {
    Byte source;
    if (flag) source = tag;
    Byte copy;
    // expected-warning@+1 {{read of byte range not initialized}}
    copy = source;
    SAFECPP_TRACK_INIT Byte data[2] = {copy, tag};
    emit(data, 2);
}

void flags(bool first, bool second) {
    SAFECPP_TRACK_INIT Byte data[4];
    if (first) data[0] = 1;
    if (!second) data[1] = 2;
    if (first) {
        emit(data, 1);
        if (!second) emit(data, 2);
    }
    // expected-warning@+1 {{read of byte range not initialized}}
    if (!first) emit(data, 1);
}

void mutable_flag(bool enabled) {
    SAFECPP_TRACK_INIT Byte data[1];
    if (enabled) data[0] = 1;
    enabled = !enabled;
    // expected-warning@+1 {{read of byte range not initialized}}
    if (enabled) emit(data, 1);
}

void header(Byte* output) {
    output[1] = 7;
    output[0] = 9;
}
void uncertain(Byte* output);
void helpers() {
    SAFECPP_TRACK_INIT Byte data[4];
    auto tail = std::span{data}.last<2>();
    header(tail.data());
    emit(tail.data(), tail.size());
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(data, 1);
    // expected-warning@+1 {{cannot prove access}}
    uncertain(data);
    // expected-warning@+1 {{cannot prove access}}
    header(tail.last<1>().data());
}

void file(std::FILE* file) {
    SAFECPP_TRACK_INIT Byte buffer[16]{};
    auto n = std::fread(buffer, 1, sizeof(buffer), file);
    emit(buffer, n);
    std::fwrite(buffer, 1, n, file);
    // expected-warning@+1 {{read of byte range not initialized}}
    std::fwrite(buffer, 1, sizeof buffer, file);
    // A full-buffer receive starts a new payload, even after value initialization.
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(buffer, 16);
    // expected-warning@+1 {{cannot prove access}}
    auto elements = std::fread(buffer, 2, 8, file);
}

void reset_inside_loop() {
    SAFECPP_TRACK_INIT Byte buffer[4];
    for (int i = 0; i < 4; ++i) {
        buffer[i] = 1;
        SAFECPP_RESET_INIT(buffer);
    }
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(buffer, 4);
}

void format(int value) {
    SAFECPP_TRACK_INIT char buffer[16];
    int n = std::snprintf(buffer, sizeof buffer, "%d", value);
    if (n < 0) return;
    // expected-warning@+1 {{cannot prove access}}
    text(buffer, n);
    if (n >= 16) return;
    text(buffer, n);
    // expected-warning@+1 {{read of byte range not initialized}}
    text(buffer, 16);
}

#if defined(__unix__) || defined(__APPLE__)
void read_file(int fd) {
    SAFECPP_TRACK_INIT Byte buffer[16];
    const auto n = ::read(fd, buffer, sizeof buffer);
    // expected-warning@+1 {{cannot prove access}}
    emit(buffer, n);
    if (n <= 0) return;
    emit(buffer, n);
    emit(buffer, 1);
    // expected-warning@+1 {{read of byte range not initialized}}
    emit(buffer, sizeof buffer);
}

void forward(int in, int out, size_t cap) {
    SAFECPP_TRACK_INIT Byte buffer[128];
    if (cap > sizeof buffer) return;
    auto n = ::read(in, buffer, cap);
    if (n < 0) return;
    ::write(out, buffer, n);
    ::send(out, buffer, n, 0);
    // expected-warning@+1 {{read of byte range not initialized}}
    ::write(out, buffer, cap);
    // expected-warning@+1 {{read of byte range not initialized}}
    ::send(out, buffer, sizeof buffer, 0);
    auto m = ::pread(in, buffer, sizeof buffer, 0);
    if (m < 0) return;
    ::pwrite(out, buffer, m, 0);
    // expected-warning@+1 {{read of byte range not initialized}}
    ::pwrite(out, buffer, n, 0);
}

void datagram(int fd) {
    SAFECPP_TRACK_INIT Byte buffer[16];
    auto n = ::recvfrom(fd, buffer, sizeof buffer, 0, nullptr, nullptr);
    if (n < 0) return;
    ::sendto(fd, buffer, n, 0, nullptr, 0);
    // expected-warning@+1 {{read of byte range not initialized}}
    ::sendto(fd, buffer, sizeof buffer, 0, nullptr, 0);
}

void receive(int fd) {
    SAFECPP_TRACK_INIT Byte buffer[16];
    const auto n = ::recv(fd, buffer, sizeof buffer, 0);
    if (n < 0) return;
    emit(buffer, n);
    // expected-warning@+1 {{cannot prove access}}
    const auto truncated = ::recv(fd, buffer, sizeof buffer, MSG_TRUNC);
}
#endif
}  // namespace input_tests
