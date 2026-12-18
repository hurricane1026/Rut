#include "rut/common/checked_arithmetic.h"
#include "rut/common/buffer.h"
#include "rut/common/range_int.h"
#include "rut/runtime/json.h"
#include "rut/runtime/arena.h"

#include <sys/socket.h>
#include <unistd.h>

namespace rut {
template <typename T>
T wrapping_sub(T, T);
}

using rut::i64;
using Bytes = rut::u32;

void direct(char* out, const char* data, Bytes length, Bytes offset) {
    __builtin_memmove(out, data, length - offset);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memcpy(out, data, rut::wrapping_sub(length, offset));  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

void computed_local(char* out, const char* data, Bytes start, Bytes end) {
    Bytes count = end - start;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memmove(out, data + start, count);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

void through_copy(char* out, const char* data, Bytes start, Bytes end) {
    const Bytes remaining = end - start;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    const Bytes count = remaining;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memcpy(out, data, count);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

rut::Str through_buffer_api(rut::SliceBuffer* buffer, const char* data, Bytes length, Bytes offset) {
    buffer->consume(offset + 1);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    return {data, length - offset};  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

void capture_io(int fd, char* data, Bytes length) {
    Bytes remaining = length;
    while (remaining > 0) {
        const auto count = ::write(fd, data, remaining);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
        if (count <= 0 || count > remaining) return;
        remaining = Bytes(rut::range_int{remaining}.to<i64>() - count);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    }
    ::read(fd, data, remaining);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

void posix_byte_counts(int fd, char* data, Bytes length, Bytes offset) {
    ::read(fd, data, length - offset);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::pread(fd, data, length - offset, 0);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::pwrite(fd, data, length - offset, 0);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::send(fd, data, length - offset, 0);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::recv(fd, data, length - offset, 0);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::sendto(fd, data, length - offset, 0, nullptr, 0);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    ::recvfrom(fd, data, length - offset, 0, nullptr, nullptr);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

namespace unrelated {
void write(int, char*, Bytes);
void send(int, char*, Bytes, int);
}

void signed_and_unrelated_io(int fd, char* data, i64 length, Bytes code) {
    rut::range_int<0, 65536> count;
    if (count.try_set(length)) ::write(fd, data, count.to_u64());
    ::read(fd, data, sizeof(char));
    unrelated::write(fd, data, code + 1);
    unrelated::send(fd, data, code + 1, 0);
}

struct Queue {
    Bytes length;
    void append(char* out, const char* data, Bytes more) {
        length += more;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
        __builtin_memmove(out, data, length);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    }
};

template <typename Size>
char byte_at(const char* data, Size cursor) {
    ++cursor;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    return data[cursor];  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
template char byte_at<Bytes>(const char*, Bytes);

extern void zlib_boundary(Bytes);
extern void emit_stream_id(Bytes);
void signed_or_representation_only(char* out, const char* data, Bytes stream_id, i64 length) {
    emit_stream_id(stream_id & 0x7fffffffu);
    const auto hash = (rut::ModularBits<Bytes>{stream_id} * rut::ModularBits<Bytes>{2654435761u}).bits();
    emit_stream_id(hash % 30);
    rut::range_int<0, 65536> admitted;
    if (admitted.try_set(length)) {
        __builtin_memmove(out, data, admitted.to_u64());
        const Bytes capacity = admitted.to<Bytes>();
        zlib_boundary(capacity);
        __builtin_memcpy(out, data, capacity);
    }
    const i64 next = length + 1;
    out[next] = 0;
    out[1 + 1] = 0;
}

namespace rut {
struct SendLoop {
    bool submit_send(char*, const char*, i64);
};
bool client_send(SendLoop*, char*, const char*, i64);
}
void checked_retry(rut::SendLoop* loop, char* conn, const char* data, i64 length, i64 next) {
    Bytes send_length;
    if (!rut::range_int{length - next}.to(&send_length) ||  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
        !rut::client_send(loop, conn, data + next, send_length)) {}  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
void checked_method_retry(rut::SendLoop* loop, char* conn, const char* data, i64 length, i64 next) {
    Bytes send_length;
    if (!rut::range_int{length - next}.to(&send_length) ||  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
        !loop->submit_send(conn, data + next, send_length)) {}  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

namespace unrelated {
struct SendLoop {
    bool submit_send(char*, const char*, i64);
};
}
void unrelated_send(unrelated::SendLoop* loop, char* conn, const char* data, i64 length, i64 next) {
    Bytes value;
    if (!rut::range_int{length - next}.to(&value) ||
        !loop->submit_send(conn, data, value)) {}
}

void wrapped_set_length(rut::SliceBuffer* buffer, Bytes total, Bytes removed) {
    buffer->set_len(rut::wrapping_sub(rut::range_int{total}.to<Bytes>(),  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
                                     rut::range_int{removed}.to<Bytes>()));
}

void buffer_available_storage(rut::SliceBuffer* buffer) {
    const Bytes available = buffer->write_avail();  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    const i64 signed_available = buffer->write_avail();
    (void)available;
    (void)signed_available;
}

rut::Str checked_span(const char* data,
                      rut::range_int<0, 65536> start,
                      rut::range_int<0, 65536> end) {
    Bytes span;
    if (!(end - start).to(&span)) return {};  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    return {data, span};  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

void checked_writer_capacity(char* out, rut::range_int<1, 65536> buffer_size) {
    Bytes extent;
    if (!(buffer_size - rut::range_int<1, 2>{}).to(&extent)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    rut::json::Writer positional{out, extent};  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    rut::json::Writer designated{.data = out, .cap = extent};  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    rut::json::Writer signed_extent{out, (buffer_size - rut::range_int<1, 2>{}).value()};
    signed_extent.cap = extent;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}

namespace rut {
bool normalize_forward_target(Str input, char* output, i64 capacity, i64* length);
}
void checked_target_extents(rut::SliceArena& arena, rut::Str input, char* out) {
    Bytes count = 0;
    if (!rut::range_int(input.len.value()).to(&count)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    const Bytes copied = count;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    i64 length = 0;
    (void)rut::normalize_forward_target(input, out, copied, &length);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    (void)arena.alloc(count);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    rut::range_int<0, 65536> admitted;
    if (!admitted.try_set(input.len.value())) return;
    const auto difference = admitted - rut::range_int<1, 2>{};
    Bytes tail = 0;
    if (!difference.to(&tail)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memcpy(out, input.ptr, tail);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    (void)rut::normalize_forward_target(input, out, input.len.value(), &length);
    (void)arena.alloc(input.len.value());
}

void checked_protocol_only(i64 input) {
    Bytes wire_value = 0;
    if (rut::range_int{input}.to(&wire_value)) emit_stream_id(wire_value);
}

struct PersistedExtent { Bytes end; };
void checked_storage_boundary(PersistedExtent& state, i64 input) {
    decltype(state.end) physical = 0;
    if (!rut::range_int{input}.to(&physical)) return;
    state.end = physical;
}
void separate_storage_read(PersistedExtent& state, char* out, const char* data) {
    __builtin_memcpy(out, data, state.end);
}
void separate_storage_instances(PersistedExtent& stored, PersistedExtent& read, char* out,
                                const char* data, i64 input) {
    if (!rut::range_int{input}.to(&stored.end)) return;
    __builtin_memcpy(out, data, read.end);
}
void same_storage_instance(PersistedExtent& state, char* out, const char* data, i64 input) {
    if (!rut::range_int{input}.to(&state.end)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memcpy(out, data, state.end);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
void checked_local_to_same_field(PersistedExtent& state, char* out, const char* data, i64 input) {
    Bytes physical = 0;
    if (!rut::range_int{input}.to(&physical)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    state.end = physical;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    __builtin_memcpy(out, data, state.end);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
void checked_storage_and_buffer(PersistedExtent& state, char* out, const char* data, i64 input) {
    decltype(state.end) physical = 0;
    if (!rut::range_int{input}.to(&physical)) return;  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
    state.end = physical;
    __builtin_memcpy(out, data, physical);  // expected-warning {{use i64 or range_int for buffer size and offset arithmetic}}
}
