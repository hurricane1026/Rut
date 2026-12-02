#include "rut/common/checked_arithmetic.h"
#include "rut/common/buffer.h"
#include "rut/common/range_int.h"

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
    const auto hash = rut::wrapping_mul(stream_id, Bytes{2654435761u});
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
