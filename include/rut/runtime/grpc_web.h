#pragma once

#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/runtime/hpack.h"

#include <string.h>

namespace rut {

// A complete, buffered binary unary message, independent of transport routing.
constexpr i64 kGrpcWebMaxPayload = 4096;
constexpr i64 kGrpcWebMaxMessage = 1024;
constexpr i64 kGrpcWebMaxHeaders = 128;
constexpr i64 kGrpcWebMaxResponse = 5 + kGrpcWebMaxPayload + 5 + 13 + 2 + 16 + kGrpcWebMaxMessage;
static_assert(kGrpcWebMaxResponse <= 16LL * 1024LL);

enum class GrpcWebError : u8 {
    None,
    InvalidArgument,
    ShortFrame,
    Compressed,
    ClientTrailer,
    InvalidFlag,
    Oversized,
    MultipleFrames,
    InvalidTrailers,
    ShortOutput
};

struct GrpcWebFrame {
    i64 offset = 0;  // payload offset within input
    i64 length = 0;
};

[[nodiscard]] inline bool grpc_web_equal(Str value, const char* text, i64 length) {
    if (value.len.value() != length || !value.ptr || !text) return false;
    return memcmp(value.ptr, text, value.len.to_u64()) == 0;
}

// Parameters, text mode, JSON, and prefix matches are deliberately unsupported.
[[nodiscard]] inline bool grpc_web_content_type(Str value) {
    const i64 length = value.len.value();
    if (!value.ptr || (length != 20 && length != 26)) return false;
    constexpr char expected[] = "application/grpc-web+proto";
    range_int<0, 26> i;
    while (i < length) {
        char c = value.ptr[i.index()];
        range_int<'A', 'Z' + 1> upper_c;
        if (upper_c.try_set(range_int{c}.value()))
            c = (upper_c + range_constant<'a' - 'A'>()).to<decltype(c)>();
        if (c != expected[i.index()]) return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return true;
}

[[nodiscard]] inline GrpcWebError grpc_web_parse_request(const u8* data,
                                                         i64 length,
                                                         GrpcWebFrame* frame) {
    if (!frame || length < 0 || (!data && length != 0)) return GrpcWebError::InvalidArgument;
    if (length < 5) return GrpcWebError::ShortFrame;
    const u64 flags = data[0];
    if ((flags & 0x80u) != 0) return GrpcWebError::ClientTrailer;
    if ((flags & 1u) != 0) return GrpcWebError::Compressed;
    if (flags != 0) return GrpcWebError::InvalidFlag;
    const u64 wire_size =
        (range_int{data[1]}.scaled_by<(1u << 24u)>() + range_int{data[2]}.scaled_by<(1u << 16u)>() +
         range_int{data[3]}.scaled_by<(1u << 8u)>() + range_int{data[4]})
            .to_u64();
    if (wire_size > range_constant<kGrpcWebMaxPayload>().to_u64()) return GrpcWebError::Oversized;
    range_int<0, kGrpcWebMaxPayload + 1> bounded_size;
    if (!bounded_size.try_set(wire_size)) return GrpcWebError::Oversized;
    const auto total = bounded_size + range_constant<5>();
    if (length < total.value()) return GrpcWebError::ShortFrame;
    if (length > total.value()) return GrpcWebError::MultipleFrames;
    frame->offset = 5;
    frame->length = bounded_size.value();
    return GrpcWebError::None;
}

[[nodiscard]] inline bool grpc_web_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] inline bool grpc_web_message_valid(Str value) {
    const i64 length = value.len.value();
    if (length < 0 || length > kGrpcWebMaxMessage || (!value.ptr && length)) return false;
    range_int<0, kGrpcWebMaxMessage + 1> i;
    while (i < length) {
        const char c = value.ptr[i.index()];
        if (c < 0x20 || c > 0x7e) return false;
        if (c == '%') {
            const auto next = i + range_constant<1>();
            const auto last = i + range_constant<2>();
            if (last >= length || !grpc_web_hex(value.ptr[next.index()]) ||
                !grpc_web_hex(value.ptr[last.index()]))
                return false;
            if (!i.try_set((i + range_constant<3>()).value())) return false;
        } else if (!i.try_set((i + range_constant<1>()).value())) {
            return false;
        }
    }
    return true;
}

struct GrpcWebTrailers {
    i64 status_index = -1;
    i64 message_index = -1;
    bool have_message = false;
    i64 code = 0;
};

[[nodiscard]] inline GrpcWebError grpc_web_validate_response(const hpack::Header* headers,
                                                             i64 count,
                                                             const u8* response,
                                                             i64 response_len,
                                                             GrpcWebTrailers* trailers) {
    if (count < 0 || count > kGrpcWebMaxHeaders || (!headers && count) || response_len < 0 ||
        (!response && response_len) || !trailers)
        return GrpcWebError::InvalidArgument;
    Str status{};
    Str message{};
    i64 status_index = -1;
    i64 message_index = -1;
    bool have_status = false;
    bool have_message = false;
    range_int<0, kGrpcWebMaxHeaders + 1> i;
    while (i < count) {
        const auto& h = headers[i.index()];
        if (grpc_web_equal(h.name, "grpc-status", 11)) {
            if (have_status) return GrpcWebError::InvalidTrailers;
            have_status = true;
            status = h.value;
            status_index = i.value();
        } else if (grpc_web_equal(h.name, "grpc-message", 12)) {
            if (have_message) return GrpcWebError::InvalidTrailers;
            have_message = true;
            message = h.value;
            message_index = i.value();
        }
        if (!i.try_set((i + range_constant<1>()).value())) return GrpcWebError::InvalidArgument;
    }
    const i64 slen = status.len.value();
    if (!have_status || !status.ptr || slen < 1 || slen > 2 || status.ptr[0] < '0' ||
        status.ptr[0] > '9' ||
        (slen == 2 && (status.ptr[0] != '1' || status.ptr[1] < '0' || status.ptr[1] > '6')) ||
        (have_message && !grpc_web_message_valid(message)))
        return GrpcWebError::InvalidTrailers;
    if (status.ptr[0] == '0') {
        GrpcWebFrame frame;
        const auto result = grpc_web_parse_request(response, response_len, &frame);
        if (result != GrpcWebError::None) return result;
    } else if (response_len != 0) {
        return GrpcWebError::InvalidTrailers;
    }
    trailers->status_index = status_index;
    trailers->message_index = message_index;
    trailers->have_message = have_message;
    range_int<'0', '9' + 1> digit;
    if (!digit.try_set(byte_value(status.ptr[slen == 1 ? 0 : 1])))
        return GrpcWebError::InvalidTrailers;
    const auto numeric = digit - range_int<'0', '0' + 1>{};
    trailers->code = slen == 1 ? numeric.value() : (numeric + range_constant<10>()).value();
    return GrpcWebError::None;
}

// status/message are decoded HPACK fields; unrelated fields are ignored. For status 0,
// response must be exactly one uncompressed data frame. Other statuses require no
// response frame. Input and output ranges must not overlap. On failure no bytes or
// output length are changed.
[[nodiscard]] inline GrpcWebError grpc_web_write_response(const hpack::Header* headers,
                                                          i64 count,
                                                          const u8* response,
                                                          i64 response_len,
                                                          u8* out,
                                                          i64 capacity,
                                                          i64* written) {
    if (count < 0 || count > kGrpcWebMaxHeaders || (!headers && count) || response_len < 0 ||
        (!response && response_len) || capacity < 0 || !written || (!out && capacity))
        return GrpcWebError::InvalidArgument;
    GrpcWebTrailers trailers;
    const auto validation =
        grpc_web_validate_response(headers, count, response, response_len, &trailers);
    if (validation != GrpcWebError::None) return validation;
    range_int<0, kGrpcWebMaxHeaders> status_slot;
    if (!status_slot.try_set(trailers.status_index)) return GrpcWebError::InvalidArgument;
    const Str status = headers[status_slot.index()].value;
    Str message{};
    const bool have_message = trailers.have_message;
    if (have_message) {
        range_int<0, kGrpcWebMaxHeaders> message_slot;
        if (!message_slot.try_set(trailers.message_index)) return GrpcWebError::InvalidArgument;
        message = headers[message_slot.index()].value;
    }
    const i64 slen = status.len.value();
    range_int<0, kGrpcWebMaxMessage + 1> message_len;
    range_int<0, 3> status_len;
    range_int<0, kGrpcWebMaxPayload + 6> response_size;
    if (!message_len.try_set(have_message ? message.len.value() : 0) || !status_len.try_set(slen) ||
        !response_size.try_set(response_len))
        return GrpcWebError::InvalidArgument;
    range_int<0, 17> message_prefix;
    if (have_message && !message_prefix.try_set(16)) return GrpcWebError::InvalidArgument;
    const auto trailer_len = range_constant<13>() + status_len + message_prefix + message_len;
    const auto total = response_size + range_constant<5>() + trailer_len;
    if (capacity < total.value() || !out) return GrpcWebError::ShortOutput;
    if (response_len) __builtin_memcpy(out, response, response_size.to_u64());
    u8* p = out + response_size.index();
    const u64 wire_trailer_len = trailer_len.to_u64();
    p[0] = 0x80;
    p[1] = bounded_remainder<256>(shift_right_bits<24u>(wire_trailer_len)).to<u8>();
    p[2] = bounded_remainder<256>(shift_right_bits<16u>(wire_trailer_len)).to<u8>();
    p[3] = bounded_remainder<256>(shift_right_bits<8u>(wire_trailer_len)).to<u8>();
    p[4] = bounded_remainder<256>(wire_trailer_len).to<u8>();
    __builtin_memcpy(p + 5, "grpc-status: ", 13);
    __builtin_memcpy(p + 18, status.ptr, status_len.to_u64());
    if (have_message) {
        const auto message_header = range_constant<18>() + status_len;
        const auto message_start = range_constant<34>() + status_len;
        __builtin_memcpy(p + message_header.index(), "\r\ngrpc-message: ", 16);
        if (message_len.value())
            __builtin_memcpy(p + message_start.index(), message.ptr, message_len.to_u64());
    }
    *written = total.value();
    return GrpcWebError::None;
}
}  // namespace rut
