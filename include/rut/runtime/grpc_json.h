#pragma once

#include "rut/runtime/grpc_web.h"
#include "rut/runtime/json.h"

namespace rut {

constexpr i64 kGrpcJsonMaxInput = 4096;
constexpr i64 kGrpcJsonMaxText = 1024;
constexpr i64 kGrpcJsonMaxFrame = 1032;
constexpr i64 kGrpcJsonMaxResponse = 6155;

enum class GrpcJsonError : u8 { None, InvalidArgument, Invalid, Oversized, ShortOutput };

[[nodiscard]] inline bool grpc_json_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

inline void grpc_json_skip_space(Str source, i64* cursor) {
    range_int<0, kGrpcJsonMaxInput + 1> p;
    if (!p.try_set(*cursor)) return;
    while (p < source.len.value() && grpc_json_space(source.ptr[p.index()])) {
        if (!p.try_set((p + range_constant<1>()).value())) break;
    }
    *cursor = p.value();
}

[[nodiscard]] inline bool grpc_json_take(Str source, i64* cursor, char expected) {
    grpc_json_skip_space(source, cursor);
    range_int<0, kGrpcJsonMaxInput> p;
    if (!p.try_set(*cursor) || p >= source.len.value() || source.ptr[p.index()] != expected)
        return false;
    *cursor = (p + range_constant<1>()).value();
    return true;
}

// Strict application subset: exactly one string field named text, not general ProtoJSON.
// Input and output must not overlap; failure leaves output and written unchanged.
[[nodiscard]] inline GrpcJsonError grpc_json_encode_request(
    const u8* input, i64 length, u8* out, i64 capacity, i64* written) {
    if (length < 0 || (!input && length) || capacity < 0 || (!out && capacity) || !written)
        return GrpcJsonError::InvalidArgument;
    if (length > kGrpcJsonMaxInput) return GrpcJsonError::Oversized;
    if (!input) return GrpcJsonError::Invalid;
    const Str source{reinterpret_cast<const char*>(input), length};
    i64 cursor = 0;
    char key[4];
    char text[kGrpcJsonMaxInput];
    json::Writer key_writer{key, sizeof(key)};
    json::Writer value_writer{text, sizeof(text)};
    if (!grpc_json_take(source, &cursor, '{')) return GrpcJsonError::Invalid;
    grpc_json_skip_space(source, &cursor);
    if (!json::decode(source, &cursor, key_writer) || key_writer.len != 4 ||
        memcmp(key, "text", 4) != 0 || !grpc_json_take(source, &cursor, ':'))
        return GrpcJsonError::Invalid;
    grpc_json_skip_space(source, &cursor);
    if (!json::decode(source, &cursor, value_writer) || !grpc_json_take(source, &cursor, '}'))
        return GrpcJsonError::Invalid;
    grpc_json_skip_space(source, &cursor);
    if (cursor != length) return GrpcJsonError::Invalid;
    if (value_writer.len > kGrpcJsonMaxText) return GrpcJsonError::Oversized;
    range_int<0, kGrpcJsonMaxText + 1> n;
    if (!n.try_set(value_writer.len)) return GrpcJsonError::Invalid;
    range_int<0, 4> prefix;
    if (!prefix.try_set(n.value() == 0 ? 0 : (n.value() < 128 ? 2 : 3)))
        return GrpcJsonError::Invalid;
    const auto payload = n + prefix;
    const auto total = payload + range_constant<5>();
    if (capacity < total.value() || !out) return GrpcJsonError::ShortOutput;
    range_int<0, 256> high;
    if (!high.try_set(payload.divided_by<256>().value())) return GrpcJsonError::Invalid;
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    out[3] = high.to<u8>();
    out[4] = bounded_remainder<256>(payload.to_u64()).to<u8>();
    if (n.value()) {
        out[5] = 0x0a;
        if (n.value() < 128) {
            range_int<0, 128> small;
            if (!small.try_set(n.value())) return GrpcJsonError::Invalid;
            out[6] = small.to<u8>();
        } else {
            const auto low = bounded_remainder<128>(n.to_u64()) + range_constant<128>();
            range_int<0, 9> upper;
            if (!upper.try_set(n.divided_by<128>().value())) return GrpcJsonError::Invalid;
            out[6] = low.to<u8>();
            out[7] = upper.to<u8>();
        }
        const auto offset = range_constant<5>() + prefix;
        memcpy(out + offset.index(), text, n.to_u64());
    }
    *written = total.value();
    return GrpcJsonError::None;
}

[[nodiscard]] inline i64 grpc_json_http_status(i64 code) {
    switch (code) {
        case 0:
            return 200;
        case 3:
            return 400;
        case 5:
            return 404;
        case 7:
            return 403;
        case 8:
            return 429;
        case 4:
            return 504;
        case 14:
            return 503;
        default:
            return 502;
    }
}

// Validates the trailers and exactly one canonical string field (or proto3 empty message).
// Failure leaves output, written, and http_status unchanged.
[[nodiscard]] inline GrpcJsonError grpc_json_write_response(const u8* data,
                                                            i64 length,
                                                            const hpack::Header* trailers,
                                                            i64 count,
                                                            u8* out,
                                                            i64 capacity,
                                                            i64* written,
                                                            i64* http_status) {
    if (capacity < 0 || (!out && capacity) || !written || !http_status)
        return GrpcJsonError::InvalidArgument;
    GrpcWebTrailers checked;
    if (grpc_web_validate_response(trailers, count, data, length, &checked) != GrpcWebError::None)
        return GrpcJsonError::Invalid;
    char result[kGrpcJsonMaxResponse];
    json::Writer writer{result, sizeof(result)};
    if (checked.code != 0) {
        writer.text(lit_str("{\"error\":\"upstream gRPC error\"}"));
    } else {
        GrpcWebFrame frame;
        if (grpc_web_parse_request(data, length, &frame) != GrpcWebError::None)
            return GrpcJsonError::Invalid;
        range_int<0, kGrpcWebMaxPayload + 6> frame_offset;
        range_int<0, kGrpcWebMaxPayload + 1> frame_len;
        if (!frame_offset.try_set(frame.offset) || !frame_len.try_set(frame.length) ||
            (frame_offset + frame_len).value() > length)
            return GrpcJsonError::Invalid;
        const u8* payload = data + frame_offset.index();
        const u8* text = payload;
        i64 text_len = 0;
        if (frame.length) {
            if (frame.length < 2 || payload[0] != 0x0a) return GrpcJsonError::Invalid;
            const u8 first = payload[1];
            range_int<2, 4> prefix{range_constant<2>()};
            range_int<0, 1025> decoded;
            if (first < 128) {
                if (!decoded.try_set(first)) return GrpcJsonError::Invalid;
            } else {
                if (frame.length < 3 || payload[2] == 0 || payload[2] > 8)
                    return GrpcJsonError::Invalid;
                range_int<1, 9> upper;
                if (!upper.try_set(payload[2])) return GrpcJsonError::Invalid;
                const auto low = bounded_remainder<128>(first);
                if (!decoded.try_set((upper.scaled_by<128>() + low).value()))
                    return GrpcJsonError::Invalid;
                prefix = range_constant<3>();
            }
            if (frame.length != (prefix + decoded).value()) return GrpcJsonError::Invalid;
            text_len = decoded.value();
            text = payload + prefix.index();
        }
        writer.text(lit_str("{\"text\":"));
        if (!json::quote({reinterpret_cast<const char*>(text), text_len}, writer))
            return GrpcJsonError::Invalid;
        writer.put('}');
    }
    if (!writer.ok) return GrpcJsonError::Invalid;
    if (capacity < writer.len || !out) return GrpcJsonError::ShortOutput;
    range_int<0, kGrpcJsonMaxResponse + 1> result_len;
    if (!result_len.try_set(writer.len)) return GrpcJsonError::Invalid;
    memcpy(out, result, result_len.to_u64());
    *written = writer.len;
    *http_status = grpc_json_http_status(checked.code);
    return GrpcJsonError::None;
}
}  // namespace rut
