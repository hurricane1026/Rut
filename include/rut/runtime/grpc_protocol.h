#pragma once

#include "rut/runtime/http_parser.h"

namespace rut {
inline bool grpc_header_name(Str name, Str expected) {
    if (name.len.value() != expected.len.value()) return false;
    for (i64 i = 0; i < name.len.value(); i++) {
        char c = name.ptr[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != expected.ptr[i]) return false;
    }
    return true;
}
inline bool grpc_content_type(Str value) {
    constexpr Str prefix{"application/grpc", 16};
    if (value.len.value() < prefix.len.value()) return false;
    for (i64 i = 0; i < prefix.len.value(); i++) {
        char c = value.ptr[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != prefix.ptr[i]) return false;
    }
    if (value.len.value() == prefix.len.value()) return true;
    const auto suffix = range_constant<prefix.len.value()>();
    const char delimiter = value.ptr[suffix.index()];
    return delimiter == '+' || delimiter == ';';
}
inline bool grpc_request(const ParsedRequest& req) {
    for (u32 i = 0; i < req.header_count; i++)
        if (grpc_header_name(req.headers[i].name, {"content-type", 12}))
            return grpc_content_type(req.headers[i].value);
    return false;
}
}  // namespace rut
