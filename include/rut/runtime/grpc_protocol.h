#pragma once

#include "rut/runtime/http_parser.h"
#include "safecpp/checked_index_range.h"

namespace rut {
inline bool grpc_header_name(Str name, Str expected) {
    if (name.len.value() != expected.len.value()) return false;
    for (::safecpp::range_int<0> i; i < name.len.value(); ++i) {
        char c = name.ptr[i.index()];
        range_int<'A', 'Z' + 1> upper_c;
        if (upper_c.try_set(range_int{c}.value()))
            c = (upper_c + range_constant<'a' - 'A'>()).to<decltype(c)>();
        if (c != expected.ptr[i.index()]) return false;
    }
    return true;
}
inline bool grpc_content_type(Str value) {
    constexpr Str prefix{"application/grpc", 16};
    if (value.len.value() < prefix.len.value()) return false;
    for (::safecpp::range_int<0> i; i < prefix.len.value(); ++i) {
        char c = value.ptr[i.index()];
        range_int<'A', 'Z' + 1> upper_c;
        if (upper_c.try_set(range_int{c}.value()))
            c = (upper_c + range_constant<'a' - 'A'>()).to<decltype(c)>();
        if (c != prefix.ptr[i.index()]) return false;
    }
    if (value.len.value() == prefix.len.value()) return true;
    const auto suffix = range_constant<prefix.len.value()>();
    const char delimiter = value.ptr[suffix.index()];
    return delimiter == '+' || delimiter == ';';
}
inline bool grpc_request(const ParsedRequest& req) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i)
        if (grpc_header_name(req.headers[i.index()].name, {"content-type", 12}))
            return grpc_content_type(req.headers[i.index()].value);
    return false;
}
}  // namespace rut
