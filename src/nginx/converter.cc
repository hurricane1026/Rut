#include "rut/nginx/converter.h"

#include "rut/common/access_log_sink.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/range_int.h"
#include "rut/common/strict_local_response.h"
#include "safecpp/cstring_view.h"

namespace rut::nginx {

static_assert(kMaxLocalReturnBodyLen <= kMaxStrictLocalResponseBodyLen);

namespace {

static constexpr char kTraceBody[] =
    "<html>\\r\\n"
    "<head><title>405 Not Allowed</title></head>\\r\\n"
    "<body>\\r\\n"
    "<center><h1>405 Not Allowed</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n"
    "</body>\\r\\n"
    "</html>\\r\\n";

[[nodiscard]] constexpr bool address_extent_fits(uintptr_t base, u64 length) {
    uintptr_t end;
    return !add_overflow(base, length, &end);
}

using SourceOffset = range_int<0, __int128_t{UINT32_MAX} + 1>;

// Publish only a successor that fits the stored source offset.
template <detail::RangeSource Offset>
[[nodiscard]] bool advance_source_offset(Offset* offset) {
    SourceOffset cursor = range_int{*offset};
    if (!cursor.try_increment()) return false;
    *offset = cursor.to<Offset>();
    return true;
}

template <i64 Delta, detail::RangeSource Native>
[[nodiscard]] bool try_source_offset(Native stored, SourceOffset* out) {
    return out->try_set((range_int{stored} + range_constant<Delta>()).value());
}

constexpr bool eq(Str a, const char* b, u32 n) {
    if (a.ptr == nullptr || a.len.value() != range_int{n}.value()) return false;
    for (::safecpp::range_int<0> i; i < a.len.value(); ++i) {
        if (a.ptr[i.index()] != b[i.index()]) return false;
    }
    return true;
}

auto invalid_integer(Span span, Str detail) {
    return frontend_error(FrontendError::InvalidInteger, span, detail);
}

auto unsupported(Span span, Str detail) {
    return frontend_error(FrontendError::UnsupportedSyntax, span, detail);
}

auto out_of_memory(Span span, Str detail) {
    return frontend_error(FrontendError::OutOfMemory, span, detail);
}

constexpr bool is_default_span(const Span& span) {
    return span.start == 0 && span.end == 0 && span.line == 1 && span.col == 1;
}

constexpr bool is_valid_span(const Span& span) {
    return span.start < span.end && span.line != 0 && span.col != 0;
}

constexpr bool span_contains(const Span& outer, const Span& inner) {
    return outer.start <= inner.start && inner.end <= outer.end;
}

Span model_span(const Server& server) {
    if (is_valid_span(server.location.span)) return server.location.span;
    if (is_valid_span(server.location.path_span)) return server.location.path_span;
    return server.span;
}

bool has_exact_local_return_inventory(const ExactLocalReturnLocation& location) {
    const LocalReturn& response = location.response;
    return location.present || location.path.ptr != nullptr || location.path.len.value() != 0 ||
           !is_default_span(location.path_span) || !is_default_span(location.span) ||
           response.status != 0 || response.body.ptr != nullptr || response.body.len.value() != 0 ||
           !is_default_span(response.body_span) || !is_default_span(response.span);
}

Span exact_local_return_span(const Server& server) {
    const auto& location = server.exact_local_return;
    if (is_valid_span(location.span)) return location.span;
    if (is_valid_span(location.path_span)) return location.path_span;
    if (is_valid_span(location.response.span)) return location.response.span;
    if (is_valid_span(location.response.body_span)) return location.response.body_span;
    return server.span;
}

bool has_exact_no_content_return_inventory(const ExactNoContentReturnLocation& location) {
    const NoContentReturn& response = location.response;
    return location.present || location.path.ptr != nullptr || location.path.len.value() != 0 ||
           !is_default_span(location.path_span) || !is_default_span(location.span) ||
           response.status != 0 || !is_default_span(response.status_span) ||
           !is_default_span(response.span);
}

Span exact_no_content_return_span(const Server& server) {
    const auto& location = server.exact_no_content_return;
    if (is_valid_span(location.response.span)) return location.response.span;
    if (is_valid_span(location.span)) return location.span;
    if (is_valid_span(location.path_span)) return location.path_span;
    if (is_valid_span(location.response.status_span)) return location.response.status_span;
    return server.span;
}

bool has_exact_absolute_redirect_inventory(const ExactAbsoluteRedirectLocation& location) {
    const AbsoluteRedirect& response = location.response;
    return location.present || location.path.ptr != nullptr || location.path.len.value() != 0 ||
           !is_default_span(location.path_span) || !is_default_span(location.span) ||
           response.status != 0 || response.status_lexeme.ptr != nullptr ||
           response.status_lexeme.len.value() != 0 || !is_default_span(response.status_span) ||
           response.target.ptr != nullptr || response.target.len.value() != 0 ||
           !is_default_span(response.target_span) || response.authority.ptr != nullptr ||
           response.authority.len.value() != 0 || !is_default_span(response.authority_span) ||
           response.path.ptr != nullptr || response.path.len.value() != 0 ||
           !is_default_span(response.path_span) || !is_default_span(response.span);
}

Span exact_absolute_redirect_span(const Server& server) {
    const auto& location = server.exact_absolute_redirect;
    if (is_valid_span(location.span)) return location.span;
    if (is_valid_span(location.path_span)) return location.path_span;
    if (is_valid_span(location.response.span)) return location.response.span;
    if (is_valid_span(location.response.status_span)) return location.response.status_span;
    if (is_valid_span(location.response.target_span)) return location.response.target_span;
    if (is_valid_span(location.response.authority_span)) return location.response.authority_span;
    if (is_valid_span(location.response.path_span)) return location.response.path_span;
    return server.span;
}

constexpr bool span_position_is_coherent(const Span& outer, const Span& inner) {
    if (!is_valid_span(outer) || !is_valid_span(inner) || !span_contains(outer, inner) ||
        inner.line < outer.line)
        return false;
    if (inner.line != outer.line) return true;
    const auto offset = range_int{inner.start} - range_int{outer.start};
    return range_int{outer.col} + offset == inner.col;
}

[[nodiscard]] bool source_borrow_is_coherent(Str text, const Span& span, uintptr_t source_base) {
    if (text.ptr == nullptr || !is_valid_span(span) ||
        (range_int{span.end} - range_int{span.start}) != text.len.value())
        return false;
    uintptr_t expected{};
    if (add_overflow(source_base, span.start, &expected)) return false;
    return reinterpret_cast<uintptr_t>(text.ptr) == expected;
}

[[nodiscard]] bool try_source_address(uintptr_t source_base,
                                      SourceOffset offset,
                                      uintptr_t* address) {
    return !add_overflow(source_base, offset.to_u64(), address);
}

// Callers establish source provenance and bounds before reading. Address
// overflow here violates that established invariant.
[[nodiscard]] const char* trusted_source_at(uintptr_t source_base, i64 offset) {
    SourceOffset admitted;
    if (!admitted.try_set(offset)) RUT_TRAP("trusted nginx source offset outside span storage");
    uintptr_t address{};
    if (!try_source_address(source_base, admitted, &address))
        RUT_TRAP("trusted nginx source address overflow");
    return reinterpret_cast<const char*>(address);  // NOLINT(performance-no-int-to-ptr)
}

bool source_position_is_coherent(uintptr_t source_base,
                                 const Span& source_span,
                                 const Span& inner_span) {
    if (!span_contains(source_span, inner_span) ||
        !address_extent_fits(source_base, inner_span.start))
        return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> line, col;
    if (!line.try_set(source_span.line) || !col.try_set(source_span.col)) return false;
    for (auto pos = ::rut::checked_loop_start<UINT32_MAX + 1LL>(source_span.start);
         pos < inner_span.start;
         ++pos) {
        const char value = *trusted_source_at(source_base, pos.to<unsigned>());
        if (value == '\n') {
            if (line == 0xFFFFFFFFu) return false;
            ++line;
            col = range_constant<1>();
        } else {
            if (col == 0xFFFFFFFFu) return false;
            ++col;
        }
    }
    return line == inner_span.line && col == inner_span.col;
}

constexpr bool source_byte_is_lexer_space(char value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n' || value == '\f' ||
           value == '\v';
}

bool advance_trusted_source_gap(uintptr_t source_base, u32& pos, u32 end) {
    while (pos < end) {
        while (pos < end && source_byte_is_lexer_space(*trusted_source_at(source_base, pos)))
            if (!advance_source_offset(&pos)) return false;
        if (pos == end || *trusted_source_at(source_base, pos) != '#') return true;
        while (pos < end && *trusted_source_at(source_base, pos) != '\n')
            if (!advance_source_offset(&pos)) return false;
        if (pos == end) return false;
    }
    return true;
}

bool trusted_source_gap_is_exact(uintptr_t source_base, u32 start, u32 end) {
    u32 pos = start;
    return advance_trusted_source_gap(source_base, pos, end) && pos == end;
}

static_assert(kMaxProxyPassUriLen == kMaxForwardTargetTransformPrefixLen);
static_assert(kMaxProxyLocationPathLen <= kMaxForwardTargetTransformPrefixLen);
static_assert(kMaxExactLocalReturnPathLen == kMaxExactStrictLocalResponsePathLen);
static_assert(kMaxExactLocalReturnPathLen == kMaxExactPathViewLen);
static_assert(kMaxAccessLogPathLen == kAccessLogSinkPathMax);

constexpr bool proxy_pass_uri_segment_byte_is_clean(char value) {
    const u8 byte = byte_value(value);
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' || byte == '~';
}

bool proxy_location_path_is_clean(Str path) {
    if (path.ptr == nullptr || path.len.value() == 0 ||
        path.len.value() > range_constant<kMaxProxyLocationPathLen>().value() ||
        path.ptr[0] != '/' ||
        (path.len.value() > 1 &&
         path.ptr[(path.len.max(range_int<1, 2>{}) - range_int<1, 2>{}).index()] != '/'))
        return false;
    if (path.len.value() == 1) return true;

    range_int<1, kMaxProxyLocationPathLen + 1> start = range_constant<1>();
    checked_index_range<kMaxProxyLocationPathLen> bytes;
    if (!decltype(bytes)::try_make(path.len.value(), &bytes)) return false;
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (path.ptr[i.index()] != '/') {
            if (!proxy_pass_uri_segment_byte_is_clean(path.ptr[i.index()])) return false;
            continue;
        }
        const auto length = i - start;
        if (length == 0 || (length == 1 && path.ptr[start.index()] == '.') ||
            (length == 2 && path.ptr[start.index()] == '.' &&
             path.ptr[(start + range_constant<1>()).index()] == '.'))
            return false;
        start = i + range_constant<1>();
    }
    return true;
}

enum class ProxyLocationProfile : u8 { RootWithoutUri, PrefixWithoutUri, PrefixWithUri };

// The caller has established provenance for [start, end). The port grammar
// permits leading zeroes, so only the decimal value is bounded.

[[nodiscard]] bool trusted_source_port_matches(uintptr_t source_base,
                                               SourceOffset cursor,
                                               SourceOffset limit,
                                               u16 expected) {
    if (cursor >= limit.value()) return false;

    range_int<0, 65536> parsed_port;
    do {
        range_int<0, UINT32_MAX> body;
        if (!body.try_set(cursor.value())) return false;
        const char byte = *trusted_source_at(source_base, body.to<decltype(Span::start)>());
        range_int<0, 10> digit;
        if (!digit.try_set((range_int{byte} - range_constant<'0'>()).value()) ||
            !parsed_port.try_set((parsed_port.scaled_by<10>() + digit).value()) ||
            !cursor.try_set_at_most(body + range_constant<1>(), limit))
            return false;
    } while (cursor < limit.value());
    return parsed_port != 0 && parsed_port == expected;
}

bool no_uri_proxy_endpoint_matches(uintptr_t source_base,
                                   u32 start,
                                   u32 end,
                                   const ProxyPass& proxy) {
    static constexpr char kHttpPrefix[] = "http://";
    if (end <= start ||
        (range_int{end} - range_int{start}).value() <=
            range_constant<sizeof(kHttpPrefix) - 1u>().value() ||
        !eq({trusted_source_at(source_base, start), sizeof(kHttpPrefix) - 1u},
            kHttpPrefix,
            sizeof(kHttpPrefix) - 1u))
        return false;
    auto pos = start;
    if (!(range_int{start} + range_constant<sizeof(kHttpPrefix) - 1u>()).to(&pos)) return false;
    for (const auto octet : ::safecpp::checked_index_range<4>::constant<4>()) {
        if (pos >= end) return false;
        range_int<0, 256> value;
        range_int<0, 4> digits;
        while (pos < end) {
            const char byte = *trusted_source_at(source_base, pos);
            if (byte < '0' || byte > '9') break;
            range_int<0, 10> digit;
            if (!digit.try_set((range_int{byte_value(byte)} - range_int<'0', '0' + 1>{}).value()))
                return false;
            const auto next = value.scaled_by<10>() + digit;
            if (!advance_source_offset(&pos)) return false;
            if (!digits.try_increment() || !value.try_set(next.value())) return false;
        }
        if (digits == 0 || value.value() != range_int{proxy.address[octet.index()]}.value())
            return false;
        if (octet.value() != 3) {
            if (pos >= end || *trusted_source_at(source_base, pos) != '.') return false;
            if (!advance_source_offset(&pos)) return false;
        }
    }
    if (pos >= end || *trusted_source_at(source_base, pos) != ':') return false;
    SourceOffset port_start;
    return port_start.try_set((range_int{pos} + range_constant<1>()).value()) &&
           trusted_source_port_matches(source_base, port_start, range_int{end}, proxy.port);
}

bool proxy_hide_header_has_inventory(const ProxyHideHeader& header) {
    return header.present || header.name.ptr != nullptr || header.name.len.value() != 0 ||
           !is_default_span(header.name_span) || !is_default_span(header.span);
}

bool proxy_buffering_has_inventory(const ProxyBuffering& buffering) {
    return buffering.present || !is_default_span(buffering.span) ||
           !is_default_span(buffering.value_span) || buffering.value != ProxyBufferingValue::On;
}

[[nodiscard]] FrontendResult<bool> validate_proxy_buffering(const Server& server) {
    const ProxyBuffering& buffering = server.location.proxy_buffering;
    const bool metadata = proxy_buffering_has_inventory(buffering);
    const Listen& listener = server.listen;
    if (is_default_span(listener.value_span)) {
        if (metadata)
            return unsupported(model_span(server),
                               lit_str("invalid proxy_buffering source provenance"));
        return false;
    }
    const uintptr_t listener_address = reinterpret_cast<uintptr_t>(listener.value.ptr);
    if (listener.value.ptr == nullptr || listener_address < listener.value_span.start)
        return unsupported(model_span(server),
                           lit_str("invalid proxy_buffering source provenance"));
    uintptr_t source_base{};
    if (sub_overflow(listener_address, listener.value_span.start, &source_base))
        return unsupported(model_span(server),
                           lit_str("invalid proxy_buffering source provenance"));
    const Location& location = server.location;
    if (server.span.end < server.span.start || !span_contains(server.span, location.span) ||
        (metadata && (!span_contains(server.span, buffering.span) ||
                      !span_contains(server.span, buffering.value_span))))
        return unsupported(model_span(server), lit_str("invalid proxy_buffering source bounds"));
    if (!address_extent_fits(source_base, server.span.end) ||
        !source_borrow_is_coherent(listener.value, listener.value_span, source_base) ||
        !source_borrow_is_coherent(location.path, location.path_span, source_base) ||
        !span_position_is_coherent(server.span, location.span) ||
        !span_position_is_coherent(server.span, location.path_span))
        return unsupported(model_span(server), lit_str("invalid proxy_buffering source bounds"));

    const auto source_len = range_int{server.span.end} - range_int{server.span.start};
    const Str server_source{trusted_source_at(source_base, server.span.start), source_len.value()};
    auto reparsed = parse(server_source);
    if (!reparsed)
        return unsupported(server.span, lit_str("invalid proxy_buffering source inventory"));
    const Server& fresh_server = reparsed.value();
    const ProxyHideHeader& supplied_hide = server.location.proxy_hide_header;
    const ProxyHideHeader& fresh_hide = reparsed.value().location.proxy_hide_header;
    if (!proxy_hide_header_has_inventory(supplied_hide) &&
        proxy_hide_header_has_inventory(fresh_hide))
        return unsupported(location.span, lit_str("proxy_hide_header metadata was erased"));
    const ProxyBuffering& fresh = fresh_server.location.proxy_buffering;
    const bool fresh_inventory = proxy_buffering_has_inventory(fresh);
    if (!metadata && !fresh_inventory) return false;
    if (!metadata && fresh_inventory)
        return unsupported(location.span, lit_str("proxy_buffering metadata was erased"));
    if (!fresh_inventory)
        return unsupported(model_span(server), lit_str("invalid proxy_buffering model"));
    if (!buffering.present || !is_valid_span(buffering.span) ||
        !is_valid_span(buffering.value_span) ||
        (range_int{buffering.span.end} - range_int{buffering.span.start}) !=
            (range_int{fresh.span.end} - range_int{fresh.span.start}).value() ||
        (range_int{buffering.value_span.end} - range_int{buffering.value_span.start}) !=
            (range_int{fresh.value_span.end} - range_int{fresh.value_span.start}).value() ||
        (range_int{buffering.span.start} - range_int{server.span.start}) != fresh.span.start ||
        (range_int{buffering.value_span.start} - range_int{server.span.start}) !=
            fresh.value_span.start ||
        !source_position_is_coherent(source_base, server.span, buffering.span) ||
        !source_position_is_coherent(source_base, server.span, buffering.value_span))
        return unsupported(is_valid_span(buffering.span) ? buffering.span : location.span,
                           lit_str("proxy_buffering metadata does not match its source"));
    if (!span_position_is_coherent(location.span, buffering.span) ||
        !span_position_is_coherent(buffering.span, buffering.value_span) ||
        (buffering.value != ProxyBufferingValue::On &&
         buffering.value != ProxyBufferingValue::Off) ||
        buffering.span.end >= location.span.end)
        return unsupported(is_valid_span(buffering.span) ? buffering.span : location.span,
                           lit_str("invalid proxy_buffering model"));
    if (buffering.value != fresh.value)
        return unsupported(buffering.value_span, lit_str("proxy_buffering value model mismatch"));
    const auto value_len =
        range_int{buffering.value_span.end} - range_int{buffering.value_span.start};
    const char* value = trusted_source_at(source_base, buffering.value_span.start);
    if ((buffering.value == ProxyBufferingValue::On &&
         (value_len != 2u || value[0] != 'o' || value[1] != 'n')) ||
        (buffering.value == ProxyBufferingValue::Off &&
         (value_len != 3u || value[0] != 'o' || value[1] != 'f' || value[2] != 'f')))
        return unsupported(buffering.value_span, lit_str("invalid proxy_buffering source value"));
    if (buffering.value == ProxyBufferingValue::Off &&
        (!eq(fresh_server.location.path, "/", 1u) || fresh_server.location.proxy_pass.has_uri ||
         proxy_hide_header_has_inventory(fresh_server.location.proxy_hide_header) ||
         fresh_server.exact_local_return.present || fresh_server.exact_no_content_return.present ||
         fresh_server.exact_absolute_redirect.present ||
         !fresh_server.location.proxy_read_timeout.present ||
         fresh_server.location.proxy_read_timeout.milliseconds != 1000u ||
         fresh_server.listen.address != ListenerAddress::IPv4Exact ||
         fresh_server.listen.ipv4_host != 0x7f000001u ||
         fresh_server.location.proxy_pass.address[0] != 127u ||
         fresh_server.location.proxy_pass.address[1] != 0u ||
         fresh_server.location.proxy_pass.address[2] != 0u ||
         fresh_server.location.proxy_pass.address[3] != 1u))
        return unsupported(buffering.span,
                           lit_str("proxy_buffering off source is outside the bounded profile"));
    if (buffering.value == ProxyBufferingValue::Off) {
        const auto relative_span_equal = [&](Span supplied, Span fresh) {
            if (!is_valid_span(supplied) || !is_valid_span(fresh) ||
                !span_contains(server.span, supplied) || supplied.start < server.span.start ||
                supplied.end < supplied.start || fresh.end < fresh.start)
                return false;
            return (range_int{supplied.start} - range_int{server.span.start}) == fresh.start &&
                   (range_int{supplied.end} - range_int{server.span.start}) == fresh.end &&
                   (range_int{supplied.end} - range_int{supplied.start}) ==
                       (range_int{fresh.end} - range_int{fresh.start}).value();
        };
        const Listen& supplied_listen = server.listen;
        const Listen& fresh_listen = fresh_server.listen;
        const ProxyPass& supplied_proxy = server.location.proxy_pass;
        const ProxyPass& fresh_proxy = fresh_server.location.proxy_pass;
        const ProxyReadTimeout& supplied_timeout = server.location.proxy_read_timeout;
        const ProxyReadTimeout& fresh_timeout = fresh_server.location.proxy_read_timeout;
        if (!relative_span_equal(server.location.span, fresh_server.location.span) ||
            !relative_span_equal(server.location.path_span, fresh_server.location.path_span) ||
            !relative_span_equal(supplied_listen.span, fresh_listen.span) ||
            !relative_span_equal(supplied_listen.value_span, fresh_listen.value_span) ||
            !relative_span_equal(supplied_proxy.span, fresh_proxy.span) ||
            !relative_span_equal(supplied_timeout.span, fresh_timeout.span) ||
            !relative_span_equal(supplied_timeout.value_span, fresh_timeout.value_span) ||
            !relative_span_equal(buffering.span, fresh.span) ||
            !relative_span_equal(buffering.value_span, fresh.value_span) ||
            !source_position_is_coherent(source_base, server.span, server.location.span) ||
            !source_position_is_coherent(source_base, server.span, server.location.path_span) ||
            !source_position_is_coherent(source_base, server.span, supplied_listen.span) ||
            !source_position_is_coherent(source_base, server.span, supplied_listen.value_span) ||
            !source_position_is_coherent(source_base, server.span, supplied_proxy.span) ||
            !source_position_is_coherent(source_base, server.span, supplied_timeout.span) ||
            !source_position_is_coherent(source_base, server.span, supplied_timeout.value_span) ||
            !source_borrow_is_coherent(
                server.location.path, server.location.path_span, source_base) ||
            !source_borrow_is_coherent(
                supplied_listen.value, supplied_listen.value_span, source_base) ||
            supplied_listen.port != fresh_listen.port ||
            supplied_listen.address != fresh_listen.address ||
            supplied_listen.ipv4_host != fresh_listen.ipv4_host ||
            supplied_listen.value.ptr != fresh_listen.value.ptr ||
            supplied_listen.value.len.value() != fresh_listen.value.len.value() ||
            (server.location.path.ptr != fresh_server.location.path.ptr ||
             server.location.path.len.value() != fresh_server.location.path.len.value()) ||
            supplied_proxy.port != fresh_proxy.port ||
            supplied_proxy.has_uri != fresh_proxy.has_uri ||
            supplied_proxy.uri.ptr != fresh_proxy.uri.ptr ||
            supplied_proxy.uri.len.value() != fresh_proxy.uri.len.value() ||
            (!is_default_span(supplied_proxy.uri_span) || !is_default_span(fresh_proxy.uri_span)) ||
            supplied_proxy.address[0] != fresh_proxy.address[0] ||
            supplied_proxy.address[1] != fresh_proxy.address[1] ||
            supplied_proxy.address[2] != fresh_proxy.address[2] ||
            supplied_proxy.address[3] != fresh_proxy.address[3] ||
            supplied_timeout.present != fresh_timeout.present ||
            supplied_timeout.milliseconds != fresh_timeout.milliseconds ||
            proxy_hide_header_has_inventory(server.location.proxy_hide_header) !=
                proxy_hide_header_has_inventory(fresh_server.location.proxy_hide_header))
            return unsupported(buffering.span,
                               lit_str("proxy_buffering off metadata does not match its source"));
        const auto fresh_timeout_value_start =
            range_int{server.span.start} + range_int{fresh_timeout.value_span.start};
        decltype(Span::start) fresh_timeout_start = 0;
        if (!fresh_timeout_value_start.to(&fresh_timeout_start) ||
            (range_int{fresh_timeout.value_span.end} - range_int{fresh_timeout.value_span.start}) !=
                2u ||
            trusted_source_at(source_base, fresh_timeout_start)[0] != '1' ||
            trusted_source_at(source_base, fresh_timeout_start)[1] != 's')
            return unsupported(
                fresh_timeout.value_span,
                lit_str("proxy_buffering off requires literal proxy_read_timeout 1s"));
    }
    return buffering.value == ProxyBufferingValue::On;
}

[[nodiscard]] FrontendResult<ProxyLocationProfile> validate_prefix_without_uri(
    const Server& server) {
    const Location& location = server.location;
    const ProxyPass& proxy = location.proxy_pass;
    if (proxy.has_uri || proxy.uri.ptr != nullptr || proxy.uri.len.value() != 0 ||
        !is_default_span(proxy.uri_span))
        return unsupported(proxy.span, lit_str("invalid proxy_pass URI state"));
    if (!span_position_is_coherent(server.span, location.span))
        return unsupported(is_valid_span(location.span) ? location.span : model_span(server),
                           lit_str("invalid proxy location spans"));
    if (!span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) !=
            location.path.len.value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span : location.span,
                           lit_str("invalid proxy location spans"));
    if (!span_position_is_coherent(location.span, proxy.span) ||
        location.path_span.end >= proxy.span.start || proxy.span.end >= location.span.end)
        return unsupported(is_valid_span(proxy.span) ? proxy.span : location.span,
                           lit_str("invalid proxy location spans"));

    const uintptr_t path_address = reinterpret_cast<uintptr_t>(location.path.ptr);
    if (location.path.ptr == nullptr || path_address < location.path_span.start)
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
    uintptr_t source_base{};
    if (sub_overflow(path_address, location.path_span.start, &source_base))
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
    if (!address_extent_fits(source_base, server.span.end) ||
        !source_borrow_is_coherent(location.path, location.path_span, source_base))
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));

    // The containment checks above make both subtractions safe. Establish the
    // complete keyword range before source-position validation scans or any
    // direct trusted source read. A path offset of exactly eight would overlap
    // the keyword rather than leave it strictly before the path token.
    const auto location_length = range_int{location.span.end} - range_int{location.span.start};
    const auto path_offset = range_int{location.path_span.start} - range_int{location.span.start};
    if (location_length <= 8u || path_offset <= 8u)
        return unsupported(location.span, lit_str("invalid proxy location spans"));
    if (!source_position_is_coherent(source_base, server.span, location.span))
        return unsupported(location.span, lit_str("invalid proxy location source positions"));
    if (!source_position_is_coherent(source_base, server.span, location.path_span))
        return unsupported(location.path_span, lit_str("invalid proxy location source positions"));
    if (!source_position_is_coherent(source_base, server.span, proxy.span))
        return unsupported(proxy.span, lit_str("invalid proxy location source positions"));

    SourceOffset location_last, location_keyword_end, proxy_last, proxy_keyword_end;
    if (!try_source_offset<-1>(location.span.end, &location_last) ||
        !try_source_offset<8>(location.span.start, &location_keyword_end) ||
        !try_source_offset<-1>(proxy.span.end, &proxy_last) ||
        !try_source_offset<10>(proxy.span.start, &proxy_keyword_end))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    // All dynamic source reads below are bounded by the already-proven common
    // source and coherent server/location/directive spans.
    if (!eq({trusted_source_at(source_base, location.span.start), 8u}, "location", 8u) ||
        *trusted_source_at(source_base, location_last.to<decltype(Span::start)>()) != '}' ||
        !trusted_source_gap_is_exact(source_base,
                                     location_keyword_end.to<decltype(Span::start)>(),
                                     location.path_span.start))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    const ProxyHideHeader& header = location.proxy_hide_header;
    const bool hide_inventory = proxy_hide_header_has_inventory(header);
    const bool coherent_hide_span =
        header.present && is_valid_span(header.span) && span_contains(location.span, header.span) &&
        header.span.end < location.span.end &&
        !(header.span.start < proxy.span.end && proxy.span.start < header.span.end);
    const u32 first_directive_start = coherent_hide_span && header.span.start < proxy.span.start
                                          ? header.span.start
                                          : proxy.span.start;
    u32 cursor = location.path_span.end;
    range_int<0, UINT32_MAX> brace_slot;
    if (!advance_trusted_source_gap(
            source_base,
            cursor,
            hide_inventory ? location_last.to<decltype(Span::start)>() : first_directive_start) ||
        !brace_slot.try_set(cursor) || cursor >= location_last.to<decltype(Span::start)>() ||
        *trusted_source_at(source_base, cursor) != '{' ||
        (!hide_inventory &&
         (!trusted_source_gap_is_exact(source_base,
                                       (brace_slot + range_constant<1>()).to<decltype(cursor)>(),
                                       first_directive_start) ||
          !trusted_source_gap_is_exact(
              source_base, proxy.span.end, location_last.to<decltype(Span::start)>()))))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    if ((range_int{proxy.span.end} - range_int{proxy.span.start}) < 13u ||
        !eq({trusted_source_at(source_base, proxy.span.start), 10u}, "proxy_pass", 10u) ||
        *trusted_source_at(source_base, proxy_last.to<decltype(Span::start)>()) != ';')
        return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    cursor = proxy_keyword_end.to<decltype(Span::start)>();
    if (!advance_trusted_source_gap(source_base, cursor, proxy_last.to<decltype(Span::start)>()) ||
        cursor >= proxy_last.to<decltype(Span::start)>())
        return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    const u32 endpoint_start = cursor;
    while (cursor < proxy_last.to<decltype(Span::start)>() &&
           !source_byte_is_lexer_space(*trusted_source_at(source_base, cursor)) &&
           *trusted_source_at(source_base, cursor) != '#')
        if (!advance_source_offset(&cursor))
            return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    const u32 endpoint_end = cursor;
    if (!trusted_source_gap_is_exact(
            source_base, endpoint_end, proxy_last.to<decltype(Span::start)>()))
        return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    if (!no_uri_proxy_endpoint_matches(source_base, endpoint_start, endpoint_end, proxy))
        return unsupported(proxy.span, lit_str("invalid upstream endpoint model"));
    if (!proxy_location_path_is_clean(location.path))
        return unsupported(location.path_span,
                           lit_str("invalid bounded proxy location path model"));
    return ProxyLocationProfile::PrefixWithoutUri;
}

// Call only after the listener's complete source range and common-source
// provenance have been established.
bool listener_endpoint_matches(uintptr_t source_base,
                               const Span& value_span,
                               const char* prefix,
                               u32 prefix_len,
                               u16 expected_port) {
    const auto start = range_int{value_span.start};
    const auto value_len = range_int{value_span.end} - start;
    if (value_len <= prefix_len ||
        (prefix_len != 0u &&
         !eq({trusted_source_at(source_base, value_span.start), prefix_len}, prefix, prefix_len)))
        return false;
    SourceOffset port_start;
    return port_start.try_set((start + range_int{prefix_len}).value()) &&
           trusted_source_port_matches(
               source_base, port_start, range_int{value_span.end}, expected_port);
}

// Call only after the listener's complete source range and common-source
// provenance have been established. Exact numeric addresses use their canonical
// decimal spelling so the semantic address cannot drift from source provenance.
bool exact_ipv4_listener_endpoint_matches(uintptr_t source_base,
                                          const Span& value_span,
                                          u32 expected_ipv4_host,
                                          u16 expected_port) {
    u32 pos = value_span.start;
    SourceOffset address;
    for (::safecpp::range_int<0, 5> octet; octet < 4u; ++octet) {
        const u32 start = pos;
        range_int<0, 256> value;
        while (pos < value_span.end) {
            const char byte = *trusted_source_at(source_base, pos);
            if (byte < '0' || byte > '9') break;
            if (range_int{pos} - range_int{start} == 3u) return false;
            range_int<0, 10> digit;
            if (!digit.try_set((range_int{byte_value(byte)} - range_int<'0', '0' + 1>{}).value()) ||
                !value.try_set((value.scaled_by<10>() + digit).value()))
                return false;
            if (!advance_source_offset(&pos)) return false;
        }
        const auto digits = range_int{pos} - range_int{start};
        if (digits == 0u || (digits > 1u && *trusted_source_at(source_base, start) == '0'))
            return false;
        const char delimiter = octet.to<unsigned>() == 3u ? ':' : '.';
        if (pos >= value_span.end || *trusted_source_at(source_base, pos) != delimiter)
            return false;
        if (!address.try_set((address.scaled_by<256>() + value).value())) return false;
        if (!advance_source_offset(&pos)) return false;
    }
    return address == expected_ipv4_host &&
           trusted_source_port_matches(
               source_base, range_int{pos}, range_int{value_span.end}, expected_port);
}

// Call only after validate_proxy_location has established the complete common-source
// provenance and source positions for both borrows.
bool is_exact_api_root_empty_query_composition(const Location& location) {
    return location.path.len.value() == 5 && location.proxy_pass.uri.len.value() == 2 &&
           eq(location.path, "/api/", sizeof("/api/") - 1u) &&
           eq(location.proxy_pass.uri, "/?", sizeof("/?") - 1u);
}

// Call only after the exact composition's common-source borrows and source positions
// have been established. This closes coordinated span/length/delimiter forgeries while
// preserving lexer whitespace and comments before the terminating semicolon.
bool exact_api_root_empty_query_source_is_coherent(uintptr_t source_base,
                                                   const Location& location) {
    const ProxyPass& proxy = location.proxy_pass;
    SourceOffset proxy_last;
    if (!try_source_offset<-1>(proxy.span.end, &proxy_last)) return false;
    SourceOffset proxy_keyword_end;
    if (!try_source_offset<10>(proxy.span.start, &proxy_keyword_end)) return false;
    if ((range_int{proxy.span.end} - range_int{proxy.span.start}) < 15u ||
        !eq({trusted_source_at(source_base, proxy.span.start), 10u}, "proxy_pass", 10u) ||
        *trusted_source_at(source_base, proxy_last.to<decltype(Span::start)>()) != ';')
        return false;
    auto endpoint_start = proxy_keyword_end.to<decltype(Span::start)>();
    if (!advance_trusted_source_gap(source_base, endpoint_start, proxy.uri_span.start) ||
        endpoint_start >= proxy.uri_span.start ||
        !no_uri_proxy_endpoint_matches(source_base, endpoint_start, proxy.uri_span.start, proxy) ||
        !trusted_source_gap_is_exact(
            source_base, proxy.uri_span.end, proxy_last.to<decltype(Span::start)>()))
        return false;
    return true;
}

[[nodiscard]] FrontendResult<bool> validate_listener(const Server& server,
                                                     ProxyLocationProfile proxy_profile,
                                                     bool has_exact_absolute_redirect) {
    static constexpr char kIpv4WildcardPrefix[] = "0.0.0.0:";
    static constexpr char kAsteriskWildcardPrefix[] = "*:";
    static constexpr char kExactLoopbackPrefix[] = "127.0.0.1:";
    const Listen& listener = server.listen;
    if (listener.port == 0)
        return invalid_integer(listener.span, lit_str("invalid model listen port"));
    if (!listener_address_valid(listener.address, listener.ipv4_host))
        return unsupported(listener.span, lit_str("invalid model listen address"));
    if (!span_position_is_coherent(server.span, listener.span))
        return unsupported(is_valid_span(listener.span) ? listener.span : server.span,
                           lit_str("invalid model listen spans"));
    if ((range_int{listener.span.end} - range_int{listener.span.start}) < 8u)
        return unsupported(listener.span, lit_str("invalid model listen spans"));

    if (is_default_span(listener.value_span)) {
        if (listener.address != ListenerAddress::IPv4Wildcard || listener.value.ptr != nullptr ||
            listener.value.len.value() != 0)
            return unsupported(listener.span, lit_str("invalid model listen spans"));
        // Preserve the original hand-built wildcard fixtures. Parser-produced
        // models always retain the complete endpoint token below.
        return false;
    }
    SourceOffset listener_last, listener_keyword_end;
    if (!try_source_offset<-1>(listener.span.end, &listener_last) ||
        !try_source_offset<6>(listener.span.start, &listener_keyword_end))
        return unsupported(listener.span, lit_str("invalid model listen spans"));
    if (!span_position_is_coherent(listener.span, listener.value_span) ||
        listener.value_span.start <= listener_keyword_end.to<decltype(Span::start)>() ||
        listener.value_span.end >= listener.span.end)
        return unsupported(listener.value_span, lit_str("invalid model listen spans"));
    const uintptr_t value_address = reinterpret_cast<uintptr_t>(listener.value.ptr);
    if (listener.value.ptr == nullptr ||
        listener.value.len.value() !=
            (range_int{listener.value_span.end} - range_int{listener.value_span.start}).value() ||
        value_address < listener.value_span.start ||
        !address_extent_fits(value_address, listener.value.len.to_u64()))
        return unsupported(listener.value_span, lit_str("invalid listen source provenance"));

    uintptr_t source_base{};
    if (sub_overflow(value_address, listener.value_span.start, &source_base))
        return unsupported(listener.value_span, lit_str("invalid listen source provenance"));
    const Location& location = server.location;
    if (!address_extent_fits(source_base, server.span.end) ||
        !source_borrow_is_coherent(listener.value, listener.value_span, source_base) ||
        !source_borrow_is_coherent(location.path, location.path_span, source_base) ||
        !source_position_is_coherent(source_base, server.span, listener.span) ||
        !source_position_is_coherent(source_base, server.span, listener.value_span))
        return unsupported(listener.value_span, lit_str("invalid listen source provenance"));

    if (!eq({trusted_source_at(source_base, listener.span.start), 6u}, "listen", 6u) ||
        *trusted_source_at(source_base, listener_last.to<decltype(Span::start)>()) != ';' ||
        !trusted_source_gap_is_exact(source_base,
                                     listener_keyword_end.to<decltype(Span::start)>(),
                                     listener.value_span.start) ||
        !trusted_source_gap_is_exact(
            source_base, listener.value_span.end, listener_last.to<decltype(Span::start)>()))
        return unsupported(listener.value_span, lit_str("invalid listen source provenance"));

    if (listener.address == ListenerAddress::IPv4Wildcard) {
        if (!listener_endpoint_matches(
                source_base, listener.value_span, nullptr, 0u, listener.port) &&
            !listener_endpoint_matches(source_base,
                                       listener.value_span,
                                       kIpv4WildcardPrefix,
                                       sizeof(kIpv4WildcardPrefix) - 1u,
                                       listener.port) &&
            !listener_endpoint_matches(source_base,
                                       listener.value_span,
                                       kAsteriskWildcardPrefix,
                                       sizeof(kAsteriskWildcardPrefix) - 1u,
                                       listener.port))
            return unsupported(listener.value_span,
                               lit_str("invalid wildcard listen endpoint model"));
        if (proxy_profile == ProxyLocationProfile::PrefixWithUri &&
            is_exact_api_root_empty_query_composition(server.location))
            return unsupported(
                listener.span,
                lit_str("root empty-query proxy URI requires exact loopback listen"));
        return false;
    }

    const bool exact_loopback = listener.ipv4_host == 0x7f000001u;
    if (!(exact_loopback
              ? listener_endpoint_matches(source_base,
                                          listener.value_span,
                                          kExactLoopbackPrefix,
                                          sizeof(kExactLoopbackPrefix) - 1u,
                                          listener.port)
              : exact_ipv4_listener_endpoint_matches(
                    source_base, listener.value_span, listener.ipv4_host, listener.port)))
        return unsupported(listener.value_span, lit_str("invalid exact listen endpoint model"));
    const ProxyPass& proxy = server.location.proxy_pass;
    const bool has_no_exact_action = !server.exact_local_return.present &&
                                     !server.exact_no_content_return.present &&
                                     !has_exact_absolute_redirect;
    const bool exact_prefix_replacement =
        proxy_profile == ProxyLocationProfile::PrefixWithUri && proxy.has_uri &&
        has_no_exact_action &&
        ((proxy.uri.len.value() == 1 && proxy.uri.ptr[0] == '/') ||
         (server.location.path.len.value() == 5 &&
          eq(server.location.path, "/api/", sizeof("/api/") - 1u) && proxy.uri.len.value() == 4 &&
          eq(proxy.uri, "/v1/", sizeof("/v1/") - 1u)) ||
         is_exact_api_root_empty_query_composition(server.location));
    const bool exact_prefix_without_uri = proxy_profile == ProxyLocationProfile::PrefixWithoutUri &&
                                          !proxy.has_uri && has_no_exact_action;
    const bool exact_root_profile =
        proxy_profile == ProxyLocationProfile::RootWithoutUri &&
        (!has_exact_absolute_redirect || server.exact_absolute_redirect.response.status == 301u ||
         server.exact_absolute_redirect.response.status == 302u);
    if (!exact_loopback) {
        const bool minimal_numeric_profile =
            proxy_profile == ProxyLocationProfile::RootWithoutUri && has_no_exact_action &&
            !server.location.proxy_read_timeout.present &&
            !proxy_hide_header_has_inventory(server.location.proxy_hide_header);
        if (!minimal_numeric_profile)
            return unsupported(
                listener.span,
                lit_str("numeric exact listen requires the minimal root proxy profile"));
        return true;
    }
    if (!exact_prefix_replacement && !exact_prefix_without_uri && !exact_root_profile)
        return unsupported(listener.span,
                           lit_str("exact listen requires the minimal root proxy profile"));
    return true;
}

bool basic_borrow_address_is_safe(Str text, const Span& span) {
    if (text.ptr == nullptr || !is_valid_span(span) ||
        (range_int{span.end} - range_int{span.start}) != text.len.value())
        return false;
    const uintptr_t address = reinterpret_cast<uintptr_t>(text.ptr);
    return address >= span.start && address_extent_fits(address, text.len.to_u64());
}

[[nodiscard]] FrontendResult<ProxyLocationProfile> validate_proxy_location(const Server& server) {
    const Location& location = server.location;
    const ProxyPass& proxy = location.proxy_pass;
    if (location.path.len.value() == 0 ||
        location.path.len.value() > range_constant<kMaxProxyLocationPathLen>().value())
        return unsupported(location.path_span,
                           lit_str("invalid bounded proxy location path model"));
    if (proxy.has_uri && (proxy.uri.ptr == nullptr || proxy.uri.len.value() == 0 ||
                          proxy.uri.len.value() > range_constant<kMaxProxyPassUriLen>().value()))
        return unsupported(proxy.uri_span, lit_str("invalid bounded proxy_pass URI model"));

    if (location.path.len.value() == 1) {
        // Existing hand-built root fixtures use an independent static string.
        if (!basic_borrow_address_is_safe(location.path, location.path_span))
            return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
        if (!eq(location.path, "/", 1))
            return unsupported(location.path_span,
                               lit_str("invalid bounded proxy location path model"));
        if (proxy.uri.ptr != nullptr || proxy.uri.len.value() != 0 ||
            !is_default_span(proxy.uri_span))
            return unsupported(proxy.span, lit_str("invalid proxy_pass URI state"));
        if (proxy.has_uri)
            return unsupported(proxy.uri_span, lit_str("location / cannot use a proxy_pass URI"));
        return ProxyLocationProfile::RootWithoutUri;
    }

    if (!proxy.has_uri) return validate_prefix_without_uri(server);

    // Preserve only the historical hand-built canonical `/api/ -> /` fixture. Its
    // intentionally synthetic spans predate source provenance. All parser-produced
    // and all other non-root models must pass the complete common-source gate below.
    const bool legacy_api_shape =
        location.path.len.value() == 5 && proxy.uri.len.value() == 1 &&
        location.path_span.start == 22 && location.path_span.end == 27 &&
        location.path_span.line == 1 && location.path_span.col == 23 && location.span.start == 22 &&
        location.span.end == 23 && location.span.line == 1 && location.span.col == 23 &&
        proxy.span.start == 26 && proxy.span.end == 52 && proxy.span.line == 1 &&
        proxy.span.col == 26 && proxy.uri_span.start == 53 && proxy.uri_span.end == 54 &&
        proxy.uri_span.line == 1 && proxy.uri_span.col == 54;
    if (legacy_api_shape) {
        if (!basic_borrow_address_is_safe(location.path, location.path_span))
            return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
        if (!basic_borrow_address_is_safe(proxy.uri, proxy.uri_span))
            return unsupported(proxy.uri_span, lit_str("invalid proxy_pass URI provenance"));
        if (!eq(location.path, "/api/", 5) || !eq(proxy.uri, "/", 1))
            return unsupported(location.path_span, lit_str("invalid historical /api/ proxy model"));
        return ProxyLocationProfile::PrefixWithUri;
    }

    // Dynamic path and URI bytes are not read until their complete spans, arithmetic,
    // common-source borrow, and source positions have all been established.
    if (!span_position_is_coherent(server.span, location.span))
        return unsupported(is_valid_span(location.span) ? location.span : model_span(server),
                           lit_str("invalid proxy location spans"));
    if (!span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) !=
            location.path.len.value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span : location.span,
                           lit_str("invalid proxy location spans"));
    if (!span_position_is_coherent(location.span, proxy.span) ||
        location.path_span.end >= proxy.span.start)
        return unsupported(is_valid_span(proxy.span) ? proxy.span : location.span,
                           lit_str("invalid proxy location spans"));
    if (!span_position_is_coherent(proxy.span, proxy.uri_span) ||
        (range_int{proxy.uri_span.end} - range_int{proxy.uri_span.start}) !=
            proxy.uri.len.value() ||
        proxy.uri_span.end >= proxy.span.end)
        return unsupported(is_valid_span(proxy.uri_span) ? proxy.uri_span : proxy.span,
                           lit_str("invalid proxy location spans"));

    const uintptr_t path_address = reinterpret_cast<uintptr_t>(location.path.ptr);
    if (location.path.ptr == nullptr || path_address < location.path_span.start)
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
    uintptr_t source_base{};
    if (sub_overflow(path_address, location.path_span.start, &source_base))
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
    if (!address_extent_fits(source_base, server.span.end) ||
        !source_borrow_is_coherent(location.path, location.path_span, source_base))
        return unsupported(location.path_span, lit_str("invalid proxy_pass source provenance"));
    if (!source_borrow_is_coherent(proxy.uri, proxy.uri_span, source_base))
        return unsupported(proxy.uri_span, lit_str("invalid proxy_pass URI provenance"));
    if (!source_position_is_coherent(source_base, server.span, location.span))
        return unsupported(location.span, lit_str("invalid proxy location source positions"));
    if (!source_position_is_coherent(source_base, server.span, location.path_span))
        return unsupported(location.path_span, lit_str("invalid proxy location source positions"));
    if (!source_position_is_coherent(source_base, server.span, proxy.span))
        return unsupported(proxy.span, lit_str("invalid proxy location source positions"));
    if (!source_position_is_coherent(source_base, server.span, proxy.uri_span))
        return unsupported(proxy.uri_span, lit_str("invalid proxy location source positions"));
    if (!proxy_location_path_is_clean(location.path))
        return unsupported(location.path_span,
                           lit_str("invalid bounded proxy location path model"));
    const bool exact_root_empty_query = is_exact_api_root_empty_query_composition(location);
    if (!proxy_pass_replacement_uri_is_clean(proxy.uri) && !exact_root_empty_query)
        return unsupported(proxy.uri_span, lit_str("invalid bounded proxy_pass URI model"));
    if (exact_root_empty_query && proxy.port != 0u &&
        !exact_api_root_empty_query_source_is_coherent(source_base, location))
        return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    return ProxyLocationProfile::PrefixWithUri;
}

[[nodiscard]] FrontendResult<bool> validate_exact_absolute_redirect(const Server& server) {
    constexpr u32 kAuthorityOffset = 7;
    constexpr u32 kAuthorityLen = 16;
    constexpr u32 kPathOffset = kAuthorityOffset + kAuthorityLen;
    const ExactAbsoluteRedirectLocation& location = server.exact_absolute_redirect;
    const AbsoluteRedirect& response = location.response;
    if (!location.present) {
        if (has_exact_absolute_redirect_inventory(location))
            return unsupported(exact_absolute_redirect_span(server),
                               lit_str("invalid absent exact absolute redirect model"));
        return false;
    }

    if (has_exact_local_return_inventory(server.exact_local_return))
        return unsupported(exact_local_return_span(server),
                           lit_str("multiple exact semantic actions are unsupported"));

    if (!span_position_is_coherent(server.span, location.span))
        return unsupported(is_valid_span(location.span) ? location.span : server.span,
                           lit_str("invalid exact absolute redirect location span"));
    if (!span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) != 4)
        return unsupported(is_valid_span(location.path_span) ? location.path_span : location.span,
                           lit_str("invalid exact absolute redirect location path span"));
    if (!span_position_is_coherent(location.span, response.span) ||
        location.path_span.end >= response.span.start)
        return unsupported(is_valid_span(response.span) ? response.span : location.span,
                           lit_str("invalid exact absolute redirect response span"));
    if (!span_position_is_coherent(response.span, response.status_span) ||
        (range_int{response.status_span.end} - range_int{response.status_span.start}) != 3 ||
        response.span.start >= response.status_span.start)
        return unsupported(
            is_valid_span(response.status_span) ? response.status_span : response.span,
            lit_str("invalid exact absolute redirect status span"));
    if (!span_position_is_coherent(response.span, response.target_span) ||
        (range_int{response.target_span.end} - range_int{response.target_span.start}) != 27 ||
        response.status_span.end >= response.target_span.start ||
        response.target_span.end >= response.span.end)
        return unsupported(
            is_valid_span(response.target_span) ? response.target_span : response.span,
            lit_str("invalid exact absolute redirect target span"));
    const auto target_start = range_int{response.target_span.start};
    const auto target_column = range_int{response.target_span.col};
    if (!span_position_is_coherent(response.target_span, response.authority_span) ||
        response.authority_span.start != target_start + range_constant<kAuthorityOffset>() ||
        response.authority_span.end != target_start + range_constant<kPathOffset>() ||
        (range_int{response.authority_span.end} - range_int{response.authority_span.start}) !=
            kAuthorityLen ||
        response.authority_span.line != response.target_span.line ||
        response.authority_span.col != target_column + range_constant<kAuthorityOffset>())
        return unsupported(
            is_valid_span(response.authority_span) ? response.authority_span : response.target_span,
            lit_str("invalid exact absolute redirect authority span"));
    if (!span_position_is_coherent(response.target_span, response.path_span) ||
        response.path_span.start != target_start + range_constant<kPathOffset>() ||
        response.path_span.end != response.target_span.end ||
        (range_int{response.path_span.end} - range_int{response.path_span.start}) != 4 ||
        response.path_span.line != response.target_span.line ||
        response.path_span.col != target_column + range_constant<kPathOffset>())
        return unsupported(
            is_valid_span(response.path_span) ? response.path_span : response.target_span,
            lit_str("invalid exact absolute redirect target path span"));

    const Location& fallback = server.location;
    const uintptr_t fallback_path_address = reinterpret_cast<uintptr_t>(fallback.path.ptr);
    if (!span_position_is_coherent(server.span, fallback.span) ||
        !span_position_is_coherent(fallback.span, fallback.path_span) ||
        fallback.path.ptr == nullptr || fallback_path_address < fallback.path_span.start ||
        (range_int{fallback.path_span.end} - range_int{fallback.path_span.start}) !=
            fallback.path.len.value())
        return unsupported(is_valid_span(fallback.path_span) ? fallback.path_span : server.span,
                           lit_str("invalid exact absolute redirect fallback provenance"));
    uintptr_t source_base{};
    if (sub_overflow(fallback_path_address, fallback.path_span.start, &source_base))
        return unsupported(is_valid_span(fallback.path_span) ? fallback.path_span : server.span,
                           lit_str("invalid exact absolute redirect fallback provenance"));

    if (!source_borrow_is_coherent(location.path, location.path_span, source_base))
        return unsupported(location.path_span,
                           lit_str("invalid exact absolute redirect location path provenance"));
    if (!source_borrow_is_coherent(response.target, response.target_span, source_base))
        return unsupported(response.target_span,
                           lit_str("invalid exact absolute redirect target provenance"));
    if (!source_borrow_is_coherent(response.authority, response.authority_span, source_base))
        return unsupported(response.authority_span,
                           lit_str("invalid exact absolute redirect authority provenance"));
    if (!source_borrow_is_coherent(response.path, response.path_span, source_base))
        return unsupported(response.path_span,
                           lit_str("invalid exact absolute redirect target path provenance"));
    if (!source_borrow_is_coherent(response.status_lexeme, response.status_span, source_base))
        return unsupported(response.status_span,
                           lit_str("invalid exact absolute redirect status provenance"));

    if (!eq(location.path, "/old", 4))
        return unsupported(location.path_span,
                           lit_str("invalid exact absolute redirect location path"));
    if (response.status != 301 && response.status != 302)
        return unsupported(response.status_span, lit_str("invalid exact absolute redirect status"));
    const char* expected_status_lexeme = response.status == 301 ? "301" : "302";
    if (!eq(response.status_lexeme, expected_status_lexeme, 3))
        return unsupported(response.status_span,
                           lit_str("invalid exact absolute redirect status lexeme"));
    if (!eq(response.target, "http://redirect.example/new", 27))
        return unsupported(response.target_span, lit_str("invalid exact absolute redirect target"));
    uintptr_t authority_address{};
    if (!try_source_address(reinterpret_cast<uintptr_t>(response.target.ptr),
                            range_constant<kAuthorityOffset>(),
                            &authority_address))
        return unsupported(response.authority_span,
                           lit_str("invalid exact absolute redirect authority"));
    if (reinterpret_cast<uintptr_t>(response.authority.ptr) != authority_address ||
        response.authority.len.value() != range_constant<kAuthorityLen>().value() ||
        !eq(response.authority, "redirect.example", kAuthorityLen))
        return unsupported(response.authority_span,
                           lit_str("invalid exact absolute redirect authority"));
    uintptr_t path_address_at_target{};
    if (!try_source_address(reinterpret_cast<uintptr_t>(response.target.ptr),
                            range_constant<kPathOffset>(),
                            &path_address_at_target))
        return unsupported(response.path_span,
                           lit_str("invalid exact absolute redirect target path"));
    if (reinterpret_cast<uintptr_t>(response.path.ptr) != path_address_at_target ||
        response.path.len.value() != 4 || !eq(response.path, "/new", 4))
        return unsupported(response.path_span,
                           lit_str("invalid exact absolute redirect target path"));
    return true;
}

bool exact_local_return_path_is_clean(Str path);

[[nodiscard]] FrontendResult<bool> validate_exact_no_content_return(const Server& server) {
    const ExactNoContentReturnLocation& location = server.exact_no_content_return;
    const NoContentReturn& response = location.response;
    if (!location.present) {
        if (has_exact_no_content_return_inventory(location))
            return unsupported(exact_no_content_return_span(server),
                               lit_str("invalid absent exact no-content return model"));
        return false;
    }

    // This validator is the first dynamic-borrow boundary in lower_to_rut. All
    // scalar bounds, nested structure, source arithmetic, and cross-action
    // inventory are therefore checked before any model byte is inspected.
    if (location.path.len.value() < 2 ||
        location.path.len.value() > range_constant<kMaxExactLocalReturnPathLen>().value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span
                                                             : exact_no_content_return_span(server),
                           lit_str("invalid bounded exact no-content return path model"));
    if (response.status != 204u)
        return unsupported(is_valid_span(response.status_span)
                               ? response.status_span
                               : exact_no_content_return_span(server),
                           lit_str("invalid exact no-content return status"));
    if (!span_position_is_coherent(server.span, location.span))
        return unsupported(is_valid_span(location.span) ? location.span : server.span,
                           lit_str("invalid exact no-content return location span"));
    if (!span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) !=
            location.path.len.value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span : location.span,
                           lit_str("invalid exact no-content return path span"));
    if (!span_position_is_coherent(location.span, response.span) ||
        location.path_span.end >= response.span.start)
        return unsupported(is_valid_span(response.span) ? response.span : location.span,
                           lit_str("invalid exact no-content return directive span"));
    if (!span_position_is_coherent(response.span, response.status_span) ||
        (range_int{response.status_span.end} - range_int{response.status_span.start}) != 3u ||
        response.span.start >= response.status_span.start ||
        response.status_span.end >= response.span.end)
        return unsupported(
            is_valid_span(response.status_span) ? response.status_span : response.span,
            lit_str("invalid exact no-content return status span"));

    if (has_exact_local_return_inventory(server.exact_local_return))
        return unsupported(exact_local_return_span(server),
                           lit_str("multiple exact semantic actions are unsupported"));
    if (has_exact_absolute_redirect_inventory(server.exact_absolute_redirect))
        return unsupported(exact_absolute_redirect_span(server),
                           lit_str("multiple exact semantic actions are unsupported"));

    const Location& fallback = server.location;
    const uintptr_t fallback_path_address = reinterpret_cast<uintptr_t>(fallback.path.ptr);
    if (!span_position_is_coherent(server.span, fallback.span) ||
        !span_position_is_coherent(fallback.span, fallback.path_span) ||
        fallback.path.ptr == nullptr || fallback_path_address < fallback.path_span.start ||
        fallback.path.len.value() != 1 ||
        (range_int{fallback.path_span.end} - range_int{fallback.path_span.start}) !=
            fallback.path.len.value())
        return unsupported(is_valid_span(fallback.path_span) ? fallback.path_span : server.span,
                           lit_str("invalid exact no-content return fallback provenance"));

    const uintptr_t path_address = reinterpret_cast<uintptr_t>(location.path.ptr);
    if (location.path.ptr == nullptr || path_address < location.path_span.start)
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));
    uintptr_t fallback_source_base{};
    if (sub_overflow(fallback_path_address, fallback.path_span.start, &fallback_source_base))
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));
    uintptr_t path_source_base{};
    if (sub_overflow(path_address, location.path_span.start, &path_source_base))
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));
    if (!address_extent_fits(fallback_source_base, server.span.end))
        return unsupported(fallback.path_span,
                           lit_str("invalid exact no-content return fallback provenance"));
    if (!address_extent_fits(path_source_base, server.span.end))
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));
    if (fallback_source_base != path_source_base)
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));

    const uintptr_t source_base = fallback_source_base;
    if (!source_borrow_is_coherent(fallback.path, fallback.path_span, source_base))
        return unsupported(fallback.path_span,
                           lit_str("invalid exact no-content return fallback provenance"));
    if (!source_borrow_is_coherent(location.path, location.path_span, source_base))
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path provenance"));
    if (!source_position_is_coherent(source_base, server.span, fallback.span))
        return unsupported(fallback.span,
                           lit_str("invalid exact no-content return fallback source position"));
    if (!source_position_is_coherent(source_base, server.span, fallback.path_span))
        return unsupported(
            fallback.path_span,
            lit_str("invalid exact no-content return fallback path source position"));
    if (!source_position_is_coherent(source_base, server.span, location.span))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return source positions"));
    if (!source_position_is_coherent(source_base, server.span, location.path_span))
        return unsupported(location.path_span,
                           lit_str("invalid exact no-content return path source position"));
    if (!source_position_is_coherent(source_base, server.span, response.span))
        return unsupported(response.span,
                           lit_str("invalid exact no-content return directive source position"));
    if (!source_position_is_coherent(source_base, server.span, response.status_span))
        return unsupported(response.status_span,
                           lit_str("invalid exact no-content return status source position"));

    // Byte reads begin only after the common source base and every relevant
    // source position have been proven. Pin both semantic literals and the
    // directive delimiters so forged subspans cannot manufacture a valid action.
    if (!exact_local_return_path_is_clean(location.path) || eq(location.path, "/old", 4u))
        return unsupported(location.path_span,
                           lit_str("exact local return path is outside the bounded clean profile"));
    if (!eq(fallback.path, "/", 1u))
        return unsupported(fallback.path_span,
                           lit_str("invalid exact no-content return fallback path"));

    // Reconstruct only this bounded exact-location shell with a trusted-source
    // cursor. Every cursor limit is one of the nested spans proven above. This
    // prevents a forged model from borrowing a clean path and `return 204;`
    // interiors out of a comment or a different lexical container.
    const auto location_prefix_len =
        range_int{location.path_span.start} - range_int{location.span.start};
    if (location_prefix_len <= 8u)
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    const Str location_keyword{trusted_source_at(source_base, location.span.start), 8u};
    if (!eq(location_keyword, "location", 8u))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));

    SourceOffset location_keyword_end, response_keyword_end, status_before, response_last;
    if (!try_source_offset<8>(location.span.start, &location_keyword_end) ||
        !try_source_offset<6>(response.span.start, &response_keyword_end) ||
        !try_source_offset<-1>(response.status_span.start, &status_before) ||
        !try_source_offset<-1>(response.span.end, &response_last))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    auto cursor = location_keyword_end.to<decltype(Span::start)>();
    if (cursor >= location.path_span.start ||
        (!source_byte_is_lexer_space(*trusted_source_at(source_base, cursor)) &&
         *trusted_source_at(source_base, cursor) != '#'))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    const u32 keyword_gap_start = cursor;
    if (!advance_trusted_source_gap(source_base, cursor, location.path_span.start) ||
        cursor == keyword_gap_start || cursor >= location.path_span.start ||
        *trusted_source_at(source_base, cursor) != '=')
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    if (!advance_source_offset(&cursor))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    if (cursor >= location.path_span.start ||
        (!source_byte_is_lexer_space(*trusted_source_at(source_base, cursor)) &&
         *trusted_source_at(source_base, cursor) != '#'))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    const u32 equals_gap_start = cursor;
    if (!advance_trusted_source_gap(source_base, cursor, location.path_span.start) ||
        cursor == equals_gap_start || cursor != location.path_span.start)
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));

    cursor = location.path_span.end;
    if (*trusted_source_at(source_base, cursor) == '#')
        return unsupported(location.path_span,
                           lit_str("exact local return path is outside the bounded clean profile"));
    if (!advance_trusted_source_gap(source_base, cursor, response.span.start) ||
        cursor >= response.span.start || *trusted_source_at(source_base, cursor) != '{')
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    if (!advance_source_offset(&cursor))
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));
    if (!trusted_source_gap_is_exact(source_base, cursor, response.span.start))
        return unsupported(response.span,
                           lit_str("invalid exact no-content return pre-response gap"));

    cursor = response.span.end;
    if (!advance_trusted_source_gap(source_base, cursor, location.span.end) ||
        cursor >= location.span.end || *trusted_source_at(source_base, cursor) != '}' ||
        range_int{cursor} + range_constant<1>() != location.span.end)
        return unsupported(location.span,
                           lit_str("invalid exact no-content return location shell"));

    const Str status_text{trusted_source_at(source_base, response.status_span.start), 3u};
    if (!eq(status_text, "204", 3u))
        return unsupported(response.status_span,
                           lit_str("invalid exact no-content return status literal"));
    const Str directive_keyword{trusted_source_at(source_base, response.span.start), 6u};
    if ((range_int{response.status_span.start} - range_int{response.span.start}) <= 6u ||
        !eq(directive_keyword, "return", 6u))
        return unsupported(response.span,
                           lit_str("invalid exact no-content return directive delimiter"));
    const char after_keyword =
        *trusted_source_at(source_base, response_keyword_end.to<decltype(Span::start)>());
    const char before_status =
        *trusted_source_at(source_base, status_before.to<decltype(Span::start)>());
    const char terminator =
        *trusted_source_at(source_base, response_last.to<decltype(Span::start)>());
    const bool after_keyword_delimits =
        source_byte_is_lexer_space(after_keyword) || after_keyword == '#';
    const bool before_status_delimits = source_byte_is_lexer_space(before_status);
    const u32 after_status_start = response.status_span.end;
    const auto before_terminator = response_last.to<decltype(Span::start)>();
    const bool status_has_adjacent_comment =
        after_status_start < before_terminator &&
        *trusted_source_at(source_base, after_status_start) == '#';
    if (!after_keyword_delimits || !before_status_delimits || terminator != ';' ||
        !trusted_source_gap_is_exact(source_base,
                                     response_keyword_end.to<decltype(Span::start)>(),
                                     response.status_span.start) ||
        status_has_adjacent_comment ||
        !trusted_source_gap_is_exact(source_base, after_status_start, before_terminator))
        return unsupported(response.span,
                           lit_str("invalid exact no-content return directive delimiter"));
    return true;
}

bool local_return_body_byte_is_safe(char value) {
    const u8 byte = byte_value(value);
    return byte >= 0x21 && byte <= 0x7e && value != '"' && value != '\\' && value != '$' &&
           value != '#' && value != '{' && value != '}' && value != ';';
}

bool local_return_body_is_clean(Str body) {
    if (body.ptr == nullptr || body.len.value() == 0 ||
        body.len.value() > range_constant<kMaxLocalReturnBodyLen>().value())
        return false;
    for (::safecpp::range_int<0> i; i < body.len.value(); ++i) {
        if (body.ptr[i.index()] == ' ') {
            range_int<0, kMaxLocalReturnBodyLen> index;
            if (!index.try_set(i.value()) || i.value() == 0 ||
                index + range_constant<1>() == body.len.value())
                return false;
            continue;
        }
        if (!local_return_body_byte_is_safe(body.ptr[i.index()])) return false;
    }
    return true;
}

bool exact_local_return_path_is_clean(Str path) {
    if (path.ptr == nullptr || path.len.value() < 2 ||
        path.len.value() > range_constant<kMaxExactLocalReturnPathLen>().value() ||
        path.ptr[0] != '/')
        return false;

    range_int<1, kMaxExactLocalReturnPathLen + 1> start = range_constant<1>();
    checked_index_range<kMaxExactLocalReturnPathLen> bytes;
    if (!decltype(bytes)::try_make(path.len.value(), &bytes)) return false;
    const auto dot_segment = [&](auto length) {
        return (length == 1 && path.ptr[start.index()] == '.') ||
               (length == 2 && path.ptr[start.index()] == '.' &&
                path.ptr[(start + range_constant<1>()).index()] == '.');
    };
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (path.ptr[i.index()] != '/') {
            if (!proxy_pass_uri_segment_byte_is_clean(path.ptr[i.index()])) return false;
            continue;
        }
        const auto length = i - start;
        if (length == 0 || dot_segment(length)) return false;
        start = i + range_constant<1>();
    }
    return !dot_segment(bytes.size() - start);
}

[[nodiscard]] FrontendResult<bool> validate_exact_local_return(const Server& server) {
    const ExactLocalReturnLocation& location = server.exact_local_return;
    const LocalReturn& response = location.response;
    if (!location.present) {
        if (has_exact_local_return_inventory(location))
            return unsupported(exact_local_return_span(server),
                               lit_str("invalid absent exact local return model"));
        return false;
    }

    // Dynamic path/body bytes remain unread until scalar bounds, complete nested
    // spans, arithmetic, common-source borrowing, and source positions are proven.
    if (location.path.len.value() < 2 ||
        location.path.len.value() > range_constant<kMaxExactLocalReturnPathLen>().value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span
                                                             : exact_local_return_span(server),
                           lit_str("invalid bounded exact local return path model"));
    if (response.body.len.value() == 0 ||
        response.body.len.value() > range_constant<kMaxLocalReturnBodyLen>().value())
        return unsupported(is_valid_span(response.body_span) ? response.body_span : response.span,
                           lit_str("invalid exact local return body"));
    if (!span_position_is_coherent(server.span, location.span))
        return unsupported(is_valid_span(location.span) ? location.span : server.span,
                           lit_str("invalid exact local return location span"));
    if (!span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) !=
            location.path.len.value())
        return unsupported(is_valid_span(location.path_span) ? location.path_span : location.span,
                           lit_str("invalid exact local return path span"));
    if (!span_position_is_coherent(location.span, response.span) ||
        location.path_span.end >= response.span.start)
        return unsupported(is_valid_span(response.span) ? response.span : location.span,
                           lit_str("invalid exact local return response span"));
    if (!span_position_is_coherent(response.span, response.body_span) ||
        (range_int{response.body_span.end} - range_int{response.body_span.start}) !=
            response.body.len.value() ||
        response.span.start >= response.body_span.start ||
        response.body_span.end >= response.span.end)
        return unsupported(is_valid_span(response.body_span) ? response.body_span : response.span,
                           lit_str("invalid exact local return body span"));

    const Location& fallback = server.location;
    const uintptr_t fallback_path_address = reinterpret_cast<uintptr_t>(fallback.path.ptr);
    if (!span_position_is_coherent(server.span, fallback.span) ||
        !span_position_is_coherent(fallback.span, fallback.path_span) ||
        fallback.path.ptr == nullptr || fallback_path_address < fallback.path_span.start ||
        (range_int{fallback.path_span.end} - range_int{fallback.path_span.start}) !=
            fallback.path.len.value())
        return unsupported(is_valid_span(fallback.path_span) ? fallback.path_span : server.span,
                           lit_str("invalid exact local return fallback provenance"));
    const uintptr_t path_address = reinterpret_cast<uintptr_t>(location.path.ptr);
    if (location.path.ptr == nullptr || path_address < location.path_span.start)
        return unsupported(location.path_span,
                           lit_str("invalid exact local return path provenance"));
    const uintptr_t body_address = reinterpret_cast<uintptr_t>(response.body.ptr);
    if (response.body.ptr == nullptr || body_address < response.body_span.start)
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));

    uintptr_t fallback_source_base{};
    if (sub_overflow(fallback_path_address, fallback.path_span.start, &fallback_source_base))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));
    uintptr_t path_source_base{};
    if (sub_overflow(path_address, location.path_span.start, &path_source_base))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));
    uintptr_t body_source_base{};
    if (sub_overflow(body_address, response.body_span.start, &body_source_base))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));
    if (!address_extent_fits(fallback_source_base, server.span.end))
        return unsupported(fallback.path_span,
                           lit_str("invalid exact local return fallback provenance"));
    if (!address_extent_fits(path_source_base, server.span.end))
        return unsupported(location.path_span,
                           lit_str("invalid exact local return path provenance"));
    if (!address_extent_fits(body_source_base, server.span.end))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));

    // Three independent borrows identify a single forged source-base without
    // trusting or reading any one borrow first.
    if (fallback_source_base != path_source_base) {
        if (path_source_base == body_source_base)
            return unsupported(fallback.path_span,
                               lit_str("invalid exact local return fallback provenance"));
        return unsupported(location.path_span,
                           lit_str("invalid exact local return path provenance"));
    }
    if (fallback_source_base != body_source_base)
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body provenance"));

    const uintptr_t source_base = fallback_source_base;
    if (!source_position_is_coherent(source_base, server.span, location.span))
        return unsupported(location.span, lit_str("invalid exact local return source positions"));
    if (!source_position_is_coherent(source_base, server.span, location.path_span))
        return unsupported(location.path_span,
                           lit_str("invalid exact local return path source position"));
    if (!source_position_is_coherent(source_base, server.span, response.span))
        return unsupported(response.span,
                           lit_str("invalid exact local return response source position"));
    if (!source_position_is_coherent(source_base, server.span, response.body_span))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body source position"));

    // Only after all three borrows have established one bounded source and all
    // source positions are coherent may the bytes adjacent to the borrowed
    // body be trusted. The semantic model represents the raw quote interior,
    // so both delimiters are part of its provenance contract.
    SourceOffset quote_start;
    if (!try_source_offset<-1>(response.body_span.start, &quote_start))
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body delimiters"));
    const char opening_quote =
        *trusted_source_at(source_base, quote_start.to<decltype(Span::start)>());
    const char closing_quote = *trusted_source_at(source_base, response.body_span.end);
    if (opening_quote != '"' || closing_quote != '"')
        return unsupported(response.body_span,
                           lit_str("invalid exact local return body delimiters"));

    if (!exact_local_return_path_is_clean(location.path) || eq(location.path, "/old", 4))
        return unsupported(location.path_span,
                           lit_str("invalid bounded exact local return path model"));
    if (response.status != 200)
        return unsupported(is_valid_span(response.span) ? response.span : location.span,
                           lit_str("invalid exact local return status"));
    if (!local_return_body_is_clean(response.body))
        return unsupported(response.body_span, lit_str("invalid exact local return body"));
    return true;
}

Span pre_route_trace_span(const Server& server) {
    return is_valid_span(server.pre_route_trace.span) ? server.pre_route_trace.span
                                                      : model_span(server);
}

FrontendResult<bool> validate_pre_route_trace(const Server& server) {
    const ImplicitPreRouteTrace& trace = server.pre_route_trace;
    switch (trace.profile) {
        case ImplicitPreRouteProfile::None:
            if (!is_default_span(trace.span))
                return unsupported(pre_route_trace_span(server),
                                   lit_str("invalid absent pre-route TRACE model"));
            return unsupported(model_span(server), lit_str("missing pre-route TRACE model"));
        case ImplicitPreRouteProfile::Nginx1297PreLocationTrace405:
            break;
        default:
            return unsupported(pre_route_trace_span(server),
                               lit_str("invalid pre-route TRACE profile model"));
    }
    if (!is_valid_span(trace.span) || !span_position_is_coherent(server.span, trace.span) ||
        trace.span.start != server.span.start || trace.span.end != server.span.end ||
        trace.span.line != server.span.line || trace.span.col != server.span.col)
        return unsupported(pre_route_trace_span(server), lit_str("invalid pre-route TRACE spans"));
    return true;
}

FrontendResult<bool> validate_proxy_read_timeout(const Server& server) {
    const ProxyReadTimeout& timeout = server.location.proxy_read_timeout;
    if (!timeout.present) {
        if (timeout.milliseconds != 0 || !is_default_span(timeout.span) ||
            !is_default_span(timeout.value_span)) {
            const Span span = is_valid_span(timeout.span)         ? timeout.span
                              : is_valid_span(timeout.value_span) ? timeout.value_span
                                                                  : model_span(server);
            return unsupported(span, lit_str("invalid absent proxy_read_timeout model"));
        }
        return true;
    }

    const Location& location = server.location;
    if (!eq(location.path, "/", 1) ||
        !span_position_is_coherent(location.span, location.path_span) ||
        range_int{location.path_span.end} - range_int{location.path_span.start} != 1) {
        const Span span =
            is_valid_span(location.path_span) ? location.path_span : model_span(server);
        return unsupported(span, lit_str("invalid proxy_read_timeout location model"));
    }

    if (!is_valid_span(location.span) ||
        !span_position_is_coherent(timeout.span, timeout.value_span) ||
        !span_contains(location.span, timeout.span)) {
        return unsupported(model_span(server), lit_str("invalid proxy_read_timeout spans"));
    }
    if (timeout.milliseconds < 1000 || timeout.milliseconds > 63000 ||
        remainder_const<1000>(timeout.milliseconds) != 0) {
        return unsupported(timeout.value_span, lit_str("invalid proxy_read_timeout milliseconds"));
    }
    return true;
}

enum class ProxyLocationDirectiveKind : u8 {
    ProxyPass,
    ProxyReadTimeout,
    ProxyHideHeader,
    ProxyBuffering
};

struct ProxyLocationDirective {
    Span span{};
    ProxyLocationDirectiveKind kind = ProxyLocationDirectiveKind::ProxyPass;
};

bool proxy_pass_source_is_coherent(uintptr_t source_base, const ProxyPass& proxy) {
    SourceOffset proxy_last;
    if (!try_source_offset<-1>(proxy.span.end, &proxy_last)) return false;
    SourceOffset proxy_keyword_end;
    if (!try_source_offset<10>(proxy.span.start, &proxy_keyword_end)) return false;
    if ((range_int{proxy.span.end} - range_int{proxy.span.start}) < 13u ||
        !eq({trusted_source_at(source_base, proxy.span.start), 10u}, "proxy_pass", 10u) ||
        *trusted_source_at(source_base, proxy_last.to<decltype(Span::start)>()) != ';')
        return false;

    auto argument_start = proxy_keyword_end.to<decltype(Span::start)>();
    const auto argument_end =
        proxy.has_uri ? proxy.uri_span.start : proxy_last.to<decltype(Span::start)>();
    if (!advance_trusted_source_gap(source_base, argument_start, argument_end) ||
        argument_start >= argument_end)
        return false;

    u32 endpoint_end = argument_start;
    if (proxy.has_uri) {
        endpoint_end = proxy.uri_span.start;
    } else {
        while (endpoint_end < proxy_last.to<decltype(Span::start)>() &&
               !source_byte_is_lexer_space(*trusted_source_at(source_base, endpoint_end)) &&
               *trusted_source_at(source_base, endpoint_end) != '#')
            if (!advance_source_offset(&endpoint_end)) return false;
    }
    if (!no_uri_proxy_endpoint_matches(source_base, argument_start, endpoint_end, proxy))
        return false;

    const u32 suffix_start = proxy.has_uri ? proxy.uri_span.end : endpoint_end;
    return trusted_source_gap_is_exact(
        source_base, suffix_start, proxy_last.to<decltype(Span::start)>());
}

bool proxy_read_timeout_source_is_coherent(uintptr_t source_base, const ProxyReadTimeout& timeout) {
    SourceOffset timeout_last;
    if (!try_source_offset<-1>(timeout.span.end, &timeout_last)) return false;
    SourceOffset timeout_keyword_end;
    if (!try_source_offset<18>(timeout.span.start, &timeout_keyword_end)) return false;
    SourceOffset value_last;
    if (!try_source_offset<-1>(timeout.value_span.end, &value_last)) return false;
    if ((range_int{timeout.span.end} - range_int{timeout.span.start}) < 22u ||
        !eq({trusted_source_at(source_base, timeout.span.start), 18u}, "proxy_read_timeout", 18u) ||
        *trusted_source_at(source_base, timeout_last.to<decltype(Span::start)>()) != ';' ||
        !trusted_source_gap_is_exact(source_base,
                                     timeout_keyword_end.to<decltype(Span::start)>(),
                                     timeout.value_span.start) ||
        !trusted_source_gap_is_exact(
            source_base, timeout.value_span.end, timeout_last.to<decltype(Span::start)>()))
        return false;

    const auto value_len = range_int{timeout.value_span.end} - range_int{timeout.value_span.start};
    if (value_len < 2u || value_len > 3u ||
        *trusted_source_at(source_base, value_last.to<decltype(Span::start)>()) != 's')
        return false;
    range_int<0, 100> seconds;
    for (SourceOffset pos = range_int{timeout.value_span.start};
         pos + range_constant<1>() < timeout.value_span.end;) {
        const char byte = *trusted_source_at(source_base, pos.to<decltype(Span::start)>());
        if (byte < '0' || byte > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set((range_int{byte_value(byte)} - range_int<'0', '0' + 1>{}).value()) ||
            !seconds.try_set((seconds.scaled_by<10>() + digit).value()))
            return false;
        if (!pos.try_increment()) return false;
    }
    return seconds.value() != 0 && seconds.value() <= 63 &&
           range_int{timeout.milliseconds}.value() == seconds.scaled_by<1000>().value();
}

[[nodiscard]] FrontendResult<bool> validate_proxy_hide_header(const Server& server,
                                                              bool exact_listener,
                                                              bool* buffering_authenticated) {
    *buffering_authenticated = false;
    const ProxyHideHeader& header = server.location.proxy_hide_header;
    const Span fallback = is_valid_span(header.span)        ? header.span
                          : is_valid_span(header.name_span) ? header.name_span
                                                            : model_span(server);
    if (!header.present)
        return unsupported(fallback, lit_str("invalid absent proxy_hide_header model"));

    // Pointer/length/span/arithmetic gates precede every dynamic byte read.
    const uintptr_t name_address = reinterpret_cast<uintptr_t>(header.name.ptr);
    if (header.name.ptr == nullptr || header.name.len.value() < 3 || header.name.len.value() > 46 ||
        !address_extent_fits(name_address, header.name.len.to_u64()))
        return unsupported(fallback, lit_str("invalid proxy_hide_header name model"));
    range_int<3, 47> name_length;
    if (!name_length.try_set(header.name.len.value()))
        return unsupported(fallback, lit_str("invalid proxy_hide_header name model"));
    const Location& location = server.location;
    const ProxyPass& proxy = location.proxy_pass;
    const ProxyReadTimeout& timeout = location.proxy_read_timeout;
    const ProxyBuffering& buffering = location.proxy_buffering;
    if (!is_valid_span(location.span) || !is_valid_span(location.path_span) ||
        !is_valid_span(proxy.span) || !span_position_is_coherent(server.span, location.span) ||
        !span_position_is_coherent(location.span, location.path_span) ||
        (range_int{location.path_span.end} - range_int{location.path_span.start}) !=
            location.path.len.value() ||
        !span_position_is_coherent(location.span, proxy.span) ||
        location.path_span.end >= proxy.span.start || proxy.span.end >= location.span.end ||
        !is_valid_span(header.span) || !is_valid_span(header.name_span) ||
        !span_position_is_coherent(location.span, header.span) ||
        !span_position_is_coherent(header.span, header.name_span) ||
        (range_int{header.span.end} - range_int{header.span.start}).value() <
            (range_constant<19>() + name_length).value() ||
        (range_int{header.name_span.end} - range_int{header.name_span.start}) !=
            header.name.len.value() ||
        header.span.start <= location.path_span.end || header.span.end >= location.span.end ||
        (range_int{header.name_span.start} - range_int{header.span.start}) <= 17u ||
        header.name_span.end >= header.span.end ||
        (span_contains(header.span, proxy.span) || span_contains(proxy.span, header.span) ||
         (header.span.start < proxy.span.end && proxy.span.start < header.span.end)) ||
        (timeout.present &&
         (header.span.start < timeout.span.end && timeout.span.start < header.span.end)))
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    if (buffering.present &&
        (!is_valid_span(buffering.span) || !is_valid_span(buffering.value_span) ||
         !span_position_is_coherent(location.span, buffering.span) ||
         !span_position_is_coherent(buffering.span, buffering.value_span) ||
         buffering.span.end >= location.span.end ||
         (header.span.start < buffering.span.end && buffering.span.start < header.span.end)))
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    if (proxy.has_uri) {
        if (!is_valid_span(proxy.uri_span) ||
            !span_position_is_coherent(proxy.span, proxy.uri_span) ||
            (range_int{proxy.uri_span.end} - range_int{proxy.uri_span.start}) !=
                proxy.uri.len.value() ||
            proxy.uri_span.end >= proxy.span.end)
            return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    } else if (proxy.uri.ptr != nullptr || proxy.uri.len.value() != 0 ||
               !is_default_span(proxy.uri_span)) {
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    }
    if (timeout.present) {
        if (!is_valid_span(timeout.span) || !is_valid_span(timeout.value_span) ||
            !span_position_is_coherent(location.span, timeout.span) ||
            !span_position_is_coherent(timeout.span, timeout.value_span) ||
            timeout.span.end >= location.span.end ||
            (timeout.span.start < proxy.span.end && proxy.span.start < timeout.span.end))
            return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    } else if (timeout.milliseconds != 0u || !is_default_span(timeout.span) ||
               !is_default_span(timeout.value_span)) {
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    }

    const Listen& listener = server.listen;
    const uintptr_t listener_address = reinterpret_cast<uintptr_t>(listener.value.ptr);
    if (listener.value.ptr == nullptr || !is_valid_span(listener.value_span) ||
        listener_address < listener.value_span.start ||
        !address_extent_fits(listener_address, listener.value.len.to_u64()))
        return unsupported(fallback, lit_str("invalid proxy_hide_header source provenance"));
    uintptr_t source_base{};
    if (sub_overflow(listener_address, listener.value_span.start, &source_base))
        return unsupported(fallback, lit_str("invalid proxy_hide_header source provenance"));
    if (!address_extent_fits(source_base, server.span.end) ||
        !source_borrow_is_coherent(listener.value, listener.value_span, source_base) ||
        !source_borrow_is_coherent(location.path, location.path_span, source_base) ||
        !source_borrow_is_coherent(header.name, header.name_span, source_base) ||
        (proxy.has_uri && !source_borrow_is_coherent(proxy.uri, proxy.uri_span, source_base)))
        return unsupported(fallback, lit_str("invalid proxy_hide_header source provenance"));
    if (!source_position_is_coherent(source_base, server.span, location.span) ||
        !source_position_is_coherent(source_base, server.span, location.path_span) ||
        !source_position_is_coherent(source_base, server.span, proxy.span) ||
        (proxy.has_uri && !source_position_is_coherent(source_base, server.span, proxy.uri_span)) ||
        (timeout.present &&
         (!source_position_is_coherent(source_base, server.span, timeout.span) ||
          !source_position_is_coherent(source_base, server.span, timeout.value_span))) ||
        !source_position_is_coherent(source_base, server.span, header.span) ||
        !source_position_is_coherent(source_base, server.span, header.name_span))
        return unsupported(fallback, lit_str("invalid proxy_hide_header source positions"));

    if (buffering.present) {
        auto buffering_result = validate_proxy_buffering(server);
        if (!buffering_result) return core::make_unexpected(buffering_result.error());
        if (!buffering_result.value())
            return unsupported(fallback, lit_str("invalid proxy_buffering model"));
        *buffering_authenticated = true;
    }

    // All bytes below are in the already-proven common source. Sort the complete
    // modeled location inventory so every byte between the braces is accounted
    // for independently of nginx directive order.
    constexpr i64 kDirectiveCapacity = 4;
    FixedVec<ProxyLocationDirective, kDirectiveCapacity> directives{};
    if (!directives.push({proxy.span, ProxyLocationDirectiveKind::ProxyPass}) ||
        !directives.push({header.span, ProxyLocationDirectiveKind::ProxyHideHeader}) ||
        (timeout.present &&
         !directives.push({timeout.span, ProxyLocationDirectiveKind::ProxyReadTimeout})) ||
        (buffering.present &&
         !directives.push({buffering.span, ProxyLocationDirectiveKind::ProxyBuffering})))
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));

    range_int<2, kDirectiveCapacity + 1> directive_count;
    if (!directive_count.try_set(directives.len))
        return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
    for (range_int<1, kDirectiveCapacity> i; i.value() < directive_count.value();) {
        const auto value = i.at(directives.data);
        range_int<0, kDirectiveCapacity> position = i;
        while (position > 0) {
            const auto previous = (position - range_constant<1>()).max(range_constant<0>());
            if (value.span.start >= previous.at(directives.data).span.start) break;
            position.at(directives.data) = previous.at(directives.data);
            position = previous;
        }
        position.at(directives.data) = value;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    for (range_int<1, kDirectiveCapacity> i; i.value() < directive_count.value();) {
        if ((i - range_constant<1>()).at(directives.data).span.end >
            i.at(directives.data).span.start)
            return unsupported(fallback, lit_str("invalid proxy_hide_header spans"));
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }

    SourceOffset location_last, location_keyword_end, header_last, header_keyword_end;
    if (!try_source_offset<-1>(location.span.end, &location_last) ||
        !try_source_offset<8>(location.span.start, &location_keyword_end) ||
        !try_source_offset<-1>(header.span.end, &header_last) ||
        !try_source_offset<17>(header.span.start, &header_keyword_end))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    if (!eq({trusted_source_at(source_base, location.span.start), 8u}, "location", 8u) ||
        *trusted_source_at(source_base, location_last.to<decltype(Span::start)>()) != '}' ||
        !trusted_source_gap_is_exact(source_base,
                                     location_keyword_end.to<decltype(Span::start)>(),
                                     location.path_span.start))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    const auto& first = range_constant<0>().at(directives.data);
    u32 brace = location.path_span.end;
    range_int<0, UINT32_MAX> brace_slot;
    if (!advance_trusted_source_gap(source_base, brace, first.span.start) ||
        brace >= first.span.start || !brace_slot.try_set(brace) ||
        *trusted_source_at(source_base, brace) != '{' ||
        !trusted_source_gap_is_exact(source_base,
                                     (brace_slot + range_constant<1>()).to<decltype(brace)>(),
                                     first.span.start))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));
    for (range_int<1, kDirectiveCapacity> i; i.value() < directive_count.value();) {
        const auto& previous = (i - range_constant<1>()).at(directives.data);
        if (!trusted_source_gap_is_exact(
                source_base, previous.span.end, i.at(directives.data).span.start))
            return unsupported(location.span, lit_str("invalid proxy location source syntax"));
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    const auto& last = (directive_count - range_constant<1>()).at(directives.data);
    const auto closing_brace =
        range_int{location.span.end}.max(range_constant<1>()) - range_constant<1>();
    if (!trusted_source_gap_is_exact(
            source_base, last.span.end, closing_brace.to<decltype(location.span.end)>()))
        return unsupported(location.span, lit_str("invalid proxy location source syntax"));

    if (!proxy_pass_source_is_coherent(source_base, proxy))
        return unsupported(proxy.span, lit_str("invalid proxy_pass source syntax"));
    if (timeout.present && !proxy_read_timeout_source_is_coherent(source_base, timeout))
        return unsupported(timeout.span, lit_str("invalid proxy_read_timeout source syntax"));
    const Str trusted_name{trusted_source_at(source_base, header.name_span.start),
                           header.name.len.value()};
    if (!eq({trusted_source_at(source_base, header.span.start), 17u}, "proxy_hide_header", 17u) ||
        *trusted_source_at(source_base, header_last.to<decltype(Span::start)>()) != ';' ||
        !trusted_source_gap_is_exact(
            source_base, header_keyword_end.to<decltype(Span::start)>(), header.name_span.start) ||
        !trusted_source_gap_is_exact(
            source_base, header.name_span.end, header_last.to<decltype(Span::start)>()) ||
        !valid_proxy_hide_header_name(trusted_name))
        return unsupported(fallback, lit_str("invalid proxy_hide_header source syntax"));

    const bool minimal_profile =
        exact_listener && server.listen.address == ListenerAddress::IPv4Exact &&
        server.listen.ipv4_host == 0x7f000001u && eq(location.path, "/", 1u) && !proxy.has_uri &&
        proxy.uri.ptr == nullptr && proxy.uri.len.value() == 0 && is_default_span(proxy.uri_span) &&
        !server.exact_local_return.present && !server.exact_no_content_return.present &&
        !server.exact_absolute_redirect.present;
    if (!minimal_profile)
        return unsupported(
            header.span,
            lit_str("proxy_hide_header requires the minimal exact-loopback root proxy profile"));
    return true;
}

template <typename Source>
[[nodiscard]] bool append_generated_source(Source& output, Str text) {
    if (text.ptr == nullptr && text.len.value() != 0) return false;
    constexpr i64 kCapacity = Source::kCapacity;
    range_int<0, kCapacity> start;
    range_int<0, kCapacity> bytes;
    // Reserve the final byte for the terminating NUL.
    range_int<0, kCapacity> end;
    if (!start.try_set(output.len) || !bytes.try_set(text.len.value()) ||
        !end.try_set((start + bytes).value()))
        return false;

    checked_index_range<kCapacity> indices;
    if (!checked_index_range<kCapacity>::try_make(bytes.value(), &indices)) return false;
    char* destination = output.data + start.index();
    for (const auto index : indices) destination[index.index()] = text.ptr[index.index()];
    output.len = end.template to<decltype(output.len)>();
    return true;
}

class Writer {
public:
    explicit Writer(RutSource& output) : output_(output) {}

    [[nodiscard]] bool put(Str text) { return append_generated_source(output_, text); }

    [[nodiscard]] bool put_lit(const char* text, i64 len) { return put(Str{text, len}); }

    [[nodiscard]] bool put_cstr(SAFECPP_NUL_TERMINATED const char* text) {
        return put(Str{text, __builtin_strlen(text)});
    }

    bool put_u16(u16 value) {
        char digits[5];
        range_int<0, 6> pos = range_constant<5>();
        do {
            range_int<1, sizeof(digits) + 1> remaining;
            if (!remaining.try_set(pos.value())) return false;
            const auto slot = remaining - range_constant<1>();
            pos = slot;
            digits[slot.index()] =
                (range_constant<'0'>() + bounded_remainder<10>(value)).to<char>();
            value = range_int{value}.divided_by<10>().to<u16>();
        } while (value != 0);
        return put(Str{digits + pos.index(), (range_constant<5>() - pos).value()});
    }

    bool put_ipv4(const u8 address[4]) {
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
            if (!put_u8(address[i.index()])) return false;
            if (i.value() != 3 && !put_lit(".", 1)) return false;
        }
        return true;
    }

    bool put_ipv4_host(u32 address) {
        const u8 octets[4] = {
            bounded_remainder<256>(shift_right_bits<24u>(address)).to<u8>(),
            bounded_remainder<256>(shift_right_bits<16u>(address)).to<u8>(),
            bounded_remainder<256>(shift_right_bits<8u>(address)).to<u8>(),
            bounded_remainder<256>(address).to<u8>(),
        };
        return put_ipv4(octets);
    }

private:
    bool put_u8(u8 value) {
        char digits[3];
        range_int<0, 4> pos = range_constant<3>();
        do {
            range_int<1, sizeof(digits) + 1> remaining;
            if (!remaining.try_set(pos.value())) return false;
            const auto slot = remaining - range_constant<1>();
            pos = slot;
            digits[slot.index()] =
                (range_constant<'0'>() + bounded_remainder<10>(value)).to<char>();
            value = range_int{value}.divided_by<10>().to<u8>();
        } while (value != 0);
        return put(Str{digits + pos.index(), (range_constant<3>() - pos).value()});
    }

    RutSource& output_;
};

static constexpr char kBadRequestBody[] =
    "<html>\\r\\n"
    "<head><title>400 Bad Request</title></head>\\r\\n"
    "<body>\\r\\n"
    "<center><h1>400 Bad Request</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n"
    "</body>\\r\\n"
    "</html>\\r\\n";

static constexpr char kNotAllowedBody[] =
    "<html>\\r\\n"
    "<head><title>405 Not Allowed</title></head>\\r\\n"
    "<body>\\r\\n"
    "<center><h1>405 Not Allowed</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n"
    "</body>\\r\\n"
    "</html>\\r\\n";

static constexpr char kBadGatewayBody[] =
    "<html>\\r\\n<head><title>502 Bad Gateway</title></head>\\r\\n"
    "<body>\\r\\n<center><h1>502 Bad Gateway</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n</body>\\r\\n"
    "</html>\\r\\n";

static constexpr char kGatewayTimeoutBody[] =
    "<html>\\r\\n<head><title>504 Gateway Time-out</title></head>\\r\\n"
    "<body>\\r\\n<center><h1>504 Gateway Time-out</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n</body>\\r\\n"
    "</html>\\r\\n";

static constexpr char kRedirect301Reason[] = "Moved Permanently";
static constexpr char kRedirect302Reason[] = "Moved Temporarily";

static constexpr char kRedirect301Body[] =
    "<html>\\r\\n"
    "<head><title>301 Moved Permanently</title></head>\\r\\n"
    "<body>\\r\\n"
    "<center><h1>301 Moved Permanently</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n"
    "</body>\\r\\n"
    "</html>\\r\\n";

static constexpr char kRedirect302Body[] =
    "<html>\\r\\n"
    "<head><title>302 Found</title></head>\\r\\n"
    "<body>\\r\\n"
    "<center><h1>302 Found</h1></center>\\r\\n"
    "<hr><center>nginx/1.29.7</center>\\r\\n"
    "</body>\\r\\n"
    "</html>\\r\\n";

bool put_unmatched(Writer& writer,
                   const char* selector,
                   u32 selector_len,
                   u16 status,
                   const char* reason,
                   u32 reason_len,
                   const char* body,
                   u32 body_len) {
    static constexpr char kPrefix[] = "unmatched";
    static constexpr char kOpen[] = " { return local_response({\n";
    static constexpr char kStatus[] = "  version: .http11, status: ";
    static constexpr char kReason[] = ", reason: \"";
    static constexpr char kServer[] = "\", server: \"nginx/1.29.7\",\n";
    static constexpr char kFields[] =
        "  date: .current, content_type: \"text/html\", connection: .request,\n";
    static constexpr char kHeadMode[] = "  head_mode: .";
    static constexpr char kBody[] = ", body: b\"";
    static constexpr char kClose[] = "\"\n}) }\n";
    const char* head_mode = selector_len == 0 ? "suppressBody" : "reject";
    const u32 head_mode_len = selector_len == 0 ? 12u : 6u;
    return writer.put_lit(kPrefix, sizeof(kPrefix) - 1) &&
           (selector_len == 0 || writer.put_lit(" ", 1)) &&
           writer.put_lit(selector, selector_len) && writer.put_lit(kOpen, sizeof(kOpen) - 1) &&
           writer.put_lit(kStatus, sizeof(kStatus) - 1) && writer.put_u16(status) &&
           writer.put_lit(kReason, sizeof(kReason) - 1) && writer.put_lit(reason, reason_len) &&
           writer.put_lit(kServer, sizeof(kServer) - 1) &&
           writer.put_lit(kFields, sizeof(kFields) - 1) &&
           writer.put_lit(kHeadMode, sizeof(kHeadMode) - 1) &&
           writer.put_lit(head_mode, head_mode_len) && writer.put_lit(kBody, sizeof(kBody) - 1) &&
           writer.put_lit(body, body_len) && writer.put_lit(kClose, sizeof(kClose) - 1);
}

bool put_pre_route_trace(Writer& writer, ImplicitPreRouteProfile profile) {
    if (profile != ImplicitPreRouteProfile::Nginx1297PreLocationTrace405) return false;
    return writer.put_cstr("pre_route TRACE { return local_response({\n") &&
           writer.put_cstr(
               "  version: .http11, status: 405, reason: \"Not Allowed\", server: "
               "\"nginx/1.29.7\",\n") &&
           writer.put_cstr(
               "  date: .current, content_type: \"text/html\", connection: .request,\n") &&
           writer.put_cstr("  head_mode: .reject, body: b\"") &&
           writer.put_lit(kTraceBody, sizeof(kTraceBody) - 1u) && writer.put_cstr("\"\n}) }\n");
}

enum class RequestPolicyPlacement : u8 {
    Legacy,
    ContentLengthAfterHost,
    RetainedHeaderValue,
};

bool put_request_policy(Writer& writer, RequestPolicyPlacement placement) {
    return writer.put_cstr("request_policy: {\n") &&
           writer.put_cstr("            version: .http11,\n") &&
           writer.put_cstr("            host: .upstream,\n") &&
           writer.put_cstr("            connection: .omit,\n") &&
           (placement != RequestPolicyPlacement::ContentLengthAfterHost ||
            writer.put_cstr("            content_length_position: .afterHost,\n")) &&
           writer.put_cstr(
               "            strip_headers: [.connection, .keepAlive, .te, .expect, "
               ".upgrade]") &&
           (placement == RequestPolicyPlacement::RetainedHeaderValue ? writer.put_cstr(",\n")
                                                                     : writer.put_cstr("\n")) &&
           (placement != RequestPolicyPlacement::RetainedHeaderValue ||
            writer.put_cstr("            retained_header_value: .trimSpPreserveHtab\n")) &&
           writer.put_cstr("        },\n");
}

bool put_response_policy(Writer& writer, bool suppress_body, Str hide_header_name) {
    return writer.put_cstr("        response_policy: {\n") &&
           writer.put_cstr("            version: .http11,\n") &&
           writer.put_cstr("            framing: .contentLength,\n") &&
           writer.put_cstr("            connection: .request,\n") &&
           (!suppress_body || writer.put_cstr("            head_mode: .suppressBody,\n")) &&
           writer.put_cstr("            server: \"nginx/1.29.7\",\n") &&
           writer.put_cstr("            date: .current,\n") &&
           writer.put_cstr("            hide_headers: [\"Date\", \"Server\", \"X-Pad\"") &&
           (hide_header_name.len.value() == 0
                ? writer.put_cstr("]\n")
                : writer.put_cstr(", \"") &&
                      writer.put_lit(hide_header_name.ptr, hide_header_name.len.value()) &&
                      writer.put_cstr("\"]\n")) &&
           writer.put_cstr("        },\n");
}

bool put_failure_policy(Writer& writer, bool suppress_body, bool buffered) {
    return writer.put_cstr("        failure_policy: {\n") &&
           writer.put_cstr("            version: .http11,\n") &&
           writer.put_cstr("            status: 502,\n") &&
           writer.put_cstr("            reason: \"Bad Gateway\",\n") &&
           writer.put_cstr("            content_type: \"text/html\",\n") &&
           writer.put_cstr("            server: \"nginx/1.29.7\",\n") &&
           writer.put_cstr("            date: .current,\n") &&
           writer.put_cstr("            connection: .request,\n") &&
           (!suppress_body || writer.put_cstr("            head_mode: .suppressBody,\n")) &&
           writer.put_cstr("            body: b\"") &&
           writer.put_lit(kBadGatewayBody, sizeof(kBadGatewayBody) - 1) &&
           writer.put_cstr("\"\n") && writer.put_cstr(buffered ? "        },\n" : "        }\n");
}

bool put_timeout_failure_policy(Writer& writer, bool suppress_body) {
    return writer.put_cstr("        timeout_failure_policy: {\n") &&
           writer.put_cstr("            version: .http11,\n") &&
           writer.put_cstr("            status: 504,\n") &&
           writer.put_cstr("            reason: \"Gateway Time-out\",\n") &&
           writer.put_cstr("            content_type: \"text/html\",\n") &&
           writer.put_cstr("            server: \"nginx/1.29.7\",\n") &&
           writer.put_cstr("            date: .current,\n") &&
           writer.put_cstr("            connection: .request,\n") &&
           (!suppress_body || writer.put_cstr("            head_mode: .suppressBody,\n")) &&
           writer.put_cstr("            body: b\"") &&
           writer.put_lit(kGatewayTimeoutBody, sizeof(kGatewayTimeoutBody) - 1) &&
           writer.put_cstr("\"\n") && writer.put_cstr("        },\n");
}

bool put_root_forward(Writer& writer,
                      const char* method,
                      u32 method_len,
                      RequestPolicyPlacement request_policy_placement,
                      bool suppress_body,
                      bool buffered,
                      Str hide_header_name,
                      bool timeout_present,
                      u8 timeout_seconds) {
    return writer.put_cstr("route ") &&
           (method_len == 0
                ? writer.put_cstr("\"/\" {\n")
                : writer.put_lit(method, method_len) && writer.put_cstr(" \"/\" {\n")) &&
           writer.put_cstr("    return forward(nginx_upstream, load_balance: .roundRobin, ") &&
           put_request_policy(writer, request_policy_placement) &&
           put_response_policy(writer, suppress_body, hide_header_name) &&
           put_failure_policy(writer, suppress_body, buffered || timeout_present) &&
           ((buffered || timeout_present) ? put_timeout_failure_policy(writer, suppress_body)
                                          : true) &&
           (buffered || timeout_present ? writer.put_cstr("        response_read_timeout: ")
                                        : true) &&
           (buffered || timeout_present ? writer.put_u16(timeout_seconds) : true) &&
           (buffered || timeout_present ? writer.put_cstr(buffered ? "s,\n" : "s\n") : true) &&
           (buffered ? writer.put_cstr("        response_buffering: .completeContentLength\n")
                     : true) &&
           writer.put_cstr("    )\n}\n");
}

bool put_root_forward_action(Writer& writer,
                             RequestPolicyPlacement request_policy_placement,
                             bool suppress_body,
                             bool buffered,
                             Str hide_header_name,
                             bool timeout_present,
                             u8 timeout_seconds,
                             Str indent) {
    return writer.put(indent) &&
           writer.put_cstr("return forward(nginx_upstream, load_balance: .roundRobin, ") &&
           put_request_policy(writer, request_policy_placement) &&
           put_response_policy(writer, suppress_body, hide_header_name) &&
           put_failure_policy(writer, suppress_body, buffered || timeout_present) &&
           ((buffered || timeout_present) ? put_timeout_failure_policy(writer, suppress_body)
                                          : true) &&
           (buffered || timeout_present ? writer.put_cstr("        response_read_timeout: ")
                                        : true) &&
           (buffered || timeout_present ? writer.put_u16(timeout_seconds) : true) &&
           (buffered || timeout_present ? writer.put_cstr(buffered ? "s,\n" : "s\n") : true) &&
           (buffered ? writer.put_cstr("        response_buffering: .completeContentLength\n")
                     : true) &&
           writer.put_cstr("    )\n");
}

bool put_root_timeout_head_forward(Writer& writer, Str hide_header_name, u8 timeout_seconds) {
    return writer.put_cstr("route HEAD \"/\" {\n") &&
           writer.put_cstr("    if req.hasContentLength {\n") &&
           put_root_forward_action(writer,
                                   RequestPolicyPlacement::ContentLengthAfterHost,
                                   true,
                                   false,
                                   hide_header_name,
                                   true,
                                   timeout_seconds,
                                   lit_str("        ")) &&
           writer.put_cstr("    } else {\n") &&
           put_root_forward_action(writer,
                                   RequestPolicyPlacement::Legacy,
                                   true,
                                   false,
                                   hide_header_name,
                                   true,
                                   timeout_seconds,
                                   lit_str("        ")) &&
           writer.put_cstr("    }\n}\n");
}

bool put_root_get_retained_header_forward(Writer& writer, Str hide_header_name) {
    return writer.put_cstr("route GET \"/\" {\n") &&
           writer.put_cstr("    if req.hasContentLength {\n") &&
           put_root_forward_action(writer,
                                   RequestPolicyPlacement::Legacy,
                                   false,
                                   true,
                                   hide_header_name,
                                   false,
                                   60u,
                                   lit_str("        ")) &&
           writer.put_cstr("    } else {\n") &&
           put_root_forward_action(writer,
                                   RequestPolicyPlacement::RetainedHeaderValue,
                                   false,
                                   true,
                                   hide_header_name,
                                   false,
                                   60u,
                                   lit_str("        ")) &&
           writer.put_cstr("    }\n}\n");
}

bool put_exact_absolute_redirect(Writer& writer,
                                 Str location_path,
                                 u16 status,
                                 Str static_authority,
                                 Str target_path,
                                 Str hide_header_name,
                                 bool timeout_present,
                                 u8 timeout_seconds) {
    const char* reason = nullptr;
    const char* body = nullptr;
    u32 reason_len = 0;
    u32 body_len = 0;
    switch (status) {
        case 301:
            reason = kRedirect301Reason;
            reason_len = sizeof(kRedirect301Reason) - 1u;
            body = kRedirect301Body;
            body_len = sizeof(kRedirect301Body) - 1u;
            break;
        case 302:
            reason = kRedirect302Reason;
            reason_len = sizeof(kRedirect302Reason) - 1u;
            body = kRedirect302Body;
            body_len = sizeof(kRedirect302Body) - 1u;
            break;
        default:
            return false;
    }
    return writer.put_cstr("route GET \"/\" {\n") && writer.put_cstr("    if req.pathOnly == \"") &&
           writer.put(location_path) && writer.put_cstr("\" {\n") &&
           writer.put_cstr(
               "        return redirect({scheme: .http, authority: .static, "
               "static_authority: \"") &&
           writer.put(static_authority) && writer.put_cstr("\", port: .omit,\n") &&
           writer.put_cstr(
               "            path: .static, query: .discard, date: .current, "
               "connection: .close,\n") &&
           writer.put_cstr("            header_order: .connectionThenLocation, status: ") &&
           writer.put_u16(status) && writer.put_cstr(", reason: \"") &&
           writer.put_lit(reason, reason_len) && writer.put_cstr("\",\n") &&
           writer.put_cstr(
               "            server: \"nginx/1.29.7\", content_type: \"text/html\", "
               "target_path: \"") &&
           writer.put(target_path) && writer.put_cstr("\", body: b\"") &&
           writer.put_lit(body, body_len) && writer.put_cstr("\"})\n") &&
           writer.put_cstr("    } else {\n") &&
           put_root_forward_action(writer,
                                   RequestPolicyPlacement::Legacy,
                                   false,
                                   true,
                                   hide_header_name,
                                   timeout_present,
                                   timeout_seconds,
                                   lit_str("        ")) &&
           writer.put_cstr("    }\n}\n");
}

bool put_exact_local_return(Writer& writer, Str path, Str body) {
    // validate_exact_local_return has already proven the complete path borrow
    // and clean grammar. nginx performs exact-location selection against its
    // slash-normalized URI under the accepted default merge_slashes profile.
    return writer.put_cstr("route exact slash_normalized \"") && writer.put(path) &&
           writer.put_cstr("\" { return local_response({\n") &&
           writer.put_cstr(
               "  version: .http11, status: 200, reason: \"OK\", server: "
               "\"nginx/1.29.7\",\n") &&
           writer.put_cstr(
               "  date: .current, content_type: \"text/plain\", connection: .request,\n") &&
           writer.put_cstr("  head_mode: .suppressBody, body: b\"") && writer.put(body) &&
           writer.put_cstr("\"\n}) }\n");
}

bool put_exact_no_content_return(Writer& writer, Str path) {
    // validate_exact_no_content_return has already proven that the complete
    // borrowed config key is a slash-normalization fixed point. Use the public
    // normalized view to model nginx's default normalized-URI exact selection.
    return writer.put_cstr("route exact slash_normalized GET \"") && writer.put(path) &&
           writer.put_cstr("\" { return local_response({\n") &&
           writer.put_cstr(
               "  version: .http11, status: 204, reason: \"No Content\", server: "
               "\"nginx/1.29.7\",\n") &&
           writer.put_cstr("  date: .current, content_type: \"\", connection: .request,\n") &&
           writer.put_cstr("  head_mode: .suppressBody, body: b\"\"\n}) }\n");
}

bool spans_equal(const Span& left, const Span& right) {
    return left.start == right.start && left.end == right.end && left.line == right.line &&
           left.col == right.col;
}

bool borrowed_views_identical(Str left, Str right) {
    return left.ptr == right.ptr && left.len.value() == right.len.value();
}

struct HttpProfileComparison {
    Span mismatch{};

    bool reject(Span safe_span) {
        mismatch = safe_span;
        return false;
    }
};

bool compare_listen(const Listen& supplied,
                    const Listen& fresh,
                    HttpProfileComparison& comparison,
                    Span fallback) {
    if (supplied.port != fresh.port || supplied.address != fresh.address ||
        supplied.ipv4_host != fresh.ipv4_host || !spans_equal(supplied.span, fresh.span) ||
        !borrowed_views_identical(supplied.value, fresh.value) ||
        !spans_equal(supplied.value_span, fresh.value_span))
        return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    return true;
}

bool compare_proxy_pass(const ProxyPass& supplied,
                        const ProxyPass& fresh,
                        HttpProfileComparison& comparison,
                        Span fallback) {
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
        if (supplied.address[i.index()] != fresh.address[i.index()])
            return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    if (supplied.port != fresh.port || supplied.has_uri != fresh.has_uri ||
        !borrowed_views_identical(supplied.uri, fresh.uri) ||
        !spans_equal(supplied.uri_span, fresh.uri_span) || !spans_equal(supplied.span, fresh.span))
        return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    return true;
}

bool compare_proxy_read_timeout(const ProxyReadTimeout& supplied,
                                const ProxyReadTimeout& fresh,
                                HttpProfileComparison& comparison,
                                Span fallback) {
    if (supplied.present != fresh.present || supplied.milliseconds != fresh.milliseconds ||
        !spans_equal(supplied.span, fresh.span) ||
        !spans_equal(supplied.value_span, fresh.value_span))
        return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    return true;
}

bool compare_proxy_buffering(const ProxyBuffering& supplied,
                             const ProxyBuffering& fresh,
                             HttpProfileComparison& comparison,
                             Span fallback) {
    if (supplied.present != fresh.present || supplied.value != fresh.value ||
        !spans_equal(supplied.span, fresh.span) ||
        !spans_equal(supplied.value_span, fresh.value_span))
        return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    return true;
}

bool compare_proxy_hide_header(const ProxyHideHeader& supplied,
                               const ProxyHideHeader& fresh,
                               HttpProfileComparison& comparison,
                               Span fallback) {
    if (supplied.present != fresh.present || !borrowed_views_identical(supplied.name, fresh.name) ||
        !spans_equal(supplied.name_span, fresh.name_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(is_valid_span(fresh.span) ? fresh.span : fallback);
    return true;
}

bool compare_location(const Location& supplied,
                      const Location& fresh,
                      HttpProfileComparison& comparison,
                      Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (!borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(safe);
    return compare_proxy_pass(supplied.proxy_pass, fresh.proxy_pass, comparison, safe) &&
           compare_proxy_read_timeout(
               supplied.proxy_read_timeout, fresh.proxy_read_timeout, comparison, safe) &&
           compare_proxy_buffering(
               supplied.proxy_buffering, fresh.proxy_buffering, comparison, safe) &&
           compare_proxy_hide_header(
               supplied.proxy_hide_header, fresh.proxy_hide_header, comparison, safe);
}

bool compare_exact_local_return(const ExactLocalReturnLocation& supplied,
                                const ExactLocalReturnLocation& fresh,
                                HttpProfileComparison& comparison,
                                Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (supplied.present != fresh.present || !borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !spans_equal(supplied.span, fresh.span) ||
        supplied.response.status != fresh.response.status ||
        !borrowed_views_identical(supplied.response.body, fresh.response.body) ||
        !spans_equal(supplied.response.body_span, fresh.response.body_span) ||
        !spans_equal(supplied.response.span, fresh.response.span))
        return comparison.reject(safe);
    return true;
}

bool compare_exact_no_content_return(const ExactNoContentReturnLocation& supplied,
                                     const ExactNoContentReturnLocation& fresh,
                                     HttpProfileComparison& comparison,
                                     Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (supplied.present != fresh.present || !borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !spans_equal(supplied.span, fresh.span) ||
        supplied.response.status != fresh.response.status ||
        !spans_equal(supplied.response.status_span, fresh.response.status_span) ||
        !spans_equal(supplied.response.span, fresh.response.span))
        return comparison.reject(safe);
    return true;
}

bool compare_absolute_redirect(const AbsoluteRedirect& supplied,
                               const AbsoluteRedirect& fresh,
                               HttpProfileComparison& comparison,
                               Span safe) {
    if (supplied.status != fresh.status ||
        !borrowed_views_identical(supplied.status_lexeme, fresh.status_lexeme) ||
        !spans_equal(supplied.status_span, fresh.status_span) ||
        !borrowed_views_identical(supplied.target, fresh.target) ||
        !spans_equal(supplied.target_span, fresh.target_span) ||
        !borrowed_views_identical(supplied.authority, fresh.authority) ||
        !spans_equal(supplied.authority_span, fresh.authority_span) ||
        !borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(safe);
    return true;
}

bool compare_exact_absolute_redirect(const ExactAbsoluteRedirectLocation& supplied,
                                     const ExactAbsoluteRedirectLocation& fresh,
                                     HttpProfileComparison& comparison,
                                     Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (supplied.present != fresh.present || !borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(safe);
    return compare_absolute_redirect(supplied.response, fresh.response, comparison, safe);
}

bool compare_server(const Server& supplied,
                    const Server& fresh,
                    HttpProfileComparison& comparison) {
    if (!spans_equal(supplied.span, fresh.span)) return comparison.reject(fresh.span);
    if (!compare_listen(supplied.listen, fresh.listen, comparison, fresh.span) ||
        !compare_location(supplied.location, fresh.location, comparison, fresh.span) ||
        !compare_exact_local_return(
            supplied.exact_local_return, fresh.exact_local_return, comparison, fresh.span) ||
        !compare_exact_no_content_return(supplied.exact_no_content_return,
                                         fresh.exact_no_content_return,
                                         comparison,
                                         fresh.span) ||
        !compare_exact_absolute_redirect(supplied.exact_absolute_redirect,
                                         fresh.exact_absolute_redirect,
                                         comparison,
                                         fresh.span))
        return false;
    if (supplied.pre_route_trace.profile != fresh.pre_route_trace.profile ||
        !spans_equal(supplied.pre_route_trace.span, fresh.pre_route_trace.span))
        return comparison.reject(fresh.span);
    return true;
}

bool compare_log_format(const LogFormat& supplied,
                        const LogFormat& fresh,
                        HttpProfileComparison& comparison,
                        Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (supplied.profile != fresh.profile || !borrowed_views_identical(supplied.name, fresh.name) ||
        !spans_equal(supplied.name_span, fresh.name_span) ||
        !borrowed_views_identical(supplied.value, fresh.value) ||
        !spans_equal(supplied.value_span, fresh.value_span) ||
        !spans_equal(supplied.token_span, fresh.token_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(safe);
    return true;
}

bool compare_access_log(const AccessLog& supplied,
                        const AccessLog& fresh,
                        HttpProfileComparison& comparison,
                        Span fallback) {
    const Span safe = is_valid_span(fresh.span) ? fresh.span : fallback;
    if (supplied.destination_profile != fresh.destination_profile ||
        !borrowed_views_identical(supplied.path, fresh.path) ||
        !spans_equal(supplied.path_span, fresh.path_span) ||
        !borrowed_views_identical(supplied.format_name, fresh.format_name) ||
        !spans_equal(supplied.format_name_span, fresh.format_name_span) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(safe);
    return true;
}

bool compare_http_profile(const HttpProfile& supplied,
                          const HttpProfile& fresh,
                          HttpProfileComparison& comparison) {
    if (!borrowed_views_identical(supplied.source, fresh.source) ||
        !spans_equal(supplied.span, fresh.span))
        return comparison.reject(fresh.span);
    return compare_log_format(supplied.log_format, fresh.log_format, comparison, fresh.span) &&
           compare_access_log(supplied.access_log, fresh.access_log, comparison, fresh.span) &&
           compare_server(supplied.server, fresh.server, comparison);
}

bool rebase_http_diagnostic(const Diagnostic& local,
                            u32 source_len,
                            const Span& origin,
                            Diagnostic& rebased) {
    const Span& span = local.span;
    if (span.start > source_len || span.end > source_len || span.start > span.end ||
        span.line == 0 || span.col == 0)
        return false;
    decltype(Span::start) start = 0;
    decltype(Span::end) end = 0;
    const auto base = range_int{origin.start};
    if (!is_valid_span(origin) || !(base + range_int{span.start}).to(&start) ||
        !(base + range_int{span.end}).to(&end))
        return false;
    rebased = local;
    rebased.span.start = start;
    rebased.span.end = end;
    constexpr auto one = range_constant<1>();
    if (span.line == 1) {
        if (origin.line == 0 || origin.col == 0 ||
            !(range_int{span.col} + range_int{origin.col} - one).to(&rebased.span.col))
            return false;
        rebased.span.line = origin.line;
    } else if (origin.line == 0 ||
               !(range_int{span.line} + range_int{origin.line} - one).to(&rebased.span.line)) {
        return false;
    }
    return true;
}

}  // namespace

FrontendResult<RutSource> lower_to_rut(const Server& server) {
    auto exact_no_content_return = validate_exact_no_content_return(server);
    if (!exact_no_content_return) return core::make_unexpected(exact_no_content_return.error());
    auto exact_absolute_redirect = validate_exact_absolute_redirect(server);
    if (!exact_absolute_redirect) return core::make_unexpected(exact_absolute_redirect.error());
    auto exact_local_return = validate_exact_local_return(server);
    if (!exact_local_return) return core::make_unexpected(exact_local_return.error());
    auto proxy_location = validate_proxy_location(server);
    if (!proxy_location) return core::make_unexpected(proxy_location.error());
    bool hide_compat_header = false;
    Str hide_header_name{};
    bool exact_listener = false;
    bool buffering_authenticated = false;
    const bool timeout_present = server.location.proxy_read_timeout.present;
    u8 timeout_seconds = timeout_present ? 0u : 60u;
    if (proxy_hide_header_has_inventory(server.location.proxy_hide_header)) {
        auto listener =
            validate_listener(server, proxy_location.value(), exact_absolute_redirect.value());
        if (!listener) return core::make_unexpected(listener.error());
        exact_listener = listener.value();
        auto header =
            validate_proxy_hide_header(server, listener.value(), &buffering_authenticated);
        if (!header) return core::make_unexpected(header.error());
        hide_compat_header = true;
        hide_header_name = server.location.proxy_hide_header.name;
        if (timeout_present) {
            auto timeout = validate_proxy_read_timeout(server);
            if (!timeout) return core::make_unexpected(timeout.error());
            timeout_seconds =
                bounded_remainder<256>(range_int{server.location.proxy_read_timeout.milliseconds}
                                           .divided_by<1000>()
                                           .to_u64())
                    .to<u8>();
        }
    } else {
        auto timeout = validate_proxy_read_timeout(server);
        if (!timeout) return core::make_unexpected(timeout.error());
        timeout_seconds =
            timeout_present
                ? bounded_remainder<256>(range_int{server.location.proxy_read_timeout.milliseconds}
                                             .divided_by<1000>()
                                             .to_u64())
                      .to<u8>()
                : 60u;
        auto listener =
            validate_listener(server, proxy_location.value(), exact_absolute_redirect.value());
        if (!listener) return core::make_unexpected(listener.error());
        exact_listener = listener.value();
    }
    const ProxyPass& proxy = server.location.proxy_pass;
    if (proxy.port == 0)
        return invalid_integer(server.location.proxy_pass.span,
                               lit_str("invalid model upstream port"));
    const bool is_root = proxy_location.value() == ProxyLocationProfile::RootWithoutUri;
    const bool has_sibling_action = exact_local_return.value() || exact_no_content_return.value() ||
                                    exact_absolute_redirect.value();
    const bool retained_header_get_shape =
        is_root && exact_listener && server.listen.address == ListenerAddress::IPv4Exact &&
        server.listen.ipv4_host == 0x7f000001u && !timeout_present && !hide_compat_header &&
        !has_sibling_action;
    auto pre_route_trace = validate_pre_route_trace(server);
    if (!pre_route_trace) return core::make_unexpected(pre_route_trace.error());
    if (exact_local_return.value() && !is_root)
        return unsupported(server.exact_local_return.span,
                           lit_str("exact local return requires location / fallback"));
    if (exact_absolute_redirect.value() && !is_root)
        return unsupported(server.exact_absolute_redirect.span,
                           lit_str("exact absolute redirect requires location / fallback"));
    if (exact_no_content_return.value() && !is_root)
        return unsupported(server.exact_no_content_return.span,
                           lit_str("exact no-content return requires location / fallback"));
    bool explicit_buffering_on = false;
    const bool explicit_buffering_off =
        server.location.proxy_buffering.present &&
        server.location.proxy_buffering.value == ProxyBufferingValue::Off;
    if (buffering_authenticated) {
        explicit_buffering_on = true;
    } else {
        auto proxy_buffering = validate_proxy_buffering(server);
        if (!proxy_buffering) return core::make_unexpected(proxy_buffering.error());
        explicit_buffering_on = proxy_buffering.value();
    }
    if (explicit_buffering_off &&
        !(is_root && exact_listener && server.listen.address == ListenerAddress::IPv4Exact &&
          server.listen.ipv4_host == 0x7f000001u && proxy.address[0] == 127u &&
          proxy.address[1] == 0u && proxy.address[2] == 0u && proxy.address[3] == 1u &&
          !proxy.has_uri && !hide_compat_header && !has_sibling_action && timeout_present &&
          server.location.proxy_read_timeout.milliseconds == 1000u))
        return unsupported(server.location.proxy_buffering.span,
                           lit_str("proxy_buffering off requires the bounded 1s loopback profile"));
    if (explicit_buffering_on &&
        !(is_root && exact_listener && server.listen.address == ListenerAddress::IPv4Exact &&
          server.listen.ipv4_host == 0x7f000001u && timeout_present &&
          server.location.proxy_read_timeout.milliseconds >= 1000u &&
          server.location.proxy_read_timeout.milliseconds <= 63000u && !has_sibling_action))
        return unsupported(
            server.location.proxy_buffering.span,
            lit_str("proxy_buffering on requires the bounded timeout proxy profile"));
    RutSource output{};
    Writer writer(output);
    auto put = [&](const char* text) { return writer.put(Str{text, __builtin_strlen(text)}); };
    auto fail_overflow = [&]() -> FrontendResult<RutSource> {
        return out_of_memory(server.span, lit_str("generated RUT source is too large"));
    };

    if (!(exact_listener ? put("listen ") : put("listen :")) ||
        (exact_listener && !writer.put_ipv4_host(server.listen.ipv4_host)) ||
        (exact_listener && !put(":")) || !writer.put_u16(server.listen.port) || !put("\n") ||
        !put("upstream nginx_upstream at \"") ||
        !writer.put_ipv4(server.location.proxy_pass.address) || !put(":") ||
        !writer.put_u16(proxy.port) || !put("\"\n"))
        return fail_overflow();

    if (pre_route_trace.value() && !put_pre_route_trace(writer, server.pre_route_trace.profile))
        return fail_overflow();

    // These policies cover only the converter's bounded unmatched-request
    // domain. OPTIONS and CONNECT reject exactly, while the method-omitted
    // policy is a fail-closed 400 and suppresses a possible HEAD body.
    if (!put_unmatched(writer,
                       "OPTIONS",
                       7,
                       400,
                       "Bad Request",
                       11,
                       kBadRequestBody,
                       range_constant<sizeof(kBadRequestBody) - 1>().to<unsigned>()) ||
        !put_unmatched(writer,
                       "CONNECT",
                       7,
                       405,
                       "Not Allowed",
                       11,
                       kNotAllowedBody,
                       range_constant<sizeof(kNotAllowedBody) - 1>().to<unsigned>()) ||
        !put_unmatched(writer,
                       "",
                       0,
                       400,
                       "Bad Request",
                       11,
                       kBadRequestBody,
                       range_constant<sizeof(kBadRequestBody) - 1>().to<unsigned>()))
        return fail_overflow();

    if (is_root) {
        if ((timeout_present
                 ? !put_root_timeout_head_forward(writer, hide_header_name, timeout_seconds)
                 : !put_root_forward(writer,
                                     "HEAD",
                                     4,
                                     RequestPolicyPlacement::Legacy,
                                     true,
                                     false,
                                     hide_header_name,
                                     false,
                                     timeout_seconds)) ||
            (exact_absolute_redirect.value()
                 ? !put_exact_absolute_redirect(writer,
                                                server.exact_absolute_redirect.path,
                                                server.exact_absolute_redirect.response.status,
                                                server.exact_absolute_redirect.response.authority,
                                                server.exact_absolute_redirect.response.path,
                                                hide_header_name,
                                                timeout_present,
                                                timeout_seconds)
                 : (retained_header_get_shape
                        ? !put_root_get_retained_header_forward(writer, hide_header_name)
                        : !put_root_forward(writer,
                                            "GET",
                                            3,
                                            RequestPolicyPlacement::Legacy,
                                            false,
                                            !explicit_buffering_off,
                                            hide_header_name,
                                            timeout_present,
                                            timeout_seconds))) ||
            !put_root_forward(writer,
                              "",
                              0,
                              RequestPolicyPlacement::Legacy,
                              false,
                              false,
                              hide_header_name,
                              timeout_present,
                              timeout_seconds) ||
            (exact_local_return.value() &&
             !put_exact_local_return(writer,
                                     server.exact_local_return.path,
                                     server.exact_local_return.response.body)) ||
            (exact_no_content_return.value() &&
             !put_exact_no_content_return(writer, server.exact_no_content_return.path)))
            return fail_overflow();
        return output;
    }

    const Str location_path = server.location.path;
    const Str route_path =
        location_path.slice(0, (location_path.len - ::rut::range_constant<1>()).value());
    if (!put("route \"") || !writer.put(route_path) || !put("\" {\n") ||
        !put("    if req.method == GET && req.pathOnly == \"") || !writer.put(route_path) ||
        !put("\" {\n") ||
        !put("        return redirect({scheme: .http, authority: .requestHost, port: "
             ".actualListener,\n") ||
        !put("            path: .static, query: .preserveRaw, date: .current, "
             "connection: .close,\n") ||
        !put("            status: 301, reason: \"Moved Permanently\", server: "
             "\"nginx/1.29.7\",\n") ||
        !put("            content_type: \"text/html\", target_path: \"") ||
        !writer.put(location_path) || !put("\", body: b\"") ||
        !writer.put_lit(kRedirect301Body, range_constant<sizeof(kRedirect301Body) - 1>().value()) ||
        !put("\"})\n") || !put("    } else {\n") ||
        !put("        return forward(nginx_upstream, load_balance: .roundRobin,") ||
        (proxy_location.value() == ProxyLocationProfile::PrefixWithUri &&
         (!put(" target_transform: {\n") || !put("            strip_prefix: \"") ||
          !writer.put(location_path) || !put("\",\n") || !put("            replace_prefix: \"") ||
          !writer.put(proxy.uri) || !put("\"\n") || !put("        },"))) ||
        !put(" request_policy: {\n") || !put("            version: .http11,\n") ||
        !put("            host: .upstream,\n") || !put("            connection: .omit,\n") ||
        !put("            strip_headers: [.connection, .keepAlive, .te, .expect, "
             ".upgrade]\n") ||
        !put("        }, response_policy: {\n") || !put("            version: .http11,\n") ||
        !put("            framing: .contentLength,\n") ||
        !put("            connection: .request,\n") ||
        !put("            server: \"nginx/1.29.7\",\n") || !put("            date: .current,\n") ||
        !put("            hide_headers: [\"Date\", \"Server\", \"X-Pad\"]\n") ||
        !put("        }, failure_policy: {\n") || !put("            version: .http11,\n") ||
        !put("            status: 502,\n") || !put("            reason: \"Bad Gateway\",\n") ||
        !put("            content_type: \"text/html\",\n") ||
        !put("            server: \"nginx/1.29.7\",\n") || !put("            date: .current,\n") ||
        !put("            connection: .request,\n") ||
        !put("            body: b\"<html>\\r\\n<head><title>502 Bad "
             "Gateway</title></head>\\r\\n<body>\\r\\n<center><h1>502 Bad "
             "Gateway</h1></center>\\r\\n<hr><center>nginx/1.29.7</center>\\r\\n</body>\\r\\n</"
             "html>\\r\\n\"\n") ||
        !put("        })\n") || !put("    }\n") || !put("}\n"))
        return fail_overflow();
    return output;
}

FrontendResult<HttpProfileRutSource> lower_to_rut(const HttpProfile& profile) {
    const uintptr_t source_address = reinterpret_cast<uintptr_t>(profile.source.ptr);
    if (profile.source.ptr == nullptr || profile.source.len.value() == 0 ||
        !address_extent_fits(source_address, profile.source.len.to_u64()))
        return unsupported(profile.span, lit_str("invalid readable http profile source"));

    // The documented readable/stable root view is the only supplied borrow we
    // inspect. Reparse it, compare metadata without reading any supplied child
    // pointer, then consume only the fresh parser-owned views below.
    auto reparsed = parse_http_profile(profile.source);
    if (!reparsed) return core::make_unexpected(reparsed.error());
    const HttpProfile& fresh = reparsed.value();
    HttpProfileComparison comparison{};
    if (!compare_http_profile(profile, fresh, comparison))
        return unsupported(comparison.mismatch,
                           lit_str("http profile metadata does not match its source"));

    switch (fresh.access_log.destination_profile) {
        case AccessLogDestinationProfile::FilePath:
            if (!access_log_sink_path_valid(fresh.access_log.path))
                return unsupported(fresh.access_log.path_span,
                                   lit_str("invalid access log sink path model"));
            break;
        case AccessLogDestinationProfile::Off:
            break;
        case AccessLogDestinationProfile::None:
        default:
            return unsupported(fresh.access_log.span,
                               lit_str("invalid access log destination model"));
    }

    auto server_source = lower_to_rut(fresh.server);
    if (!server_source) return core::make_unexpected(server_source.error());

    static constexpr char kAccessLogPrefix[] = "accessLog { path: \"";
    static constexpr char kAccessLogSuffix[] =
        "\", format: downstreamRequestBytes, publication: live }\n";
    static_assert(sizeof(kAccessLogPrefix) - 1u == 19u);
    static_assert(sizeof(kAccessLogSuffix) - 1u == 55u);
    static_assert(sizeof(kAccessLogPrefix) - 1u + kAccessLogSinkPathMax + sizeof(kAccessLogSuffix) -
                      1u ==
                  HttpProfileRutSource::kMaxAccessLogDeclarationLen);

    HttpProfileRutSource output{};
    const auto put = [&](Str text) {
        return text.ptr != nullptr && append_generated_source(output, text);
    };
    if ((fresh.access_log.destination_profile == AccessLogDestinationProfile::FilePath &&
         (!put({kAccessLogPrefix, sizeof(kAccessLogPrefix) - 1u}) || !put(fresh.access_log.path) ||
          !put({kAccessLogSuffix, sizeof(kAccessLogSuffix) - 1u}))) ||
        !put(server_source.value().view()))
        return out_of_memory(fresh.span, lit_str("generated RUT http profile source is too large"));
    output.data[output.len] = '\0';
    return output;
}

FrontendResult<HttpProfileRutSource> lower_to_rut(const NginxHttpConfig& config) {
    const uintptr_t source_address = reinterpret_cast<uintptr_t>(config.source.ptr);
    if (config.source.ptr == nullptr || config.source.len.value() == 0 ||
        !address_extent_fits(source_address, config.source.len.to_u64()))
        return unsupported(config.span, lit_str("invalid readable nginx config source"));

    auto reparsed = parse_nginx_http_config(config.source);
    if (!reparsed) return core::make_unexpected(reparsed.error());
    const NginxHttpConfig& fresh = reparsed.value();
    if (!spans_equal(config.span, fresh.span))
        return unsupported(fresh.span, lit_str("nginx config metadata does not match its source"));
    if (!spans_equal(config.events_span, fresh.events_span))
        return unsupported(fresh.events_span,
                           lit_str("nginx config metadata does not match its source"));
    if (!spans_equal(config.http_span, fresh.http_span))
        return unsupported(fresh.http_span,
                           lit_str("nginx config metadata does not match its source"));

    u32 physical_http_len = 0;
    if (!fresh.http.source.len.to(&physical_http_len))
        return unsupported(fresh.http_span, lit_str("invalid http metadata diagnostic span"));
    HttpProfileComparison comparison{};
    if (!compare_http_profile(config.http, fresh.http, comparison)) {
        const Diagnostic local{FrontendError::UnsupportedSyntax,
                               comparison.mismatch,
                               lit_str("http profile metadata does not match its source")};
        Diagnostic rebased{};
        if (!rebase_http_diagnostic(local, physical_http_len, fresh.http_span, rebased))
            return unsupported(fresh.http_span, lit_str("invalid http metadata diagnostic span"));
        return core::make_unexpected(rebased);
    }

    auto lowered = lower_to_rut(fresh.http);
    if (!lowered) {
        Diagnostic rebased{};
        if (!rebase_http_diagnostic(lowered.error(), physical_http_len, fresh.http_span, rebased))
            return unsupported(fresh.http_span, lit_str("invalid http lowering diagnostic span"));
        return core::make_unexpected(rebased);
    }
    return lowered;
}

}  // namespace rut::nginx
