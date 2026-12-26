#include "rut/runtime/ws_extensions.h"

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"
#include "safecpp/checked_index_range.h"

#include <string.h>

namespace rut {
namespace {
struct Value {
    bool present = false;
    range_int<0, 100> number;
    bool decimal = true;
    range_int<0> digits;
    bool leading_zero = false;
};
struct Cursor {
    Str value;
    range_int<0> offset{};
    [[nodiscard]] char peek() const {
        range_int<0, INT64_MAX> index;
        if (!index.try_set(offset.value()))
            RUT_TRAP("WebSocket extension cursor is not a readable index");
        return value.ptr[index.index()];
    }
    [[nodiscard]] bool advance() {
        if (offset >= value.len.value()) return false;
        offset = offset.min(value.len - range_constant<1>()) + range_constant<1>();
        return true;
    }
    void whitespace() {
        if (offset >= value.len.value()) return;
        const auto* end = value.ptr + value.len.index();
        auto* cursor = value.ptr + offset.min(range_constant<INT64_MAX - 1>()).index();
        while (cursor != end && (*cursor == ' ' || *cursor == '\t')) ++cursor;
        if (!offset.try_set(cursor - value.ptr))
            RUT_TRAP("WebSocket extension whitespace length is invalid");
    }
    [[nodiscard]] Str token() {
        const auto start = offset;
        while (offset < value.len.value() && is_http_tchar(byte_value(peek())))
            if (!advance()) return {};
        return value.slice(start.value(), offset.value());
    }
    [[nodiscard]] bool parameter_value(Value& result) {
        result.present = true;
        if (offset >= value.len.value()) return false;
        const bool kQuoted = peek() == '"';
        if (kQuoted && !advance()) return false;
        bool closed = !kQuoted;
        while (offset < value.len.value()) {
            u8 byte = byte_value(peek());
            if (kQuoted && byte == '"') {
                if (!advance()) return false;
                closed = true;
                break;
            }
            if (kQuoted && byte == '\\') {
                if (!advance() || offset == value.len.value()) return false;
                byte = byte_value(peek());
            } else if (!kQuoted && !is_http_tchar(byte)) {
                break;
            }
            // RFC 6455 requires the unescaped quoted value to be a token too.
            if (!is_http_tchar(byte)) return false;
            if (result.digits == 0) result.leading_zero = byte == '0';
            if (byte < '0' || byte > '9' || result.digits >= 2) {
                result.decimal = false;
            } else {
                range_int<0, 10> digit;
                range_int<0, 10> prefix;
                if (!digit.try_set((range_int{byte} - range_constant<'0'>()).value()) ||
                    !prefix.try_set(result.number.value()))
                    return false;
                result.number = prefix.scaled_by<10>() + digit;
            }
            if (result.digits > offset.value()) return false;
            result.digits = result.digits.min(offset.min(value.len - range_constant<1>())) +
                            range_constant<1>();
            if (!advance()) return false;
        }
        return closed && result.digits != 0;
    }
};

[[nodiscard]] u8 window_bits(const Value& value) {
    range_int<8, 16> window;
    if (!value.present || !value.decimal || value.leading_zero ||
        !window.try_set(value.number.value()))
        return 0;
    return window.to<u8>();
}

[[nodiscard]] bool parse(const Header* headers,
                         i64 count,
                         bool response,
                         WsDeflateAgreement* agreement) {
    if (!agreement || count < 0 || count > range_constant<kMaxHeaders>().value() ||
        (!headers && count))
        return false;
    *agreement = {};
    WsDeflateAgreement selected{};
    for (::safecpp::range_int<0> i; i < count; ++i) {
        const auto& header = headers[i.index()];
        if (!header.name.ptr ||
            !http_header_name_eq_ci(
                header.name.ptr, header.name.len.value(), "sec-websocket-extensions", 24))
            continue;
        if (!header.value.ptr && header.value.len.value()) return false;
        Cursor cursor{header.value};
        cursor.whitespace();
        while (cursor.offset < cursor.value.len.value()) {
            const Str kName = cursor.token();
            if (kName.len.value() == 0) return false;
            const bool kDeflate = kName.eq(lit_str("permessage-deflate"));
            bool supported = kDeflate;
            WsDeflateAgreement candidate{};
            cursor.whitespace();
            while (cursor.offset < cursor.value.len.value() && cursor.peek() == ';') {
                if (!cursor.advance()) return false;
                cursor.whitespace();
                const Str kParameter = cursor.token();
                if (!kParameter.len.value()) return false;
                cursor.whitespace();
                Value value{};
                if (cursor.offset < cursor.value.len.value() && cursor.peek() == '=') {
                    if (!cursor.advance()) return false;
                    cursor.whitespace();
                    if (!cursor.parameter_value(value)) return false;
                    cursor.whitespace();
                }
                if (kParameter.eq(lit_str("server_no_context_takeover"))) {
                    supported &= !candidate.server_no_context_takeover && !value.present;
                    candidate.server_no_context_takeover = true;
                } else if (kParameter.eq(lit_str("client_no_context_takeover"))) {
                    supported &= !candidate.client_no_context_takeover && !value.present;
                    candidate.client_no_context_takeover = true;
                } else if (kParameter.eq(lit_str("server_max_window_bits"))) {
                    const u8 bits = window_bits(value);
                    supported &= !candidate.server_window_present && bits != 0;
                    candidate.server_window_present = true;
                    if (bits != 0) candidate.server_window = bits;
                } else if (kParameter.eq(lit_str("client_max_window_bits"))) {
                    const u8 bits = window_bits(value);
                    supported &= !candidate.client_window_present &&
                                 ((!response && !value.present) || bits != 0);
                    candidate.client_window_present = true;
                    if (bits != 0) candidate.client_window = bits;
                } else {
                    supported = false;
                }
            }
            if (response && (!supported || selected.enabled)) return false;
            if (supported && !selected.enabled) {
                candidate.enabled = true;
                if (!response) {
                    // Our encoder resets per message. Honor the client's optional
                    // no-context hint; otherwise permit its dictionary takeover.
                    candidate.server_no_context_takeover = true;
                }
                selected = candidate;
            }
            if (cursor.offset == cursor.value.len.value()) break;
            if (cursor.peek() != ',') return false;
            if (!cursor.advance()) return false;
            cursor.whitespace();
            if (cursor.offset == cursor.value.len.value()) return false;
        }
    }
    *agreement = selected;
    return true;
}
}  // namespace

bool ws_select_deflate_offer(const Header* headers, i64 count, WsDeflateAgreement* agreement) {
    return parse(headers, count, false, agreement);
}
bool ws_accept_deflate_response(const Header* headers, i64 count, WsDeflateAgreement* agreement) {
    return parse(headers, count, true, agreement);
}

i64 ws_format_deflate_agreement(const WsDeflateAgreement& agreement, char* output, i64 capacity) {
    if (!agreement.enabled || !output || capacity < 0 || agreement.server_window < 8 ||
        agreement.server_window > 15 || agreement.client_window < 8 || agreement.client_window > 15)
        return 0;
    constexpr i64 max_length = sizeof(
                                   "permessage-deflate; server_no_context_takeover"
                                   "; client_no_context_takeover; server_max_window_bits=15"
                                   "; client_max_window_bits=15") -
                               1;
    using Length = range_int<0, max_length + 1>;
    Length written;
    auto append = [&] [[nodiscard]] (Str text) {
        range_int<1, max_length + 1> size;
        range_int<0, max_length> begin;
        if (!size.try_set(text.len.value()) || !begin.try_set(written.value())) return false;
        const auto next = begin + size;
        if (next > capacity || !written.try_set(next.value())) return false;
        memcpy(output + begin.index(), text.ptr, size.to_u64());
        return true;
    };
    auto number = [&] [[nodiscard]] (u8 value) {
        const char kDigits[] = {last_decimal_digit(divide_const<10>(value)),
                                last_decimal_digit(value)};
        return append(value >= 10 ? Str{kDigits, 2} : Str{kDigits + 1, 1});
    };
    if (!append(lit_str("permessage-deflate"))) return 0;
    if (agreement.server_no_context_takeover && !append(lit_str("; server_no_context_takeover")))
        return 0;
    if (agreement.client_no_context_takeover && !append(lit_str("; client_no_context_takeover")))
        return 0;
    if (agreement.server_window_present &&
        (!append(lit_str("; server_max_window_bits=")) || !number(agreement.server_window)))
        return 0;
    if (agreement.client_window_present &&
        (!append(lit_str("; client_max_window_bits=")) || !number(agreement.client_window)))
        return 0;
    return written.value();
}

namespace {
using HeaderLength = range_int<4>;
using HeaderSlot = range_int<0, INT64_MAX>;
struct Line {
    StrLength end;
    StrLength next;
};

[[nodiscard]] bool read_line(const u8* buffer, StrLength start, HeaderLength length, Line* line) {
    const auto last = length - range_constant<1>();
    while (start < last.value()) {
        HeaderSlot source;
        if (!source.try_set(start.value())) return false;
        const auto remaining = (last - source).max(range_constant<0>());
        const auto* cr = reinterpret_cast<const u8*>(
            __builtin_memchr(buffer + source.index(), '\r', remaining.to_u64()));
        range_int<0, INT64_MAX - 1> position;
        if (!cr || !position.try_set(cr - buffer)) return false;
        const auto line_feed = position + range_constant<1>();
        start = line_feed;
        if (buffer[line_feed.index()] == '\n') {
            *line = {position, position + range_constant<2>()};
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool field_is(
    const u8* buffer, StrLength start, StrLength end, Str name, StrLength* value_start = nullptr) {
    HeaderSlot field_start, colon;
    if (end - start <= name.len.value() || !field_start.try_set(start.value()) ||
        !colon.try_set(name.len.value()))
        return false;
    // The name and colon fit before the line ending.
    const auto* field = buffer + field_start.index();
    if (field[colon.index()] != ':' ||
        !http_header_name_eq_ci(
            reinterpret_cast<const char*>(field), name.len.value(), name.ptr, name.len.value()))
        return false;
    if (value_start &&
        !value_start->try_set((field + (colon + range_constant<1>()).index()) - buffer))
        return false;
    return true;
}
}  // namespace

i64 ws_rewrite_extensions(
    u8* buffer, i64 header_len, i64 total_len, i64 capacity, Str extension_value) {
    HeaderLength header;
    StrLength total, limit;
    if (!buffer || !header.try_set(header_len) || !total.try_set(total_len) ||
        !limit.try_set(capacity) || header > total_len || total > capacity ||
        (!extension_value.ptr && extension_value.len.value()))
        return 0;
    if (memcmp(buffer + (header - range_constant<4>()).index(), "\r\n\r\n", 4) != 0) return 0;
    const auto fields_end = header - range_constant<2>();
    Line first;
    if (!read_line(buffer, {}, header, &first) || first.end == 0) return 0;
    constexpr Str kName = lit_str("sec-websocket-extensions");
    constexpr Str kPrefix = lit_str("Sec-WebSocket-Extensions: ");
    StrLength retained = header;
    for (auto pos = first.next; pos < fields_end.value();) {
        Line line;
        if (!read_line(buffer, pos, header, &line) || line.end == pos.value()) return 0;
        if (field_is(buffer, pos, line.end, kName)) {
            const auto size = (line.next - pos).max(range_constant<0>());
            if (!retained.try_set((retained - size).value())) return 0;
        }
        pos = line.next;
    }
    // Reserve the opaque tail first. Subtract from the remaining budget to
    // keep every intermediate representable even with INT64_MAX capacity.
    const auto tail = (total - header).max(range_constant<0>());
    const auto budget = (limit - tail).max(range_constant<0>());
    StrLength available;
    if (!available.try_set((budget - retained).value())) return 0;
    if (!extension_value.empty()) {
        constexpr auto overhead = range_constant<kPrefix.len.value() + 2>();
        if (!available.try_set((available - overhead).value()) ||
            !available.try_set((available - extension_value.len).value()))
            return 0;
    }
    Cursor bytes{extension_value};
    while (bytes.offset < extension_value.len.value()) {
        const u8 byte = byte_value(bytes.peek());
        if (byte < 0x20 || byte >= 0x7f || !bytes.advance()) return 0;
    }
    HeaderLength new_header;
    if (!new_header.try_set((budget - available).value())) return 0;
    StrLength written = first.next;
    for (auto pos = first.next; pos < fields_end.value();) {
        Line line;
        if (!read_line(buffer, pos, header, &line)) return 0;
        if (!field_is(buffer, pos, line.end, kName)) {
            HeaderSlot destination, source;
            if (!destination.try_set(written.value()) || !source.try_set(pos.value()))
                RUT_TRAP("Retained header copy start outside validated buffer");
            const auto size = (line.next - source).max(range_constant<0>());
            const auto gap = (source - destination).max(range_constant<0>());
            memmove(buffer + destination.index(), buffer + source.index(), size.to_u64());
            written = (line.next - gap).max(range_constant<0>());
        }
        pos = line.next;
    }
    if (tail > 0) {
        HeaderSlot destination, source;
        if (!destination.try_set(new_header.value()) || !source.try_set(header.value()))
            RUT_TRAP("Header tail start outside validated buffer");
        memmove(buffer + destination.index(), buffer + source.index(), tail.to_u64());
    }
    const auto final_crlf = new_header - range_constant<2>();
    if (!extension_value.empty()) {
        const auto field_crlf = final_crlf - range_constant<2>();
        const auto value_start = (field_crlf - extension_value.len).max(range_constant<0>());
        HeaderSlot destination;
        if (!destination.try_set(written.value()))
            RUT_TRAP("Extension field start outside validated buffer");
        memcpy(buffer + destination.index(), kPrefix.ptr, kPrefix.len.to_u64());
        memcpy(buffer + value_start.index(), extension_value.ptr, extension_value.len.to_u64());
        memcpy(buffer + field_crlf.index(), "\r\n", 2);
    }
    memcpy(buffer + final_crlf.index(), "\r\n", 2);
    return new_header.value();
}

Str ws_selected_subprotocol(const u8* header, i64 header_len) {
    HeaderLength length;
    if (!header || !length.try_set(header_len)) return {};
    const auto fields_end = length - range_constant<2>();
    Line first;
    if (!read_line(header, {}, length, &first)) return {};
    for (auto pos = first.next; pos < fields_end.value();) {
        Line line;
        if (!read_line(header, pos, length, &line) || line.end == pos.value()) return {};
        StrLength start;
        if (field_is(header, pos, line.end, lit_str("sec-websocket-protocol"), &start)) {
            Cursor value{{reinterpret_cast<const char*>(header), line.end}, start};
            value.whitespace();
            auto end = line.end;
            while (end > value.offset.value()) {
                const auto previous = end.max(range_constant<1>()) - range_constant<1>();
                if (header[previous.index()] != ' ' && header[previous.index()] != '\t') break;
                end = previous;
            }
            return value.value.slice(value.offset.value(), end.value());
        }
        pos = line.next;
    }
    return {};
}
}  // namespace rut
