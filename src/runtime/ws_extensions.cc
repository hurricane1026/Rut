#include "rut/runtime/ws_extensions.h"

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"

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
    range_int<0> offset;
    [[nodiscard]] bool advance() {
        if (offset >= value.len.value()) return false;
        offset = offset.min(value.len - range_constant<1>()) + range_constant<1>();
        return true;
    }
    void whitespace() {
        while (offset < value.len.value() &&
               (value.ptr[offset.index()] == ' ' || value.ptr[offset.index()] == '\t'))
            if (!advance()) return;
    }
    [[nodiscard]] Str token() {
        const auto start = offset;
        while (offset < value.len.value() && is_http_tchar(byte_value(value.ptr[offset.index()])))
            if (!advance()) return {};
        return value.slice(start.value(), offset.value());
    }
    [[nodiscard]] bool parameter_value(Value& result) {
        result.present = true;
        if (offset >= value.len.value()) return false;
        const bool kQuoted = value.ptr[offset.index()] == '"';
        if (kQuoted && !advance()) return false;
        bool closed = !kQuoted;
        while (offset < value.len.value()) {
            u8 byte = byte_value(value.ptr[offset.index()]);
            if (kQuoted && byte == '"') {
                if (!advance()) return false;
                closed = true;
                break;
            }
            if (kQuoted && byte == '\\') {
                if (!advance() || offset == value.len.value()) return false;
                byte = byte_value(value.ptr[offset.index()]);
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
    if (!agreement || count < 0 || count > kMaxHeaders || (!headers && count)) return false;
    *agreement = {};
    WsDeflateAgreement selected{};
    for (i64 i = 0; i < count; ++i) {
        const auto& header = headers[i];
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
            while (cursor.offset < cursor.value.len.value() &&
                   cursor.value.ptr[cursor.offset.index()] == ';') {
                if (!cursor.advance()) return false;
                cursor.whitespace();
                const Str kParameter = cursor.token();
                if (!kParameter.len.value()) return false;
                cursor.whitespace();
                Value value{};
                if (cursor.offset < cursor.value.len.value() &&
                    cursor.value.ptr[cursor.offset.index()] == '=') {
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
            if (cursor.value.ptr[cursor.offset.index()] != ',') return false;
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
    i64 written = 0;
    auto append = [&] [[nodiscard]] (Str text) {
        if (text.len.value() > capacity - written) return false;
        memcpy(output + written, text.ptr, text.len.to_u64());
        written += text.len.value();
        return true;
    };
    auto number = [&] [[nodiscard]] (u8 value) {
        const char kDigits[] = {last_decimal_digit(value / 10), last_decimal_digit(value)};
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
    return written;
}

namespace {
[[nodiscard]] i64 line_end(const u8* buffer, i64 start, i64 header_len) {
    for (i64 i = start; i < header_len - 1; ++i)
        if (buffer[i] == '\r' && buffer[i + 1] == '\n') return i;
    return header_len;
}
[[nodiscard]] bool field_is(const u8* buffer, i64 start, i64 end, Str name, i64* colon = nullptr) {
    i64 pos = start;
    while (pos < end && buffer[pos] != ':') ++pos;
    if (colon) *colon = pos;
    return pos < end && pos - start == name.len.value() &&
           http_header_name_eq_ci(reinterpret_cast<const char*>(buffer + start),
                                  name.len.value(),
                                  name.ptr,
                                  name.len.value());
}
}  // namespace

i64 ws_rewrite_extensions(
    u8* buffer, i64 header_len, i64 total_len, i64 capacity, Str extension_value) {
    if (!buffer || header_len < 4 || header_len > total_len || total_len > capacity ||
        (!extension_value.ptr && extension_value.len.value()))
        return 0;
    if (memcmp(buffer + (header_len - 4), "\r\n\r\n", 4) != 0) return 0;
    const i64 fields_end = header_len - 2;
    const i64 first_end = line_end(buffer, 0, header_len);
    if (first_end == header_len || first_end == 0) return 0;
    const i64 first_field = first_end + 2;
    i64 removed = 0;
    for (i64 pos = first_field; pos < fields_end;) {
        const i64 end = line_end(buffer, pos, header_len);
        if (end == header_len || end == pos) return 0;
        const i64 next = end + 2;
        if (field_is(buffer, pos, end, lit_str("sec-websocket-extensions"))) removed += next - pos;
        pos = next;
    }
    constexpr Str kPrefix = lit_str("Sec-WebSocket-Extensions: ");
    // Each removed byte belongs to a distinct scanned field in this header.
    const i64 retained_header = header_len - removed;
    const i64 tail_length = total_len - header_len;
    const i64 available = capacity - tail_length - retained_header;
    const i64 overhead = extension_value.len.value() ? kPrefix.len.value() + 2 : 0;
    if (overhead > available || extension_value.len.value() > available - overhead) return 0;
    for (i64 i = 0; i < extension_value.len.value(); ++i) {
        const u8 kByte = byte_value(extension_value.ptr[i]);
        if (kByte < 0x20 || kByte >= 0x7f) return 0;
    }
    const i64 new_header_len = retained_header + overhead + extension_value.len.value();
    i64 written = first_field;
    for (i64 pos = first_field; pos < fields_end;) {
        const i64 end = line_end(buffer, pos, header_len);
        const i64 next = end + 2;
        if (!field_is(buffer, pos, end, lit_str("sec-websocket-extensions"))) {
            const i64 line_size = next - pos;
            memmove(buffer + written, buffer + pos, line_size);
            written += line_size;
        }
        pos = next;
    }
    // Shift the tail after scanning the old header; shrinking must not destroy
    // fields still being read, and growing must not overwrite early frame bytes.
    memmove(buffer + new_header_len, buffer + header_len, tail_length);
    if (extension_value.len.value()) {
        memcpy(buffer + written, kPrefix.ptr, kPrefix.len.to_u64());
        written += kPrefix.len.value();
        memcpy(buffer + written, extension_value.ptr, extension_value.len.to_u64());
        written += extension_value.len.value();
        memcpy(buffer + written, "\r\n", 2);
        written += 2;
    }
    memcpy(buffer + written, "\r\n", 2);
    return new_header_len;
}

Str ws_selected_subprotocol(const u8* header, i64 header_len) {
    if (!header || header_len < 4) return {};
    const i64 fields_end = header_len - 2;
    const i64 first_end = line_end(header, 0, header_len);
    if (first_end == header_len) return {};
    for (i64 pos = first_end + 2; pos < fields_end;) {
        const i64 line_stop = line_end(header, pos, header_len);
        if (line_stop == header_len || line_stop == pos) return {};
        i64 colon = 0;
        if (field_is(header, pos, line_stop, lit_str("sec-websocket-protocol"), &colon)) {
            i64 start = colon + 1;
            i64 end = line_stop;
            while (start < end && (header[start] == ' ' || header[start] == '\t')) ++start;
            while (end > start && (header[end - 1] == ' ' || header[end - 1] == '\t')) --end;
            return {reinterpret_cast<const char*>(header + start), end - start};
        }
        pos = line_stop + 2;
    }
    return {};
}
}  // namespace rut
