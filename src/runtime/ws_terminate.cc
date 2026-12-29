#include "rut/runtime/ws_terminate.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/common/utf8.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/json.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/ws_deflate.h"
#include "rut/runtime/ws_frame.h"
#include "safecpp/checked_index_range.h"

#include <openssl/rand.h>
#include <string.h>

namespace rut {

[[nodiscard]] bool ConnectionBase::ws_has_nonempty_rewrite() const {
    if (ws_forward_text.source == WsTextSource::Dynamic ||
        ws_forward_text.prefix.len.value() != 0 || ws_forward_text.suffix.len.value() != 0)
        return true;
    if (ws_policy_route_index < 0) return false;
    const auto* cfg = request_config.config_ptr();
    const auto* route = cfg ? cfg->route_at(ws_policy_route_index) : nullptr;
    if (!route || route->ws_forward_text_count > kWsMaxForwardTexts) return true;
    const i64 count = range_int{route->ws_forward_text_count}.value();
    for (::safecpp::range_int<0> i; i < count; ++i) {
        const auto& text = route->ws_forward_texts[i.index()];
        if (text.prefix.len.value() != 0 || text.suffix.len.value() != 0) return true;
    }
    return false;
}

[[nodiscard]] WsInspectStatus ConnectionBase::ws_inspect_direction(bool from_client,
                                                                   const u8* input,
                                                                   i64 length,
                                                                   i64 output_capacity,
                                                                   i64 message_capacity,
                                                                   void* context,
                                                                   i64* consumed,
                                                                   i64* produced) {
    const auto* cfg = request_config.config_ptr();
    const auto* route =
        ws_policy_route_index >= 0 && cfg ? cfg->route_at(ws_policy_route_index) : nullptr;
    if (ws_policy_route_index >= 0 && !route) {
        *consumed = *produced = 0;
        return WsInspectStatus::Error;
    }
    return ws_inspect(from_client ? ws_c2u : ws_u2c,
                      input,
                      length,
                      from_client ? ws_c2u_out.data() : ws_u2c_out.data(),
                      output_capacity,
                      from_client ? ws_c2u_msg.data() : ws_u2c_msg.data(),
                      message_capacity,
                      ws_handler,
                      context,
                      consumed,
                      produced,
                      route ? route->ws_forward_texts : nullptr,
                      route ? route->ws_forward_text_count : 0,
                      route ? route->ws_close_policies : nullptr,
                      route ? route->ws_close_policy_count : 0,
                      (from_client ? ws_downstream_codec : ws_upstream_codec).get(),
                      (from_client ? ws_upstream_codec : ws_downstream_codec).get());
}

namespace {
using WsControlLength = range_int<0, __int128_t{kWsMaxControlPayload} + 1>;

using WsBodySlot = range_int<0, INT64_MAX>;

// A single call can span many frames. Keep the full i64 buffer domain and
// derive the next position from the unused suffix, without adding to a cursor.
struct WsWindow {
    StrLength limit;
    StrLength offset;
    StrLength available;

    [[nodiscard]] bool init(i64 length, i64 used) {
        return limit.try_set(length) && offset.try_set(used) &&
               available.try_set((limit - offset).value());
    }

    [[nodiscard]] bool advance(StrLength count, StrLength* next) const {
        StrLength left;
        return left.try_set((available - count).value()) && next->try_set((limit - left).value());
    }
};

struct WsFrameRead {
    WsBufferedBytes remaining;
    WsBufferedBytes chunk;
    WsBufferedBytes received;
    StrLength next;

    [[nodiscard]] bool prepare(const WsWindow& input,
                               range_int<0, __int128_t{kWsMaxHeaderSize} + 1> header,
                               WsBufferedBytes payload,
                               WsBufferedBytes previous) {
        StrLength available;
        if (!available.try_set((input.available - header).value()) ||
            !remaining.try_set((payload - previous).value()))
            return false;
        chunk = remaining.min(available);
        return received.try_set((previous + chunk).value()) && input.advance(header + chunk, &next);
    }
};

[[nodiscard]] bool ws_buffered_length(Str value, WsBufferedBytes* out) {
    return out->try_set(value.len.value());
}

json::Document& ws_json_document() {
    thread_local json::Document document;
    return document;
}

[[nodiscard]] bool ws_json_input(const u8* payload, i64 len, Str path, Str* input) {
    using JsonLength =
        range_int<0,
                  range_int<json::kMaxBytes, __int128_t{json::kMaxBytes} + 1>{}.template to<i64>() +
                      1>;
    JsonLength length;
    if (!payload || !length.try_set(len) || path.len.value() > json::kMaxBytes ||
        (!path.ptr && path.len.value()))
        return false;
    *input = {reinterpret_cast<const char*>(payload), length.value()};
    return true;
}

[[nodiscard]] bool ws_json_input_from_wire(const u8* payload, u64 len, Str path, Str* input) {
    range_int<0, kI64ExclusiveEnd> checked_len;
    return checked_len.try_set(len) && ws_json_input(payload, checked_len.value(), path, input);
}

[[nodiscard]] bool ws_json_suffix_matches(Str actual, Str suffix) {
    if (suffix.empty()) return true;
    WsBufferedBytes actual_len;
    WsBufferedBytes suffix_len;
    if (!ws_buffered_length(actual, &actual_len) || !ws_buffered_length(suffix, &suffix_len))
        return false;
    const i64 offset = (actual_len - suffix_len).value();
    return offset >= 0 && memcmp(actual.ptr + offset, suffix.ptr, suffix_len.to_u64()) == 0;
}

[[nodiscard]] bool ws_json_stringify_to_workspace(
    json::Document& document, const u8* payload, u64 len, Str path, i64* output_len) {
    if (!output_len) return false;
    *output_len = 0;
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) {
        document.source = {};
        return false;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    json::Writer encoded{document.other};
    const bool kSerialized = kId != json::kNone && document.write(kId, encoded) && encoded.ok;
    if (kSerialized) *output_len = encoded.len;
    // The source and output workspace are thread-local scratch, never callback-owned views.
    document.source = {};
    return kSerialized;
}
}  // namespace

bool ws_json_has_path(const u8* payload, u64 len, Str path) {
    // One bounded workspace per worker thread. Never narrow an unchecked message length.
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kValid = document.parse(input);
    const bool kPresent = kValid && document.pointer(path) != json::kNone;
    document.source = {};  // do not retain a borrowed message view between callbacks
    return kPresent;
}

bool ws_json_string_at_path(const u8* payload, u64 len, Str path) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    const bool kIsString = kId != json::kNone && document.nodes[kId].kind == json::Kind::String;
    document.source = {};
    return kIsString;
}

WsJsonStringScanResult ws_json_scan_string_at_path(
    const u8* payload, u64 len, Str path, WsJsonStringScanner scanner, void* context) {
    json::Document& document = ws_json_document();
    Str input;
    if (!scanner || !ws_json_input_from_wire(payload, len, path, &input)) {
        document.source = {};
        return WsJsonStringScanResult::Error;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    json::Writer decoded{document.scratch};
    const bool kDecoded = kId != json::kNone && document.nodes[kId].kind == json::Kind::String &&
                          document.string(kId, decoded) && decoded.ok;
    document.source = {};
    if (!kDecoded) return WsJsonStringScanResult::Error;
    return scanner(context, {document.scratch, decoded.len});
}

bool ws_json_number_text_at_path(const u8* payload, u64 len, Str path) {
    json::Document& document = ws_json_document();
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) {
        document.source = {};
        return false;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    const bool kIsNumber = kId != json::kNone && document.nodes[kId].kind == json::Kind::Number;
    document.source = {};
    return kIsNumber;
}

bool ws_json_number_text_matches_at_path(
    const u8* payload, u64 len, Str path, Str expected, WsJsonStringMatch operation) {
    json::Document& document = ws_json_document();
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input) ||
        (!expected.ptr && expected.len.value())) {
        document.source = {};
        return false;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    bool matches = false;
    if (kId != json::kNone && document.nodes[kId].kind == json::Kind::Number) {
        const Str kActual = document.raw(kId);
        switch (operation) {
            case WsJsonStringMatch::Equal:
                matches = kActual.len.value() == expected.len.value() &&
                          (expected.len.value() == 0 ||
                           memcmp(kActual.ptr, expected.ptr, expected.len.to_u64()) == 0);
                break;
            case WsJsonStringMatch::Prefix:
                matches = expected.len.value() <= kActual.len.value() &&
                          (expected.len.value() == 0 ||
                           memcmp(kActual.ptr, expected.ptr, expected.len.to_u64()) == 0);
                break;
            case WsJsonStringMatch::Suffix:
                matches = ws_json_suffix_matches(kActual, expected);
                break;
            case WsJsonStringMatch::Contains:
                matches =
                    expected.len.value() == 0 ||
                    (expected.len.value() <= kActual.len.value() &&
                     memmem(
                         kActual.ptr, kActual.len.to_u64(), expected.ptr, expected.len.to_u64()) !=
                         nullptr);
                break;
            default:
                matches = false;
                break;
        }
    }
    document.source = {};
    return matches;
}

bool ws_json_stringify_at_path(const u8* payload, u64 len, Str path) {
    json::Document& document = ws_json_document();
    i64 output_len = 0;
    return ws_json_stringify_to_workspace(document, payload, len, path, &output_len);
}

bool ws_json_stringify_matches_at_path(
    const u8* payload, u64 len, Str path, Str expected, WsJsonStringMatch operation) {
    json::Document& document = ws_json_document();
    if (!expected.ptr && expected.len.value()) {
        document.source = {};
        return false;
    }
    i64 output_len = 0;
    if (!ws_json_stringify_to_workspace(document, payload, len, path, &output_len)) return false;
    const Str kActual{document.other, output_len};
    bool matches = false;
    switch (operation) {
        case WsJsonStringMatch::Equal:
            matches = kActual.len.value() == expected.len.value() &&
                      (expected.len.value() == 0 ||
                       memcmp(kActual.ptr, expected.ptr, expected.len.to_u64()) == 0);
            break;
        case WsJsonStringMatch::Prefix:
            matches = expected.len.value() <= kActual.len.value() &&
                      (expected.len.value() == 0 ||
                       memcmp(kActual.ptr, expected.ptr, expected.len.to_u64()) == 0);
            break;
        case WsJsonStringMatch::Suffix:
            matches = ws_json_suffix_matches(kActual, expected);
            break;
        case WsJsonStringMatch::Contains:
            matches =
                expected.len.value() == 0 ||
                (expected.len.value() <= kActual.len.value() &&
                 memmem(kActual.ptr, kActual.len.to_u64(), expected.ptr, expected.len.to_u64()) !=
                     nullptr);
            break;
        default:
            matches = false;
            break;
    }
    return matches;
}

bool ws_json_string_equals_at_path(const u8* payload, u64 len, Str path, Str expected) {
    return ws_json_string_matches_at_path(payload, len, path, expected, WsJsonStringMatch::Equal);
}

bool ws_json_string_matches_at_path(
    const u8* payload, u64 len, Str path, Str expected, WsJsonStringMatch operation) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input) ||
        (!expected.ptr && expected.len.value()))
        return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    bool matches = false;
    if (kId != json::kNone && document.nodes[kId].kind == json::Kind::String) {
        json::Writer decoded{document.scratch};
        if (document.string(kId, decoded)) {
            switch (operation) {
                case WsJsonStringMatch::Equal:
                    matches = decoded.len == expected.len.value() &&
                              (expected.len.value() == 0 ||
                               memcmp(document.scratch, expected.ptr, expected.len.to_u64()) == 0);
                    break;
                case WsJsonStringMatch::Prefix:
                    matches = expected.len.value() <= decoded.len &&
                              (expected.len.value() == 0 ||
                               memcmp(document.scratch, expected.ptr, expected.len.to_u64()) == 0);
                    break;
                case WsJsonStringMatch::Suffix:
                    matches = ws_json_suffix_matches({document.scratch, decoded.len}, expected);
                    break;
                case WsJsonStringMatch::Contains: {
                    StrLength decoded_length;
                    if (!decoded_length.try_set(decoded.len)) break;
                    matches =
                        expected.len.value() == 0 || (expected.len.value() <= decoded.len &&
                                                      memmem(document.scratch,
                                                             decoded_length.to_u64(),
                                                             expected.ptr,
                                                             expected.len.to_u64()) != nullptr);
                    break;
                }
            }
        }
    }
    document.source = {};
    return matches;
}

bool ws_json_bool_at_path(const u8* payload, u64 len, Str path) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    const bool kIsBool = kId != json::kNone && document.nodes[kId].kind == json::Kind::Boolean;
    document.source = {};
    return kIsBool;
}

bool ws_json_bool_equals_at_path(const u8* payload, u64 len, Str path, bool expected) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    const bool kEqual = kId != json::kNone && document.nodes[kId].kind == json::Kind::Boolean &&
                        document.raw(kId).eq(expected ? lit_str("true") : lit_str("false"));
    document.source = {};
    return kEqual;
}

bool ws_json_int_at_path(const u8* payload, u64 len, Str path) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    i64 value = 0;
    const bool kIsInt = kId != json::kNone && document.nodes[kId].kind == json::Kind::Number &&
                        json::integer(document.raw(kId), value);
    document.source = {};
    return kIsInt;
}

bool ws_json_int_compare_at_path(
    const u8* payload, u64 len, Str path, i64 expected, WsJsonIntComparison comparison) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    i64 value = 0;
    bool matches = false;
    if (kId != json::kNone && document.nodes[kId].kind == json::Kind::Number &&
        json::integer(document.raw(kId), value)) {
        switch (comparison) {
            case WsJsonIntComparison::Lt:
                matches = value < expected;
                break;
            case WsJsonIntComparison::Gt:
                matches = value > expected;
                break;
            case WsJsonIntComparison::Eq:
                matches = value == expected;
                break;
        }
    }
    document.source = {};
    return matches;
}

bool ws_json_kind_equals_at_path(const u8* payload, u64 len, Str path, Str expected) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input) ||
        (!expected.ptr && expected.len.value()))
        return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    Str kind{};
    if (kId != json::kNone) {
        switch (document.nodes[kId].kind) {
            case json::Kind::Null:
                kind = lit_str("null");
                break;
            case json::Kind::Boolean:
                kind = lit_str("boolean");
                break;
            case json::Kind::Number:
                kind = lit_str("number");
                break;
            case json::Kind::String:
                kind = lit_str("string");
                break;
            case json::Kind::Array:
                kind = lit_str("array");
                break;
            case json::Kind::Object:
                kind = lit_str("object");
                break;
        }
    }
    const bool kMatches = kId != json::kNone && kind.eq(expected);
    document.source = {};
    return kMatches;
}

bool ws_json_count_at_path(const u8* payload, u64 len, Str path) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    const bool kIsContainer =
        kId != json::kNone && (document.nodes[kId].kind == json::Kind::Array ||
                               document.nodes[kId].kind == json::Kind::Object);
    document.source = {};
    return kIsContainer;
}

bool ws_json_count_compare_at_path(
    const u8* payload, u64 len, Str path, i32 expected, WsJsonIntComparison comparison) {
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) return false;
    json::Document& document = ws_json_document();
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    bool matches = false;
    if (kId != json::kNone && (document.nodes[kId].kind == json::Kind::Array ||
                               document.nodes[kId].kind == json::Kind::Object)) {
        const i64 kCount = range_int{document.size(kId)}.template to<i64>();
        switch (comparison) {
            case WsJsonIntComparison::Lt:
                matches = kCount < expected;
                break;
            case WsJsonIntComparison::Gt:
                matches = kCount > expected;
                break;
            case WsJsonIntComparison::Eq:
                matches = kCount == expected;
                break;
            default:
                matches = false;
                break;
        }
    }
    document.source = {};
    return matches;
}

bool ws_valid_json_payload(const u8* payload, u64 len) {
    return ws_json_has_path(payload, len, {});  // the empty pointer selects any valid JSON root
}

namespace {
// Re-serialize one frame (header + `len`-byte cleartext payload) into out[*produced..],
// masking the payload with a fresh key when `masked`. Returns false if it won't fit or the
// header is refused.
[[nodiscard]] bool emit_frame(u8* out,
                              i64 out_cap,
                              i64* produced,
                              WsOpcode op,
                              const u8* payload,
                              u64 len,
                              bool masked,
                              const u64& /*mask_rng*/,
                              Str prefix = {},
                              Str suffix = {},
                              bool compressed = false) {
    u8 key[4] = {0, 0, 0, 0};
    if (masked && RAND_bytes(key, sizeof(key)) != 1) return false;
    u8 hdr[kWsMaxHeaderSize];
    WsBufferedBytes payload_count;
    WsBufferedBytes prefix_count;
    WsBufferedBytes suffix_count;
    if (!payload_count.try_set(len) || !prefix_count.try_set(prefix.len.value()) ||
        !suffix_count.try_set(suffix.len.value()))
        return false;
    const auto suffix_offset = prefix_count + payload_count;
    const i64 output_len = (suffix_offset + suffix_count).value();
    WsBufferedBytes wire_payload;
    if (!wire_payload.try_set(output_len)) return false;
    range_int<2, __int128_t{kWsMaxHeaderSize} + 1> header;
    WsWindow output;
    StrLength next;
    if (!header.try_set(
            ws_write_header(hdr, op, true, masked, key, wire_payload.to_u64(), compressed)) ||
        !output.init(out_cap, *produced) || !output.advance(header + wire_payload, &next))
        return false;
    WsBodySlot start;
    if (!start.try_set(output.offset.value())) return false;
    u8* frame = out + start.index();
    memcpy(frame, hdr, header.to_u64());
    u8* dst = frame + header.index();
    for (::safecpp::range_int<0> i; i < prefix_count.value(); ++i)
        dst[i.index()] = byte_value(prefix.ptr[i.index()]);
    u8* const body = dst + prefix_count.index();
    for (::safecpp::range_int<0> i; i < payload_count.value(); ++i)
        body[i.index()] = payload[i.index()];
    u8* const suffix_start = dst + suffix_offset.index();
    for (::safecpp::range_int<0> i; i < suffix_count.value(); ++i)
        suffix_start[i.index()] = byte_value(suffix.ptr[i.index()]);
    if (masked) ws_unmask(dst, wire_payload.to_u64(), key);
    *produced = next.value();
    return true;
}

#if RUT_ENABLE_WEBSOCKET
// Reuse the completed message buffer only after the result has been copied to
// owned output. It is then safe compression scratch even for dynamic or JSON
// replacements. Failed size attempts retain the original uncompressed frame.
[[nodiscard]] bool compress_emitted_message(WsInspector& st,
                                            WsDeflateCodec* encoder,
                                            u8* out,
                                            i64 out_cap,
                                            i64 begin,
                                            i64* produced,
                                            u8* scratch,
                                            i64 scratch_capacity) {
    if (!encoder || *produced == begin) return true;
    WsWindow frame;
    if (!frame.init(*produced, begin) || frame.limit > out_cap) return false;
    WsFrameHeader header{};
    const WsBodySlot slot = frame.offset.min(range_constant<INT64_MAX - 1>());
    u8* const start = out + slot.index();
    if (ws_parse_header(start, frame.available.value(), st.masked, &header) !=
            ParseStatus::Complete ||
        (header.opcode != WsOpcode::Text && header.opcode != WsOpcode::Binary))
        return false;
    range_int<2, __int128_t{kWsMaxHeaderSize} + 1> header_size;
    WsBufferedBytes payload;
    if (!header_size.try_set(header.header_len) ||
        !payload.try_set((frame.available - header_size).value()) ||
        header.payload_len != payload.value())
        return false;
    u8* const kPayload = start + header_size.index();
    if (st.masked) ws_unmask(kPayload, payload.to_u64(), header.mask_key);
    i64 length = 0;
    const auto kStatus =
        ws_deflate_payload(*encoder, kPayload, payload.value(), scratch, scratch_capacity, &length);
    if (kStatus == WsDeflateStatus::Error) return false;
    if (kStatus == WsDeflateStatus::Ok && length < payload.value()) {
        range_int<0, kWsMaxMessageCapacity + 1> physical_length;
        if (!physical_length.try_set(length)) return false;
        *produced = begin;
        return emit_frame(out,
                          out_cap,
                          produced,
                          header.opcode,
                          scratch,
                          physical_length.to<u32>(),
                          st.masked,
                          st.mask_rng,
                          {},
                          {},
                          true);
    }
    if (st.masked) ws_unmask(kPayload, payload.to_u64(), header.mask_key);
    return true;
}
#endif

[[nodiscard]] bool decode_close_payload(const u8* payload,
                                        WsControlLength len,
                                        u16* code,
                                        Str& reason) {
    if (len.value() == 1 || (!payload && len.value())) return false;
    *code = 1005;
    reason = {};
    if (len.value() == 0) return true;
    constexpr auto kCodeLength = range_int<2, 3>{};
    const auto reason_length = (len - kCodeLength).max(range_constant<0>());
    *code = (range_int{payload[0]}.scaled_by<256>() + range_int{payload[1]}).to<u16>();
    reason = {reinterpret_cast<const char*>(payload + kCodeLength.index()), reason_length.value()};
    return ws_valid_close_code(*code) && ws_valid_close_reason(reason);
}

[[nodiscard]] bool emit_json_string_frame(u8* out,
                                          i64 out_cap,
                                          i64* produced,
                                          const u8* payload,
                                          u64 len,
                                          Str path,
                                          Str prefix,
                                          Str suffix,
                                          u64 max_size,
                                          bool masked,
                                          const u64& mask_rng) {
    json::Document& document = ws_json_document();
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) {
        document.source = {};
        return false;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    bool emitted = false;
    if (kId != json::kNone && document.nodes[kId].kind == json::Kind::String) {
        json::Writer decoded{document.scratch};
        if (document.string(kId, decoded) && decoded.ok &&
            ws_valid_text_payload({document.scratch, decoded.len})) {
            WsBufferedBytes prefix_len;
            WsBufferedBytes decoded_len;
            WsBufferedBytes suffix_len;
            if (!ws_buffered_length(prefix, &prefix_len) ||
                !ws_buffered_length(suffix, &suffix_len) || !decoded_len.try_set(decoded.len)) {
                document.source = {};
                return false;
            }
            const u64 kOutputSize = (prefix_len + decoded_len + suffix_len).to_u64();
            if (kOutputSize <= range_constant<kWsMaxMessageCapacity>().to_u64() &&
                (max_size == 0 || kOutputSize <= max_size)) {
                emitted = emit_frame(out,
                                     out_cap,
                                     produced,
                                     WsOpcode::Text,
                                     reinterpret_cast<const u8*>(document.scratch),
                                     decoded_len.to_u64(),
                                     masked,
                                     mask_rng,
                                     prefix,
                                     suffix);
            }
        }
    }
    // `document.source` and `scratch` are borrowed workspace, never route/connection state.
    document.source = {};
    return emitted;
}

[[nodiscard]] bool emit_json_number_text_frame(u8* out,
                                               i64 out_cap,
                                               i64* produced,
                                               const u8* payload,
                                               u64 len,
                                               Str path,
                                               Str prefix,
                                               Str suffix,
                                               u64 max_size,
                                               bool masked,
                                               const u64& mask_rng) {
    json::Document& document = ws_json_document();
    Str input;
    if (!ws_json_input_from_wire(payload, len, path, &input)) {
        document.source = {};
        return false;
    }
    const bool kParsed = document.parse(input);
    const i64 kId = kParsed ? document.pointer(path) : json::kNone;
    bool emitted = false;
    if (kId != json::kNone && document.nodes[kId].kind == json::Kind::Number) {
        const Str kLexeme = document.raw(kId);
        WsBufferedBytes prefix_len;
        WsBufferedBytes lexeme_len;
        WsBufferedBytes suffix_len;
        if (!ws_buffered_length(prefix, &prefix_len) || !ws_buffered_length(suffix, &suffix_len) ||
            !ws_buffered_length(kLexeme, &lexeme_len)) {
            document.source = {};
            return false;
        }
        const u64 kOutputSize = (prefix_len + lexeme_len + suffix_len).to_u64();
        if (kOutputSize <= range_constant<kWsMaxMessageCapacity>().to_u64() &&
            (max_size == 0 || kOutputSize <= max_size)) {
            emitted = emit_frame(out,
                                 out_cap,
                                 produced,
                                 WsOpcode::Text,
                                 reinterpret_cast<const u8*>(kLexeme.ptr),
                                 lexeme_len.to_u64(),
                                 masked,
                                 mask_rng,
                                 prefix,
                                 suffix);
        }
    }
    // The raw lexeme borrows the input message; its bytes have been copied into out.
    document.source = {};
    return emitted;
}

[[nodiscard]] bool emit_json_stringify_frame(u8* out,
                                             i64 out_cap,
                                             i64* produced,
                                             const u8* payload,
                                             u64 len,
                                             Str path,
                                             Str prefix,
                                             Str suffix,
                                             u64 max_size,
                                             bool masked,
                                             const u64& mask_rng) {
    json::Document& document = ws_json_document();
    i64 serialized_len = 0;
    if (!ws_json_stringify_to_workspace(document, payload, len, path, &serialized_len))
        return false;
    WsBufferedBytes physical_serialized_len;
    if (!physical_serialized_len.try_set(serialized_len)) return false;
    WsBufferedBytes prefix_len;
    WsBufferedBytes suffix_len;
    if (!ws_buffered_length(prefix, &prefix_len) || !ws_buffered_length(suffix, &suffix_len))
        return false;
    const u64 kOutputSize = (prefix_len + physical_serialized_len + suffix_len).to_u64();
    if (kOutputSize > range_constant<kWsMaxMessageCapacity>().to_u64() ||
        (max_size != 0 && kOutputSize > max_size))
        return false;
    return emit_frame(out,
                      out_cap,
                      produced,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(document.other),
                      physical_serialized_len.to_u64(),
                      masked,
                      mask_rng,
                      prefix,
                      suffix);
}
}  // namespace

bool ws_valid_text_payload(Str text) {
    return (text.ptr || text.len.value() == 0) &&
           utf8_valid(reinterpret_cast<const u8*>(text.ptr), text.len.to_u64());
}

bool ws_valid_text_rewrite(const WsTextRewrite& rewrite, u64 max_size) {
    if (rewrite.source == WsTextSource::Dynamic)
        return !rewrite.prefix.ptr && !rewrite.prefix.len.value() && !rewrite.suffix.ptr &&
               !rewrite.suffix.len.value() && !rewrite.source_path.ptr &&
               !rewrite.source_path.len.value();
    WsBufferedBytes prefix_len;
    WsBufferedBytes suffix_len;
    if (!ws_buffered_length(rewrite.prefix, &prefix_len) ||
        !ws_buffered_length(rewrite.suffix, &suffix_len))
        return false;
    const u64 literal_size = (prefix_len + suffix_len).to_u64();
    const bool kSourceValid =
        rewrite.source <= WsTextSource::MessageBytes &&
        (rewrite.source != WsTextSource::MessageBytes ||
         (rewrite.prefix.len.value() == 0 && rewrite.suffix.len.value() == 0)) &&
        ((rewrite.source == WsTextSource::JsonString ||
          rewrite.source == WsTextSource::JsonNumberText ||
          rewrite.source == WsTextSource::JsonStringify)
             ? rewrite.source_path.len.value() <= json::kMaxBytes &&
                   (rewrite.source_path.ptr || rewrite.source_path.len.value() == 0)
             : rewrite.source_path.len.value() == 0 && rewrite.source_path.ptr == nullptr);
    const bool kPayloadValid =
        rewrite.source == WsTextSource::LiteralBinary
            ? (rewrite.prefix.ptr || rewrite.prefix.len.value() == 0) &&
                  (rewrite.suffix.ptr || rewrite.suffix.len.value() == 0)
            : ws_valid_text_payload(rewrite.prefix) && ws_valid_text_payload(rewrite.suffix);
    return kSourceValid && literal_size <= range_constant<kWsMaxMessageCapacity>().to_u64() &&
           (max_size == 0 || literal_size <= max_size) && kPayloadValid;
}

bool ws_valid_close_reason(Str reason) {
    return reason.len.value() <= range_constant<kWsMaxCloseReasonBytes>().value() &&
           ws_valid_text_payload(reason);
}

bool WsClosePayload::assign(u16 status, Str text) {
    u8 length = 0;
    if ((!ws_valid_close_code(status) && status != 1005) || (status == 1005 && !text.empty()) ||
        !ws_valid_close_reason(text) || !range_int{text.len.value()}.to(&length))
        return false;
    for (::safecpp::range_int<0> i; i < text.len.value(); ++i)
        reason_storage[i.index()] = text.ptr[i.index()];
    reason_len = length;
    code = status;
    return true;
}

namespace {
[[nodiscard]] bool ws_decoded_limit(u64 configured, i64 capacity, WsBufferedBytes* out) {
    if (capacity < 0) return false;
    const auto bound = range_int{capacity}.max(range_constant<0>());
    const u64 limit = configured != 0 && configured < bound.to_u64() ? configured : bound.to_u64();
    return out->try_set(limit);
}

[[nodiscard]] bool ws_encode_close_body(u8 (&body)[kWsMaxControlPayload],
                                        u16 code,
                                        Str reason,
                                        WsControlLength* size) {
    using ReasonLength = range_int<0, range_int{kWsMaxCloseReasonBytes}.template to<i64>() + 1>;
    ReasonLength length;
    if (!ws_valid_close_code(code) || !length.try_set(reason.len.value()) ||
        !ws_valid_text_payload(reason))
        return false;
    constexpr auto kCodeSize = range_int<2, 3>{};
    body[0] = range_int{code}.divided_by<256>().to<u8>();
    body[1] = bounded_remainder<256>(code).to<u8>();
    if (length.value()) memcpy(body + kCodeSize.index(), reason.ptr, length.to_u64());
    *size = kCodeSize + length;
    return true;
}
}  // namespace

// Accept valid UTF-8 prefixes, retaining only the next-byte constraint. An
// incomplete scalar remains valid until the caller reaches message FIN.
[[nodiscard]] static bool ws_utf8_feed(WsUtf8State* state, const u8* bytes, i64 size) {
    WsBufferedBytes length;
    if (!state || !length.try_set(size) || (!bytes && size != 0)) return false;
    for (WsBufferedBytes i; i < length.value();) {
        const u8 byte = bytes[i.index()];
        switch (*state) {
            case WsUtf8State::Ready:
                if (byte < 0x80) break;
                if (byte >= 0xc2 && byte <= 0xdf)
                    *state = WsUtf8State::Need1;
                else if (byte == 0xe0)
                    *state = WsUtf8State::AfterE0;
                else if ((byte >= 0xe1 && byte <= 0xec) || (byte >= 0xee && byte <= 0xef))
                    *state = WsUtf8State::Need2;
                else if (byte == 0xed)
                    *state = WsUtf8State::AfterED;
                else if (byte == 0xf0)
                    *state = WsUtf8State::AfterF0;
                else if (byte >= 0xf1 && byte <= 0xf3)
                    *state = WsUtf8State::Need3;
                else if (byte == 0xf4)
                    *state = WsUtf8State::AfterF4;
                else
                    return false;
                break;
            case WsUtf8State::Need1:
            case WsUtf8State::Need2:
            case WsUtf8State::Need3:
                if (byte < 0x80 || byte > 0xbf) return false;
                *state = *state == WsUtf8State::Need1   ? WsUtf8State::Ready
                         : *state == WsUtf8State::Need2 ? WsUtf8State::Need1
                                                        : WsUtf8State::Need2;
                break;
            case WsUtf8State::AfterE0:
                if (byte < 0xa0 || byte > 0xbf) return false;
                *state = WsUtf8State::Need1;
                break;
            case WsUtf8State::AfterED:
                if (byte < 0x80 || byte > 0x9f) return false;
                *state = WsUtf8State::Need1;
                break;
            case WsUtf8State::AfterF0:
                if (byte < 0x90 || byte > 0xbf) return false;
                *state = WsUtf8State::Need2;
                break;
            case WsUtf8State::AfterF4:
                if (byte < 0x80 || byte > 0x8f) return false;
                *state = WsUtf8State::Need2;
                break;
        }
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    return true;
}

WsInspectStatus ws_inspect(WsInspector& st,
                           const u8* in,
                           i64 in_len,
                           u8* out,
                           i64 out_cap,
                           u8* msg_buf,
                           i64 msg_cap,
                           WsMessageHandlerFn handler,
                           void* ctx,
                           i64* consumed,
                           i64* produced,
                           const WsTextRewrite* forward_texts,
                           i64 forward_text_count,
                           const WsClosePolicy* close_policies,
                           i64 close_policy_count,
                           WsDeflateCodec* decoder,
                           WsDeflateCodec* encoder) {
    *consumed = 0;
    *produced = 0;
    if (in_len < 0 || out_cap < 0 || msg_cap < 0 || (!in && in_len) || (!out && out_cap) ||
        (!msg_buf && msg_cap))
        return WsInspectStatus::Error;
#if !RUT_ENABLE_WEBSOCKET
    if (decoder || encoder) return WsInspectStatus::Error;
#endif
    if (close_policy_count < 0 || close_policy_count > range_int{kWsMaxClosePolicies}.value() ||
        (close_policy_count != 0 && !close_policies))
        return WsInspectStatus::Error;

    if (forward_text_count < 0 || forward_text_count > range_int{kWsMaxForwardTexts}.value() ||
        (forward_text_count != 0 && !forward_texts))
        return WsInspectStatus::Error;

    for (;;) {
        WsWindow input, output;
        if (!input.init(in_len, *consumed) || !output.init(out_cap, *produced))
            return WsInspectStatus::Error;
        if (input.available == 0) break;
        WsBodySlot start;
        if (!start.try_set(input.offset.value())) return WsInspectStatus::Error;
        const u8* p = in + start.index();

        WsFrameHeader h{};
        if (st.partial_data_frame) {
            h = st.partial_header;
        } else {
            const ParseStatus kParseStatus =
                ws_parse_header(p, input.available.value(), st.masked, &h, decoder != nullptr);
            if (kParseStatus == ParseStatus::Incomplete)
                break;  // partial header — wait for more bytes
            if (kParseStatus == ParseStatus::Error) return WsInspectStatus::Error;
        }

        // Reject fragmentation the instant the header proves it — before waiting for (or
        // buffering) the payload. The in-place re-frame can't size a message spanning reads,
        // and deferring the check past the whole-frame wait below lets a peer wedge the
        // tunnel by sending only a fragmented frame's header (FIN=0) and then stalling.
        const bool control = ws_opcode_is_control(h.opcode);
        if (st.reject_fragmented && !control && (h.opcode == WsOpcode::Continuation || !h.fin)) {
            return WsInspectStatus::Error;
        }

        // Fail closed on an oversized data frame as soon as its header is known — before
        // waiting for (and buffering) a payload we'd reject once complete. message_len is
        // the bytes already accumulated for an in-progress fragmented message (0 for a
        // fresh one); the sum is also the exact msg_buf write bound below.
        const bool kCompressed =
            !control &&
            (st.partial_data_frame || h.opcode == WsOpcode::Continuation ? st.compressed_message
                                                                         : h.compressed);
        WsBufferedBytes decoded_limit;
        if (!ws_decoded_limit(st.max_message_size, msg_cap, &decoded_limit))
            return WsInspectStatus::Error;
        const u32 kDecodedLimit = decoded_limit.to<u32>();
        WsBufferedBytes frame_payload;
        if (!frame_payload.try_set(h.payload_len)) return WsInspectStatus::Error;
        WsBufferedBytes message_total;
        WsControlLength control_length;
        if (control) {
            if (st.partial_data_frame || st.partial_payload_len != 0 ||
                !control_length.try_set(frame_payload.value()))
                return WsInspectStatus::Error;
        } else {
            // The header alone proves an invalid fragment sequence. Reject it
            // before waiting for the advertised payload.
            if ((h.opcode == WsOpcode::Continuation) != st.assembler.in_fragmented)
                return WsInspectStatus::Error;
            if (kCompressed) {
                const auto wire_limit = ws_deflate_wire_limit(kDecodedLimit);
                WsDeflateWireBytes remaining_wire;
                if (!decoder || !remaining_wire.try_set((wire_limit - frame_payload).value()) ||
                    st.assembler.accumulated_len > remaining_wire.value())
                    return WsInspectStatus::Error;
            } else {
                const auto total = st.message_len + frame_payload;
                if (total.value() > decoded_limit.value() || !message_total.try_set(total.value()))
                    return WsInspectStatus::Error;
            }
        }

        // Control payloads are small and processed whole; data payloads can span reads.
        range_int<0, __int128_t{kWsMaxHeaderSize} + 1> header;
        WsFrameRead read;
        if ((!st.partial_data_frame && !header.try_set(h.header_len)) ||
            !read.prepare(input, header, frame_payload, st.partial_payload_len))
            return WsInspectStatus::Error;
        if (read.chunk < read.remaining.value() && (control || *produced != 0)) break;
        // A completed fragmented message can be larger than this input chunk. Flush
        // already-produced frames first when the next output might not fit; leave this
        // frame and the assembler state untouched for the next call.
        if (*produced != 0) {
            if (control) {
                if (header + frame_payload > output.available.value()) break;
            } else if (h.fin) {
                const WsBufferedBytes original_size = kCompressed ? decoded_limit : message_total;
                auto rewritten_size = [original_size, &st](const WsTextRewrite& rewrite) -> u64 {
                    if (rewrite.source == WsTextSource::Dynamic) {
                        const u64 kCap =
                            st.max_message_size ? st.max_message_size : kWsMaxMessageCapacity;
                        return kCap > kWsMaxControlPayload ? kCap : kWsMaxControlPayload;
                    }
                    const WsBufferedBytes source_size =
                        rewrite.source == WsTextSource::JsonStringify
                            ? WsBufferedBytes{range_constant<json::kMaxBytes>()}
                        : rewrite.source != WsTextSource::Literal &&
                                rewrite.source != WsTextSource::LiteralBinary
                            ? original_size
                            : WsBufferedBytes{};
                    WsBufferedBytes prefix_len;
                    WsBufferedBytes suffix_len;
                    if (!ws_buffered_length(rewrite.prefix, &prefix_len) ||
                        !ws_buffered_length(rewrite.suffix, &suffix_len))
                        return UINT64_MAX;
                    return (prefix_len + suffix_len + source_size).to_u64();
                };
                u64 data_size = rewritten_size(st.forward_text);
                if (original_size.to_u64() > data_size) data_size = original_size.to_u64();
                for (::safecpp::range_int<0> i; i < forward_text_count; ++i) {
                    const u64 size = rewritten_size(forward_texts[i.index()]);
                    if (size > data_size) data_size = size;
                }
                i64 reason_size = st.close_reason.len.value();
                for (::safecpp::range_int<0> i; i < close_policy_count; ++i)
                    if (close_policies[i.index()].reason.len.value() > reason_size)
                        reason_size = close_policies[i.index()].reason.len.value();
                constexpr i64 kCloseCodeSize = 2;
                i64 close_size = 0;
                if (add_overflow(reason_size, kCloseCodeSize, &close_size))
                    return WsInspectStatus::Error;
                StrLength close_length;
                if (!close_length.try_set(close_size)) return WsInspectStatus::Error;
                if (reason_size != 0 && close_length.to_u64() > data_size)
                    data_size = close_length.to_u64();
                u64 needed;
                if (add_overflow(data_size, kWsMaxHeaderSize, &needed))
                    return WsInspectStatus::Error;
                if (needed > output.available.to_u64()) break;
            }
        }
        const u8* payload = p + header.index();

        if (control) {
            // Copy + unmask the control payload (<=125 bytes) so we can validate it and
            // re-serialize it with our own framing — terminate mode owns the outbound
            // side, so it must not leak the client's mask key or relay a malformed body.
            u8 cbuf[kWsMaxControlPayload];
            for (::safecpp::range_int<0> i; i < control_length.value(); ++i)
                cbuf[i.index()] = payload[i.index()];
            if (st.masked) ws_unmask(cbuf, control_length.to_u64(), h.mask_key);

            // §7.4/§5.5.1: a Close body, if present, is a 2-byte status code (which must be
            // a valid wire code) followed by a UTF-8 reason. Fail the tunnel otherwise.
            u16 received_code = 1005;
            Str received_reason{};
            if (h.opcode == WsOpcode::Close &&
                !decode_close_payload(cbuf, control_length, &received_code, received_reason))
                return WsInspectStatus::Error;

            if (h.opcode == WsOpcode::Close) {
                // Receipt is independent of whether the reply can be emitted.
                // Teardown must still report the validated peer status on an
                // output-capacity or masking failure.
                st.echo_close_code = received_code;
                if (!st.set_echo_close_reason(received_reason)) return WsInspectStatus::Error;
                st.received_close = true;
            }

            if (!emit_frame(out,
                            out_cap,
                            produced,
                            h.opcode,
                            cbuf,
                            frame_payload.to_u64(),
                            st.masked,
                            st.mask_rng)) {
                return WsInspectStatus::Error;
            }
            *consumed = read.next.value();
            if (h.opcode == WsOpcode::Close) return WsInspectStatus::Close;
            continue;
        }

        // Data frame (Text/Binary or continuation).
        // Accumulate the (unmasked) payload into the reassembly buffer (bound already
        // checked above), then ask the reassembler whether the message is complete.
        const WsOpcode input_opcode =
            h.opcode == WsOpcode::Continuation ? st.assembler.message_opcode : h.opcode;
        if (!st.partial_data_frame && h.opcode != WsOpcode::Continuation) {
            st.compressed_message = kCompressed;
            st.utf8_state = WsUtf8State::Ready;
#if RUT_ENABLE_WEBSOCKET
            if (kCompressed && !ws_inflate_begin(*decoder, kDecodedLimit))
                return WsInspectStatus::Error;
#endif
        }
        if (kCompressed) {
#if RUT_ENABLE_WEBSOCKET
            const WsBufferedBytes previous = st.message_len;
            i64 decoded = 0;
            if (ws_inflate_chunk(*decoder,
                                 payload,
                                 read.chunk.value(),
                                 h.fin && read.chunk == read.remaining.value(),
                                 msg_buf,
                                 msg_cap,
                                 &decoded,
                                 st.masked ? h.mask_key : nullptr,
                                 st.partial_payload_len.to_u64()) != WsDeflateStatus::Ok)
                return WsInspectStatus::Error;
            WsBufferedBytes next;
            if (!next.try_set(decoded) || next < previous.value() || next.value() > msg_cap)
                return WsInspectStatus::Error;
            const auto added = next - previous;
            if (input_opcode == WsOpcode::Text && added.value() != 0 &&
                !ws_utf8_feed(&st.utf8_state, msg_buf + previous.index(), added.value()))
                return WsInspectStatus::Error;
            st.message_len = next;
#endif
        } else {
            // The uncompressed cursor is the previous complete frames plus this
            // frame's already buffered prefix.
            if (read.chunk != 0) {
                u8* dst = msg_buf + (st.message_len + st.partial_payload_len).index();
                memmove(dst, payload, read.chunk.to_u64());
                if (st.masked)
                    ws_unmask_chunk(
                        dst, read.chunk.to_u64(), h.mask_key, st.partial_payload_len.to_u64());
                if (input_opcode == WsOpcode::Text &&
                    !ws_utf8_feed(&st.utf8_state, dst, read.chunk.value()))
                    return WsInspectStatus::Error;
            }
        }
        st.partial_payload_len = read.received;
        *consumed = read.next.value();
        if (st.partial_payload_len.value() < frame_payload.value()) {
            st.partial_data_frame = true;
            st.partial_header = h;
            break;
        }
        st.partial_data_frame = false;
        st.partial_payload_len = {};

        WsOpcode msg_op{};
        i64 total = 0;
        const WsMessageStatus kMessageStatus = ws_message_feed(
            st.assembler,
            h,
            kCompressed ? ws_deflate_wire_limit(kDecodedLimit).to_u64() : st.max_message_size,
            &msg_op,
            &total);
        if (kMessageStatus == WsMessageStatus::Error) return WsInspectStatus::Error;
        if (!kCompressed) st.message_len = message_total;

        if (kMessageStatus == WsMessageStatus::NeedMore) continue;  // awaiting more fragments
        if (kCompressed) total = st.message_len.value();
        WsBufferedBytes completed_length;
        if (!completed_length.try_set(total)) return WsInspectStatus::Error;
        const u64 kMessageLength = completed_length.to_u64();

        // A prefix can remain incomplete until the message's final fragment.
        if (msg_op == WsOpcode::Text && st.utf8_state != WsUtf8State::Ready) {
            return WsInspectStatus::Error;
        }

        // Message complete — invoke the handler and act on its verdict.
        if (st.dynamic_output) *st.dynamic_output = {};
        const WsFrameAction action = handler(ctx, msg_op, msg_buf, kMessageLength, st.from_client);
        WsHandlerOutput published{};
        if (action == WsFrameAction::ForwardDynamic || action == WsFrameAction::CloseDynamic) {
            if (st.forward_text.source != WsTextSource::Dynamic || !st.dynamic_output ||
                !st.dynamic_output->ready)
                return WsInspectStatus::Error;
            published = *st.dynamic_output;
        }
        if (st.dynamic_output) *st.dynamic_output = {};
        const auto action_code = range_int{std::to_underlying(action)};
        using ClosePolicyIndex = range_int<0, kWsMaxClosePolicies>;
        using TextPolicyIndex = range_int<0, kWsMaxForwardTexts>;
        ClosePolicyIndex close_index;
        TextPolicyIndex text_index;
        const bool policy_close = close_index.try_set(
            (action_code - range_int{std::to_underlying(WsFrameAction::ClosePolicy0)}).value());
        if (policy_close && close_index.value() >= range_int{close_policy_count}.value())
            return WsInspectStatus::Error;
        const bool policy_forward = text_index.try_set(
            (action_code - range_int{std::to_underlying(WsFrameAction::ForwardTextPolicy0)})
                .value());
        if (policy_forward && text_index.value() >= range_int{forward_text_count}.value())
            return WsInspectStatus::Error;
#if RUT_ENABLE_WEBSOCKET
        const i64 kOutputBegin = *produced;
#endif
        if (action == WsFrameAction::Forward) {
            // Re-serialize the whole message as a single (unfragmented) frame.
            if (!emit_frame(out,
                            out_cap,
                            produced,
                            msg_op,
                            msg_buf,
                            kMessageLength,
                            st.masked,
                            st.mask_rng)) {
                return WsInspectStatus::Error;
            }
        } else if (action == WsFrameAction::ForwardDynamic) {
            if ((published.opcode != WsOpcode::Text && published.opcode != WsOpcode::Binary) ||
                (!published.payload.ptr && published.payload.len.value()) ||
                published.payload.len.value() > kWsMaxMessageCapacity ||
                (st.max_message_size && published.payload.len.to_u64() > st.max_message_size) ||
                (published.opcode == WsOpcode::Text && !ws_valid_text_payload(published.payload)))
                return WsInspectStatus::Error;
            if (!emit_frame(out,
                            out_cap,
                            produced,
                            published.opcode,
                            reinterpret_cast<const u8*>(published.payload.ptr),
                            published.payload.len.to_u64(),
                            st.masked,
                            st.mask_rng))
                return WsInspectStatus::Error;
        } else if (action == WsFrameAction::ForwardText || policy_forward) {
            // Input has already been reassembled and validated. Output owns a
            // separate slice, so replacement may grow without overwriting input.
            const WsTextRewrite& rewrite =
                policy_forward ? forward_texts[text_index.index()] : st.forward_text;
            const WsBufferedBytes payload_size =
                rewrite.source == WsTextSource::MessageText ||
                        rewrite.source == WsTextSource::MessageBytes
                    ? st.message_len
                    : WsBufferedBytes{};
            WsBufferedBytes prefix_len;
            WsBufferedBytes suffix_len;
            if (!ws_buffered_length(rewrite.prefix, &prefix_len) ||
                !ws_buffered_length(rewrite.suffix, &suffix_len))
                return WsInspectStatus::Error;
            const auto output_size = payload_size + prefix_len + suffix_len;
            if (rewrite.source == WsTextSource::Dynamic ||
                !ws_valid_text_rewrite(rewrite, st.max_message_size) ||
                (rewrite.source == WsTextSource::MessageText &&
                 !utf8_valid(msg_buf, kMessageLength)) ||
                output_size.value() > kWsMaxMessageCapacity ||
                (st.max_message_size != 0 && output_size.to_u64() > st.max_message_size))
                return WsInspectStatus::Error;
            bool emitted = false;
            switch (rewrite.source) {
                case WsTextSource::Dynamic:
                    return WsInspectStatus::Error;
                case WsTextSource::JsonNumberText:
                    emitted = emit_json_number_text_frame(out,
                                                          out_cap,
                                                          produced,
                                                          msg_buf,
                                                          kMessageLength,
                                                          rewrite.source_path,
                                                          rewrite.prefix,
                                                          rewrite.suffix,
                                                          st.max_message_size,
                                                          st.masked,
                                                          st.mask_rng);
                    break;
                case WsTextSource::JsonString:
                    emitted = emit_json_string_frame(out,
                                                     out_cap,
                                                     produced,
                                                     msg_buf,
                                                     kMessageLength,
                                                     rewrite.source_path,
                                                     rewrite.prefix,
                                                     rewrite.suffix,
                                                     st.max_message_size,
                                                     st.masked,
                                                     st.mask_rng);
                    break;
                case WsTextSource::JsonStringify:
                    emitted = emit_json_stringify_frame(out,
                                                        out_cap,
                                                        produced,
                                                        msg_buf,
                                                        kMessageLength,
                                                        rewrite.source_path,
                                                        rewrite.prefix,
                                                        rewrite.suffix,
                                                        st.max_message_size,
                                                        st.masked,
                                                        st.mask_rng);
                    break;
                case WsTextSource::Literal:
                case WsTextSource::MessageText:
                case WsTextSource::LiteralBinary:
                case WsTextSource::MessageBytes:
                    emitted = emit_frame(out,
                                         out_cap,
                                         produced,
                                         rewrite.source == WsTextSource::LiteralBinary ||
                                                 rewrite.source == WsTextSource::MessageBytes
                                             ? WsOpcode::Binary
                                             : WsOpcode::Text,
                                         msg_buf,
                                         payload_size.to_u64(),
                                         st.masked,
                                         st.mask_rng,
                                         rewrite.prefix,
                                         rewrite.suffix);
                    break;
            }
            if (!emitted) return WsInspectStatus::Error;
        } else if (action == WsFrameAction::Close || policy_close ||
                   action == WsFrameAction::CloseDynamic) {
            const WsClosePolicy kSelected =
                action == WsFrameAction::CloseDynamic
                    ? WsClosePolicy{published.close_code, published.payload}
                : policy_close ? close_policies[close_index.index()]
                               : WsClosePolicy{st.close_code, st.close_reason};
            u8 cc[kWsMaxControlPayload];
            WsControlLength body;
            if (!ws_encode_close_body(cc, kSelected.code, kSelected.reason, &body))
                return WsInspectStatus::Error;
            const u8 header_size = st.masked ? 6 : 2;
            // Preserve the legacy empty-status fallback only for code-only closes.
            // A configured reason must fit whole; never truncate UTF-8 or silently discard it.
            if (range_int{header_size} + body > output.available.value()) {
                if (kSelected.reason.len.value() != 0) return WsInspectStatus::Error;
                body = {};
            }
            if (!emit_frame(out,
                            out_cap,
                            produced,
                            WsOpcode::Close,
                            cc,
                            body.to_u64(),
                            st.masked,
                            st.mask_rng))
                return WsInspectStatus::Error;
            if (!st.set_echo_close_reason(kSelected.reason)) return WsInspectStatus::Error;
            st.echo_close_code = kSelected.code;
            st.received_close = false;
            st.message_len = {};
            return WsInspectStatus::Close;
        } else if (action != WsFrameAction::Drop) {
            return WsInspectStatus::Error;
        }
#if RUT_ENABLE_WEBSOCKET
        if (!compress_emitted_message(
                st, encoder, out, out_cap, kOutputBegin, produced, msg_buf, msg_cap))
            return WsInspectStatus::Error;
#endif
        // Drop: emit nothing. All continuing verdicts reset for the next message.
        st.message_len = {};
        st.compressed_message = false;
        st.utf8_state = WsUtf8State::Ready;
    }

    return WsInspectStatus::Ok;
}

[[nodiscard]] i64 ws_emit_close_frame(
    u8* out, i64 out_cap, bool masked, const u64& mask_rng, u16 code, Str reason) {
    u8 body[kWsMaxControlPayload];
    WsControlLength size;
    if (!ws_encode_close_body(body, code, reason, &size)) return 0;
    i64 produced = 0;
    if (!emit_frame(
            out, out_cap, &produced, WsOpcode::Close, body, size.to_u64(), masked, mask_rng))
        return 0;
    return produced;
}

WsClosingRead ws_read_closing(WsInspector& st,
                              const u8* in,
                              i64 in_len,
                              u8* ping_payload,
                              i64* ping_len,
                              i64* consumed,
                              bool allow_compressed) {
    *consumed = 0;
    *ping_len = 0;
    if (in_len < 0 || (!in && in_len)) return WsClosingRead::Error;
#if !RUT_ENABLE_WEBSOCKET
    if (allow_compressed) return WsClosingRead::Error;
#endif
    if (st.received_close) return WsClosingRead::Close;
    while (*consumed < in_len) {
        WsWindow input;
        if (!input.init(in_len, *consumed)) return WsClosingRead::Error;
        WsBodySlot start;
        if (!start.try_set(input.offset.value())) return WsClosingRead::Error;
        const u8* p = in + start.index();
        WsFrameHeader header{};
        if (st.partial_data_frame) {
            header = st.partial_header;
        } else {
            const ParseStatus kStatus =
                ws_parse_header(p, input.available.value(), st.masked, &header, allow_compressed);
            if (kStatus == ParseStatus::Incomplete) return WsClosingRead::NeedMore;
            if (kStatus == ParseStatus::Error) return WsClosingRead::Error;
        }
        if (ws_opcode_is_control(header.opcode)) {
            WsControlLength count;
            if (st.partial_data_frame || !count.try_set(header.payload_len))
                return WsClosingRead::Error;
            range_int<2, __int128_t{kWsMaxHeaderSize} + 1> header_size;
            if (!header_size.try_set(header.header_len)) return WsClosingRead::Error;
            const auto total = header_size + count;
            StrLength next;
            if (!input.advance(total, &next)) return WsClosingRead::NeedMore;
            u8 body[kWsMaxControlPayload];
            memcpy(body, p + header_size.index(), count.to_u64());
            if (header.masked) ws_unmask(body, count.to_u64(), header.mask_key);
            if (header.opcode == WsOpcode::Close) {
                u16 code = 1005;
                Str reason{};
                if (!decode_close_payload(body, count, &code, reason) ||
                    !st.set_echo_close_reason(reason))
                    return WsClosingRead::Error;
                *consumed = next.value();
                st.echo_close_code = code;
                st.received_close = true;
                return WsClosingRead::Close;
            }
            *consumed = next.value();
            if (header.opcode == WsOpcode::Ping) {
                memcpy(ping_payload, body, count.to_u64());
                *ping_len = count.value();
                return WsClosingRead::Ping;
            }
            continue;  // unsolicited Pong has no reply
        }
        const bool kCompressed = st.partial_data_frame || header.opcode == WsOpcode::Continuation
                                     ? st.compressed_message
                                     : header.compressed;
        WsBufferedBytes decoded_limit;
        if (!ws_decoded_limit(st.max_message_size, kWsMaxMessageCapacity, &decoded_limit))
            return WsClosingRead::Error;
        const u32 kDecodedLimit = decoded_limit.to<u32>();
        const WsDeflateWireBytes limit =
            kCompressed ? WsDeflateWireBytes{ws_deflate_wire_limit(kDecodedLimit)}
                        : WsDeflateWireBytes{decoded_limit};
        WsBufferedBytes frame_payload;
        WsDeflateWireBytes remaining_wire;
        if ((header.opcode == WsOpcode::Continuation) != st.assembler.in_fragmented ||
            !frame_payload.try_set(header.payload_len) ||
            !remaining_wire.try_set((limit - frame_payload).value()) ||
            st.assembler.accumulated_len > remaining_wire.value())
            return WsClosingRead::Error;
        st.compressed_message = kCompressed;
        range_int<0, __int128_t{kWsMaxHeaderSize} + 1> header_size;
        WsFrameRead read;
        if ((!st.partial_data_frame && !header_size.try_set(header.header_len)) ||
            !read.prepare(input, header_size, frame_payload, st.partial_payload_len))
            return WsClosingRead::Error;
        st.partial_payload_len = read.received;
        *consumed = read.next.value();
        if (st.partial_payload_len.value() != frame_payload.value()) {
            st.partial_header = header;
            st.partial_data_frame = true;
            return WsClosingRead::NeedMore;
        }
        st.partial_data_frame = false;
        st.partial_payload_len = {};
        WsOpcode opcode;
        i64 total = 0;
        if (ws_message_feed(st.assembler, header, limit.to_u64(), &opcode, &total) ==
            WsMessageStatus::Error)
            return WsClosingRead::Error;
        st.message_len = {};  // ignored application bytes never enter reassembly storage
        if (header.fin) st.compressed_message = false;
    }
    return WsClosingRead::NeedMore;
}

[[nodiscard]] i64 ws_emit_pong_frame(
    u8* out, i64 out_cap, bool masked, const u64& mask_rng, const u8* payload, i64 len) {
    if (len < 0 || len > range_constant<kWsMaxControlPayload>().value() || (!payload && len))
        return 0;
    i64 produced = 0;
    if (!emit_frame(out,
                    out_cap,
                    &produced,
                    WsOpcode::Pong,
                    payload,
                    range_int{len}.max(range_constant<0>()).to_u64(),
                    masked,
                    mask_rng))
        return 0;
    return produced;
}

[[nodiscard]] i64 ws_emit_close_payload(
    u8* out, i64 out_cap, bool masked, const u64& mask_rng, const WsClosePayload& payload) {
    if (payload.code != 1005)
        return ws_emit_close_frame(out, out_cap, masked, mask_rng, payload.code, payload.reason());
    if (payload.reason_len != 0) return 0;
    i64 produced = 0;
    if (!emit_frame(out, out_cap, &produced, WsOpcode::Close, nullptr, 0, masked, mask_rng))
        return 0;
    return produced;
}

}  // namespace rut
