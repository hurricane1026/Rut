#include "rut/envoy/json.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/trap.h"
#include "safecpp/checked_index_range.h"

namespace rut::envoy {
namespace {

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
bool is_digit(char c) {
    return c >= '0' && c <= '9';
}
bool is_hex(char c) {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
i64 hex_value(char c) {
    const bool decimal = c <= '9';
    const char base = decimal ? '0' : (c <= 'F' ? 'A' : 'a');
    i64 value = 0;
    if (sub_overflow(c, base, &value) || (!decimal && !try_add_to(&value, 10u)))
        RUT_TRAP("invalid hexadecimal digit");
    return value;
}

class Parser {
public:
    Parser(Str source, JsonDocument& doc) : source_(source), doc_(doc) {}

    FrontendResult<u32> run() {
        doc_.nodes.len = 0;
        doc_.root = kJsonNoNode;
        if (source_.len >= UINT32_MAX)
            return frontend_error(FrontendError::TooManyItems,
                                  here(),
                                  lit_str("JSON input exceeds source span capacity"));
        skip_space();
        if (pos_ >= source_.len)
            return frontend_error(FrontendError::UnexpectedEof, here(), lit_str("empty JSON text"));
        auto root = parse_value(0);
        if (!root) return root;
        skip_space();
        if (pos_ < source_.len)
            return frontend_error(FrontendError::UnexpectedChar,
                                  here(),
                                  lit_str("trailing bytes after the JSON value"));
        doc_.root = root.value();
        return root.value();
    }

private:
    [[nodiscard]] Span here() const { return Span{pos_, pos_, line_, col_}; }

    void advance() {
        if (source_.ptr[pos_] == '\n') {
            if (!try_add_to(&line_, 1u)) RUT_TRAP("JSON line exceeds source span capacity");
            col_ = 1;
        } else {
            if (!try_add_to(&col_, 1u)) RUT_TRAP("JSON column exceeds source span capacity");
        }
        if (!try_add_to(&pos_, 1u)) RUT_TRAP("JSON offset exceeds source span capacity");
    }

    void skip_space() {
        while (pos_ < source_.len && is_space(source_.ptr[pos_])) advance();
    }

    [[nodiscard]] bool at_end() const { return pos_ >= source_.len; }
    [[nodiscard]] char peek() const { return source_.ptr[pos_]; }

    FrontendResult<u32> alloc(JsonKind kind, Span span) {
        JsonNode node{};
        node.kind = kind;
        node.span = span;
        const auto index = doc_.nodes.len;
        if (!doc_.nodes.push(node))
            return frontend_error(FrontendError::TooManyItems,
                                  span,
                                  lit_str("JSON document exceeds the bounded node capacity"));
        return index;
    }

    void finish_span(u32 index, u32 start, u32 line, u32 col) {
        doc_.nodes[index].span = Span{start, pos_, line, col};
    }

    // Validate and consume one multi-byte UTF-8 sequence whose lead byte
    // (>= 0x80) is at the current position (RFC 3629). Rejects overlong
    // encodings, encoded surrogate code points (U+D800-U+DFFF), code points
    // beyond U+10FFFF, invalid lead/continuation bytes and truncated
    // sequences.
    FrontendResult<bool> scan_utf8_sequence() {
        const u8 lead = static_cast<u8>(peek());
        u32 length = 0;
        u8 lo = 0x80u;
        u8 hi = 0xBFu;
        if (lead >= 0xC2u && lead <= 0xDFu) {
            length = 1;
        } else if (lead == 0xE0u) {
            length = 2;
            lo = 0xA0u;
        } else if (lead == 0xEDu) {
            length = 2;
            hi = 0x9Fu;
        } else if ((lead >= 0xE1u && lead <= 0xECu) || lead == 0xEEu || lead == 0xEFu) {
            length = 2;
        } else if (lead == 0xF0u) {
            length = 3;
            lo = 0x90u;
        } else if (lead >= 0xF1u && lead <= 0xF3u) {
            length = 3;
        } else if (lead == 0xF4u) {
            length = 3;
            hi = 0x8Fu;
        } else {
            return frontend_error(FrontendError::UnexpectedChar,
                                  here(),
                                  lit_str("invalid UTF-8 byte in JSON string"));
        }
        advance();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < length; ++i) {
            if (at_end() || static_cast<u8>(peek()) < lo || static_cast<u8>(peek()) > hi)
                return frontend_error(FrontendError::UnexpectedChar,
                                      here(),
                                      lit_str("invalid UTF-8 byte in JSON string"));
            advance();
            lo = 0x80u;
            hi = 0xBFu;
        }
        return true;
    }

    // Scan a quoted string starting at the opening quote. Returns the raw
    // slice between the quotes and whether it contains any escape.
    //
    // Raw bytes are validated as well-formed UTF-8 (RFC 3629). `\uXXXX`
    // escapes are additionally checked for lone UTF-16 surrogate halves: a
    // high surrogate (D800-DBFF) must be immediately followed by a low
    // surrogate (DC00-DFFF) escape, and a low surrogate must not appear
    // without a preceding high surrogate. This mirrors the check a
    // protobuf JSON parser performs when decoding into a UTF-8 string.
    FrontendResult<Str> scan_string(bool* has_escape) {
        const u32 open = pos_;
        const u32 line = line_;
        const u32 col = col_;
        advance();
        *has_escape = false;
        const u32 start = pos_;
        bool pending_high_surrogate = false;
        Span pending_high_span{};
        while (!at_end()) {
            const char c = peek();
            if (pending_high_surrogate) {
                auto next = pos_;
                if (c != '\\' || !try_add_to(&next, 1u) || next >= source_.len ||
                    source_.ptr[next] != 'u')
                    return frontend_error(FrontendError::UnexpectedChar,
                                          pending_high_span,
                                          lit_str("unpaired UTF-16 surrogate in \\u escape"));
            }
            if (c == '"') {
                const Str raw = source_.slice(start, pos_);
                advance();
                return raw;
            }
            if (static_cast<u8>(c) < 0x20u)
                return frontend_error(FrontendError::UnexpectedChar,
                                      here(),
                                      lit_str("control byte inside a JSON string"));
            if (c == '\\') {
                *has_escape = true;
                const u32 esc_start = pos_;
                const u32 esc_line = line_;
                const u32 esc_col = col_;
                advance();
                if (at_end()) break;
                const char e = peek();
                if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' ||
                    e == 'r' || e == 't') {
                    advance();
                    continue;
                }
                if (e == 'u') {
                    advance();
                    u32 value = 0;
                    for ([[maybe_unused]] const auto i :
                         ::safecpp::checked_index_range<4>::constant<4>()) {
                        if (at_end() || !is_hex(peek()))
                            return frontend_error(FrontendError::UnexpectedChar,
                                                  here(),
                                                  lit_str("invalid \\u escape in JSON string"));
                        if (mul_overflow(value, 16u, &value) ||
                            !try_add_to(&value, hex_value(peek())))
                            RUT_TRAP("JSON Unicode escape exceeds its storage");
                        advance();
                    }
                    const Span escape_span{esc_start, pos_, esc_line, esc_col};
                    if (value >= 0xD800u && value <= 0xDBFFu) {
                        if (pending_high_surrogate)
                            return frontend_error(
                                FrontendError::UnexpectedChar,
                                pending_high_span,
                                lit_str("unpaired UTF-16 surrogate in \\u escape"));
                        pending_high_surrogate = true;
                        pending_high_span = escape_span;
                    } else if (value >= 0xDC00u && value <= 0xDFFFu) {
                        if (!pending_high_surrogate)
                            return frontend_error(
                                FrontendError::UnexpectedChar,
                                escape_span,
                                lit_str("unpaired UTF-16 surrogate in \\u escape"));
                        pending_high_surrogate = false;
                    } else if (pending_high_surrogate) {
                        return frontend_error(FrontendError::UnexpectedChar,
                                              pending_high_span,
                                              lit_str("unpaired UTF-16 surrogate in \\u escape"));
                    }
                    continue;
                }
                return frontend_error(FrontendError::UnexpectedChar,
                                      here(),
                                      lit_str("invalid escape in JSON string"));
            }
            if (static_cast<u8>(c) >= 0x80u) {
                if (auto r = scan_utf8_sequence(); !r) return core::make_unexpected(r.error());
                continue;
            }
            advance();
        }
        if (pending_high_surrogate)
            return frontend_error(FrontendError::UnexpectedChar,
                                  pending_high_span,
                                  lit_str("unpaired UTF-16 surrogate in \\u escape"));
        return frontend_error(FrontendError::UnterminatedString,
                              Span{open, pos_, line, col},
                              lit_str("unterminated JSON string"));
    }

    FrontendResult<u32> parse_number() {
        const u32 start = pos_;
        const u32 line = line_;
        const u32 col = col_;
        if (peek() == '-') advance();
        if (at_end() || !is_digit(peek()))
            return frontend_error(
                FrontendError::InvalidInteger, here(), lit_str("expected digit in JSON number"));
        if (peek() == '0') {
            advance();
            if (!at_end() && is_digit(peek()))
                return frontend_error(
                    FrontendError::InvalidInteger, here(), lit_str("leading zero in JSON number"));
        } else {
            while (!at_end() && is_digit(peek())) advance();
        }
        if (!at_end() && peek() == '.') {
            advance();
            if (at_end() || !is_digit(peek()))
                return frontend_error(FrontendError::InvalidInteger,
                                      here(),
                                      lit_str("expected digit after decimal point"));
            while (!at_end() && is_digit(peek())) advance();
        }
        if (!at_end() && (peek() == 'e' || peek() == 'E')) {
            advance();
            if (!at_end() && (peek() == '+' || peek() == '-')) advance();
            if (at_end() || !is_digit(peek()))
                return frontend_error(FrontendError::InvalidInteger,
                                      here(),
                                      lit_str("expected digit in JSON exponent"));
            while (!at_end() && is_digit(peek())) advance();
        }
        auto node = alloc(JsonKind::Number, Span{start, pos_, line, col});
        if (!node) return node;
        doc_.nodes[node.value()].raw = source_.slice(start, pos_);
        return node;
    }

    bool match_word(const char* word, u32 n) {
        auto end = pos_;
        if (!try_add_to(&end, n) || end > source_.len) return false;
        if (__builtin_memcmp(source_.ptr + pos_, word, n) != 0) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) advance();
        return true;
    }

    FrontendResult<decltype(JsonDocument::root)> parse_value(i64 depth) {
        if (at_end())
            return frontend_error(
                FrontendError::UnexpectedEof, here(), lit_str("unexpected end of JSON text"));
        if (depth > range_int{kMaxJsonDepth}.value())
            return frontend_error(FrontendError::TooManyItems,
                                  here(),
                                  lit_str("JSON nesting exceeds the bounded depth"));
        const u32 start = pos_;
        const u32 line = line_;
        const u32 col = col_;
        const char c = peek();
        if (c == '{' || c == '[') {
            auto child_depth = depth;
            if (!try_add_to(&child_depth, 1u)) RUT_TRAP("JSON nesting counter exceeds its storage");
            return c == '{' ? parse_object(child_depth) : parse_array(child_depth);
        }
        if (c == '"') {
            bool has_escape = false;
            auto raw = scan_string(&has_escape);
            if (!raw) return core::make_unexpected(raw.error());
            auto node = alloc(JsonKind::String, Span{start, pos_, line, col});
            if (!node) return node;
            doc_.nodes[node.value()].raw = raw.value();
            doc_.nodes[node.value()].has_escape = has_escape;
            return node;
        }
        if (c == '-' || is_digit(c)) return parse_number();
        if (match_word("true", 4)) {
            auto node = alloc(JsonKind::Bool, Span{start, pos_, line, col});
            if (node) doc_.nodes[node.value()].bool_value = true;
            return node;
        }
        if (match_word("false", 5)) return alloc(JsonKind::Bool, Span{start, pos_, line, col});
        if (match_word("null", 4)) return alloc(JsonKind::Null, Span{start, pos_, line, col});
        return frontend_error(
            FrontendError::UnexpectedChar, here(), lit_str("unexpected byte in JSON value"));
    }

    FrontendResult<decltype(JsonDocument::root)> parse_array(i64 child_depth) {
        const u32 start = pos_;
        const u32 line = line_;
        const u32 col = col_;
        auto array = alloc(JsonKind::Array, Span{start, pos_, line, col});
        if (!array) return array;
        advance();
        skip_space();
        if (!at_end() && peek() == ']') {
            advance();
            finish_span(array.value(), start, line, col);
            return array;
        }
        u32 last = kJsonNoNode;
        for (;;) {
            skip_space();
            auto element = parse_value(child_depth);
            if (!element) return element;
            link_child(array.value(), &last, element.value());
            skip_space();
            if (at_end())
                return frontend_error(
                    FrontendError::UnexpectedEof, here(), lit_str("unterminated JSON array"));
            if (peek() == ',') {
                advance();
                continue;
            }
            if (peek() == ']') {
                advance();
                finish_span(array.value(), start, line, col);
                return array;
            }
            return frontend_error(FrontendError::UnexpectedChar,
                                  here(),
                                  lit_str("expected ',' or ']' in JSON array"));
        }
    }

    FrontendResult<decltype(JsonDocument::root)> parse_object(i64 child_depth) {
        const u32 start = pos_;
        const u32 line = line_;
        const u32 col = col_;
        auto object = alloc(JsonKind::Object, Span{start, pos_, line, col});
        if (!object) return object;
        advance();
        skip_space();
        if (!at_end() && peek() == '}') {
            advance();
            finish_span(object.value(), start, line, col);
            return object;
        }
        u32 last = kJsonNoNode;
        for (;;) {
            skip_space();
            if (at_end())
                return frontend_error(
                    FrontendError::UnexpectedEof, here(), lit_str("unterminated JSON object"));
            if (peek() != '"')
                return frontend_error(FrontendError::UnexpectedChar,
                                      here(),
                                      lit_str("expected quoted key in JSON object"));
            const u32 key_start = pos_;
            const u32 key_line = line_;
            const u32 key_col = col_;
            bool key_has_escape = false;
            auto key = scan_string(&key_has_escape);
            if (!key) return core::make_unexpected(key.error());
            const Span key_span{key_start, pos_, key_line, key_col};
            if (key_has_escape)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      key_span,
                                      lit_str("escaped object keys are unsupported"));
            // Bound the member count before the linear duplicate-key scan
            // below: that scan is quadratic in the number of prior members,
            // so an unbounded member count would let one object force
            // ~kMaxJsonNodes^2 byte comparisons (see kMaxJsonObjectMembers).
            if (doc_.nodes[object.value()].child_count >= kMaxJsonObjectMembers)
                return frontend_error(FrontendError::TooManyItems,
                                      key_span,
                                      lit_str("JSON object exceeds the bounded member count"));
            if (doc_.member(object.value(), key.value()) != kJsonNoNode)
                return frontend_error(FrontendError::UnexpectedToken,
                                      key_span,
                                      lit_str("duplicate key in JSON object"));
            skip_space();
            if (at_end() || peek() != ':')
                return frontend_error(FrontendError::UnexpectedChar,
                                      here(),
                                      lit_str("expected ':' after JSON object key"));
            advance();
            skip_space();
            auto value = parse_value(child_depth);
            if (!value) return value;
            JsonNode& member = doc_.nodes[value.value()];
            member.has_key = true;
            member.key = key.value();
            member.key_span = key_span;
            link_child(object.value(), &last, value.value());
            skip_space();
            if (at_end())
                return frontend_error(
                    FrontendError::UnexpectedEof, here(), lit_str("unterminated JSON object"));
            if (peek() == ',') {
                advance();
                continue;
            }
            if (peek() == '}') {
                advance();
                finish_span(object.value(), start, line, col);
                return object;
            }
            return frontend_error(FrontendError::UnexpectedChar,
                                  here(),
                                  lit_str("expected ',' or '}' in JSON object"));
        }
    }

    void link_child(u32 parent, u32* last, u32 child) {
        JsonNode& p = doc_.nodes[parent];
        if (*last == kJsonNoNode) {
            p.first_child = child;
        } else {
            doc_.nodes[*last].next_sibling = child;
        }
        *last = child;
        if (!try_add_to(&p.child_count, 1u)) RUT_TRAP("JSON child count exceeds its storage");
    }

    Str source_{};
    JsonDocument& doc_;
    u32 pos_ = 0;
    u32 line_ = 1;
    u32 col_ = 1;
};

}  // namespace

u32 JsonDocument::member(u32 object, Str key) const {
    if (object == kJsonNoNode || object >= nodes.len) return kJsonNoNode;
    const JsonNode& parent = nodes[object];
    if (parent.kind != JsonKind::Object) return kJsonNoNode;
    for (auto child = range_int{parent.first_child}; child != kJsonNoNode;
         child = range_int{nodes[child.index()].next_sibling}) {
        const JsonNode& node = nodes[child.to<unsigned>()];
        if (node.key.eq(key)) return child.to<unsigned>();
    }
    return kJsonNoNode;
}

FrontendResult<u32> parse_json(Str source, JsonDocument& doc) {
    return Parser(source, doc).run();
}

bool json_u32(const JsonNode& node, u32* out) {
    if (node.kind != JsonKind::Number || out == nullptr || node.raw.len == 0u) return false;
    if (node.raw.len > 1u && node.raw.ptr[0] == '0') return false;
    i64 value = 0;
    for (const char *p = node.raw.ptr, *end = p + node.raw.len.value(); p != end; ++p) {
        i64 digit = 0;
        if (!is_digit(*p) || sub_overflow(*p, '0', &digit) || mul_overflow(value, 10u, &value) ||
            !try_add_to(&value, digit) || value > range_constant<UINT32_MAX>().value())
            return false;
    }
    return range_int{value}.to(out);
}

}  // namespace rut::envoy
