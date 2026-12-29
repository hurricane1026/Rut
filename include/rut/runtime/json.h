#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/parse_integer.h"
#include "safecpp/checked_index_range.h"

namespace rut::json {

// RFC 8259 values. Numbers retain their original decimal lexeme: parsing never
// rounds an integer or overflows a floating point value. Missing is not Null.
enum class Kind : u8 { Null, Boolean, Number, String, Array, Object };
enum class Op : u8 {
    Parse,
    Quote,
    Integer,
    Boolean,
    Null,
    EmptyObject,
    EmptyArray,
    Member,
    Element,
    Get,
    Set,
    Remove,
    Append,
    AsString,
    AsNumber,
    AsBool,
    AsInt,
    Count,
    KindName,
    Keys,
    At,
    Number,
    AsI32,
    RequireObject,
    Stringify,
    // jwtDecode(token, secret): verifies an HS256/384/512 JWT and yields the
    // decoded claims object. Kept in the JSON op family so the existing
    // optional-Json carrier and arena lifetime apply unchanged.
    JwtDecode,
    BearerToken,
    JwtClaimsValid,
    JwtHasScope,
    JwtDecodePinned,
    JwtVerifyRs256,
    JwtHasGroup,
    JwtIssueHs256,
    JwtIssueHs256WithId,
    JwtIssueHs256WithIdAndScope,
    Sha256HexValid,
    PasswordVerifyHeader,  // compiler-only asynchronous prefix, not generic JSON dispatch
    JwtVerifyEs256,
    ForwardAuthHeader,  // compiler-only asynchronous authorization prefix
    HttpCall,           // compiler-only resumable HTTP expression
    OauthIntrospectionRequest,
    OauthIntrospectionValid,
    OauthClientCredentialsRequest,
    NetTcp,
    NetUdp,
    NetSend,
    NetReceive,
    NetReadExactly,
    NetReadLine,
    NetClose,
    NetError,
    OauthClientCredentialsResourceRequest,
    // Compiler intrinsic; raw Bytes lookup, not JSON parsing.
    BytesAt,
    BytesReadU16BE,
    BytesReadU16LE,
    BytesReadI16BE,
    BytesReadI16LE,
    BytesReadU32BE,
    BytesReadU32LE,
    BytesReadI32BE,
    BytesReadI32LE,
    BytesReadI64BE,
    BytesReadI64LE,
    ParseInt,
    ParseInt64,
    OauthTokenExchangeRequest,
    BytesSlice,  // checked borrowed byte range, shared by str.slice and Bytes.slice
    BytesFind,
    JwtCertificateBound,

    BytesConcat,
    FormatInt,
    BytesFromString,
    NetRelease,

    JwtHasAllScopes,
    JwtHasAnyScope,
    ConsumerAuthenticate,
    ConsumerAuthenticateQuery,
    ConsumerAuthenticateForm,
    ConsumerAuthenticateMtls,
    OauthClientBasicAuthorization,
    OauthPkceS256,
    OauthFormComponent,
    JwtIssueRs256Async,
    JwtReissueRs256Async,

};

// Compiler-only raw-byte reads share the existing optional scalar carrier.
// Width zero means this is not a Bytes read; no JSON parsing is involved.
struct BytesReadSpec {
    u32 width = 0;
    bool little_endian = false;
    bool is_signed = false;
    bool wide = false;
};
inline constexpr BytesReadSpec bytes_read_spec(Op op) {
    switch (op) {
        case Op::BytesAt:
            return {1, false, false, false};
        case Op::BytesReadU16BE:
            return {2, false, false, false};
        case Op::BytesReadU16LE:
            return {2, true, false, false};
        case Op::BytesReadI16BE:
            return {2, false, true, false};
        case Op::BytesReadI16LE:
            return {2, true, true, false};
        case Op::BytesReadU32BE:
            return {4, false, false, true};
        case Op::BytesReadU32LE:
            return {4, true, false, true};
        case Op::BytesReadI32BE:
            return {4, false, true, false};
        case Op::BytesReadI32LE:
            return {4, true, true, false};
        case Op::BytesReadI64BE:
            return {8, false, true, true};
        case Op::BytesReadI64LE:
            return {8, true, true, true};
        default:
            return {};
    }
}
inline constexpr i64 kMaxBytes = 8192;
inline constexpr i64 kMaxNodes = 2048;
inline constexpr i64 kMaxDepth = 64;
inline constexpr i64 kNone = -1;

struct Limits {
    i64 max_bytes = kMaxBytes;
    i64 max_nodes = kMaxNodes;
    i64 max_depth = kMaxDepth;
};

[[nodiscard]] inline Limits& mutable_global_limits() {
    static Limits limits{};
    return limits;
}

[[nodiscard]] inline Limits global_limits() {
    return mutable_global_limits();
}

inline void set_global_limits(Limits limits) {
    if (limits.max_bytes == 0) limits.max_bytes = kMaxBytes;
    if (limits.max_nodes == 0) limits.max_nodes = kMaxNodes;
    if (limits.max_depth == 0) limits.max_depth = kMaxDepth;
    mutable_global_limits() = limits;
}

using CodePoint = u32;  // RUT_32BIT: PROTOCOL Unicode decoder output ABI.

namespace detail {
using Cursor = range_int<0>;
using ByteIndex = range_int<0, INT64_MAX>;

struct NodeCursor {
    ByteIndex index{};
    bool has_value = false;
};

[[nodiscard]] inline bool load_node_cursor(i64 raw, i64 count, i64 max_nodes, NodeCursor* out) {
    if (!out) return false;
    out->has_value = false;
    if (raw == kNone) return true;
    if (raw < 0 || raw >= count || raw >= max_nodes || !out->index.try_set(raw)) return false;
    out->has_value = true;
    return true;
}

[[nodiscard]] inline ByteIndex checked_index(Str source, Cursor position) {
    ByteIndex index;
    if (!source.ptr || position >= source.len.value() || !index.try_set(position.value()))
        RUT_TRAP("JSON byte cursor exceeds source extent");
    return index;
}

[[nodiscard]] inline char peek(Str source, Cursor position) {
    return source.ptr[checked_index(source, position).index()];
}

inline void advance(Str source, Cursor& position) {
    position = checked_index(source, position) + range_constant<1>();
}

[[nodiscard]] inline char consume(Str source, Cursor& position) {
    const auto index = checked_index(source, position);
    const char byte = source.ptr[index.index()];
    position = index + range_constant<1>();
    return byte;
}
}  // namespace detail

struct Writer {
    char* data;
    i64 cap = kMaxBytes;
    i64 len = 0;
    bool ok = true;
    void put(char c) {
        if (!ok || !data || cap < 0 || len < 0 || len >= cap) {
            ok = false;
            return;
        }
        detail::ByteIndex index;
        if (!index.try_set(len)) RUT_TRAP("JSON writer index exceeds signed extent");
        len = (index + range_constant<1>()).value();
        data[index.index()] = c;
    }
    void text(Str s) {
        detail::Cursor capacity, used;
        if (!ok || !capacity.try_set(cap) || !used.try_set(len) || used > capacity.value() ||
            (s.len.value() != 0 && (!s.ptr || !data)) ||
            s.len.value() > (capacity - used).value()) {
            ok = false;
            return;
        }
        if (s.len == 0) return;
        detail::ByteIndex source_index, destination;
        if (!destination.try_set(used.value())) RUT_TRAP("JSON writer has no byte headroom");
        for (;;) {
            const char byte = s.ptr[source_index.index()];
            const auto next_source = source_index + range_constant<1>();
            const auto next_destination = destination + range_constant<1>();
            len = next_destination.value();
            data[destination.index()] = byte;
            if (next_source == s.len.value()) break;
            if (!source_index.try_set(next_source.value()) ||
                !destination.try_set(next_destination.value()))
                RUT_TRAP("JSON writer progression exceeds signed extent");
        }
    }
    void put_byte(u8 b) {
        char c = 0;
        __builtin_memcpy(&c, &b, 1);
        put(c);
    }
    void utf8(CodePoint cp) {
        if (cp < 0x80)
            put_byte(bounded_remainder<128>(cp).to<u8>());
        else if (cp < 0x800) {
            put_byte(bounded_remainder<256>(0xc0u | shift_right_bits<6>(cp)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (cp & 63u)).to<u8>());
        } else if (cp < 0x10000) {
            put_byte(bounded_remainder<256>(0xe0u | shift_right_bits<12>(cp)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (shift_right_bits<6>(cp) & 63u)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (cp & 63u)).to<u8>());
        } else {
            put_byte(bounded_remainder<256>(0xf0u | shift_right_bits<18>(cp)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (shift_right_bits<12>(cp) & 63u)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (shift_right_bits<6>(cp) & 63u)).to<u8>());
            put_byte(bounded_remainder<256>(0x80u | (cp & 63u)).to<u8>());
        }
    }
};

namespace detail {
[[nodiscard]] inline bool hex4_cursor(Str s, Cursor& p, CodePoint* codepoint) {
    if (!codepoint) return false;
    auto& cp = *codepoint;
    if (!s.ptr || p > s.len.value()) return false;
    cp = 0;
    range_int<0, 65536> parsed;
    for (range_int<0, 4> i;;) {
        if (p == s.len.value()) return false;
        const char c = consume(s, p);
        const auto byte = range_int{byte_value(c)};
        range_int<0, 16> digit;
        if (c >= '0' && c <= '9') {
            if (!digit.try_set((byte - range_int<'0', '0' + 1>{}).value())) return false;
        } else if (c >= 'a' && c <= 'f') {
            if (!digit.try_set((byte - range_int<'a', 'a' + 1>{} + range_int<10, 11>{}).value()))
                return false;
        } else if (c >= 'A' && c <= 'F') {
            if (!digit.try_set((byte - range_int<'A', 'A' + 1>{} + range_int<10, 11>{}).value()))
                return false;
        } else {
            return false;
        }
        if (!parsed.try_set((parsed.scaled_by<16>() + digit).value())) return false;
        cp = parsed.to<CodePoint>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return true;
}

// Consume one Unicode scalar from a raw UTF-8 string. Reject overlong forms,
// surrogates, truncated sequences, stray continuations and values above U+10FFFF.
[[nodiscard]] inline bool scalar_cursor(Str s, Cursor& p, CodePoint* codepoint) {
    if (!codepoint) return false;
    auto& cp = *codepoint;
    if (!s.ptr || p >= s.len.value()) return false;
    const auto c = byte_value(consume(s, p));
    if (c < 128) {
        cp = c;
        return true;
    }
    range_int<1, 4> n;
    range_int<0x80, 0x10001> minimum;
    const u64 byte = c;
    if (c >= 0xc2 && c <= 0xdf) {
        n = range_constant<1>();
        minimum = range_constant<0x80>();
        cp = bounded_remainder<32>(byte).to<CodePoint>();
    } else if (c >= 0xe0 && c <= 0xef) {
        n = range_constant<2>();
        minimum = range_constant<0x800>();
        cp = bounded_remainder<16>(byte).to<CodePoint>();
    } else if (c >= 0xf0 && c <= 0xf4) {
        n = range_constant<3>();
        minimum = range_constant<0x10000>();
        cp = bounded_remainder<8>(byte).to<CodePoint>();
    } else
        return false;
    range_int<0, u64{1} << 21u> decoded;
    if (!decoded.try_set(cp)) RUT_TRAP("JSON UTF-8 prefix exceeds accumulator");
    for (range_int<0, 3> i;;) {
        if (p >= s.len.value()) return false;
        const auto d = byte_value(consume(s, p));
        const u64 cont = d;
        if ((cont & 0xc0u) != 0x80u) return false;
        const auto tail = bounded_remainder<64>(range_int{d}.to_u64());
        if (!decoded.try_set((decoded.scaled_by<64>() + tail).value())) return false;
        cp = decoded.to<CodePoint>();
        const auto next = i + range_constant<1>();
        if (next == n.value()) break;
        if (!i.try_set(next.value())) RUT_TRAP("JSON UTF-8 continuation exceeds width");
    }
    return decoded >= minimum.value() && decoded <= 0x10ffff &&
           !(decoded >= 0xd800 && decoded <= 0xdfff);
}

[[nodiscard]] inline bool decode_cursor(Str s, Cursor& p, Writer& out) {
    if (!s.ptr || p >= s.len.value() || peek(s, p) != '"') return false;
    advance(s, p);
    while (p < s.len.value()) {
        if (peek(s, p) == '"') {
            advance(s, p);
            return out.ok;
        }
        CodePoint cp = 0;
        if (peek(s, p) == '\\') {
            advance(s, p);
            if (p == s.len.value()) return false;
            const char e = consume(s, p);
            switch (e) {
                case '"':
                    cp = '"';
                    break;
                case '\\':
                    cp = '\\';
                    break;
                case '/':
                    cp = '/';
                    break;
                case 'b':
                    cp = 8;
                    break;
                case 'f':
                    cp = 12;
                    break;
                case 'n':
                    cp = 10;
                    break;
                case 'r':
                    cp = 13;
                    break;
                case 't':
                    cp = 9;
                    break;
                case 'u': {
                    if (!hex4_cursor(s, p, &cp)) return false;
                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        if ((s.len - p).value() < 2) return false;
                        auto lookahead = p;
                        if (consume(s, lookahead) != '\\' || consume(s, lookahead) != 'u')
                            return false;
                        p = lookahead;
                        CodePoint lo = 0;
                        if (!hex4_cursor(s, p, &lo) || lo < 0xdc00 || lo > 0xdfff) return false;
                        range_int<0xd800, 0xdc00> high;
                        range_int<0xdc00, 0xe000> low;
                        if (!high.try_set(cp) || !low.try_set(lo)) return false;
                        cp = (range_int<0x10000, 0x10001>{} +
                              (high - range_int<0xd800, 0xd801>{}).scaled_by<1024>() +
                              (low - range_int<0xdc00, 0xdc01>{}))
                                 .to<CodePoint>();
                    } else if (cp >= 0xdc00 && cp <= 0xdfff)
                        return false;
                    break;
                }
                default:
                    return false;
            }
        } else {
            if (!scalar_cursor(s, p, &cp) || cp < 32) return false;
        }
        out.utf8(cp);
    }
    return false;
}

}  // namespace detail

[[nodiscard]] inline bool hex4(Str s, i64* cursor, CodePoint* codepoint) {
    if (!cursor) return false;
    detail::Cursor position;
    if (!position.try_set(*cursor)) return false;
    const bool result = detail::hex4_cursor(s, position, codepoint);
    *cursor = position.value();
    return result;
}

[[nodiscard]] inline bool scalar(Str s, i64* cursor, CodePoint* codepoint) {
    if (!cursor) return false;
    detail::Cursor position;
    if (!position.try_set(*cursor)) return false;
    const bool result = detail::scalar_cursor(s, position, codepoint);
    *cursor = position.value();
    return result;
}

[[nodiscard]] inline bool decode(Str s, i64* cursor, Writer& out) {
    if (!cursor) return false;
    detail::Cursor position;
    if (!position.try_set(*cursor)) return false;
    const bool result = detail::decode_cursor(s, position, out);
    *cursor = position.value();
    return result;
}

inline bool quote(Str s, Writer& out) {
    if (!out.ok || out.cap < 0 || out.len < 0 || out.len > out.cap ||
        (s.len.value() != 0 && !s.ptr) || s.len.value() > out.cap)
        return false;
    out.put('"');
    detail::Cursor p;
    while (p < s.len.value()) {
        CodePoint cp = 0;
        if (!detail::scalar_cursor(s, p, &cp)) return false;
        if (cp == '"' || cp == '\\') {
            out.put('\\');
            out.put_byte(bounded_remainder<128>(cp).to<u8>());
        } else if (cp < 32) {
            constexpr char digits[] = "0123456789abcdef";
            out.text(lit_str("\\u00"));
            out.put(digits[shift_right_bits<4>(cp)]);
            out.put(digits[cp & 15u]);
        } else
            out.utf8(cp);
    }
    out.put('"');
    return out.ok;
}

struct Node {
    Kind kind = Kind::Null;
    i64 start = 0;
    i64 end = 0;
    i64 child = kNone;
    i64 next = kNone;
    i64 key = kNone;
};

// Caller owns bounded workspace; no malloc, standard library or global state.
struct Document {
    Node default_nodes[kMaxNodes];
    Node* nodes = default_nodes;
    i64 count = 0;
    Str source{};
    char default_scratch[kMaxBytes];
    char default_other[kMaxBytes];
    char* scratch = default_scratch;
    char* other = default_other;
    Limits limits{};
    detail::Cursor p;
    bool valid = true;

    [[nodiscard]] bool node_cursor(i64 raw, detail::NodeCursor& out) const {
        return detail::load_node_cursor(raw, count, limits.max_nodes, &out);
    }

    // Iterates sibling IDs with the same bounds checks as the document traversal APIs.
    struct ChildEnd {};
    struct ChildIterator {
        const Document* document;
        detail::NodeCursor cursor;

        [[nodiscard]] detail::ByteIndex operator*() const { return cursor.index; }
        [[nodiscard]] bool operator!=(ChildEnd) const { return cursor.has_value; }
        ChildIterator& operator++() {
            detail::NodeCursor next;
            if (!document->node_cursor(document->nodes[cursor.index.index()].next, next))
                RUT_TRAP("Invalid JSON sibling index");
            cursor = next;
            return *this;
        }
    };

    struct Children {
        const Document* document;
        detail::NodeCursor first;
        [[nodiscard]] ChildIterator begin() const { return {document, first}; }
        [[nodiscard]] ChildEnd end() const { return {}; }
    };

    [[nodiscard]] Children children(i64 parent) const {
        detail::NodeCursor object;
        detail::NodeCursor first;
        if (!node_cursor(parent, object) || !object.has_value ||
            !node_cursor(nodes[object.index.index()].child, first))
            RUT_TRAP("Invalid JSON child index");
        return {this, first};
    }

    void configure(Limits custom_limits, Node* nodes_buf, char* scratch_buf, char* other_buf) {
        if (custom_limits.max_bytes <= 0 || custom_limits.max_nodes <= 0 ||
            custom_limits.max_depth <= 0) {
            limits = {};
            nodes = default_nodes;
            scratch = default_scratch;
            other = default_other;
            return;
        }
        limits = custom_limits;
        if (nodes_buf && scratch_buf && other_buf) {
            nodes = nodes_buf;
            scratch = scratch_buf;
            other = other_buf;
            return;
        }
        nodes = default_nodes;
        scratch = default_scratch;
        other = default_other;
        if (limits.max_bytes > kMaxBytes || limits.max_nodes > kMaxNodes ||
            limits.max_depth > kMaxDepth) {
            limits = {};
        }
    }

    void whitespace() {
        while (p < source.len.value() &&
               (detail::peek(source, p) == ' ' || detail::peek(source, p) == '\t' ||
                detail::peek(source, p) == '\r' || detail::peek(source, p) == '\n'))
            detail::advance(source, p);
    }
    bool take(char c) {
        if (p < source.len.value() && detail::peek(source, p) == c) {
            detail::advance(source, p);
            return true;
        }
        return false;
    }
    [[nodiscard]] Str raw(i64 i) const {
        detail::NodeCursor node;
        if (!node_cursor(i, node) || !node.has_value) return {};
        return source.slice(nodes[node.index.index()].start, nodes[node.index.index()].end);
    }
    [[nodiscard]] bool string(i64 i, Writer& w) const {
        detail::NodeCursor node;
        if (!node_cursor(i, node) || !node.has_value) return false;
        i64 start = nodes[node.index.index()].start;
        return nodes[node.index.index()].kind == Kind::String && decode(source, &start, w);
    }
    [[nodiscard]] bool key_equal(i64 a, i64 b) {
        Writer x{scratch, limits.max_bytes}, y{other, limits.max_bytes};
        return string(a, x) && string(b, y) && Str{scratch, x.len}.eq({other, y.len});
    }
    [[nodiscard]] i64 parse_child(detail::Cursor depth) {
        detail::ByteIndex parent;
        if (!parent.try_set(depth.value())) {
            valid = false;
            return kNone;
        }
        return parse_value((parent + range_constant<1>()).value());
    }
    [[nodiscard]] i64 parse_value(i64 depth) {
        whitespace();
        detail::Cursor nesting;
        if (!nesting.try_set(depth) || nesting > limits.max_depth || count < 0 ||
            count >= limits.max_nodes || p >= source.len.value()) {
            valid = false;
            return kNone;
        }
        detail::ByteIndex id;
        if (!id.try_set(count)) {
            valid = false;
            return kNone;
        }
        count = (id + range_constant<1>()).value();
        nodes[id.index()] = {};
        nodes[id.index()].start = p.value();
        const char c = detail::peek(source, p);
        if (c == '"') {
            nodes[id.index()].kind = Kind::String;
            Writer w{scratch, limits.max_bytes};
            if (!detail::decode_cursor(source, p, w)) valid = false;
        } else if (c == '[' || c == '{') {
            nodes[id.index()].kind = c == '[' ? Kind::Array : Kind::Object;
            detail::advance(source, p);
            whitespace();
            const char close = c == '[' ? ']' : '}';
            detail::NodeCursor last;
            if (!take(close)) {
                while (valid) {
                    i64 key = kNone;
                    if (c == '{') {
                        whitespace();
                        if (p == source.len.value() || detail::peek(source, p) != '"') {
                            valid = false;
                            break;
                        }
                        key = parse_child(nesting);
                        whitespace();
                        if (!valid || !take(':')) {
                            valid = false;
                            break;
                        }
                        // Reject decoded duplicate member names, including escaped aliases.
                        detail::NodeCursor n;
                        if (!node_cursor(nodes[id.index()].child, n)) {
                            valid = false;
                            break;
                        }
                        while (n.has_value) {
                            const auto current = n.index;
                            if (key_equal(nodes[current.index()].key, key)) {
                                valid = false;
                                break;
                            }
                            detail::NodeCursor next;
                            if (!node_cursor(nodes[current.index()].next, next)) {
                                valid = false;
                                break;
                            }
                            n = next;
                        }
                    }
                    if (!valid) break;
                    const i64 child = parse_child(nesting);
                    if (!valid) break;
                    detail::NodeCursor child_node;
                    if (!node_cursor(child, child_node) || !child_node.has_value) {
                        valid = false;
                        break;
                    }
                    nodes[child_node.index.index()].key = key;
                    if (!last.has_value)
                        nodes[id.index()].child = child;
                    else
                        nodes[last.index.index()].next = child;
                    last = child_node;
                    whitespace();
                    if (take(close)) break;
                    if (!take(',')) {
                        valid = false;
                        break;
                    }
                }
            }
        } else if (c == 'n' || c == 't' || c == 'f') {
            const Str token = c == 'n'   ? lit_str("null")
                              : c == 't' ? lit_str("true")
                                         : lit_str("false");
            bool matches = (source.len - p).value() >= token.len.value();
            auto end = p;
            if (matches) {
                for (range_int<0, 5> i; i < token.len.value();) {
                    if (detail::consume(source, end) != token.ptr[i.index()]) {
                        matches = false;
                        break;
                    }
                    if (!i.try_set((i + range_constant<1>()).value())) break;
                }
            }
            if (matches)
                p = end;
            else
                valid = false;
            nodes[id.index()].kind = c == 'n' ? Kind::Null : Kind::Boolean;
        } else {
            nodes[id.index()].kind = Kind::Number;
            take('-');
            if (!take('0')) {
                if (p == source.len.value() || detail::peek(source, p) < '1' ||
                    detail::peek(source, p) > '9')
                    valid = false;
                else
                    while (p < source.len.value() && detail::peek(source, p) >= '0' &&
                           detail::peek(source, p) <= '9')
                        detail::advance(source, p);
            }
            if (valid && take('.')) {
                const auto start = p;
                while (p < source.len.value() && detail::peek(source, p) >= '0' &&
                       detail::peek(source, p) <= '9')
                    detail::advance(source, p);
                if (p == start.value()) valid = false;
            }
            if (valid && (take('e') || take('E'))) {
                if (!take('+')) take('-');
                const auto start = p;
                while (p < source.len.value() && detail::peek(source, p) >= '0' &&
                       detail::peek(source, p) <= '9')
                    detail::advance(source, p);
                if (p == start.value()) valid = false;
            }
        }
        nodes[id.index()].end = p.value();
        return valid ? id.value() : kNone;
    }
    bool parse(Str s) {
        source = s;
        count = 0;
        p = {};
        valid = s.ptr != nullptr && s.len.value() > 0 && s.len.value() <= limits.max_bytes;
        if (!valid || parse_value(0) == kNone) return false;
        whitespace();
        return valid = valid && p == s.len.value();
    }
    [[nodiscard]] i64 size(i64 id) const {
        detail::NodeCursor object;
        if (!node_cursor(id, object) || !object.has_value) return 0;
        detail::Cursor n;
        detail::NodeCursor child;
        if (!node_cursor(nodes[object.index.index()].child, child)) return 0;
        while (child.has_value) {
            const auto current = child.index;
            detail::NodeCursor next;
            if (!node_cursor(nodes[current.index()].next, next)) return 0;
            child = next;
            detail::ByteIndex previous;
            if (n >= count || !previous.try_set(n.value())) return 0;
            n = previous + range_constant<1>();
        }
        return n.value();
    }
    [[nodiscard]] i64 at(i64 id, i64 index) const {
        detail::NodeCursor object;
        if (!node_cursor(id, object) || !object.has_value || index < 0) return kNone;
        detail::Cursor remaining;
        if (!remaining.try_set(index)) return kNone;
        detail::NodeCursor node;
        if (!node_cursor(nodes[object.index.index()].child, node)) return kNone;
        while (node.has_value && remaining != 0) {
            const auto current = node.index;
            detail::NodeCursor next;
            if (!node_cursor(nodes[current.index()].next, next)) return kNone;
            node = next;
            remaining = remaining.max(range_constant<1>()) - range_constant<1>();
        }
        return node.has_value ? node.index.value() : kNone;
    }
    [[nodiscard]] static bool index(Str s, i64* out) {
        if (!s.ptr || !out || s.len.value() <= 0 || s.ptr[0] < '0' || s.ptr[0] > '9' ||
            (s.len.value() > 1 && s.ptr[0] == '0'))
            return false;
        return parse_integer<true>(s, out);
    }
    // RFC 6901 string form, not URI-fragment form. Empty pointer selects root.
    [[nodiscard]] i64 pointer(Str path) {
        if (!valid || count <= 0 || count > limits.max_nodes) return kNone;
        detail::NodeCursor current;
        if (!node_cursor(0, current) || !current.has_value) return kNone;
        detail::Cursor pos;
        if ((path.len.value() != 0 && !path.ptr) || path.len.value() > limits.max_bytes)
            return kNone;
        while (pos < path.len.value()) {
            if (detail::consume(path, pos) != '/') return kNone;
            Writer token{other, limits.max_bytes};
            while (pos < path.len.value() && detail::peek(path, pos) != '/') {
                char c = detail::consume(path, pos);
                if (c == '~') {
                    if (pos == path.len.value()) return kNone;
                    c = detail::consume(path, pos);
                    if (c == '0')
                        c = '~';
                    else if (c == '1')
                        c = '/';
                    else
                        return kNone;
                }
                token.put(c);
            }
            if (!token.ok) return kNone;
            const Str key{other, token.len};
            detail::NodeCursor object;
            if (!node_cursor(current.index.value(), object) || !object.has_value) return kNone;
            const Node& object_node = nodes[object.index.index()];
            if (object_node.kind == Kind::Array) {
                i64 n = 0;
                if (!index(key, &n)) return kNone;
                const i64 child = at(current.index.value(), n);
                if (!node_cursor(child, current) || !current.has_value) return kNone;
            } else if (object_node.kind == Kind::Object) {
                i64 found = kNone;
                detail::NodeCursor n;
                if (!node_cursor(object_node.child, n)) return kNone;
                while (n.has_value) {
                    const auto current = n.index;
                    Writer decoded{scratch, limits.max_bytes};
                    const i64 key_id = nodes[current.index()].key;
                    if (!string(key_id, decoded)) return kNone;
                    if (Str{scratch, decoded.len}.eq(key)) {
                        found = current.value();
                        break;
                    }
                    detail::NodeCursor next;
                    if (!node_cursor(nodes[current.index()].next, next)) return kNone;
                    n = next;
                }
                if (!node_cursor(found, current) || !current.has_value) return kNone;
            } else
                return kNone;
        }
        return current.index.value();
    }
    [[nodiscard]] bool write(i64 id,
                             Writer& w,
                             i64 replace = kNone,
                             Str value = {},
                             bool remove = false,
                             i64 append = kNone) {
        detail::NodeCursor node;
        if (!node_cursor(id, node) || !node.has_value) return false;
        if (id == replace) {
            if (!remove) w.text(value);
            return w.ok;
        }
        const Node& n = nodes[node.index.index()];
        if (n.kind != Kind::Object && n.kind != Kind::Array) {
            if (n.kind == Kind::String) {
                Writer decoded{scratch, limits.max_bytes};
                if (!string(id, decoded)) return false;
                return quote({scratch, decoded.len}, w);
            }
            w.text(raw(id));
            return w.ok;
        }
        const bool obj = n.kind == Kind::Object;
        w.put(obj ? '{' : '[');
        bool first = true;
        detail::NodeCursor child;
        if (!node_cursor(n.child, child)) return false;
        while (child.has_value) {
            const auto current = child.index;
            const i64 child_id = current.value();
            if (child_id != replace || !remove) {
                if (!first) w.put(',');
                first = false;
                if (obj) {
                    Writer key{scratch, limits.max_bytes};
                    if (!string(nodes[current.index()].key, key) || !quote({scratch, key.len}, w))
                        return false;
                    w.put(':');
                }
                if (!write(child_id, w, replace, value, remove, append)) return false;
            }
            detail::NodeCursor next;
            if (!node_cursor(nodes[current.index()].next, next)) return false;
            child = next;
        }
        if (id == append) {
            if (!first) w.put(',');
            w.text(value);
        }
        w.put(obj ? '}' : ']');
        return w.ok;
    }
};

inline bool integer(Str s, i64& out) {
    return s.ptr && s.len.value() > 0 && s.ptr[0] != '+' && parse_integer<true>(s, &out);
}

// All updates are immutable. Set/remove require an existing RFC 6901 target;
// member upserts an object member and append adds to an existing array.
inline bool apply(
    Document& d, Op op, Str a, Str b, Str c, i64 number, Writer& w, Str& view, i64& scalar_result) {
    view = {};
    if (op == Op::Quote) return quote(a, w);
    if (op == Op::Integer) {
        char buffer[kFormatIntegerBufferSize];
        w.text(format_integer(number, buffer));
        return w.ok;
    }
    if (op == Op::Boolean) {
        w.text(number ? lit_str("true") : lit_str("false"));
        return w.ok;
    }
    if (op == Op::Null) {
        w.text(lit_str("null"));
        return w.ok;
    }
    if (op == Op::EmptyObject) {
        w.text(lit_str("{}"));
        return w.ok;
    }
    if (op == Op::EmptyArray) {
        w.text(lit_str("[]"));
        return w.ok;
    }
    if (op == Op::Set || op == Op::Append || op == Op::Member) {
        if (!d.parse(c)) return false;
    }
    if (op == Op::Element && !d.parse(b)) return false;
    if (!d.parse(a)) return false;
    detail::NodeCursor root;
    if (!d.node_cursor(0, root) || !root.has_value) return false;
    const Kind kind = d.nodes[root.index.index()].kind;
    if (op == Op::Parse) {
        view = a;
        return true;
    }
    if (op == Op::Number) {
        if (kind != Kind::Number) return false;
        view = d.raw(0);
        return true;
    }
    if (op == Op::Stringify) return d.write(0, w);
    if (op == Op::Get) {
        const i64 id = d.pointer(b);
        if (id == kNone) return false;
        view = d.raw(id);
        return true;
    }
    if (op == Op::At) {
        if (kind != Kind::Array || number < 0 || number > d.limits.max_nodes) return false;
        const i64 id = d.at(0, number);
        if (id == kNone) return false;
        view = d.raw(id);
        return true;
    }
    if (op == Op::AsString) return kind == Kind::String && d.string(0, w);
    if (op == Op::AsNumber) {
        if (kind != Kind::Number) return false;
        view = d.raw(0);
        return true;
    }
    if (op == Op::AsBool) {
        if (kind != Kind::Boolean) return false;
        scalar_result = d.raw(0).eq(lit_str("true"));
        return true;
    }
    if (op == Op::RequireObject) {
        if (kind != Kind::Object) return false;
        view = a;
        return true;
    }
    if (op == Op::AsInt || op == Op::AsI32) {
        if (kind != Kind::Number || !integer(d.raw(0), scalar_result)) return false;
        return op != Op::AsI32 || (scalar_result >= -2147483648LL && scalar_result <= 2147483647LL);
    }
    if (op == Op::Count) {
        if (kind != Kind::Array && kind != Kind::Object) return false;
        scalar_result = d.size(0);
        return true;
    }
    if (op == Op::KindName) {
        switch (kind) {
            case Kind::Null:
                view = lit_str("null");
                break;
            case Kind::Boolean:
                view = lit_str("boolean");
                break;
            case Kind::Number:
                view = lit_str("number");
                break;
            case Kind::String:
                view = lit_str("string");
                break;
            case Kind::Array:
                view = lit_str("array");
                break;
            case Kind::Object:
                view = lit_str("object");
                break;
        }
        return true;
    }
    if (op == Op::Keys) {
        if (kind != Kind::Object) return false;
        w.put('[');
        bool first = true;
        detail::NodeCursor n;
        if (!d.node_cursor(d.nodes[root.index.index()].child, n)) return false;
        while (n.has_value) {
            const auto current = n.index;
            if (!first) w.put(',');
            first = false;
            if (!d.write(d.nodes[current.index()].key, w)) return false;
            detail::NodeCursor next;
            if (!d.node_cursor(d.nodes[current.index()].next, next)) return false;
            n = next;
        }
        w.put(']');
        return w.ok;
    }
    if (op == Op::Member) {
        if (kind != Kind::Object) return false;
        detail::NodeCursor n;
        if (!d.node_cursor(d.nodes[root.index.index()].child, n)) return false;
        while (n.has_value) {
            const auto current = n.index;
            Writer key{d.scratch, d.limits.max_bytes};
            const i64 key_id = d.nodes[current.index()].key;
            if (!d.string(key_id, key)) return false;
            if (Str{d.scratch, key.len}.eq(b)) return d.write(0, w, current.value(), c);
            detail::NodeCursor next;
            if (!d.node_cursor(d.nodes[current.index()].next, next)) return false;
            n = next;
        }
        Writer member{d.other, d.limits.max_bytes};
        if (!quote(b, member)) return false;
        member.put(':');
        member.text(c);
        return member.ok && d.write(0, w, kNone, {d.other, member.len}, false, 0);
    }
    if (op == Op::Element) {
        return kind == Kind::Array && d.write(0, w, kNone, b, false, 0);
    }
    if (op == Op::Set || op == Op::Remove || op == Op::Append) {
        const i64 id = d.pointer(b);
        if (id == kNone) return false;
        if (op == Op::Remove && id == 0) return false;
        if (op == Op::Append) {
            detail::NodeCursor target;
            if (!d.node_cursor(id, target) || !target.has_value) return false;
            return d.nodes[target.index.index()].kind == Kind::Array &&
                   d.write(0, w, kNone, c, false, id);
        }
        return d.write(0, w, id, c, op == Op::Remove);
    }
    return false;
}

}  // namespace rut::json
