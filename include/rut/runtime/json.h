#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/parse_integer.h"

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
    ConsumerSignedRequest,
    ConsumerWebhook,

};

[[nodiscard]] inline constexpr bool consumer_signature(Op op) {
    return op == Op::ConsumerSignedRequest || op == Op::ConsumerWebhook;
}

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
        data[len++] = c;
    }
    void text(Str s) {
        if (!ok || cap < 0 || len < 0 || len > cap || (s.len.value() != 0 && (!s.ptr || !data)) ||
            s.len.value() > cap - len) {
            ok = false;
            return;
        }
        for (i64 i = 0; i < s.len.value(); ++i) data[len++] = s.ptr[i];
    }
    void utf8(u32 cp) {
        if (cp < 0x80)
            put(static_cast<char>(cp));
        else if (cp < 0x800) {
            put(static_cast<char>(0xc0 | (cp >> 6)));
            put(static_cast<char>(0x80 | (cp & 63)));
        } else if (cp < 0x10000) {
            put(static_cast<char>(0xe0 | (cp >> 12)));
            put(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            put(static_cast<char>(0x80 | (cp & 63)));
        } else {
            put(static_cast<char>(0xf0 | (cp >> 18)));
            put(static_cast<char>(0x80 | ((cp >> 12) & 63)));
            put(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            put(static_cast<char>(0x80 | (cp & 63)));
        }
    }
};

[[nodiscard]] inline bool hex4(Str s, i64* cursor, u32* codepoint) {
    if (!cursor || !codepoint) return false;
    auto& p = *cursor;
    auto& cp = *codepoint;
    if (!s.ptr || p < 0 || p > s.len.value()) return false;
    cp = 0;
    range_int<0, 65536> parsed;
    for (i64 i = 0; i < 4; ++i) {
        if (p == s.len.value()) return false;
        const char c = s.ptr[p++];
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
        cp = parsed.to<u32>();
    }
    return true;
}

// Consume one Unicode scalar from a raw UTF-8 string. Reject overlong forms,
// surrogates, truncated sequences, stray continuations and values above U+10FFFF.
[[nodiscard]] inline bool scalar(Str s, i64* cursor, u32* codepoint) {
    if (!cursor || !codepoint) return false;
    auto& p = *cursor;
    auto& cp = *codepoint;
    if (!s.ptr || p < 0 || p >= s.len.value()) return false;
    const u8 c = static_cast<u8>(s.ptr[p++]);
    if (c < 128) {
        cp = c;
        return true;
    }
    i64 n;
    u32 min;
    if (c >= 0xc2 && c <= 0xdf) {
        n = 1;
        min = 0x80;
        cp = c & 31;
    } else if (c >= 0xe0 && c <= 0xef) {
        n = 2;
        min = 0x800;
        cp = c & 15;
    } else if (c >= 0xf0 && c <= 0xf4) {
        n = 3;
        min = 0x10000;
        cp = c & 7;
    } else
        return false;
    for (i64 i = 0; i < n; ++i) {
        if (p >= s.len.value()) return false;
        const u8 d = static_cast<u8>(s.ptr[p++]);
        if ((d & 0xc0) != 0x80) return false;
        cp = (cp << 6) | (d & 63);
    }
    return cp >= min && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff);
}

[[nodiscard]] inline bool decode(Str s, i64* cursor, Writer& out) {
    if (!cursor) return false;
    auto& p = *cursor;
    if (!s.ptr || p < 0 || p >= s.len.value() || s.ptr[p] != '"') return false;
    ++p;
    while (p < s.len.value()) {
        if (s.ptr[p] == '"') {
            ++p;
            return out.ok;
        }
        u32 cp;
        if (s.ptr[p] == '\\') {
            ++p;
            if (p == s.len.value()) return false;
            const char e = s.ptr[p++];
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
                    if (!hex4(s, &p, &cp)) return false;
                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        if (s.len.value() - p < 2 || s.ptr[p] != '\\' || s.ptr[p + 1] != 'u')
                            return false;
                        p += 2;
                        u32 lo;
                        if (!hex4(s, &p, &lo) || lo < 0xdc00 || lo > 0xdfff) return false;
                        range_int<0xd800, 0xdc00> high;
                        range_int<0xdc00, 0xe000> low;
                        if (!high.try_set(cp) || !low.try_set(lo)) return false;
                        cp = (range_int<0x10000, 0x10001>{} +
                              (high - range_int<0xd800, 0xd801>{}).scaled_by<1024>() +
                              (low - range_int<0xdc00, 0xdc01>{}))
                                 .to<u32>();
                    } else if (cp >= 0xdc00 && cp <= 0xdfff)
                        return false;
                    break;
                }
                default:
                    return false;
            }
        } else {
            if (!scalar(s, &p, &cp) || cp < 32) return false;
        }
        out.utf8(cp);
    }
    return false;
}

inline bool quote(Str s, Writer& out) {
    if (!out.ok || out.cap < 0 || out.len < 0 || out.len > out.cap ||
        (s.len.value() != 0 && !s.ptr) || s.len.value() > out.cap)
        return false;
    out.put('"');
    i64 p = 0;
    while (p < s.len.value()) {
        u32 cp;
        if (!scalar(s, &p, &cp)) return false;
        if (cp == '"' || cp == '\\') {
            out.put('\\');
            out.put(static_cast<char>(cp));
        } else if (cp < 32) {
            constexpr char digits[] = "0123456789abcdef";
            out.text(lit_str("\\u00"));
            out.put(digits[cp >> 4]);
            out.put(digits[cp & 15]);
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
    i64 p = 0;
    bool valid = true;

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
        while (p < source.len.value() && (source.ptr[p] == ' ' || source.ptr[p] == '\t' ||
                                          source.ptr[p] == '\r' || source.ptr[p] == '\n'))
            ++p;
    }
    bool take(char c) {
        if (p < source.len.value() && source.ptr[p] == c) {
            ++p;
            return true;
        }
        return false;
    }
    [[nodiscard]] Str raw(i64 i) const {
        if (i < 0 || i >= count || i >= limits.max_nodes) return {};
        return source.slice(nodes[i].start, nodes[i].end);
    }
    [[nodiscard]] bool string(i64 i, Writer& w) const {
        if (i < 0 || i >= count || i >= limits.max_nodes) return false;
        i64 start = nodes[i].start;
        return nodes[i].kind == Kind::String && decode(source, &start, w);
    }
    [[nodiscard]] bool key_equal(i64 a, i64 b) {
        Writer x{scratch, limits.max_bytes}, y{other, limits.max_bytes};
        return string(a, x) && string(b, y) && Str{scratch, x.len}.eq({other, y.len});
    }
    [[nodiscard]] i64 parse_value(i64 depth) {
        whitespace();
        if (depth < 0 || depth > limits.max_depth || count < 0 || count >= limits.max_nodes ||
            p < 0 || p >= source.len.value()) {
            valid = false;
            return kNone;
        }
        const i64 id = count++;
        nodes[id] = {};
        nodes[id].start = p;
        const char c = source.ptr[p];
        if (c == '"') {
            nodes[id].kind = Kind::String;
            Writer w{scratch, limits.max_bytes};
            if (!decode(source, &p, w)) valid = false;
        } else if (c == '[' || c == '{') {
            nodes[id].kind = c == '[' ? Kind::Array : Kind::Object;
            ++p;
            whitespace();
            const char close = c == '[' ? ']' : '}';
            i64 last = kNone;
            if (!take(close)) {
                while (valid) {
                    i64 key = kNone;
                    if (c == '{') {
                        whitespace();
                        if (p == source.len.value() || source.ptr[p] != '"') {
                            valid = false;
                            break;
                        }
                        key = parse_value(depth + 1);
                        whitespace();
                        if (!valid || !take(':')) {
                            valid = false;
                            break;
                        }
                        // Reject decoded duplicate member names, including escaped aliases.
                        for (i64 n = nodes[id].child; n != kNone; n = nodes[n].next) {
                            if (key_equal(nodes[n].key, key)) {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if (!valid) break;
                    const i64 child = parse_value(depth + 1);
                    if (!valid) break;
                    nodes[child].key = key;
                    if (last == kNone)
                        nodes[id].child = child;
                    else
                        nodes[last].next = child;
                    last = child;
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
            if (source.len.value() - p < token.len.value() ||
                !source.slice(p, p + token.len.value()).eq(token))
                valid = false;
            else
                p += token.len.value();
            nodes[id].kind = c == 'n' ? Kind::Null : Kind::Boolean;
        } else {
            nodes[id].kind = Kind::Number;
            take('-');
            if (!take('0')) {
                if (p == source.len.value() || source.ptr[p] < '1' || source.ptr[p] > '9')
                    valid = false;
                else
                    while (p < source.len.value() && source.ptr[p] >= '0' && source.ptr[p] <= '9')
                        ++p;
            }
            if (valid && take('.')) {
                const i64 start = p;
                while (p < source.len.value() && source.ptr[p] >= '0' && source.ptr[p] <= '9') ++p;
                if (p == start) valid = false;
            }
            if (valid && (take('e') || take('E'))) {
                if (!take('+')) take('-');
                const i64 start = p;
                while (p < source.len.value() && source.ptr[p] >= '0' && source.ptr[p] <= '9') ++p;
                if (p == start) valid = false;
            }
        }
        nodes[id].end = p;
        return valid ? id : kNone;
    }
    bool parse(Str s) {
        source = s;
        count = 0;
        p = 0;
        valid = s.ptr != nullptr && s.len.value() > 0 && s.len.value() <= limits.max_bytes;
        if (!valid || parse_value(0) == kNone) return false;
        whitespace();
        return valid = valid && p == s.len.value();
    }
    [[nodiscard]] i64 size(i64 id) const {
        if (id < 0 || id >= count || id >= limits.max_nodes) return 0;
        i64 n = 0;
        for (i64 i = nodes[id].child; i != kNone; i = nodes[i].next) {
            if (i < 0 || i >= count || i >= limits.max_nodes) return 0;
            ++n;
        }
        return n;
    }
    [[nodiscard]] i64 at(i64 id, i64 index) const {
        if (id < 0 || id >= count || id >= limits.max_nodes || index < 0) return kNone;
        i64 n = nodes[id].child;
        while (n != kNone && index != 0) {
            if (n < 0 || n >= count || n >= limits.max_nodes) return kNone;
            n = nodes[n].next;
            --index;
        }
        return n >= 0 && n < count && n < limits.max_nodes ? n : kNone;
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
        i64 id = 0, pos = 0;
        if ((path.len.value() != 0 && !path.ptr) || path.len.value() > limits.max_bytes)
            return kNone;
        while (pos < path.len.value()) {
            if (path.ptr[pos++] != '/') return kNone;
            Writer token{other, limits.max_bytes};
            while (pos < path.len.value() && path.ptr[pos] != '/') {
                char c = path.ptr[pos++];
                if (c == '~') {
                    if (pos == path.len.value()) return kNone;
                    c = path.ptr[pos++];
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
            if (nodes[id].kind == Kind::Array) {
                i64 n;
                if (!index(key, &n)) return kNone;
                id = at(id, n);
            } else if (nodes[id].kind == Kind::Object) {
                i64 found = kNone;
                for (i64 n = nodes[id].child; n != kNone; n = nodes[n].next) {
                    if (n < 0 || n >= count || n >= limits.max_nodes) return kNone;
                    Writer decoded{scratch, limits.max_bytes};
                    if (!string(nodes[n].key, decoded)) return kNone;
                    if (Str{scratch, decoded.len}.eq(key)) {
                        found = n;
                        break;
                    }
                }
                id = found;
            } else
                return kNone;
            if (id < 0 || id >= count || id >= limits.max_nodes) return kNone;
        }
        return id;
    }
    [[nodiscard]] bool write(i64 id,
                             Writer& w,
                             i64 replace = kNone,
                             Str value = {},
                             bool remove = false,
                             i64 append = kNone) {
        if (id < 0 || id >= count || id >= limits.max_nodes) return false;
        if (id == replace) {
            if (!remove) w.text(value);
            return w.ok;
        }
        const Node& n = nodes[id];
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
        for (i64 child = n.child; child != kNone; child = nodes[child].next) {
            if (child < 0 || child >= count || child >= limits.max_nodes) return false;
            if (child == replace && remove) continue;
            if (!first) w.put(',');
            first = false;
            if (obj) {
                Writer key{scratch, limits.max_bytes};
                if (!string(nodes[child].key, key) || !quote({scratch, key.len}, w)) return false;
                w.put(':');
            }
            if (!write(child, w, replace, value, remove, append)) return false;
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
    const Kind kind = d.nodes[0].kind;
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
        for (i64 n = d.nodes[0].child; n != kNone; n = d.nodes[n].next) {
            if (!first) w.put(',');
            first = false;
            if (!d.write(d.nodes[n].key, w)) return false;
        }
        w.put(']');
        return w.ok;
    }
    if (op == Op::Member) {
        if (kind != Kind::Object) return false;
        for (i64 n = d.nodes[0].child; n != kNone; n = d.nodes[n].next) {
            Writer key{d.scratch, d.limits.max_bytes};
            if (!d.string(d.nodes[n].key, key)) return false;
            if (Str{d.scratch, key.len}.eq(b)) return d.write(0, w, n, c);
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
            return d.nodes[id].kind == Kind::Array && d.write(0, w, kNone, c, false, id);
        }
        return d.write(0, w, id, c, op == Op::Remove);
    }
    return false;
}

}  // namespace rut::json
