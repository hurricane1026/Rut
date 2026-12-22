#include "rut/compiler/parser.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/load_balance.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/route_host.h"
#include "rut/common/types.h"  // RUT_ENABLE_WEBSOCKET gate for the websocket() builder
#include "rut/common/upstream_health.h"
#include "rut/compiler/ast.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/route_method.h"
#include "rut/runtime/timer_wheel.h"
#include <utility>
#if RUT_ENABLE_WEBSOCKET
#include "rut/runtime/ws_terminate.h"
#endif

namespace rut {

namespace {

constexpr Str kGuardMatchArmIfDetail = lit_str("guard match arms do not support if guards");
constexpr Str kEmptyBlockDetail = lit_str("empty block is not supported");
constexpr Str kCaseDetail = lit_str("match arms do not use `case`; write `pattern => ...`");
constexpr Str kMatchColonDetail = lit_str("match arms use `=>`, not `:`");
constexpr Str kWsTrailingBlockDetail =
    lit_str("websocket trailing blocks require `{ name in ... }`");
constexpr Str kWsMaxMessageSizeDetail = lit_str("maximum WebSocket message size is 262130 bytes");
constexpr Str kObjectCallArgDetail = lit_str("object literals are only allowed as call arguments");
// The words lex as plain identifiers (so `.or(default)` / `bitwise.and(...)`
// member names work); the parser rejects them in operator/operand positions.
constexpr Str kAndDetail = lit_str("`and` is not Rut syntax; use `&&`");
constexpr Str kOrDetail = lit_str("`or` is not Rut syntax; use `||`");
constexpr Str kNotDetail = lit_str("`not` is not Rut syntax; use `!`");
constexpr Str kRespondInHandlerDetail =
    lit_str("a handler's return value is its response; replace `respond` with `return`");
constexpr Str kStatusReturnInMiddlewareDetail = lit_str(
    "middleware short-circuits with `respond <status>`; `return` is only for the function's "
    "value");
constexpr Str kListenerEndpointContiguousDetail =
    lit_str("numeric IPv4 listener endpoints must be byte-contiguous");
constexpr Str kListenerWildcardSpellingDetail =
    lit_str("use `listen :PORT` for the IPv4 wildcard address");
constexpr Str kRateLimitSourcesDetail = lit_str(
    "rate-limit key source must be ip, header(\"name\"), query(\"name\"), "
    "cookie(\"name\"), or param(\"name\")");
constexpr Str kRateLimitKeyCountDetail = lit_str("rate-limit keys support at most four components");
constexpr Str kRateLimitScopesDetail = lit_str("rate-limit scope must be `shard` or `global`");
constexpr Str kRateLimitArgsDetail =
    lit_str("rate-limit named arguments are `by`, `scope`, or `burst`");

struct Parser {
    bool ws_lifecycle_body = false;
    const LexedTokens* toks = nullptr;
    AstFile* file = nullptr;
    using Position = range_int<0, __int128_t{LexedTokens::kMaxTokens} + 1>;
    using TokenIndex = range_int<0, LexedTokens::kMaxTokens>;
    using TokenCount = range_int<1, __int128_t{LexedTokens::kMaxTokens} + 1>;
    Position pos;
    TokenCount token_count;
    // While parsing a match-arm body, a postfix `.` on a NEW line ends the
    // expression instead of chaining — the dot begins the next arm's
    // `.variant` pattern. Match arms have no `case` separator, so line
    // position is the only boundary signal (Swift-style newline sensitivity,
    // scoped to arm bodies only).
    bool arm_body_stops_cross_line_dot = false;
    bool in_function_body = false;
    // Depth of enclosing `(...)` / `[...]` while parsing an arm body. The
    // newline-dot boundary only applies at the top level of the arm body: a
    // line-broken member access inside a call argument or group (e.g.
    // `choose(req\n    .header("Host"))`) must chain normally, not be cut as
    // the next arm's pattern.
    Position arm_body_dot_stop_depth;

    // RAII: suspends the arm-body newline-dot boundary for the extent of a
    // parenthesized/bracketed sub-expression. Restores on every scope exit,
    // including the parser's early error returns.
    struct NestedDelimiterGuard {
        Parser* parser;
        Position previous;
        explicit NestedDelimiterGuard(Parser* p) : parser(p), previous(p->arm_body_dot_stop_depth) {
            if (!parser->arm_body_dot_stop_depth.try_set((previous + range_constant<1>()).value()))
                RUT_TRAP("parser delimiter depth exceeds its token budget");
        }
        ~NestedDelimiterGuard() { parser->arm_body_dot_stop_depth = previous; }
        NestedDelimiterGuard(const NestedDelimiterGuard&) = delete;
        NestedDelimiterGuard& operator=(const NestedDelimiterGuard&) = delete;
    };

    // Redirect policy bodies are decoded into AstFile-owned storage while the
    // object is being parsed.  Keep the whole statement transactional: a
    // malformed field, closing delimiter, duplicate/capacity failure, or any
    // later parser error must not publish provisional bytes or a table entry.
    struct RedirectParseTransaction {
        AstFile* file;
        u32 body_len;
        u32 policy_len;
        bool committed = false;

        explicit RedirectParseTransaction(AstFile* f)
            : file(f),
              body_len(f->redirect_policy_body_pool.len),
              policy_len(f->redirect_policies.len) {}
        ~RedirectParseTransaction() {
            if (!committed) {
                file->redirect_policy_body_pool.len = body_len;
                file->redirect_policies.len = policy_len;
            }
        }
        void discard_provisional_body() { file->redirect_policy_body_pool.len = body_len; }
        void commit() { committed = true; }
        RedirectParseTransaction(const RedirectParseTransaction&) = delete;
        RedirectParseTransaction& operator=(const RedirectParseTransaction&) = delete;
    };

    struct StrictLocalResponseParseTransaction {
        AstFile* file;
        u32 body_len;
        u32 policy_len;
        u32 exact_binding_len;
        u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
        u16 method_policy_ids[kStrictLocalResponseMethodSlots]{};
        bool committed = false;

        explicit StrictLocalResponseParseTransaction(AstFile* f)
            : file(f),
              body_len(f->strict_local_response_body_pool.len),
              policy_len(f->strict_local_response_policies.len),
              exact_binding_len(f->exact_strict_local_response_bindings.len) {
            for (u32 slot = 0; slot < kStrictLocalResponseMethodSlots; slot++) {
                pre_route_policy_ids[slot] = f->pre_route_policy_ids[slot];
                method_policy_ids[slot] = f->unmatched_policy_ids[slot];
            }
        }
        ~StrictLocalResponseParseTransaction() {
            if (!committed) {
                file->strict_local_response_body_pool.len = body_len;
                file->strict_local_response_policies.len = policy_len;
                file->exact_strict_local_response_bindings.len = exact_binding_len;
                for (u32 slot = 0; slot < kStrictLocalResponseMethodSlots; slot++) {
                    file->pre_route_policy_ids[slot] = pre_route_policy_ids[slot];
                    file->unmatched_policy_ids[slot] = method_policy_ids[slot];
                }
            }
        }
        void commit() { committed = true; }
        StrictLocalResponseParseTransaction(const StrictLocalResponseParseTransaction&) = delete;
        StrictLocalResponseParseTransaction& operator=(const StrictLocalResponseParseTransaction&) =
            delete;
    };

    [[nodiscard]] TokenIndex current_index() const {
        return pos.min(token_count - range_constant<1>());
    }
    [[nodiscard]] const Token& cur() const { return current_index().at(toks->tokens.data); }
    [[nodiscard]] const Token& prev() const {
        if (pos == 0) RUT_TRAP("parser previous token requested before the stream start");
        return (pos.max(range_constant<1>()) - range_constant<1>())
            .min(token_count - range_constant<1>())
            .at(toks->tokens.data);
    }
    [[nodiscard]] const Token& peek(i64 offset = 1) const {
        Position distance;
        const auto last = token_count - range_constant<1>();
        if (!distance.try_set(offset)) return last.at(toks->tokens.data);
        return (pos + distance).min(last).at(toks->tokens.data);
    }
    template <i64 Count = 1>
        requires(Count > 0 && Count <= LexedTokens::kMaxTokens)
    void advance() {
        pos = (pos + range_constant<Count>()).min(token_count);
    }
    [[nodiscard]] TokenIndex consume() {
        const auto index = current_index();
        advance();
        return index;
    }
    [[nodiscard]] bool rewind() {
        if (pos == 0) return false;
        pos = pos.max(range_constant<1>()) - range_constant<1>();
        return true;
    }

    static Span span_from(const Token& tok) { return Span{tok.start, tok.end, tok.line, tok.col}; }

    const Token* take(TokenType type) {
        if (cur().type != type) return nullptr;
        return &consume().at(toks->tokens.data);
    }

    FrontendResult<const Token*> expect(TokenType type) {
        if (cur().type == type) return &consume().at(toks->tokens.data);
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
    }

    // HTTP policy selectors are contextual enum members, never strings or
    // arbitrary expressions. The enclosing field supplies its closed set of
    // cases (space-separated, including the leading dots). Keep that set in
    // the diagnostic so generated code can be corrected without guessing.
    // `upstream` is already a keyword, but is also valid after a member dot.
    FrontendResult<const Token*> expect_policy_case(Str cases) {
        if (!take(TokenType::Dot))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), cases);
        const Token& member = cur();
        if (cases.len > 0 &&
            (member.type == TokenType::Ident || member.type == TokenType::KwUpstream)) {
            auto* cursor = cases.ptr;
            const auto* limit = cursor + cases.len.index();
            while (cursor != limit) {
                const auto* begin = cursor;
                while (cursor != limit && *cursor != ' ') ++cursor;
                StrLength span;
                if (!span.try_set(cursor - begin)) break;
                if (span > 1 &&
                    member.text.eq(
                        {begin + 1, span.max(range_constant<1>()) - range_constant<1>()})) {
                    advance();
                    return &member;
                }
                if (cursor == limit) break;
                ++cursor;
            }
        }
        return frontend_error(FrontendError::UnsupportedSyntax, span_from(member), cases);
    }

    FrontendResult<const Token*> expect_adjacent(TokenType type, const Token& previous) {
        if (cur().start != previous.end) {
            const FrontendError code = cur().type == TokenType::Eof
                                           ? FrontendError::UnexpectedEof
                                           : FrontendError::UnexpectedToken;
            return frontend_error(code, span_from(cur()), kListenerEndpointContiguousDetail);
        }
        return expect(type);
    }

    using ByteSizeMultiplier = range_int<0, 0x40000000LL + 1>;
    [[nodiscard]] static ByteSizeMultiplier byte_size_multiplier(Str unit) {
        if (unit.eq(lit_str("b"))) return range_constant<1>();
        if (unit.eq(lit_str("kb"))) return range_constant<1024>();
        if (unit.eq(lit_str("mb"))) return range_constant<1024 * 1024>();
        if (unit.eq(lit_str("gb"))) return range_constant<0x40000000LL>();
        return range_constant<0>();
    }

    using HexDigit = range_int<0, 16>;

    [[nodiscard]] static bool decode_hex_digit(char c, HexDigit* out) {
        if (c >= '0' && c <= '9') return out->try_set(c - '0');
        if (c >= 'a' && c <= 'f') return out->try_set(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return out->try_set(c - 'A' + 10);
        return false;
    }

    using BodyIndices = checked_index_range<INT64_MAX>;

    [[nodiscard]] static bool decode_hex_escape(Str raw, BodyIndices::iterator* cursor, u8* value) {
        range_int<0, INT64_MAX - 2> escape;
        if (!escape.try_set((**cursor).value())) return false;
        const auto first = escape + range_constant<1>();
        const auto second = escape + range_constant<2>();
        if (second >= raw.len.value()) return false;
        HexDigit hi, lo;
        if (!decode_hex_digit(raw.ptr[first.index()], &hi) ||
            !decode_hex_digit(raw.ptr[second.index()], &lo))
            return false;
        *value = (hi.scaled_by<16>() + lo).to<u8>();
        ++*cursor;
        ++*cursor;
        return true;
    }

    // Decode source integers once for expressions and bounded configuration
    // fields. Keep the original token text/span for diagnostics. Check before
    // multiplying so arbitrarily long inputs cannot wrap into a valid value.
    template <typename UInt>
    [[nodiscard]] static FrontendResult<UInt> parse_integer_literal(const Token& token,
                                                                    UInt maximum) {
        const Str kText = token.text;
        range_int<2, 17> radix = range_constant<10>();
        i64 begin = 0;
        if (kText.len.value() >= 2 && kText.ptr[0] == '0') {
            if (kText.ptr[1] == 'b') radix = range_constant<2>();
            if (kText.ptr[1] == 'o') radix = range_constant<8>();
            if (kText.ptr[1] == 'x') radix = range_constant<16>();
            if (radix != 10) begin = 2;
        }
        if (begin == kText.len.value() || kText.ptr[begin] == '_')
            return frontend_error(FrontendError::InvalidInteger, span_from(token), kText);
        UInt value = 0;
        for (i64 i = begin; i < kText.len.value(); ++i) {
            const char kC = kText.ptr[i];
            if (kC == '_') continue;
            HexDigit digit;
            if (!decode_hex_digit(kC, &digit))
                return frontend_error(FrontendError::InvalidInteger, span_from(token), kText);
            const u64 kDigit = digit.to_u64();
            if (kDigit >= radix.to_u64() || kDigit > maximum ||
                value > (maximum - kDigit) / radix.to_u64())
                return frontend_error(FrontendError::InvalidInteger, span_from(token), kText);
            UInt next = 0;
            if (mul_overflow(value, radix.to_u64(), &next) || add_overflow(next, kDigit, &value))
                return frontend_error(FrontendError::InvalidInteger, span_from(token), kText);
        }
        return value;
    }

    // Carry a configuration field's validated literal bound into its destination type.
    template <i64 Maximum>
    static FrontendResult<range_int<0, __int128_t{Maximum} + 1>> parse_integer_literal(
        const Token& token) {
        auto parsed = parse_integer_literal(token, u64{Maximum});
        if (!parsed) return core::make_unexpected(parsed.error());
        range_int<0, __int128_t{Maximum} + 1> bounded;
        if (!bounded.try_set(parsed.value()))
            return frontend_error(FrontendError::InvalidInteger, span_from(token), token.text);
        return bounded;
    }

    using BoundedDecimal = range_int<0, __int128_t{UINT32_MAX} + 1>;

    [[nodiscard]] static range_int<0, 3'600'001> duration_factor(Str unit) {
        if (unit.eq(lit_str("ms"))) return range_constant<1>();
        if (unit.eq(lit_str("s"))) return range_constant<1000>();
        if (unit.eq(lit_str("m"))) return range_constant<60'000>();
        if (unit.eq(lit_str("h"))) return range_constant<3'600'000>();
        return {};
    }

    [[nodiscard]] static FrontendResult<BoundedDecimal> parse_wait_duration(const Token& arg) {
        Token integer = arg;
        if (arg.type != TokenType::DurLit) return parse_integer_literal<UINT32_MAX>(integer);
        range_int<1, kI64ExclusiveEnd> length;
        if (!length.try_set(arg.text.len.value()))
            return frontend_error(FrontendError::InvalidInteger, span_from(arg), arg.text);
        auto end = length - range_constant<1>();
        auto previous = end;
        if (arg.text.ptr[end.index()] == 's' && previous.try_decrement() &&
            arg.text.ptr[previous.index()] == 'm')
            end = previous;
        const auto factor = duration_factor(arg.text.slice(end.value(), arg.text.len.value()));
        integer.text = arg.text.slice(0, end.value());
        auto amount = parse_integer_literal<UINT32_MAX>(integer);
        if (!amount) return core::make_unexpected(amount.error());
        BoundedDecimal milliseconds;
        if (factor == 0 || !milliseconds.try_set((amount.value() * factor).value()))
            return frontend_error(FrontendError::InvalidInteger, span_from(arg), arg.text);
        return milliseconds;
    }

    static FrontendResult<i32> parse_status_i32(const Token& token) {
        auto parsed = parse_integer_literal<INT32_MAX>(token);
        if (!parsed) return core::make_unexpected(parsed.error());
        return parsed.value().to<i32>();
    }

    static FrontendResult<u32> parse_bounded_decimal(const Token& token,
                                                     u32 maximum,
                                                     bool reject_leading_zero) {
        if (reject_leading_zero && token.text.len.value() > 1 && token.text.ptr[0] == '0')
            return frontend_error(FrontendError::InvalidInteger, span_from(token), token.text);
        checked_index_range<INT64_MAX> slots;
        if (!decltype(slots)::try_make(token.text.len.value(), &slots))
            return frontend_error(FrontendError::InvalidInteger, span_from(token), token.text);
        BoundedDecimal value;
        for (const auto slot : slots) {
            range_int<0, 10> digit;
            const auto digit_value =
                range_int{token.text.ptr[slot.index()]} - range_constant<'0'>();
            if (!digit.try_set(digit_value.value()) ||
                !value.try_set((value.scaled_by<10>() + digit).value()) || value > maximum)
                return frontend_error(FrontendError::InvalidInteger, span_from(token), token.text);
        }
        return value.to<decltype(maximum)>();
    }

    FrontendResult<const Token*> expect_field_name() {
        if (cur().type == TokenType::Ident || cur().type == TokenType::KwFunc)
            return &consume().at(toks->tokens.data);
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
    }

    FrontendResult<Str> parse_failure_body_literal() {
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        if (cur().type != TokenType::Ident || !cur().text.eq({"b", 1}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        const Token& prefix = consume().at(toks->tokens.data);
        auto literal = expect(TokenType::StringLit);
        if (!literal) return core::make_unexpected(literal.error());
        const auto body_start = range_int{prefix.end} + range_constant<1>();
        if (body_start != literal.value()->start)
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(*literal.value()), literal.value()->text);

        u8 decoded[kMaxFailurePolicyBodyLen];
        range_int<0, kMaxFailurePolicyBodyLen + 1> decoded_len{};
        const Str raw = literal.value()->text;
        BodyIndices raw_indices;
        if (!BodyIndices::try_make(raw.len.value(), &raw_indices))
            return frontend_error(FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
        for (auto cursor = raw_indices.begin(); cursor != raw_indices.end(); ++cursor) {
            const auto i = *cursor;
            u8 value = byte_value(raw.ptr[i.index()]);
            if (value == '\\') {
                ++cursor;
                if (cursor == raw_indices.end())
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                const u8 esc = byte_value(raw.ptr[(*cursor).index()]);
                switch (esc) {
                    case 'n':
                        value = '\n';
                        break;
                    case 'r':
                        value = '\r';
                        break;
                    case 't':
                        value = '\t';
                        break;
                    case '\\':
                        value = '\\';
                        break;
                    case '"':
                        value = '"';
                        break;
                    case 'x':
                        if (!decode_hex_escape(raw, &cursor, &value))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                        break;
                    default:
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                }
            }
            range_int<0, kMaxFailurePolicyBodyLen> slot;
            if (!slot.try_set(decoded_len.value()))
                return frontend_error(
                    FrontendError::TooManyItems, span_from(*literal.value()), raw);
            decoded[slot.index()] = value;
            decoded_len = slot + range_constant<1>();
        }
        Str owned{};
        if (!file->add_failure_policy_body(
                decoded, decoded_len.to<decltype(file->failure_policy_body_pool.len)>(), owned))
            return frontend_error(FrontendError::TooManyItems, span_from(prefix), raw);
        return owned;
    }

    FrontendResult<Str> parse_strict_local_response_body_literal() {
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        if (cur().type != TokenType::Ident || !cur().text.eq({"b", 1}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        const Token& prefix = consume().at(toks->tokens.data);
        auto literal = expect(TokenType::StringLit);
        if (!literal) return core::make_unexpected(literal.error());
        const auto body_start = range_int{prefix.end} + range_constant<1>();
        if (body_start != literal.value()->start)
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(*literal.value()), literal.value()->text);

        u8 decoded[kMaxStrictLocalResponseBodyLen];
        range_int<0, kMaxStrictLocalResponseBodyLen + 1> decoded_len{};
        const Str raw = literal.value()->text;
        BodyIndices raw_indices;
        if (!BodyIndices::try_make(raw.len.value(), &raw_indices))
            return frontend_error(FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
        for (auto cursor = raw_indices.begin(); cursor != raw_indices.end(); ++cursor) {
            const auto i = *cursor;
            u8 value = byte_value(raw.ptr[i.index()]);
            if (value == '\\') {
                ++cursor;
                if (cursor == raw_indices.end())
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                const u8 esc = byte_value(raw.ptr[(*cursor).index()]);
                switch (esc) {
                    case 'n':
                        value = '\n';
                        break;
                    case 'r':
                        value = '\r';
                        break;
                    case 't':
                        value = '\t';
                        break;
                    case '\\':
                        value = '\\';
                        break;
                    case '"':
                        value = '"';
                        break;
                    case 'x':
                        if (!decode_hex_escape(raw, &cursor, &value))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                        break;
                    default:
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                }
            }
            range_int<0, kMaxStrictLocalResponseBodyLen> slot;
            if (!slot.try_set(decoded_len.value()))
                return frontend_error(
                    FrontendError::TooManyItems, span_from(*literal.value()), raw);
            decoded[slot.index()] = value;
            decoded_len = slot + range_constant<1>();
        }
        Str owned{};
        if (!file->add_strict_local_response_body(
                decoded,
                decoded_len.to<decltype(file->strict_local_response_body_pool.len)>(),
                owned))
            return frontend_error(FrontendError::TooManyItems, span_from(prefix), raw);
        return owned;
    }

    // `b"..."` for response bodies and fixed WebSocket Binary replacements. Same exact-byte
    // escape grammar and bound as the other byte-string forms; the decoded
    // bytes are stored in the AstFile so they outlive the source buffer.
    FrontendResult<Str> parse_response_body_literal() {
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        if (cur().type != TokenType::Ident || !cur().text.eq({"b", 1}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        const Token& prefix = consume().at(toks->tokens.data);
        auto literal = expect(TokenType::StringLit);
        if (!literal) return core::make_unexpected(literal.error());
        const auto body_start = range_int{prefix.end} + range_constant<1>();
        if (body_start != literal.value()->start)
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(*literal.value()), literal.value()->text);

        u8 decoded[kMaxStrictLocalResponseBodyLen];
        range_int<0, kMaxStrictLocalResponseBodyLen + 1> decoded_len{};
        const Str raw = literal.value()->text;
        BodyIndices raw_indices;
        if (!BodyIndices::try_make(raw.len.value(), &raw_indices))
            return frontend_error(FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
        for (auto cursor = raw_indices.begin(); cursor != raw_indices.end(); ++cursor) {
            const auto i = *cursor;
            u8 value = byte_value(raw.ptr[i.index()]);
            if (value == '\\') {
                ++cursor;
                if (cursor == raw_indices.end())
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                const u8 esc = byte_value(raw.ptr[(*cursor).index()]);
                switch (esc) {
                    case 'n':
                        value = '\n';
                        break;
                    case 'r':
                        value = '\r';
                        break;
                    case 't':
                        value = '\t';
                        break;
                    case '\\':
                        value = '\\';
                        break;
                    case '"':
                        value = '"';
                        break;
                    case 'x':
                        if (!decode_hex_escape(raw, &cursor, &value))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                        break;
                    default:
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                }
            }
            range_int<0, kMaxStrictLocalResponseBodyLen> slot;
            if (!slot.try_set(decoded_len.value()))
                return frontend_error(
                    FrontendError::TooManyItems, span_from(*literal.value()), raw);
            decoded[slot.index()] = value;
            decoded_len = slot + range_constant<1>();
        }
        Str owned{};
        if (!file->add_response_body(
                decoded, decoded_len.to<decltype(file->response_body_pool.len)>(), owned))
            return frontend_error(FrontendError::TooManyItems, span_from(prefix), raw);
        return owned;
    }

    FrontendResult<Str> parse_redirect_body_literal() {
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        if (cur().type != TokenType::Ident || !cur().text.eq({"b", 1}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        const Token& prefix = consume().at(toks->tokens.data);
        auto literal = expect(TokenType::StringLit);
        if (!literal) return core::make_unexpected(literal.error());
        const auto body_start = range_int{prefix.end} + range_constant<1>();
        if (body_start != literal.value()->start)
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(*literal.value()), literal.value()->text);
        u8 decoded[kMaxRedirectBodyLen];
        range_int<0, kMaxRedirectBodyLen + 1> decoded_len{};
        const Str raw = literal.value()->text;
        BodyIndices raw_indices;
        if (!BodyIndices::try_make(raw.len.value(), &raw_indices))
            return frontend_error(FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
        for (auto cursor = raw_indices.begin(); cursor != raw_indices.end(); ++cursor) {
            const auto i = *cursor;
            u8 value = byte_value(raw.ptr[i.index()]);
            if (value == '\\') {
                ++cursor;
                if (cursor == raw_indices.end())
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                const u8 esc = byte_value(raw.ptr[(*cursor).index()]);
                switch (esc) {
                    case 'n':
                        value = '\n';
                        break;
                    case 'r':
                        value = '\r';
                        break;
                    case 't':
                        value = '\t';
                        break;
                    case '\\':
                        value = '\\';
                        break;
                    case '"':
                        value = '"';
                        break;
                    case 'x':
                        if (!decode_hex_escape(raw, &cursor, &value))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                        break;
                    default:
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*literal.value()), raw);
                }
            }
            range_int<0, kMaxRedirectBodyLen> slot;
            if (!slot.try_set(decoded_len.value()))
                return frontend_error(
                    FrontendError::TooManyItems, span_from(*literal.value()), raw);
            decoded[slot.index()] = value;
            decoded_len = slot + range_constant<1>();
        }
        Str owned{};
        if (!file->add_redirect_policy_body(
                decoded, decoded_len.to<decltype(file->redirect_policy_body_pool.len)>(), owned))
            return frontend_error(FrontendError::TooManyItems, span_from(prefix), raw);
        return owned;
    }

    [[nodiscard]] bool push_block_stmt(AstStatement& block, AstStatement* stmt) {
        if (range_int{block.block_stmts.len}.value() >= file->limits.max_block_statements)
            return false;
        return block.block_stmts.push(stmt);
    }

    [[nodiscard]] bool push_route_stmt(
        FixedVec<AstStatement*, AstRouteDecl::kMaxStatementsCap>& stmts, AstStatement* stmt) {
        if (range_int{stmts.len}.value() >= file->limits.max_route_statements) return false;
        return stmts.push(stmt);
    }

    [[nodiscard]] bool push_file_item(const AstItem& item) {
        if (range_int{file->items.len}.value() >= file->limits.max_items) return false;
        return file->items.push(item);
    }

    FrontendResult<AstExpr*> alloc_expr(const AstExpr& expr) {
        if (range_int{file->expr_pool.len}.value() >= file->limits.max_expr_pool ||
            !file->expr_pool.push(expr))
            return frontend_error(FrontendError::TooManyItems, expr.span);
        return &file->expr_pool.back();
    }

    FrontendResult<AstStatement*> alloc_stmt(const AstStatement& stmt) {
        if (range_int{file->stmt_pool.len}.value() >= file->limits.max_stmt_pool ||
            !file->stmt_pool.push(stmt))
            return frontend_error(FrontendError::TooManyItems, stmt.span);
        return &file->stmt_pool.back();
    }

    FrontendResult<AstTypeRef*> alloc_type(const AstTypeRef& type) {
        if (range_int{file->type_pool.len}.value() >= file->limits.max_type_pool ||
            !file->type_pool.push(type))
            return frontend_error(FrontendError::TooManyItems, Span{});
        return &file->type_pool.back();
    }

    FrontendResult<AstStatement> parse_braced_stmt_body(const Token& lbrace_tok,
                                                        bool allow_tuple_let = false) {
        AstStatement block{};
        block.kind = AstStmtKind::Block;
        block.span = span_from(lbrace_tok);
        // A braced body is delimited by its closing brace, so the match-arm
        // newline-dot heuristic must not cut multiline member chains here.
        const bool saved_dot_stop = arm_body_stops_cross_line_dot;
        arm_body_stops_cross_line_dot = false;
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto inner = parse_stmt(allow_tuple_let);
            if (!inner) {
                arm_body_stops_cross_line_dot = saved_dot_stop;
                return core::make_unexpected(inner.error());
            }
            auto inner_ptr = alloc_stmt(inner.value());
            if (!inner_ptr) {
                arm_body_stops_cross_line_dot = saved_dot_stop;
                return core::make_unexpected(inner_ptr.error());
            }
            if (!push_block_stmt(block, inner_ptr.value())) {
                arm_body_stops_cross_line_dot = saved_dot_stop;
                return frontend_error(FrontendError::TooManyItems, inner->span);
            }
        }
        arm_body_stops_cross_line_dot = saved_dot_stop;
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (block.block_stmts.len == 0)
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*rbrace.value()), kEmptyBlockDetail);
        block.span.end = rbrace.value()->end;
        if (block.block_stmts.len == 1) return *block.block_stmts[0];
        return block;
    }

#if RUT_ENABLE_WEBSOCKET
    // Parse a WebSocket terminate-mode message-handler body after `{ message in`. Distinct from
    // parse_braced_stmt_body because message verdicts are **bare method-call statements**
    // (`message.forward()`), which the general statement parser (parse_stmt) deliberately
    // rejects — its only statements are keyword-led (let/guard/return/if/match/...). Slice B
    // accepts immutable lets, message guards and terminal if/else verdict branches.
    // Mirrors parse_braced_stmt_body's empty-block rejection and one-statement unwrap so analyze
    // sees the same body shape.
    FrontendResult<AstStatement> parse_ws_message_body(const Token& lbrace_tok, u32 depth = 0) {
        AstStatement block{};
        block.kind = AstStmtKind::Block;
        block.span = span_from(lbrace_tok);
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            AstStatement st{};
            if (cur().type == TokenType::KwLet || cur().type == TokenType::KwMatch ||
                (ws_lifecycle_body && cur().type == TokenType::KwReturn)) {
                auto binding = parse_stmt();
                if (!binding) return core::make_unexpected(binding.error());
                st = binding.value();
            } else if (cur().type == TokenType::KwGuard) {
                // `guard <cond> else { <verdict> }` — a conditional verdict.
                const Token kGuardToken = cur();
                advance();
                auto g = cur().type == TokenType::KwMatch ? parse_func_guard_stmt(kGuardToken)
                                                          : parse_ws_message_guard(kGuardToken);
                if (!g) return core::make_unexpected(g.error());
                st = g.value();
            } else if (cur().type == TokenType::KwIf) {
                const Token kIf = cur();
                advance();
                auto branch = parse_ws_message_if(kIf, depth);
                if (!branch) return core::make_unexpected(branch.error());
                st = branch.value();
            } else {
                auto expr = parse_expr();
                if (!expr) return core::make_unexpected(expr.error());
                st.kind = AstStmtKind::Expr;
                st.expr = expr.value();
                st.span = expr->span;
            }
            auto ptr = alloc_stmt(st);
            if (!ptr) return core::make_unexpected(ptr.error());
            if (!push_block_stmt(block, ptr.value()))
                return frontend_error(FrontendError::TooManyItems, st.span);
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (block.block_stmts.len == 0 && !ws_lifecycle_body)
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*rbrace.value()), kEmptyBlockDetail);
        block.span.end = rbrace.value()->end;
        if (block.block_stmts.len == 1 && !ws_lifecycle_body) return *block.block_stmts[0];
        return block;
    }

    FrontendResult<AstStatement> parse_ws_message_if(const Token& if_tok, u32 depth) {
        if (depth >= AstStatement::kMaxBlockStatements)
            return frontend_error(FrontendError::TooManyItems, span_from(if_tok));
        AstStatement stmt{};
        stmt.kind = AstStmtKind::If;
        if (take(TokenType::KwLet)) {
            auto name = expect(TokenType::Ident);
            if (!name) return core::make_unexpected(name.error());
            stmt.name = name.value()->text;
            stmt.bind_value = true;
            auto eq = expect(TokenType::Eq);
            if (!eq) return core::make_unexpected(eq.error());
        }
        auto condition = parse_expr();
        if (!condition) return core::make_unexpected(condition.error());
        stmt.expr = condition.value();
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        auto body = parse_ws_message_body(*lbrace.value(), depth + 1);
        if (!body) return core::make_unexpected(body.error());
        auto then_ptr = alloc_stmt(body.value());
        if (!then_ptr) return core::make_unexpected(then_ptr.error());
        stmt.then_stmt = then_ptr.value();
        stmt.span = Span{if_tok.start, body->span.end, if_tok.line, if_tok.col};
        if (take(TokenType::KwElse)) {
            AstStatement other{};
            if (const Token* next_if = take(TokenType::KwIf)) {
                auto branch = parse_ws_message_if(*next_if, depth + 1);
                if (!branch) return core::make_unexpected(branch.error());
                other = branch.value();
            } else {
                auto else_brace = expect(TokenType::LBrace);
                if (!else_brace) return core::make_unexpected(else_brace.error());
                auto branch = parse_ws_message_body(*else_brace.value(), depth + 1);
                if (!branch) return core::make_unexpected(branch.error());
                other = branch.value();
            }
            auto else_ptr = alloc_stmt(other);
            if (!else_ptr) return core::make_unexpected(else_ptr.error());
            stmt.else_stmt = else_ptr.value();
            stmt.span.end = other.span.end;
        }
        return stmt;
    }

    // Parse a message-handler guard, including `guard let name = json.parse(message.text)`.
    // The condition is an
    // ordinary boolean expression over message properties; the else body is a single
    // bare message verdict (message.drop()/forward()/close()). Reuses AstStmtKind::Guard with
    // expr=cond and else_stmt=the verdict Expr — the WsTerminate analyze path interprets it.
    static bool ws_lifecycle_exits(const AstStatement& stmt, u32 depth = 0) {
        if (depth > AstStatement::kMaxBlockStatements) return false;
        if (stmt.kind == AstStmtKind::ReturnVoid) return true;
        if (stmt.kind == AstStmtKind::Expr)
            return stmt.expr.kind == AstExprKind::MethodCall && stmt.expr.name.eq(lit_str("close"));
        if (stmt.kind == AstStmtKind::Block)
            return stmt.block_stmts.len && ws_lifecycle_exits(*stmt.block_stmts.back(), depth + 1);
        if (stmt.kind == AstStmtKind::If)
            return stmt.then_stmt && stmt.else_stmt &&
                   ws_lifecycle_exits(*stmt.then_stmt, depth + 1) &&
                   ws_lifecycle_exits(*stmt.else_stmt, depth + 1);
        if (stmt.kind == AstStmtKind::Match) {
            if (!stmt.match_arms.len) return false;
            for (u32 i = 0; i < stmt.match_arms.len; ++i)
                if (!stmt.match_arms[i].stmt ||
                    !ws_lifecycle_exits(*stmt.match_arms[i].stmt, depth + 1))
                    return false;
            return true;
        }
        return false;
    }

    FrontendResult<AstStatement> parse_ws_message_guard(const Token& guard_tok) {
        AstStatement stmt{};
        stmt.kind = AstStmtKind::Guard;
        if (take(TokenType::KwLet)) {
            auto name = expect(TokenType::Ident);
            if (!name) return core::make_unexpected(name.error());
            stmt.name = name.value()->text;
            stmt.bind_value = true;
            auto eq = expect(TokenType::Eq);
            if (!eq) return core::make_unexpected(eq.error());
        }
        // Ordinary expression precedence includes unary ! and short-circuit &&/||.
        auto cond = parse_expr();
        if (!cond) return core::make_unexpected(cond.error());
        auto kw_else = expect(TokenType::KwElse);
        if (!kw_else) return core::make_unexpected(kw_else.error());
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        if (ws_lifecycle_body) {
            auto body = parse_ws_message_body(*lbrace.value());
            if (!body) return core::make_unexpected(body.error());
            if (!ws_lifecycle_exits(body.value()))
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      body->span,
                                      lit_str("guard else must exit the lifecycle callback"));
            auto ptr = alloc_stmt(body.value());
            if (!ptr) return core::make_unexpected(ptr.error());
            stmt.expr = cond.value();
            stmt.else_stmt = ptr.value();
            stmt.span = Span{guard_tok.start, body->span.end, guard_tok.line, guard_tok.col};
            return stmt;
        }
        auto verdict = parse_expr();
        if (!verdict) return core::make_unexpected(verdict.error());
        AstStatement vstmt{};
        vstmt.kind = AstStmtKind::Expr;
        vstmt.expr = verdict.value();
        vstmt.span = verdict->span;
        auto vptr = alloc_stmt(vstmt);
        if (!vptr) return core::make_unexpected(vptr.error());
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        stmt.expr = cond.value();
        stmt.else_stmt = vptr.value();
        stmt.span = Span{guard_tok.start, rbrace.value()->end, guard_tok.line, guard_tok.col};
        return stmt;
    }
#endif

    FrontendResult<AstStatement> parse_func_guard_stmt(const Token& guard_tok) {
        AstStatement stmt{};
        stmt.kind = AstStmtKind::Guard;
        const bool is_match_guard = take(TokenType::KwMatch) != nullptr;
        bool cond_done = false;
        if (!is_match_guard && take(TokenType::KwLet)) {
            auto name = expect(TokenType::Ident);
            if (!name) return core::make_unexpected(name.error());
            stmt.name = name.value()->text;
            stmt.bind_value = true;
            if (cur().type == TokenType::KwElse) {
                // Swift 5.7 shorthand: `guard let x else { ... }` rebinds an
                // existing optional name — sugar for `guard let x = x else`.
                AstExpr self_ref{};
                self_ref.kind = AstExprKind::Ident;
                self_ref.name = stmt.name;
                self_ref.span = span_from(*name.value());
                stmt.expr = self_ref;
                cond_done = true;
            } else {
                auto eq = expect(TokenType::Eq);
                if (!eq) return core::make_unexpected(eq.error());
            }
        }
        if (!cond_done) {
            auto cond = parse_expr();
            if (!cond) return core::make_unexpected(cond.error());
            stmt.expr = cond.value();
        }
        auto kw_else = expect(TokenType::KwElse);
        if (!kw_else) return core::make_unexpected(kw_else.error());
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        if (is_match_guard) {
            while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                if (cur().type == TokenType::Ident && cur().text.eq({"case", 4}))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kCaseDetail);
                AstStatement::MatchArm arm{};
                arm.span = span_from(cur());
                if (take(TokenType::Underscore)) {
                    arm.is_wildcard = true;
                } else {
                    auto pattern = parse_arm_pattern_expr();
                    if (!pattern) return core::make_unexpected(pattern.error());
                    auto pattern_ptr = alloc_expr(pattern.value());
                    if (!pattern_ptr) return core::make_unexpected(pattern_ptr.error());
                    arm.pattern = pattern_ptr.value();
                }
                if (const Token* kw_if = take(TokenType::KwIf))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*kw_if),
                                          kGuardMatchArmIfDetail);
                if (cur().type == TokenType::Colon)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kMatchColonDetail);
                auto arrow = expect(TokenType::Arrow);
                if (!arrow) return core::make_unexpected(arrow.error());
                const bool saved_dot_stop = arm_body_stops_cross_line_dot;
                arm_body_stops_cross_line_dot = arm_body_needs_dot_stop();
                auto arm_stmt = parse_func_body_stmt();
                arm_body_stops_cross_line_dot = saved_dot_stop;
                if (!arm_stmt) return core::make_unexpected(arm_stmt.error());
                if (arm_stmt->kind == AstStmtKind::RespondStatus)
                    return frontend_error(FrontendError::UnsupportedSyntax, arm_stmt->span);
                auto arm_ptr = alloc_stmt(arm_stmt.value());
                if (!arm_ptr) return core::make_unexpected(arm_ptr.error());
                arm.stmt = arm_ptr.value();
                arm.span.end = arm_ptr.value()->span.end;
                if (!stmt.match_arms.push(arm))
                    return frontend_error(FrontendError::TooManyItems, arm.span);
            }
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (stmt.match_arms.len == 0)
                return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
            stmt.span = Span{guard_tok.start, rbrace.value()->end, guard_tok.line, guard_tok.col};
            return stmt;
        }
        auto else_stmt = parse_func_body_stmt();
        if (!else_stmt) return core::make_unexpected(else_stmt.error());
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        auto else_ptr = alloc_stmt(else_stmt.value());
        if (!else_ptr) return core::make_unexpected(else_ptr.error());
        stmt.else_stmt = else_ptr.value();
        stmt.span = Span{guard_tok.start, rbrace.value()->end, guard_tok.line, guard_tok.col};
        return stmt;
    }

    FrontendResult<AstExpr> parse_object_call_arg() {
        const Token start = cur();
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        NestedDelimiterGuard nested(this);

        AstExpr object{};
        object.kind = AstExprKind::ObjectLit;
        object.span = span_from(start);
        if (take(TokenType::RBrace)) {
            object.span.end = prev().end;
            return object;
        }

        while (true) {
            auto field_name = expect_field_name();
            if (!field_name) return core::make_unexpected(field_name.error());
            auto colon = expect(TokenType::Colon);
            if (!colon) return core::make_unexpected(colon.error());
            auto field_value = parse_expr();
            if (!field_value) return core::make_unexpected(field_value.error());
            auto field_value_ptr = alloc_expr(field_value.value());
            if (!field_value_ptr) return core::make_unexpected(field_value_ptr.error());
            AstExpr::FieldInit field_init{};
            field_init.name = field_name.value()->text;
            field_init.value = field_value_ptr.value();
            if (!object.field_inits.push(field_init))
                return frontend_error(FrontendError::TooManyItems, field_value->span);
            if (take(TokenType::RBrace)) break;
            auto comma = expect(TokenType::Comma);
            if (!comma) return core::make_unexpected(comma.error());
            if (take(TokenType::RBrace)) break;
        }
        object.span.end = prev().end;
        return object;
    }

    FrontendResult<AstExpr> parse_call_arg() {
        if (cur().type == TokenType::LBrace) return parse_object_call_arg();
        return parse_expr();
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_primary_atom() {
        if (cur().type == TokenType::Ident && cur().text.eq({"b", 1}) &&
            peek().type == TokenType::StringLit) {
            const Token kStart = cur();
            auto bytes = parse_response_body_literal();
            if (!bytes) return core::make_unexpected(bytes.error());
            AstExpr literal{};
            literal.kind = AstExprKind::BytesLit;
            literal.str_value = bytes.value();
            literal.span = Span{kStart.start, prev().end, kStart.line, kStart.col};
            return literal;
        }
        const Token start = cur();
        AstExpr expr{};
        if (cur().type == TokenType::LBrace)
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(cur()), kObjectCallArgDetail);
        if (take(TokenType::LBracket)) {
            NestedDelimiterGuard nested(this);
            AstExpr arr{};
            arr.kind = AstExprKind::ArrayLit;
            while (!take(TokenType::RBracket)) {
                auto elem = parse_expr();
                if (!elem) return core::make_unexpected(elem.error());
                auto elem_ptr = alloc_expr(elem.value());
                if (!elem_ptr) return core::make_unexpected(elem_ptr.error());
                if (!arr.args.push(elem_ptr.value()))
                    return frontend_error(FrontendError::TooManyItems, elem->span);
                if (take(TokenType::RBracket)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            arr.span = Span{start.start, prev().end, start.line, start.col};
            return arr;
        }
        if (take(TokenType::LParen)) {
            NestedDelimiterGuard nested(this);
            auto first = parse_expr();
            if (!first) return core::make_unexpected(first.error());
            if (!take(TokenType::Comma)) {
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                return first.value();
            }

            AstExpr tuple{};
            tuple.kind = AstExprKind::Tuple;
            auto first_ptr = alloc_expr(first.value());
            if (!first_ptr) return core::make_unexpected(first_ptr.error());
            if (!tuple.args.push(first_ptr.value()))
                return frontend_error(FrontendError::TooManyItems, first->span);
            while (true) {
                auto elem = parse_expr();
                if (!elem) return core::make_unexpected(elem.error());
                auto elem_ptr = alloc_expr(elem.value());
                if (!elem_ptr) return core::make_unexpected(elem_ptr.error());
                if (!tuple.args.push(elem_ptr.value()))
                    return frontend_error(FrontendError::TooManyItems, elem->span);
                if (take(TokenType::RParen)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            tuple.span = Span{start.start, prev().end, start.line, start.col};
            return tuple;
        }
        if (take(TokenType::Underscore)) {
            expr.kind = AstExprKind::Placeholder;
            expr.int_value = 1;
            expr.span = span_from(prev());
            return expr;
        }
        if (take(TokenType::Dot)) {
            auto case_name = expect(TokenType::Ident);
            if (!case_name) return core::make_unexpected(case_name.error());
            expr.kind = AstExprKind::VariantCase;
            expr.str_value = case_name.value()->text;
            if (take(TokenType::LParen)) {
                NestedDelimiterGuard nested(this);
                auto payload = parse_expr();
                if (!payload) return core::make_unexpected(payload.error());
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                auto payload_ptr = alloc_expr(payload.value());
                if (!payload_ptr) return core::make_unexpected(payload_ptr.error());
                expr.lhs = payload_ptr.value();
                expr.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return expr;
            }
            expr.span = Span{start.start, case_name.value()->end, start.line, start.col};
            return expr;
        }
        if (cur().type == TokenType::KwForward && peek().type == TokenType::LParen) {
            advance();  // consume `forward`
            advance();  // consume `(`
            auto up_tok = expect(TokenType::Ident);
            if (!up_tok) return core::make_unexpected(up_tok.error());
            bool seen_buffered = false;
            i64 timeout_ms = 5000;
            bool seen_timeout = false;
            while (take(TokenType::Comma)) {
                auto kw = expect(TokenType::Ident);
                if (!kw) return core::make_unexpected(kw.error());
                if (!expect(TokenType::Colon))
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*kw.value()), kw.value()->text);
                if (kw.value()->text.eq(lit_str("buffered"))) {
                    if (seen_buffered || !take(TokenType::KwTrue))
                        return frontend_error(
                            FrontendError::UnsupportedSyntax,
                            span_from(*kw.value()),
                            lit_str("forward expression requires buffered: true"));
                    seen_buffered = true;
                } else if (kw.value()->text.eq(lit_str("timeoutMs"))) {
                    if (seen_timeout)
                        return frontend_error(FrontendError::UnexpectedToken,
                                              span_from(*kw.value()),
                                              kw.value()->text);
                    auto num = expect(TokenType::IntLit);
                    if (!num) return core::make_unexpected(num.error());
                    auto parsed = parse_integer_literal<60000>(*num.value());
                    if (!parsed || parsed.value().value() < 1)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*num.value()),
                                              lit_str("timeoutMs must be in 1...60000"));
                    timeout_ms = parsed.value().value();
                    seen_timeout = true;
                } else {
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw.value()->text);
                }
            }
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            if (!seen_buffered)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      Span{start.start, rparen.value()->end, start.line, start.col},
                                      lit_str("forward expression requires buffered: true"));
            AstExpr up_arg{};
            up_arg.kind = AstExprKind::Ident;
            up_arg.name = up_tok.value()->text;
            up_arg.span = span_from(*up_tok.value());
            auto up_ptr = alloc_expr(up_arg);
            if (!up_ptr) return core::make_unexpected(up_ptr.error());
            AstExpr to_arg{};
            to_arg.kind = AstExprKind::IntLit;
            to_arg.int_value = timeout_ms;
            to_arg.span = span_from(*rparen.value());
            auto to_ptr = alloc_expr(to_arg);
            if (!to_ptr) return core::make_unexpected(to_ptr.error());
            expr.kind = AstExprKind::Call;
            expr.name = lit_str("__forward_buffered");
            if (!expr.args.push(up_ptr.value()) || !expr.args.push(to_ptr.value()))
                return frontend_error(FrontendError::TooManyItems, span_from(start));
            expr.span = Span{start.start, rparen.value()->end, start.line, start.col};
            return expr;
        }
        if (take(TokenType::KwFire) ||
            (cur().type == TokenType::Ident && cur().text.eq(lit_str("fire")) &&
             peek().type == TokenType::Ident && peek().text.eq(lit_str("httpCall")))) {
            if (prev().type != TokenType::KwFire) advance();
            auto op = parse_expr();
            if (!op) return core::make_unexpected(op.error());
            auto op_ptr = alloc_expr(op.value());
            if (!op_ptr) return core::make_unexpected(op_ptr.error());
            expr.kind = AstExprKind::Fire;
            expr.lhs = op_ptr.value();
            expr.span = Span{start.start, op.value().span.end, start.line, start.col};
            return expr;
        }
        if (take(TokenType::KwSubmit) ||
            (cur().type == TokenType::Ident && cur().text.eq(lit_str("submit")) &&
             peek().type == TokenType::Ident && peek().text.eq(lit_str("httpCall")))) {
            if (prev().type != TokenType::KwSubmit) advance();
            auto op = parse_expr();
            if (!op) return core::make_unexpected(op.error());
            auto op_ptr = alloc_expr(op.value());
            if (!op_ptr) return core::make_unexpected(op_ptr.error());
            expr.kind = AstExprKind::Submit;
            expr.lhs = op_ptr.value();
            expr.span = Span{start.start, op.value().span.end, start.line, start.col};
            return expr;
        }
        if (take(TokenType::KwWait)) {
            auto lparen = expect(TokenType::LParen);
            if (!lparen) return core::make_unexpected(lparen.error());
            expr.kind = AstExprKind::Wait;
            if (const Token* rparen = take(TokenType::RParen)) {
                expr.wait_event_kind = WaitEventKind::Any;
                expr.span = Span{start.start, rparen->end, start.line, start.col};
                return expr;
            }
            const Token* arg = nullptr;
            if (const Token* t = take(TokenType::IntLit)) {
                arg = t;
            } else if (const Token* t = take(TokenType::DurLit)) {
                arg = t;
            } else {
                auto op = parse_expr();
                if (!op) return core::make_unexpected(op.error());
                auto op_ptr = alloc_expr(op.value());
                if (!op_ptr) return core::make_unexpected(op_ptr.error());
                if (take(TokenType::Comma)) {
                    if (!expr.args.push(op_ptr.value()))
                        return frontend_error(FrontendError::TooManyItems, op.value().span);
                    do {
                        auto next = parse_expr();
                        if (!next) return core::make_unexpected(next.error());
                        auto next_ptr = alloc_expr(next.value());
                        if (!next_ptr) return core::make_unexpected(next_ptr.error());
                        if (!expr.args.push(next_ptr.value()))
                            return frontend_error(FrontendError::TooManyItems, next.value().span);
                    } while (take(TokenType::Comma));
                } else {
                    expr.lhs = op_ptr.value();
                }
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                expr.wait_event_kind = WaitEventKind::Any;
                expr.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return expr;
            }
            auto ms = parse_wait_duration(*arg);
            if (!ms) return core::make_unexpected(ms.error());
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            expr.wait_event_kind = WaitEventKind::Timer;
            expr.wait_ms = ms.value().to<decltype(expr.wait_ms)>();
            expr.span = Span{start.start, rparen.value()->end, start.line, start.col};
            return expr;
        }
        if (take(TokenType::KwTrue)) {
            expr.kind = AstExprKind::BoolLit;
            expr.bool_value = true;
            expr.span = span_from(prev());
            return expr;
        }
        if (take(TokenType::KwFalse)) {
            expr.kind = AstExprKind::BoolLit;
            expr.bool_value = false;
            expr.span = span_from(prev());
            return expr;
        }
        if (take(TokenType::KwNil)) {
            expr.kind = AstExprKind::Nil;
            expr.span = span_from(prev());
            return expr;
        }
        if (take(TokenType::KwError)) {
            auto lparen = expect(TokenType::LParen);
            if (!lparen) return core::make_unexpected(lparen.error());
            if (cur().type == TokenType::Ident && peek().type == TokenType::Comma) {
                auto type_name = expect(TokenType::Ident);
                if (!type_name) return core::make_unexpected(type_name.error());
                expr.name = type_name.value()->text;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            auto arg = parse_expr();
            if (!arg) return core::make_unexpected(arg.error());
            Str msg{};
            if (take(TokenType::Comma)) {
                auto msg_expr = parse_expr();
                if (!msg_expr) return core::make_unexpected(msg_expr.error());
                if (msg_expr->kind != AstExprKind::StrLit)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        msg_expr->span,
                        lit_str("error message argument must be a string literal"));
                msg = msg_expr->str_value;
                while (take(TokenType::Comma)) {
                    auto field_name = expect_field_name();
                    if (!field_name) return core::make_unexpected(field_name.error());
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    auto field_value = parse_expr();
                    if (!field_value) return core::make_unexpected(field_value.error());
                    auto field_value_ptr = alloc_expr(field_value.value());
                    if (!field_value_ptr) return core::make_unexpected(field_value_ptr.error());
                    AstExpr::FieldInit field_init{};
                    field_init.name = field_name.value()->text;
                    field_init.value = field_value_ptr.value();
                    if (!expr.field_inits.push(field_init))
                        return frontend_error(FrontendError::TooManyItems, field_value->span);
                }
            }
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            auto arg_ptr = alloc_expr(arg.value());
            if (!arg_ptr) return core::make_unexpected(arg_ptr.error());
            expr.kind = AstExprKind::Error;
            expr.lhs = arg_ptr.value();
            expr.msg = msg;
            expr.span = Span{start.start, rparen.value()->end, start.line, start.col};
            return expr;
        }
        if (cur().type == TokenType::IntLit) {
            const Token tok = cur();
            advance();
            // Byte-size literal: adjacent decimal `<int><b|kb|mb|gb>`. Radix
            // amounts stay whitespace-separated (`0x10 kb` config form), so a
            // radix token never composes with an adjacent unit identifier.
            const bool decimal_token =
                !(tok.text.len.value() >= 2 && tok.text.ptr[0] == '0' &&
                  (tok.text.ptr[1] == 'b' || tok.text.ptr[1] == 'o' || tok.text.ptr[1] == 'x'));
            if (decimal_token && cur().type == TokenType::Ident && cur().start == tok.end) {
                const Token& unit = cur();
                range_int<1, 0x40000000LL + 1> mult;
                if (mult.try_set(byte_size_multiplier(unit.text).value())) {
                    auto amount = parse_integer_literal(tok, 0x7fffffffffffffffull / mult.to_u64());
                    if (!amount) return core::make_unexpected(amount.error());
                    advance();  // consume the unit
                    expr.kind = AstExprKind::ByteSizeLit;
                    if (mul_overflow(amount.value(), mult.to_u64(), &expr.int_value))
                        return frontend_error(
                            FrontendError::InvalidInteger, span_from(tok), tok.text);
                    expr.span = Span{tok.start, unit.end, tok.line, tok.col};
                    return expr;
                }
            }
            return integer_expression(tok, false, span_from(tok));
        }
        if (cur().type == TokenType::StringLit) {
            const Token tok = cur();
            advance();
            expr.kind = AstExprKind::StrLit;
            expr.str_value = tok.text;
            expr.span = span_from(tok);
            return expr;
        }
        if (cur().type == TokenType::RegexLit) {
            const Token tok = cur();
            advance();
            expr.kind = AstExprKind::RegexLit;
            expr.str_value = tok.text;
            expr.span = span_from(tok);
            return expr;
        }
        // HTTP method literals as expressions (POST, GET, …). The
        // lexer already tokenizes these as KwGet/KwPost/etc.; until
        // now they were only consumed in route declarations. Map
        // each keyword to the HttpMethod enum value stored in
        // int_value — sourcing from the runtime enum rather than
        // hard-coded integers so the two stay in sync if the enum
        // ever shifts. Lets `POST` etc. appear in contexts like
        // `guard req.method == POST else { … }`.
        if (is_method_keyword(cur().type)) {
            const Token tok = cur();
            advance();
            expr.kind = AstExprKind::LitMethod;
            switch (tok.type) {
                case TokenType::KwGet:
                    expr.int_value = std::to_underlying(HttpMethod::GET);
                    break;
                case TokenType::KwPost:
                    expr.int_value = std::to_underlying(HttpMethod::POST);
                    break;
                case TokenType::KwPut:
                    expr.int_value = std::to_underlying(HttpMethod::PUT);
                    break;
                case TokenType::KwDelete:
                    expr.int_value = std::to_underlying(HttpMethod::DELETE);
                    break;
                case TokenType::KwPatch:
                    expr.int_value = std::to_underlying(HttpMethod::PATCH);
                    break;
                case TokenType::KwHead:
                    expr.int_value = std::to_underlying(HttpMethod::HEAD);
                    break;
                case TokenType::KwOptions:
                    expr.int_value = std::to_underlying(HttpMethod::OPTIONS);
                    break;
                default:
                    return frontend_error(FrontendError::UnsupportedSyntax, span_from(tok));
            }
            expr.span = span_from(tok);
            return expr;
        }
        if (cur().type == TokenType::KwUpstream || cur().type == TokenType::KwDownstream) {
            const Token tok = cur();
            advance();
            expr.kind = AstExprKind::Ident;
            expr.name = tok.text;
            expr.span = span_from(tok);
            return expr;
        }
        auto ident = expect(TokenType::Ident);
        if (!ident) return core::make_unexpected(ident.error());
        const Str text = ident.value()->text;
        if (text.len.value() >= 2 && text.ptr[0] == '_') {
            constexpr auto kOutOfRange = range_constant<11>();
            range_int<0, 12> index;
            StrLength cursor = range_constant<1>();
            while (cursor < text.len.value()) {
                range_int<0, INT64_MAX> body;
                if (!body.try_set(cursor.value())) break;
                const auto byte = range_int{byte_value(text.ptr[body.index()])};
                range_int<0, 10> digit;
                if (!digit.try_set((byte - range_constant<'0'>()).value())) break;
                // Keep scanning past the sentinel so a suffix makes this an identifier.
                index = (index.scaled_by<10>() + digit).min(kOutOfRange);
                if (!cursor.try_set_at_most(body + range_constant<1>(), text.len)) break;
            }
            if (cursor == text.len.value() && index > 0) {
                if (index == kOutOfRange.value())
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*ident.value()),
                                          lit_str("placeholder index must be between _1 and _10"));
                expr.kind = AstExprKind::Placeholder;
                expr.int_value = index.value();
                expr.span = span_from(*ident.value());
                return expr;
            }
        }
        expr.kind = AstExprKind::Ident;
        expr.name = text;
        expr.span = span_from(*ident.value());
        return expr;
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_primary_expr() {
        auto base = parse_primary_atom();
        if (!base) return core::make_unexpected(base.error());
        AstExpr expr = base.value();
        while (true) {
            if (take(TokenType::LBracket)) {
                NestedDelimiterGuard nested(this);
                auto index = parse_expr();
                if (!index) return core::make_unexpected(index.error());
                auto closing = expect(TokenType::RBracket);
                if (!closing) return core::make_unexpected(closing.error());
                auto receiver = alloc_expr(expr);
                if (!receiver) return core::make_unexpected(receiver.error());
                auto operand = alloc_expr(index.value());
                if (!operand) return core::make_unexpected(operand.error());
                AstExpr subscript{};
                subscript.kind = AstExprKind::Subscript;
                subscript.lhs = receiver.value();
                subscript.rhs = operand.value();
                subscript.span =
                    Span{expr.span.start, closing.value()->end, expr.span.line, expr.span.col};
                expr = subscript;
                continue;
            }
            if (expr.kind == AstExprKind::Ident && expr.type_args.len == 0 &&
                expr.range_call_type == nullptr && cur().type == TokenType::Lt) {
                const auto kSavedPos = pos;
                const auto kSavedExprPoolLen = file->expr_pool.len;
                const auto kSavedTypePoolLen = file->type_pool.len;
                auto restore_lookahead = [&]() {
                    pos = kSavedPos;
                    file->expr_pool.len = kSavedExprPoolLen;
                    file->type_pool.len = kSavedTypePoolLen;
                };
                if (is_range_int_base_name(expr.name)) {
                    advance();
                    auto range_type = parse_range_int_type_after_lt(expr.name);
                    if (range_type && cur().type == TokenType::LParen) {
                        auto range_type_ptr = alloc_type(range_type.value());
                        if (!range_type_ptr) return core::make_unexpected(range_type_ptr.error());
                        expr.range_call_type = range_type_ptr.value();
                        continue;
                    }
                    restore_lookahead();
                } else {
                    advance();
                    FixedVec<AstTypeRef, AstExpr::kMaxTypeArgs> parsed_type_args;
                    bool parsed_ok = false;
                    while (true) {
                        auto type_arg = parse_func_type_ref();
                        if (!type_arg) {
                            restore_lookahead();
                            break;
                        }
                        if (!parsed_type_args.push(type_arg.value()))
                            return frontend_error(FrontendError::TooManyItems, expr.span);
                        if (take(TokenType::Gt)) {
                            if (cur().type == TokenType::LParen || cur().type == TokenType::Dot) {
                                expr.type_args = parsed_type_args;
                                parsed_ok = true;
                            } else {
                                restore_lookahead();
                            }
                            break;
                        }
                        if (!take(TokenType::Comma)) {
                            restore_lookahead();
                            break;
                        }
                    }
                    if (parsed_ok) continue;
                }
            }
            if (take(TokenType::LParen)) {
                NestedDelimiterGuard nested(this);
                if (expr.kind != AstExprKind::Ident)
                    return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
                if (!take(TokenType::RParen) && expr.range_call_type == nullptr &&
                    (cur().type == TokenType::Ident || cur().type == TokenType::KwFunc) &&
                    peek().type == TokenType::Colon) {
                    AstExpr init{};
                    init.kind = AstExprKind::StructInit;
                    init.name = expr.name;
                    init.type_args = expr.type_args;
                    init.span = expr.span;
                    while (true) {
                        auto field_name = expect_field_name();
                        if (!field_name) return core::make_unexpected(field_name.error());
                        auto colon = expect(TokenType::Colon);
                        if (!colon) return core::make_unexpected(colon.error());
                        auto field_value = parse_call_arg();
                        if (!field_value) return core::make_unexpected(field_value.error());
                        auto field_value_ptr = alloc_expr(field_value.value());
                        if (!field_value_ptr) return core::make_unexpected(field_value_ptr.error());
                        AstExpr::FieldInit field_init{};
                        field_init.name = field_name.value()->text;
                        field_init.value = field_value_ptr.value();
                        if (!init.field_inits.push(field_init))
                            return frontend_error(FrontendError::TooManyItems, field_value->span);
                        if (take(TokenType::RParen)) break;
                        auto comma = expect(TokenType::Comma);
                        if (!comma) return core::make_unexpected(comma.error());
                    }
                    init.span.end = prev().end;
                    expr = init;
                } else {
                    AstExpr call{};
                    call.kind = AstExprKind::Call;
                    call.name = expr.name;
                    call.type_args = expr.type_args;
                    call.range_call_type = expr.range_call_type;
                    call.span = expr.span;
                    if (prev().type != TokenType::RParen) {
                        while (true) {
                            auto arg = parse_call_arg();
                            if (!arg) return core::make_unexpected(arg.error());
                            auto arg_ptr = alloc_expr(arg.value());
                            if (!arg_ptr) return core::make_unexpected(arg_ptr.error());
                            if (!call.args.push(arg_ptr.value()))
                                return frontend_error(FrontendError::TooManyItems, arg->span);
                            if (take(TokenType::RParen)) break;
                            auto comma = expect(TokenType::Comma);
                            if (!comma) return core::make_unexpected(comma.error());
                        }
                    }
                    call.span.end = prev().end;
                    expr = call;
                }
                continue;
            }
            if (arm_body_stops_cross_line_dot && arm_body_dot_stop_depth == 0 &&
                cur().type == TokenType::Dot && pos > 0 && cur().line != prev().line) {
                break;  // new-line `.x` starts the next match arm's pattern
            }
            if (!take(TokenType::Dot)) break;
            // `pair.0` — tuple slot projection. The index must be plain decimal
            // digits written adjacent to the dot, so `pair . 0` and radix forms
            // stay member-name errors rather than silently selecting a slot.
            if (cur().type == TokenType::IntLit) {
                const Token& slot_token = cur();
                bool plain_decimal = slot_token.start == prev().end &&
                                     slot_token.text.len.value() != 0 &&
                                     slot_token.text.len.value() <= 2;
                for (i64 i = 0; plain_decimal && i < slot_token.text.len.value(); i++) {
                    const char c = slot_token.text.ptr[i];
                    if (c < '0' || c > '9') plain_decimal = false;
                }
                if (plain_decimal) {
                    advance();
                    auto lhs_ptr = alloc_expr(expr);
                    if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
                    AstExpr slot{};
                    slot.kind = AstExprKind::TupleSlot;
                    slot.lhs = lhs_ptr.value();
                    range_int<0, 10> first_digit;
                    if (!first_digit.try_set(slot_token.text.ptr[0] - '0'))
                        return frontend_error(
                            FrontendError::InvalidInteger, span_from(slot_token), slot_token.text);
                    slot.int_value = first_digit.value();
                    if (slot_token.text.len.value() == 2) {
                        range_int<0, 10> last_digit;
                        if (!last_digit.try_set(slot_token.text.ptr[1] - '0'))
                            return frontend_error(FrontendError::InvalidInteger,
                                                  span_from(slot_token),
                                                  slot_token.text);
                        slot.int_value = (first_digit.scaled_by<10>() + last_digit).value();
                    }
                    slot.span =
                        Span{expr.span.start, slot_token.end, expr.span.line, expr.span.col};
                    expr = slot;
                    continue;
                }
            }
            const Token* field_name = nullptr;
            // After `.` the token is a member name, not a statement keyword, so a reserved
            // word there is unambiguous. `func` is already allowed; `forward` is allowed too
            // so the WebSocket message verdict can be spelled `message.forward()` even though
            // `forward` is the proxy-terminator keyword (the `message.` receiver disambiguates).
            if (cur().type == TokenType::Ident || cur().type == TokenType::KwFunc ||
                cur().type == TokenType::KwForward || cur().type == TokenType::KwGet ||
                cur().type == TokenType::KwError) {
                // KwGet: `get` doubles as the HTTP-method keyword, but after
                // `.` it is unambiguously a member name (`buckets.get(k)`).
                field_name = &cur();
                advance();
            } else {
                auto expected = expect(TokenType::Ident);
                if (!expected) return core::make_unexpected(expected.error());
                field_name = expected.value();
            }
            auto lhs_ptr = alloc_expr(expr);
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            AstExpr field{};
            field.kind = AstExprKind::Field;
            field.lhs = lhs_ptr.value();
            field.name = field_name->text;
            field.span = Span{expr.span.start, field_name->end, expr.span.line, expr.span.col};
            if (cur().type == TokenType::Lt) {
                const auto saved_pos = pos;
                advance();
                FixedVec<AstTypeRef, AstExpr::kMaxTypeArgs> parsed_type_args;
                bool parsed_ok = false;
                while (true) {
                    auto type_arg = parse_func_type_ref();
                    if (!type_arg) {
                        pos = saved_pos;
                        break;
                    }
                    if (!parsed_type_args.push(type_arg.value()))
                        return frontend_error(FrontendError::TooManyItems, field.span);
                    if (take(TokenType::Gt)) {
                        if (cur().type == TokenType::LParen || cur().type == TokenType::Dot) {
                            field.type_args = parsed_type_args;
                            parsed_ok = true;
                        } else {
                            pos = saved_pos;
                        }
                        break;
                    }
                    if (!take(TokenType::Comma)) {
                        pos = saved_pos;
                        break;
                    }
                }
                if (parsed_ok) {
                    field.span.end = prev().end;
                }
            }
            if (take(TokenType::LParen)) {
                NestedDelimiterGuard nested(this);
                const auto after_lparen = pos;
                if ((field.name.eq(lit_str("schedule")) || field.name.eq(lit_str("reschedule"))) &&
                    cur().type == TokenType::Ident && cur().text.eq(lit_str("after")) &&
                    peek().type == TokenType::Colon) {
                    advance<2>();
                    AstExpr delay{};
                    if (cur().type == TokenType::DurLit) {
                        const Token duration = cur();
                        advance();
                        const u32 ms = dur_lit_to_ms(duration.text);
                        if (ms == 0)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(duration));
                        delay.kind = AstExprKind::IntLit;
                        delay.int_value = ms;
                        delay.span = span_from(duration);
                    } else {
                        auto value = parse_expr();
                        if (!value) return core::make_unexpected(value.error());
                        delay = value.value();
                    }
                    auto end = expect(TokenType::RParen);
                    if (!end) return core::make_unexpected(end.error());
                    auto value = alloc_expr(delay);
                    if (!value) return core::make_unexpected(value.error());
                    AstExpr method{};
                    method.kind = AstExprKind::MethodCall;
                    method.lhs = lhs_ptr.value();
                    method.name = field.name;
                    method.str_value = lit_str("after");
                    method.span = field.span;
                    method.span.end = end.value()->end;
                    if (!method.args.push(value.value()))
                        return frontend_error(FrontendError::OutOfMemory, method.span);
                    expr = method;
                    continue;
                }
                const bool maybe_named_init =
                    expr.kind == AstExprKind::Ident && cur().type != TokenType::RParen &&
                    (cur().type == TokenType::Ident || cur().type == TokenType::KwFunc) &&
                    peek().type == TokenType::Colon;
                if (maybe_named_init) {
                    AstExpr init{};
                    init.kind = AstExprKind::StructInit;
                    init.lhs = lhs_ptr.value();
                    init.name = field.name;
                    init.span = field.span;
                    while (true) {
                        auto field_name = expect_field_name();
                        if (!field_name) return core::make_unexpected(field_name.error());
                        auto colon = expect(TokenType::Colon);
                        if (!colon) return core::make_unexpected(colon.error());
                        auto field_value = parse_call_arg();
                        if (!field_value) return core::make_unexpected(field_value.error());
                        auto field_value_ptr = alloc_expr(field_value.value());
                        if (!field_value_ptr) return core::make_unexpected(field_value_ptr.error());
                        AstExpr::FieldInit field_init{};
                        field_init.name = field_name.value()->text;
                        field_init.value = field_value_ptr.value();
                        if (!init.field_inits.push(field_init))
                            return frontend_error(FrontendError::TooManyItems, field_value->span);
                        if (take(TokenType::RParen)) break;
                        auto comma = expect(TokenType::Comma);
                        if (!comma) return core::make_unexpected(comma.error());
                    }
                    init.span.end = prev().end;
                    expr = init;
                } else {
                    pos = after_lparen;
                    AstExpr method{};
                    method.kind = AstExprKind::MethodCall;
                    method.lhs = lhs_ptr.value();
                    method.name = field.name;
                    method.span = field.span;
                    if (!take(TokenType::RParen)) {
                        while (true) {
                            auto arg = parse_call_arg();
                            if (!arg) return core::make_unexpected(arg.error());
                            auto arg_ptr = alloc_expr(arg.value());
                            if (!arg_ptr) return core::make_unexpected(arg_ptr.error());
                            if (!method.args.push(arg_ptr.value()))
                                return frontend_error(FrontendError::TooManyItems, arg->span);
                            if (take(TokenType::RParen)) break;
                            auto comma = expect(TokenType::Comma);
                            if (!comma) return core::make_unexpected(comma.error());
                        }
                    }
                    method.span.end = prev().end;
                    expr = method;
                }
            } else {
                expr = field;
            }
        }
        return expr;
    }

    // Wrap `operand` as `operand == false` — the parse-time desugar shared by
    // prefix `!` and the negated comparisons (`!=`, `<=`, `>=`). No new
    // AST/HIR/MIR node kinds are needed; Bool equality lowers like any Eq.
    FrontendResult<AstExpr> make_eq_false(AstExpr operand) {
        AstExpr false_lit{};
        false_lit.kind = AstExprKind::BoolLit;
        false_lit.bool_value = false;
        false_lit.span = operand.span;
        auto lhs_ptr = alloc_expr(operand);
        if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
        auto rhs_ptr = alloc_expr(false_lit);
        if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
        AstExpr expr{};
        expr.kind = AstExprKind::Eq;
        expr.is_synthesized_negation = true;
        expr.lhs = lhs_ptr.value();
        expr.rhs = rhs_ptr.value();
        expr.span = operand.span;
        return expr;
    }

    // An arm body that starts with a statement keyword (or a brace) is
    // self-delimiting — only bare-expression bodies (and `return <expr>`
    // tails) need the newline-dot arm boundary. Of the arithmetic operators
    // only `-` can begin a pattern (a negative int literal), so
    // parse_add_expr mirrors the newline-dot rule for a line-initial `-`;
    // `+ * / %` always continue the previous expression.
    bool arm_body_needs_dot_stop() const {
        const TokenType t = cur().type;
        if (t == TokenType::LBrace) return false;
        if (t == TokenType::KwIf || t == TokenType::KwMatch || t == TokenType::KwGuard ||
            t == TokenType::KwLet || t == TokenType::KwFor || t == TokenType::KwWait ||
            t == TokenType::KwForward)
            return false;
        return true;
    }

    // Removed word-operator check for operand position (`not x`, `or(a, b)`,
    // `and(a, b)`). Member names after `.` never reach here, so `.or(...)`
    // and `bitwise.and(...)` stay valid.
    FrontendResult<bool> reject_word_operator_operand() {
        if (cur().type != TokenType::Ident) return true;
        if (cur().text.eq({"and", 3}))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), kAndDetail);
        if (cur().text.eq({"or", 2}))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), kOrDetail);
        if (cur().text.eq({"not", 3}))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), kNotDetail);
        return true;
    }

    [[nodiscard]] static FrontendResult<AstExpr> integer_expression(const Token& token,
                                                                    bool negative,
                                                                    Span span) {
        const auto sign_bit = __uint128_t{1} << 127u;
        auto magnitude = parse_integer_literal(token, negative ? sign_bit : sign_bit - 1);
        if (!magnitude) return core::make_unexpected(magnitude.error());
        // Decode the magnitude modulo 2^128 so that the signed minimum is representable.
        const __uint128_t bits =
            negative ? (ModularBits{__uint128_t{0}} - ModularBits{magnitude.value()}).bits()
                     : magnitude.value();
        __int128 value{};
        __builtin_memcpy(&value, &bits, sizeof(value));
        AstExpr expr{};
        expr.span = span;
        i64 narrow{};
        if (try_narrow_integer(value, &narrow)) {
            expr.kind = AstExprKind::IntLit;
            expr.int_value = narrow;
        } else {
            expr.kind = AstExprKind::WideIntLit;
            expr.wide_value.set(value);
        }
        return expr;
    }

    FrontendResult<AstExpr> parse_fused_negative_int_lit(const Token& minus) {
        const Token tok = cur();
        advance();
        return integer_expression(tok, true, Span{minus.start, tok.end, minus.line, minus.col});
    }

    // Match-arm pattern position: a negative int literal (`-1 => ...`),
    // a primary expression, or a range pattern (`Lo...Hi` / `Lo..<Hi`).
    // Kept separate from parse_unary_expr so patterns never grow full unary
    // parsing (`- -x`, `!x`) by accident.
    FrontendResult<AstExpr> parse_arm_pattern_expr() {
        auto parse_endpoint = [&]() -> FrontendResult<AstExpr> {
            if (cur().type == TokenType::Minus && peek().type == TokenType::IntLit) {
                const Token minus = cur();
                advance();
                return parse_fused_negative_int_lit(minus);
            }
            return parse_primary_expr();
        };
        auto lhs = parse_endpoint();
        if (!lhs) return core::make_unexpected(lhs.error());
        if (cur().type != TokenType::DotDotLt && cur().type != TokenType::DotDotDot)
            return lhs.value();
        const bool inclusive = take(TokenType::DotDotDot);
        if (!inclusive && !take(TokenType::DotDotLt))
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        auto rhs = parse_endpoint();
        if (!rhs) return core::make_unexpected(rhs.error());
        auto lhs_ptr = alloc_expr(lhs.value());
        if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
        auto rhs_ptr = alloc_expr(rhs.value());
        if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
        AstExpr expr{};
        expr.kind = AstExprKind::Range;
        expr.bool_value = inclusive;
        expr.lhs = lhs_ptr.value();
        expr.rhs = rhs_ptr.value();
        expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
        return expr;
    }

    // Prefix `!` — Swift-identical logical not, binds tighter than comparisons.
    // Prefix `-` — either fuses with an immediately following int literal
    // (`-2147483648` is a valid literal; the positive-path cap in
    // parse_primary_atom rejects 2147483648 on its own) or desugars to
    // `Sub(IntLit 0, operand)` so MIR/RIR/codegen only see five binary ops.
    FrontendResult<AstExpr> parse_unary_expr() {
        auto word_check = reject_word_operator_operand();
        if (!word_check) return core::make_unexpected(word_check.error());
        const Token* bang = take(TokenType::Bang);
        if (bang) {
            auto operand = parse_unary_expr();
            if (!operand) return core::make_unexpected(operand.error());
            auto expr = make_eq_false(operand.value());
            if (!expr) return core::make_unexpected(expr.error());
            AstExpr out = expr.value();
            out.span = Span{bang->start, operand->span.end, bang->line, bang->col};
            return out;
        }
        const Token* minus = take(TokenType::Minus);
        if (!minus) return parse_primary_expr();
        if (cur().type == TokenType::IntLit) return parse_fused_negative_int_lit(*minus);
        auto operand = parse_unary_expr();
        if (!operand) return core::make_unexpected(operand.error());
        AstExpr zero{};
        zero.kind = AstExprKind::IntLit;
        zero.int_value = 0;
        zero.span = span_from(*minus);
        auto zero_ptr = alloc_expr(zero);
        if (!zero_ptr) return core::make_unexpected(zero_ptr.error());
        auto operand_ptr = alloc_expr(operand.value());
        if (!operand_ptr) return core::make_unexpected(operand_ptr.error());
        AstExpr expr{};
        expr.kind = AstExprKind::Sub;
        expr.lhs = zero_ptr.value();
        expr.rhs = operand_ptr.value();
        expr.span = Span{minus->start, operand->span.end, minus->line, minus->col};
        return expr;
    }

    // `* / %` — left-associative, binds tighter than `+ -`.
    FrontendResult<AstExpr> parse_mul_expr() {
        auto lhs = parse_unary_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        while (true) {
            AstExprKind kind = AstExprKind::Ident;
            if (take(TokenType::Star))
                kind = AstExprKind::Mul;
            else if (take(TokenType::WrappingStar))
                kind = AstExprKind::WrappingMul;
            else if (take(TokenType::Slash))
                kind = AstExprKind::Div;
            else if (take(TokenType::Percent))
                kind = AstExprKind::Mod;
            else
                break;
            auto rhs = parse_unary_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            auto lhs_ptr = alloc_expr(lhs.value());
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            auto rhs_ptr = alloc_expr(rhs.value());
            if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
            AstExpr expr{};
            expr.kind = kind;
            expr.lhs = lhs_ptr.value();
            expr.rhs = rhs_ptr.value();
            expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
            lhs = expr;
        }
        return lhs.value();
    }

    // `+ -` — left-associative, binds tighter than comparisons.
    FrontendResult<AstExpr> parse_add_expr() {
        auto lhs = parse_mul_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        while (true) {
            AstExprKind kind = AstExprKind::Ident;
            // A line-initial `-` ends the arm body ONLY when it actually
            // starts the next arm's pattern — a negative int literal
            // followed by `=>` (or an `if` arm guard). A line-wrapped
            // subtraction before anything else (`a\n- b`) keeps parsing.
            if (arm_body_stops_cross_line_dot && arm_body_dot_stop_depth == 0 &&
                cur().type == TokenType::Minus && pos > 0 && cur().line != prev().line &&
                peek(1).type == TokenType::IntLit &&
                (peek(2).type == TokenType::Arrow || peek(2).type == TokenType::KwIf)) {
                break;
            }
            if (take(TokenType::Plus))
                kind = AstExprKind::Add;
            else if (take(TokenType::WrappingPlus))
                kind = AstExprKind::WrappingAdd;
            else if (take(TokenType::Minus))
                kind = AstExprKind::Sub;
            else if (take(TokenType::WrappingMinus))
                kind = AstExprKind::WrappingSub;
            else
                break;
            auto rhs = parse_mul_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            auto lhs_ptr = alloc_expr(lhs.value());
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            auto rhs_ptr = alloc_expr(rhs.value());
            if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
            AstExpr expr{};
            expr.kind = kind;
            expr.lhs = lhs_ptr.value();
            expr.rhs = rhs_ptr.value();
            expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
            lhs = expr;
        }
        return lhs.value();
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_range_expr() {
        auto lhs = parse_add_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        if (cur().type != TokenType::DotDotLt && cur().type != TokenType::DotDotDot)
            return lhs.value();
        const bool inclusive = take(TokenType::DotDotDot);
        if (!inclusive) take(TokenType::DotDotLt);
        auto rhs = parse_add_expr();
        if (!rhs) return core::make_unexpected(rhs.error());
        auto lhs_ptr = alloc_expr(lhs.value());
        if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
        auto rhs_ptr = alloc_expr(rhs.value());
        if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
        AstExpr expr{};
        expr.kind = AstExprKind::Range;
        expr.bool_value = inclusive;
        expr.lhs = lhs_ptr.value();
        expr.rhs = rhs_ptr.value();
        expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
        return expr;
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_eq_expr() {
        auto lhs = parse_range_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        TokenType op = TokenType::Error;
        if (take(TokenType::EqEq))
            op = TokenType::EqEq;
        else if (take(TokenType::BangEq))
            op = TokenType::BangEq;
        else if (take(TokenType::LtEq))
            op = TokenType::LtEq;
        else if (take(TokenType::GtEq))
            op = TokenType::GtEq;
        else if (take(TokenType::Lt))
            op = TokenType::Lt;
        else if (take(TokenType::Gt))
            op = TokenType::Gt;
        else
            return lhs.value();
        auto rhs = parse_range_expr();
        if (!rhs) return core::make_unexpected(rhs.error());
        auto lhs_ptr = alloc_expr(lhs.value());
        if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
        auto rhs_ptr = alloc_expr(rhs.value());
        if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
        AstExpr expr{};
        // `!=` → `(a == b) == false`, `<=` → `(a > b) == false`,
        // `>=` → `(a < b) == false` — parse-time desugar, see make_eq_false.
        const bool negate =
            op == TokenType::BangEq || op == TokenType::LtEq || op == TokenType::GtEq;
        if (op == TokenType::EqEq || op == TokenType::BangEq)
            expr.kind = AstExprKind::Eq;
        else if (op == TokenType::Lt || op == TokenType::GtEq)
            expr.kind = AstExprKind::Lt;
        else
            expr.kind = AstExprKind::Gt;
        expr.lhs = lhs_ptr.value();
        expr.rhs = rhs_ptr.value();
        expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
        if (!negate) return expr;
        auto negated = make_eq_false(expr);
        if (!negated) return core::make_unexpected(negated.error());
        AstExpr out = negated.value();
        out.span = expr.span;
        return out;
    }

    FrontendResult<AstExpr> parse_and_expr() {
        auto lhs = parse_eq_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        while (true) {
            // Operator-position fix-it: `a and b`.
            if (cur().type == TokenType::Ident && cur().text.eq({"and", 3}))
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(cur()), kAndDetail);
            if (!take(TokenType::AmpAmp)) break;
            auto rhs = parse_eq_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            auto lhs_ptr = alloc_expr(lhs.value());
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            auto rhs_ptr = alloc_expr(rhs.value());
            if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
            AstExpr expr{};
            expr.kind = AstExprKind::And;
            expr.lhs = lhs_ptr.value();
            expr.rhs = rhs_ptr.value();
            expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
            lhs = expr;
        }
        return lhs.value();
    }

    // `&&` binds tighter than `||` (Swift/C precedence).
    FrontendResult<AstExpr> parse_or_expr() {
        auto lhs = parse_and_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        while (true) {
            // Operator-position fix-it: `a or b`.
            if (cur().type == TokenType::Ident && cur().text.eq({"or", 2}))
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(cur()), kOrDetail);
            if (!take(TokenType::PipePipe)) break;
            auto rhs = parse_and_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            auto lhs_ptr = alloc_expr(lhs.value());
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            auto rhs_ptr = alloc_expr(rhs.value());
            if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
            AstExpr expr{};
            expr.kind = AstExprKind::Or;
            expr.lhs = lhs_ptr.value();
            expr.rhs = rhs_ptr.value();
            expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
            lhs = expr;
        }
        return lhs.value();
    }

    FrontendResult<AstExpr> parse_expr() {
        auto lhs = parse_or_expr();
        if (!lhs) return core::make_unexpected(lhs.error());
        while (take(TokenType::Pipe)) {
            auto rhs = parse_eq_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            auto lhs_ptr = alloc_expr(lhs.value());
            if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
            auto rhs_ptr = alloc_expr(rhs.value());
            if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
            AstExpr expr{};
            expr.kind = AstExprKind::Pipe;
            expr.lhs = lhs_ptr.value();
            expr.rhs = rhs_ptr.value();
            expr.span = Span{lhs->span.start, rhs->span.end, lhs->span.line, lhs->span.col};
            lhs = expr;
        }
        return lhs.value();
    }

    [[nodiscard]] FrontendResult<AstStatement> parse_stmt(bool allow_tuple_let = false) {
        const Token start = cur();
        if (take(TokenType::LBrace)) {
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Block;
            stmt.span = span_from(start);
            // Braced blocks are brace-delimited — suspend the match-arm
            // newline-dot heuristic so multiline member chains parse.
            const bool saved_dot_stop = arm_body_stops_cross_line_dot;
            arm_body_stops_cross_line_dot = false;
            while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                auto inner = parse_stmt();
                if (!inner) {
                    arm_body_stops_cross_line_dot = saved_dot_stop;
                    return core::make_unexpected(inner.error());
                }
                auto inner_ptr = alloc_stmt(inner.value());
                if (!inner_ptr) {
                    arm_body_stops_cross_line_dot = saved_dot_stop;
                    return core::make_unexpected(inner_ptr.error());
                }
                if (!stmt.block_stmts.push(inner_ptr.value())) {
                    arm_body_stops_cross_line_dot = saved_dot_stop;
                    return frontend_error(FrontendError::TooManyItems, inner->span);
                }
            }
            arm_body_stops_cross_line_dot = saved_dot_stop;
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (stmt.block_stmts.len == 0)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*rbrace.value()),
                                      kEmptyBlockDetail);
            stmt.span.end = rbrace.value()->end;
            return stmt;
        }
        if (cur().type == TokenType::KwLet && peek().type == TokenType::LParen) {
            // `let (a, b) = pair` — tuple destructuring. Only route statements
            // accept it for now; nested bodies keep a single-name `let`.
            if (!allow_tuple_let)
                return frontend_error(
                    FrontendError::UnsupportedSyntax,
                    span_from(start),
                    lit_str("tuple destructuring is only supported in route bodies"));
            advance<2>();  // consume 'let' and '('
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Let;
            while (true) {
                auto elem = expect(TokenType::Ident);
                if (!elem) return core::make_unexpected(elem.error());
                range_int<0, AstStatement::kMaxTupleLetNames> slot;
                if (!slot.try_set(stmt.tuple_let_count))
                    return frontend_error(FrontendError::TooManyItems, span_from(*elem.value()));
                slot.at(stmt.tuple_let_names) = elem.value()->text;
                stmt.tuple_let_count =
                    (slot + range_constant<1>()).to<decltype(stmt.tuple_let_count)>();
                if (take(TokenType::RParen)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            if (cur().type == TokenType::Colon)
                return frontend_error(
                    FrontendError::UnsupportedSyntax,
                    span_from(cur()),
                    lit_str("tuple destructuring does not take a type annotation"));
            auto eq = expect(TokenType::Eq);
            if (!eq) return core::make_unexpected(eq.error());
            auto init = parse_expr();
            if (!init) return core::make_unexpected(init.error());
            stmt.expr = init.value();
            stmt.span = Span{start.start, init->span.end, start.line, start.col};
            return stmt;
        }
        if (cur().type == TokenType::Ident && peek().type == TokenType::Eq) {
            const Token ident = cur();
            advance<2>();  // consume ident and '='
            auto rhs = parse_expr();
            if (!rhs) return core::make_unexpected(rhs.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Assign;
            stmt.name = ident.text;
            stmt.expr = rhs.value();
            stmt.span = Span{start.start, rhs->span.end, start.line, start.col};
            return stmt;
        }
        if (take(TokenType::KwLet) || take(TokenType::KwVar)) {
            const bool is_mutable = prev().type == TokenType::KwVar;
            auto name = expect(TokenType::Ident);
            if (!name) return core::make_unexpected(name.error());
            AstTypeRef type_ref{};
            bool has_type = false;
            if (take(TokenType::Colon)) {
                auto parsed_type = parse_func_type_ref();
                if (!parsed_type) return core::make_unexpected(parsed_type.error());
                type_ref = parsed_type.value();
                has_type = true;
            }
            auto eq = expect(TokenType::Eq);
            if (!eq) return core::make_unexpected(eq.error());
            auto init = parse_expr();
            if (!init) return core::make_unexpected(init.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Let;
            stmt.is_mutable = is_mutable;
            stmt.name = name.value()->text;
            stmt.has_type = has_type;
            stmt.type = type_ref;
            stmt.expr = init.value();
            stmt.span = Span{start.start, init->span.end, start.line, start.col};
            return stmt;
        }
        if (take(TokenType::KwGuard)) {
            const bool is_match_guard = take(TokenType::KwMatch) != nullptr;
            Str bind_name{};
            bool bind_value = false;
            AstExpr cond_expr{};
            bool cond_done = false;
            if (!is_match_guard && take(TokenType::KwLet)) {
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                bind_name = name.value()->text;
                bind_value = true;
                if (cur().type == TokenType::KwElse) {
                    // Swift 5.7 shorthand: `guard let x else { ... }` rebinds
                    // an existing optional name — sugar for `guard let x = x`.
                    cond_expr.kind = AstExprKind::Ident;
                    cond_expr.name = bind_name;
                    cond_expr.span = span_from(*name.value());
                    cond_done = true;
                } else {
                    auto eq = expect(TokenType::Eq);
                    if (!eq) return core::make_unexpected(eq.error());
                }
            }
            if (!cond_done) {
                auto cond = parse_expr();
                if (!cond) return core::make_unexpected(cond.error());
                cond_expr = cond.value();
            }
            auto kw_else = expect(TokenType::KwElse);
            if (!kw_else) return core::make_unexpected(kw_else.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Guard;
            stmt.name = bind_name;
            stmt.bind_value = bind_value;
            stmt.expr = cond_expr;
            if (is_match_guard) {
                while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                    if (cur().type == TokenType::Ident && cur().text.eq({"case", 4}))
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, span_from(cur()), kCaseDetail);
                    AstStatement::MatchArm arm{};
                    arm.span = span_from(cur());
                    if (take(TokenType::Underscore)) {
                        arm.is_wildcard = true;
                    } else {
                        auto pattern = parse_arm_pattern_expr();
                        if (!pattern) return core::make_unexpected(pattern.error());
                        auto pattern_ptr = alloc_expr(pattern.value());
                        if (!pattern_ptr) return core::make_unexpected(pattern_ptr.error());
                        arm.pattern = pattern_ptr.value();
                    }
                    if (const Token* kw_if = take(TokenType::KwIf))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*kw_if),
                                              kGuardMatchArmIfDetail);
                    if (cur().type == TokenType::Colon)
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, span_from(cur()), kMatchColonDetail);
                    auto arrow = expect(TokenType::Arrow);
                    if (!arrow) return core::make_unexpected(arrow.error());
                    const bool saved_dot_stop = arm_body_stops_cross_line_dot;
                    arm_body_stops_cross_line_dot = arm_body_needs_dot_stop();
                    auto arm_stmt = parse_stmt();
                    arm_body_stops_cross_line_dot = saved_dot_stop;
                    if (!arm_stmt) return core::make_unexpected(arm_stmt.error());
                    if (arm_stmt->kind != AstStmtKind::ReturnStatus &&
                        arm_stmt->kind != AstStmtKind::RespondStatus &&
                        arm_stmt->kind != AstStmtKind::ForwardUpstream &&
                        arm_stmt->kind != AstStmtKind::Redirect) {
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                    }
                    auto arm_ptr = alloc_stmt(arm_stmt.value());
                    if (!arm_ptr) return core::make_unexpected(arm_ptr.error());
                    arm.stmt = arm_ptr.value();
                    arm.span.end = arm_ptr.value()->span.end;
                    if (!stmt.match_arms.push(arm))
                        return frontend_error(FrontendError::TooManyItems, arm.span);
                }
                auto rbrace = expect(TokenType::RBrace);
                if (!rbrace) return core::make_unexpected(rbrace.error());
                if (stmt.match_arms.len == 0)
                    return frontend_error(FrontendError::UnexpectedToken,
                                          span_from(*rbrace.value()));
                stmt.span = Span{start.start, rbrace.value()->end, start.line, start.col};
            } else {
                auto else_stmt = parse_braced_stmt_body(*lbrace.value());
                if (!else_stmt) return core::make_unexpected(else_stmt.error());
                auto else_ptr = alloc_stmt(else_stmt.value());
                if (!else_ptr) return core::make_unexpected(else_ptr.error());
                stmt.else_stmt = else_ptr.value();
                stmt.span = Span{start.start, else_stmt->span.end, start.line, start.col};
            }
            return stmt;
        }
        // `break` / `continue` are recognized contextually in statement position,
        // not reserved globally, so identifiers/members with those names keep
        // working (mirrors `respond`). A postfix continuation (`break(...)`,
        // `break.x`, `break[i]`) stays an expression statement about an
        // identifier, not loop control.
        if (cur().type == TokenType::Ident &&
            (cur().text.eq({"break", 5}) || cur().text.eq({"continue", 8})) &&
            peek().type != TokenType::LParen && peek().type != TokenType::Dot &&
            peek().type != TokenType::LBracket) {
            const Token keyword = cur();
            advance();
            AstStatement stmt{};
            stmt.kind = keyword.text.eq({"break", 5}) ? AstStmtKind::Break : AstStmtKind::Continue;
            stmt.span = span_from(keyword);
            return stmt;
        }
        if (cur().type == TokenType::Ident && cur().text.eq(lit_str("respond")) &&
            (peek().type == TokenType::IntLit || peek().type == TokenType::Ident)) {
            if (!in_function_body)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(cur()), kRespondInHandlerDetail);
            advance();
            AstStatement stmt{};
            stmt.kind = AstStmtKind::RespondStatus;

            if (cur().type == TokenType::Ident) {
                const Token response_local = cur();
                advance();
                stmt.name = response_local.text;
                stmt.returns_response_local = true;
                stmt.span = Span{start.start, response_local.end, start.line, start.col};
                return stmt;
            }

            auto status = expect(TokenType::IntLit);
            if (!status) return core::make_unexpected(status.error());
            auto parsed = parse_status_i32(*status.value());
            if (!parsed) return core::make_unexpected(parsed.error());
            if (!range_int(parsed.value()).to(&stmt.status_code))
                return frontend_error(FrontendError::InvalidStatusCode,
                                      span_from(*status.value()),
                                      status.value()->text);
            stmt.span = Span{start.start, status.value()->end, start.line, start.col};
            if (take(TokenType::Comma)) {
                if (cur().type == TokenType::Ident && cur().text.eq({"b", 1}) &&
                    peek().type == TokenType::StringLit) {
                    auto body = parse_response_body_literal();
                    if (!body) return core::make_unexpected(body.error());
                    stmt.response_body = body.value();
                    stmt.span.end = prev().end;
                } else {
                    auto body_tok = expect(TokenType::StringLit);
                    if (!body_tok) return core::make_unexpected(body_tok.error());
                    stmt.response_body = body_tok.value()->text;
                    stmt.span.end = body_tok.value()->end;
                }
                stmt.has_response_body = true;
            }
            return stmt;
        }
        if (ws_lifecycle_body && cur().type == TokenType::KwReturn &&
            (peek().type == TokenType::RBrace || peek().line > cur().line)) {
            AstStatement stmt{};
            stmt.kind = AstStmtKind::ReturnVoid;
            stmt.span = span_from(cur());
            advance();
            return stmt;
        }
        if (take(TokenType::KwReturn)) {
            // Three forms:
            //   return <IntLit>                           (legacy)
            //   return response(<IntLit>
            //                   [, body: "..."]
            //                   [, headers: { "K": "V", ... }])
            //                                             (response builder)
            //   return forward(<Ident>)                   (forward to upstream)
            // The builder forms are the syntactic entry points for
            // richer responses / proxying. Bare `forward <name>` is
            // intentionally not accepted — the only way to hand off
            // to an upstream is via `return forward(name)` so the
            // control-flow terminator is always explicit.
            AstStatement stmt{};
            stmt.kind = AstStmtKind::ReturnStatus;

            // `return redirect({...})` is intentionally contextual: redirect is
            // not a global keyword, and the complete object is required so no
            // default policy can be inferred accidentally.
            if (cur().type == TokenType::Ident && cur().text.eq({"redirect", 8}) &&
                peek().type == TokenType::LParen) {
                advance();  // redirect
                auto lparen = expect(TokenType::LParen);
                if (!lparen) return core::make_unexpected(lparen.error());
                auto lbrace = expect(TokenType::LBrace);
                if (!lbrace) return core::make_unexpected(lbrace.error());
                RedirectParseTransaction transaction(file);
                if (cur().type == TokenType::RBrace)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), lit_str("redirect"));
                RedirectPolicySpec policy{};
                // The original 13-field source form predates the explicit
                // header-order dimension. Materialize its established wire
                // order without making a new field mandatory.
                policy.header_order = RedirectPolicyHeaderOrder::LocationThenConnection;
                bool have_scheme = false, have_authority = false, have_port = false;
                bool have_path = false, have_query = false, have_date = false;
                bool have_connection = false, have_status = false, have_reason = false;
                bool have_server = false, have_content_type = false, have_target_path = false;
                bool have_body = false, have_static_authority = false;
                bool have_header_order = false, have_new_selector = false;
                while (true) {
                    auto field = expect(TokenType::Ident);
                    if (!field) return core::make_unexpected(field.error());
                    const Str name = field.value()->text;
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    bool* seen = nullptr;
                    if (name.eq({"scheme", 6})) {
                        seen = &have_scheme;
                        auto v = expect_policy_case(lit_str(".http"));
                        if (!v) return core::make_unexpected(v.error());
                        if (!v.value()->text.eq({"http", 4}))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        policy.scheme = RedirectPolicyScheme::Http;
                    } else if (name.eq({"authority", 9})) {
                        seen = &have_authority;
                        auto v = expect_policy_case(lit_str(".requestHost .static"));
                        if (!v) return core::make_unexpected(v.error());
                        if (v.value()->text.eq({"requestHost", 11})) {
                            policy.authority = RedirectPolicyAuthority::RequestHost;
                        } else if (v.value()->text.eq({"static", 6})) {
                            policy.authority = RedirectPolicyAuthority::Static;
                            have_new_selector = true;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        }
                    } else if (name.eq({"port", 4})) {
                        seen = &have_port;
                        auto v = expect_policy_case(lit_str(".actualListener .omit"));
                        if (!v) return core::make_unexpected(v.error());
                        if (v.value()->text.eq({"actualListener", 14})) {
                            policy.port = RedirectPolicyPort::ActualListener;
                        } else if (v.value()->text.eq({"omit", 4})) {
                            policy.port = RedirectPolicyPort::Omit;
                            have_new_selector = true;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        }
                    } else if (name.eq({"path", 4})) {
                        seen = &have_path;
                        auto v = expect_policy_case(lit_str(".static"));
                        if (!v) return core::make_unexpected(v.error());
                        if (!v.value()->text.eq({"static", 6}))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        policy.path = RedirectPolicyPath::Static;
                    } else if (name.eq({"query", 5})) {
                        seen = &have_query;
                        auto v = expect_policy_case(lit_str(".preserveRaw .discard"));
                        if (!v) return core::make_unexpected(v.error());
                        if (v.value()->text.eq({"preserveRaw", 11})) {
                            policy.query = RedirectPolicyQuery::PreserveRaw;
                        } else if (v.value()->text.eq({"discard", 7})) {
                            policy.query = RedirectPolicyQuery::Discard;
                            have_new_selector = true;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        }
                    } else if (name.eq({"date", 4})) {
                        seen = &have_date;
                        auto v = expect_policy_case(lit_str(".current"));
                        if (!v) return core::make_unexpected(v.error());
                        if (!v.value()->text.eq({"current", 7}))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        policy.date = RedirectPolicyDate::Current;
                    } else if (name.eq({"connection", 10})) {
                        seen = &have_connection;
                        auto v = expect_policy_case(lit_str(".close"));
                        if (!v) return core::make_unexpected(v.error());
                        if (!v.value()->text.eq({"close", 5}))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        policy.connection = RedirectPolicyConnection::Close;
                    } else if (name.eq({"header_order", 12})) {
                        seen = &have_header_order;
                        have_new_selector = true;
                        auto v = expect_policy_case(
                            lit_str(".locationThenConnection .connectionThenLocation"));
                        if (!v) return core::make_unexpected(v.error());
                        if (v.value()->text.eq({"locationThenConnection", 22})) {
                            policy.header_order = RedirectPolicyHeaderOrder::LocationThenConnection;
                        } else if (v.value()->text.eq({"connectionThenLocation", 22})) {
                            policy.header_order = RedirectPolicyHeaderOrder::ConnectionThenLocation;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                        }
                    } else if (name.eq({"status", 6})) {
                        seen = &have_status;
                        auto v = expect(TokenType::IntLit);
                        if (!v) return core::make_unexpected(v.error());
                        auto status = parse_status_i32(*v.value());
                        if (!status || status.value() < 300 || status.value() > 399 ||
                            !range_int(status.value()).to(&policy.status_code))
                            return frontend_error(FrontendError::InvalidStatusCode,
                                                  span_from(*v.value()),
                                                  v.value()->text);
                    } else if (name.eq({"reason", 6})) {
                        seen = &have_reason;
                        auto v = expect(TokenType::StringLit);
                        if (!v) return core::make_unexpected(v.error());
                        policy.reason = v.value()->text;
                    } else if (name.eq({"server", 6})) {
                        seen = &have_server;
                        auto v = expect(TokenType::StringLit);
                        if (!v) return core::make_unexpected(v.error());
                        policy.server = v.value()->text;
                    } else if (name.eq({"content_type", 12})) {
                        seen = &have_content_type;
                        auto v = expect(TokenType::StringLit);
                        if (!v) return core::make_unexpected(v.error());
                        policy.content_type = v.value()->text;
                    } else if (name.eq({"static_authority", 16})) {
                        seen = &have_static_authority;
                        have_new_selector = true;
                        auto v = expect(TokenType::StringLit);
                        if (!v) return core::make_unexpected(v.error());
                        policy.static_authority = v.value()->text;
                    } else if (name.eq({"target_path", 11})) {
                        seen = &have_target_path;
                        auto v = expect(TokenType::StringLit);
                        if (!v) return core::make_unexpected(v.error());
                        policy.target_path = v.value()->text;
                    } else if (name.eq({"body", 4})) {
                        seen = &have_body;
                        auto v = parse_redirect_body_literal();
                        if (!v) return core::make_unexpected(v.error());
                        policy.body = v.value();
                    } else {
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), name);
                    }
                    if (*seen)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), name);
                    *seen = true;
                    if (!take(TokenType::Comma)) break;
                    if (cur().type == TokenType::RBrace) break;
                }
                auto rbrace = expect(TokenType::RBrace);
                if (!rbrace) return core::make_unexpected(rbrace.error());
                const bool complete_fixed_source =
                    have_new_selector && have_static_authority && have_header_order &&
                    policy.authority == RedirectPolicyAuthority::Static &&
                    policy.port == RedirectPolicyPort::Omit &&
                    policy.query == RedirectPolicyQuery::Discard &&
                    policy.header_order == RedirectPolicyHeaderOrder::ConnectionThenLocation;
                if (!have_scheme || !have_authority || !have_port || !have_path || !have_query ||
                    !have_date || !have_connection || !have_status || !have_reason ||
                    !have_server || !have_content_type || !have_target_path || !have_body ||
                    (have_new_selector && !complete_fixed_source) ||
                    !redirect_policy_spec_valid(policy))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*rbrace.value()),
                                          lit_str("redirect"));
                const u32 policy_count_before = file->redirect_policies.len;
                const u16 policy_id = file->add_redirect_policy(policy);
                if (policy_id == 0)
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*lparen.value()),
                                          lit_str("redirect"));
                // The table reuses an equivalent policy, but its decoded body
                // was provisional and must not consume pool capacity.
                if (policy_id <= policy_count_before) transaction.discard_provisional_body();
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                transaction.commit();
                stmt.kind = AstStmtKind::Redirect;
                stmt.redirect_policy_id = policy_id;
                stmt.has_redirect_policy = true;
                stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return stmt;
            }

            // Peek for the forward builder. `forward` is a keyword, so
            // `return forward(<name>)` is unambiguous. Analyze later
            // resolves the ident to an upstream_index; the RIR layer
            // already has RetForward wired, so we just populate the
            // AstStatement here with ForwardUpstream kind + name.
            if (take(TokenType::KwForward)) {
                auto lparen = expect(TokenType::LParen);
                if (!lparen) return core::make_unexpected(lparen.error());
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                stmt.kind = AstStmtKind::ForwardUpstream;
                stmt.name = name.value()->text;
                // Named arguments after the upstream name; load_balance is required.
                // Optional set_path: "<StringLit>"  — rewrite the outbound request path.
                // Each at most once; analyze/lowering emits ReqSetPath.
                while (take(TokenType::Comma)) {
                    auto kw = expect(TokenType::Ident);
                    if (!kw) return core::make_unexpected(kw.error());
                    const Str kw_text = kw.value()->text;
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    if (kw_text.eq({"load_balance", 12})) {
                        if (stmt.forward_load_balance.policy != LoadBalancePolicy::None)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        auto value = expect_policy_case(
                            lit_str(".roundRobin .leastRequests .consistentHash"));
                        if (!value) return core::make_unexpected(value.error());
                        if (value.value()->text.eq({"roundRobin", 10}))
                            stmt.forward_load_balance.policy = LoadBalancePolicy::RoundRobin;
                        else if (value.value()->text.eq({"leastRequests", 13}))
                            stmt.forward_load_balance.policy = LoadBalancePolicy::LeastRequests;
                        else if (value.value()->text.eq({"consistentHash", 14}))
                            stmt.forward_load_balance.policy = LoadBalancePolicy::ConsistentHash;
                        else
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*value.value()),
                                                  value.value()->text);
                    } else if (kw_text.eq(lit_str("backend"))) {
                        if (stmt.forward_load_balance.policy != LoadBalancePolicy::None ||
                            stmt.forward_hash_key != nullptr)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        stmt.forward_load_balance.policy = LoadBalancePolicy::ExplicitBackend;
                        auto expr = parse_expr();
                        if (!expr) return core::make_unexpected(expr.error());
                        auto owned = alloc_expr(expr.value());
                        if (!owned) return core::make_unexpected(owned.error());
                        stmt.forward_hash_key = owned.value();
                    } else if (kw_text.eq({"hash_key", 8}) || kw_text.eq({"hash_seed", 9})) {
                        auto*& slot = kw_text.eq({"hash_key", 8}) ? stmt.forward_hash_key
                                                                  : stmt.forward_hash_seed;
                        if (slot)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*kw.value()),
                                                  lit_str("duplicate hash argument"));
                        auto expr = parse_expr();
                        if (!expr) return core::make_unexpected(expr.error());
                        auto owned = alloc_expr(expr.value());
                        if (!owned) return core::make_unexpected(owned.error());
                        slot = owned.value();
                    } else if (kw_text.eq({"response_read_timeout", 21})) {
                        if (stmt.has_forward_response_read_timeout)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        auto value = expect(TokenType::DurLit);
                        if (!value) return core::make_unexpected(value.error());
                        u8 seconds = 0;
                        if (!dur_lit_to_exact_response_read_seconds(value.value()->text, &seconds))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*value.value()),
                                                  value.value()->text);
                        stmt.forward_response_read_timeout_seconds = seconds;
                        stmt.has_forward_response_read_timeout = true;
                    } else if (kw_text.eq({"response_buffering", 18})) {
                        if (stmt.has_forward_response_buffering)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        auto value = expect_policy_case(lit_str(".completeContentLength .bounded"));
                        if (!value) return core::make_unexpected(value.error());
                        if (value.value()->text.eq({"completeContentLength", 21})) {
                            stmt.forward_response_buffering =
                                ForwardResponseBufferingMode::CompleteContentLength;
                        } else if (value.value()->text.eq({"bounded", 7})) {
                            stmt.forward_response_buffering = ForwardResponseBufferingMode::Bounded;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*value.value()),
                                                  value.value()->text);
                        }
                        stmt.has_forward_response_buffering = true;
                    } else if (kw_text.eq({"request_policy", 14})) {
                        if (stmt.has_forward_request_policy)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        if (stmt.has_forward_set_path || stmt.has_forward_set_body ||
                            stmt.forward_set_headers.len != 0)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        if (cur().type == TokenType::RBrace)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(cur()), kw_text);
                        bool have_version = false;
                        bool have_host = false;
                        bool have_connection = false;
                        bool have_strip_headers = false;
                        bool have_content_length_position = false;
                        bool have_retained_header_value = false;
                        bool retained_header_value_trim_sp_preserve_htab = false;
                        bool have_header_names = false;
                        bool have_forwarded_proto = false;
                        bool connection_forwarded_proto = false;
                        bool host_preserve = false;
                        bool strip_found[6] = {};
                        while (true) {
                            auto field = expect(TokenType::Ident);
                            if (!field) return core::make_unexpected(field.error());
                            const Str field_name = field.value()->text;
                            auto fcolon = expect(TokenType::Colon);
                            if (!fcolon) return core::make_unexpected(fcolon.error());
                            bool* seen = nullptr;
                            if (field_name.eq({"version", 7})) {
                                seen = &have_version;
                                auto value = expect_policy_case(lit_str(".http11"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"http11", 6}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                            } else if (field_name.eq({"host", 4})) {
                                seen = &have_host;
                                auto value = expect_policy_case(lit_str(".preserve .upstream"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (v.eq({"preserve", 8})) {
                                    host_preserve = true;
                                } else if (!v.eq({"upstream", 8})) {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                }
                            } else if (field_name.eq({"connection", 10})) {
                                seen = &have_connection;
                                auto value = expect_policy_case(lit_str(".omit"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"omit", 4}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                            } else if (field_name.eq({"header_names", 12})) {
                                seen = &have_header_names;
                                auto value = expect_policy_case(lit_str(".lowercase"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"lowercase", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                            } else if (field_name.eq({"forwarded_proto", 15})) {
                                seen = &have_forwarded_proto;
                                auto value = expect_policy_case(lit_str(".http .connection"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                connection_forwarded_proto = v.eq({"connection", 10});
                                if (!v.eq({"http", 4}) && !connection_forwarded_proto)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                            } else if (field_name.eq({"content_length_position", 23})) {
                                seen = &have_content_length_position;
                                auto value = expect_policy_case(lit_str(".afterHost"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"afterHost", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                            } else if (field_name.eq({"retained_header_value", 21})) {
                                seen = &have_retained_header_value;
                                auto value = expect_policy_case(lit_str(".trimSpPreserveHtab"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"trimSpPreserveHtab", 18}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                retained_header_value_trim_sp_preserve_htab = true;
                            } else if (field_name.eq({"strip_headers", 13})) {
                                seen = &have_strip_headers;
                                auto lbracket = expect(TokenType::LBracket);
                                if (!lbracket) return core::make_unexpected(lbracket.error());
                                // The 6th name (Proxy-Connection) is gated by
                                // `host: .preserve`; validated once the full
                                // object (and thus the host mode) is known, at
                                // the closing brace below.
                                static constexpr Str kStrip[] = {lit_str("connection"),
                                                                 lit_str("keepAlive"),
                                                                 lit_str("te"),
                                                                 lit_str("expect"),
                                                                 lit_str("upgrade"),
                                                                 lit_str("proxyConnection")};
                                if (cur().type == TokenType::RBracket)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(cur()),
                                                          field_name);
                                while (true) {
                                    auto item = expect_policy_case(
                                        lit_str(".connection .keepAlive .te .expect .upgrade "
                                                ".proxyConnection"));
                                    if (!item) return core::make_unexpected(item.error());
                                    u32 match = 6;
                                    for (u32 si = 0; si < 6; si++) {
                                        if (item.value()->text.eq(kStrip[si])) {
                                            match = si;
                                            break;
                                        }
                                    }
                                    if (match == 6 || strip_found[match])
                                        return frontend_error(FrontendError::UnsupportedSyntax,
                                                              span_from(*item.value()),
                                                              item.value()->text);
                                    strip_found[match] = true;
                                    if (!take(TokenType::Comma)) break;
                                    if (cur().type == TokenType::RBracket) break;
                                }
                                auto rbracket = expect(TokenType::RBracket);
                                if (!rbracket) return core::make_unexpected(rbracket.error());
                            } else {
                                // The strip list is the only non-scalar field.
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            if (*seen) {
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            *seen = true;
                            if (!take(TokenType::Comma)) break;
                            if (cur().type == TokenType::RBrace) break;
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                        if (!have_version || !have_host || !have_connection || !have_strip_headers)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        if (have_content_length_position && have_retained_header_value)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        // `host: .preserve` is the only Envoy H1 combination:
                        // header_names + forwarded_proto + the full six-name
                        // strip list (including Proxy-Connection) are all
                        // required, and the upstream-only fields are rejected.
                        // `host: .upstream` keeps today's closed contract:
                        // header_names/forwarded_proto/Proxy-Connection are
                        // rejected and exactly the original five strip names
                        // are required.
                        if (host_preserve) {
                            if (!have_header_names || !have_forwarded_proto ||
                                have_content_length_position || have_retained_header_value ||
                                !strip_found[0] || !strip_found[1] || !strip_found[2] ||
                                !strip_found[3] || !strip_found[4] || !strip_found[5])
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*rbrace.value()),
                                                      kw_text);
                        } else if (have_header_names || have_forwarded_proto || strip_found[5] ||
                                   !strip_found[0] || !strip_found[1] || !strip_found[2] ||
                                   !strip_found[3] || !strip_found[4]) {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        }
                        stmt.forward_request_policy_id = std::to_underlying(
                            host_preserve && connection_forwarded_proto
                                ? RequestPolicyId::Http11PreserveHostConnectionProto
                            : host_preserve ? RequestPolicyId::Http11PreserveHostLowercase
                            : retained_header_value_trim_sp_preserve_htab
                                ? RequestPolicyId::Http11FixedTrimSpPreserveHtab
                            : have_content_length_position
                                ? RequestPolicyId::Http11FixedStripContentLengthAfterHost
                                : RequestPolicyId::Http11FixedStrip);
                        stmt.has_forward_request_policy = true;
                    } else if (kw_text.eq({"response_policy", 15})) {
                        if (stmt.has_forward_response_policy)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        if (cur().type == TokenType::RBrace)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(cur()), kw_text);
                        ForwardResponsePolicySpec policy{};
                        bool have_version = false;
                        bool have_framing = false;
                        bool have_connection = false;
                        bool have_server = false;
                        bool have_date = false;
                        bool have_hide_headers = false;
                        bool have_head_mode = false;
                        bool have_header_order = false;
                        bool have_header_names = false;
                        bool have_connection_header = false;
                        bool have_status_reason = false;
                        while (true) {
                            auto field = expect(TokenType::Ident);
                            if (!field) return core::make_unexpected(field.error());
                            const Str field_name = field.value()->text;
                            auto fcolon = expect(TokenType::Colon);
                            if (!fcolon) return core::make_unexpected(fcolon.error());
                            bool* seen = nullptr;
                            if (field_name.eq({"version", 7})) {
                                seen = &have_version;
                                auto value = expect_policy_case(lit_str(".http11"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"http11", 6}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.version = ResponsePolicyVersion::Http11;
                            } else if (field_name.eq({"framing", 7})) {
                                seen = &have_framing;
                                auto value = expect_policy_case(lit_str(".contentLength"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"contentLength", 13}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.framing = ResponsePolicyFraming::ContentLength;
                            } else if (field_name.eq({"connection", 10})) {
                                seen = &have_connection;
                                auto value = expect_policy_case(lit_str(".keepAlive .request"));
                                if (!value) return core::make_unexpected(value.error());
                                if (value.value()->text.eq({"keepAlive", 9})) {
                                    policy.connection = ResponsePolicyConnection::KeepAlive;
                                } else if (value.value()->text.eq({"request", 7})) {
                                    policy.connection = ResponsePolicyConnection::Request;
                                } else {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                }
                            } else if (field_name.eq({"server", 6})) {
                                seen = &have_server;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                if (!response_policy_safe_server(value.value()->text))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.server = value.value()->text;
                            } else if (field_name.eq({"date", 4})) {
                                seen = &have_date;
                                auto value =
                                    expect_policy_case(lit_str(".current .preserveOrCurrent"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (v.eq({"current", 7})) {
                                    policy.date = ResponsePolicyDate::Current;
                                } else if (v.eq({"preserveOrCurrent", 17})) {
                                    policy.date = ResponsePolicyDate::PreserveOrCurrent;
                                } else {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                }
                            } else if (field_name.eq({"header_order", 12})) {
                                seen = &have_header_order;
                                auto value = expect_policy_case(lit_str(".upstream"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (v.eq({"upstream", 8})) {
                                    policy.header_order = ResponsePolicyHeaderOrder::Upstream;
                                } else {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                }
                            } else if (field_name.eq({"header_names", 12})) {
                                seen = &have_header_names;
                                auto value = expect_policy_case(lit_str(".lowercase"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"lowercase", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                policy.header_names = ResponsePolicyHeaderNames::Lowercase;
                            } else if (field_name.eq({"connection_header", 17})) {
                                seen = &have_connection_header;
                                auto value = expect_policy_case(lit_str(".closeOnly"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"closeOnly", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                policy.connection_header =
                                    ResponsePolicyConnectionHeader::CloseOnly;
                            } else if (field_name.eq({"status_reason", 13})) {
                                seen = &have_status_reason;
                                auto value = expect_policy_case(lit_str(".canonical"));
                                if (!value) return core::make_unexpected(value.error());
                                const Str v = value.value()->text;
                                if (!v.eq({"canonical", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          v);
                                policy.status_reason = ResponsePolicyStatusReason::Canonical;
                            } else if (field_name.eq({"head_mode", 9})) {
                                seen = &have_head_mode;
                                auto value = expect_policy_case(lit_str(".reject .suppressBody"));
                                if (!value) return core::make_unexpected(value.error());
                                if (value.value()->text.eq({"reject", 6})) {
                                    policy.head_mode = ResponsePolicyHeadMode::Reject;
                                } else if (value.value()->text.eq({"suppressBody", 12})) {
                                    policy.head_mode = ResponsePolicyHeadMode::SuppressBody;
                                } else {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                }
                            } else if (field_name.eq({"hide_headers", 12})) {
                                seen = &have_hide_headers;
                                auto lbracket = expect(TokenType::LBracket);
                                if (!lbracket) return core::make_unexpected(lbracket.error());
                                if (cur().type != TokenType::RBracket) {
                                    while (true) {
                                        auto item = expect(TokenType::StringLit);
                                        if (!item) return core::make_unexpected(item.error());
                                        const Str name = item.value()->text;
                                        if (!response_policy_safe_header_name(name))
                                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                                  span_from(*item.value()),
                                                                  name);
                                        range_int<0, kMaxResponsePolicyHideHeaders> slot;
                                        if (!slot.try_set(policy.hide_header_count))
                                            return frontend_error(FrontendError::TooManyItems,
                                                                  span_from(*item.value()),
                                                                  name);
                                        checked_index_range<kMaxResponsePolicyHideHeaders> prior;
                                        if (!decltype(prior)::try_make(slot.value(), &prior))
                                            return frontend_error(FrontendError::TooManyItems,
                                                                  span_from(*item.value()),
                                                                  name);
                                        for (const auto index : prior) {
                                            const Str previous = index.at(policy.hide_headers);
                                            if (http_header_name_eq_ci(name.ptr,
                                                                       name.len.value(),
                                                                       previous.ptr,
                                                                       previous.len.value()))
                                                return frontend_error(
                                                    FrontendError::UnexpectedToken,
                                                    span_from(*item.value()),
                                                    name);
                                        }
                                        slot.at(policy.hide_headers) = name;
                                        policy.hide_header_count =
                                            (slot + range_constant<1>())
                                                .to<decltype(policy.hide_header_count)>();
                                        if (!take(TokenType::Comma)) break;
                                        if (cur().type == TokenType::RBracket) break;
                                    }
                                }
                                auto rbracket = expect(TokenType::RBracket);
                                if (!rbracket) return core::make_unexpected(rbracket.error());
                            } else {
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            if (*seen) {
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            *seen = true;
                            if (!take(TokenType::Comma)) break;
                            if (cur().type == TokenType::RBrace) break;
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                        if (!have_version || !have_framing || !have_connection || !have_server ||
                            !have_date || !have_hide_headers || !response_policy_spec_valid(policy))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        const u16 policy_id = file->add_response_policy(policy);
                        if (policy_id == 0)
                            return frontend_error(
                                FrontendError::TooManyItems, span_from(*kw.value()), kw_text);
                        stmt.forward_response_policy_id = policy_id;
                        stmt.has_forward_response_policy = true;
                    } else if (kw_text.eq({"failure_policy", 14}) ||
                               kw_text.eq({"timeout_failure_policy", 22})) {
                        const bool is_timeout_policy = kw_text.eq({"timeout_failure_policy", 22});
                        if ((!is_timeout_policy && stmt.has_forward_failure_policy) ||
                            (is_timeout_policy && stmt.has_forward_timeout_failure_policy))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        if (cur().type == TokenType::RBrace)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(cur()), kw_text);
                        ForwardFailurePolicySpec policy{};
                        bool have_version = false;
                        bool have_status = false;
                        bool have_reason = false;
                        bool have_content_type = false;
                        bool have_server = false;
                        bool have_date = false;
                        bool have_connection = false;
                        bool have_body = false;
                        bool have_head_mode = false;
                        bool have_header_names = false;
                        bool have_connection_header = false;
                        bool have_header_order = false;
                        while (true) {
                            auto field = expect(TokenType::Ident);
                            if (!field) return core::make_unexpected(field.error());
                            const Str field_name = field.value()->text;
                            auto fcolon = expect(TokenType::Colon);
                            if (!fcolon) return core::make_unexpected(fcolon.error());
                            bool* seen = nullptr;
                            if (field_name.eq({"version", 7})) {
                                seen = &have_version;
                                auto value = expect_policy_case(lit_str(".http11"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"http11", 6}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.version = ForwardFailurePolicyVersion::Http11;
                            } else if (field_name.eq({"status", 6})) {
                                seen = &have_status;
                                auto value = expect(TokenType::IntLit);
                                if (!value) return core::make_unexpected(value.error());
                                auto status = parse_status_i32(*value.value());
                                if (!status ||
                                    (is_timeout_policy
                                         ? (status.value() < 400 || status.value() > 599)
                                         : (status.value() != 502 && status.value() != 503)) ||
                                    !range_int(status.value()).to(&policy.status_code))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                            } else if (field_name.eq({"reason", 6})) {
                                seen = &have_reason;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                policy.reason = value.value()->text;
                            } else if (field_name.eq({"content_type", 12})) {
                                seen = &have_content_type;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                policy.content_type = value.value()->text;
                            } else if (field_name.eq({"server", 6})) {
                                seen = &have_server;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                policy.server = value.value()->text;
                            } else if (field_name.eq({"date", 4})) {
                                seen = &have_date;
                                auto value = expect_policy_case(lit_str(".current"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"current", 7}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.date = ForwardFailurePolicyDate::Current;
                            } else if (field_name.eq({"connection", 10})) {
                                seen = &have_connection;
                                auto value = expect_policy_case(lit_str(".request"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"request", 7}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.connection = ForwardFailurePolicyConnection::Request;
                            } else if (field_name.eq({"head_mode", 9})) {
                                seen = &have_head_mode;
                                auto value = expect_policy_case(lit_str(".reject .suppressBody"));
                                if (!value) return core::make_unexpected(value.error());
                                if (value.value()->text.eq({"reject", 6})) {
                                    policy.head_mode = FailurePolicyHeadMode::Reject;
                                } else if (value.value()->text.eq({"suppressBody", 12})) {
                                    policy.head_mode = FailurePolicyHeadMode::SuppressBody;
                                } else {
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                }
                            } else if (field_name.eq({"body", 4})) {
                                seen = &have_body;
                                auto value = parse_failure_body_literal();
                                if (!value) return core::make_unexpected(value.error());
                                policy.body = value.value();
                            } else if (field_name.eq({"header_names", 12})) {
                                seen = &have_header_names;
                                auto value = expect_policy_case(lit_str(".lowercase"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"lowercase", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                            } else if (field_name.eq({"connection_header", 17})) {
                                seen = &have_connection_header;
                                auto value = expect_policy_case(lit_str(".closeOnly"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"closeOnly", 9}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                            } else if (field_name.eq({"header_order", 12})) {
                                seen = &have_header_order;
                                auto value = expect_policy_case(lit_str(".lengthTypeDateServer"));
                                if (!value) return core::make_unexpected(value.error());
                                if (!value.value()->text.eq({"lengthTypeDateServer", 20}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*value.value()),
                                                          value.value()->text);
                                policy.header_order =
                                    FailurePolicyHeaderOrder::LengthTypeDateServer;
                            } else {
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            if (*seen)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            *seen = true;
                            if (!take(TokenType::Comma)) break;
                            if (cur().type == TokenType::RBrace) break;
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                        // `header_names`/`connection_header`/`header_order` are optional as
                        // a closed trio, mirroring `local_response` (envoy-pr-plan.md PR5):
                        // any one present requires all three.
                        if ((have_header_names || have_connection_header || have_header_order) &&
                            !(have_header_names && have_connection_header && have_header_order))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        if (!have_version || !have_status || !have_reason || !have_content_type ||
                            !have_server || !have_date || !have_connection || !have_body ||
                            (is_timeout_policy ? !forward_timeout_failure_policy_spec_valid(policy)
                                               : !forward_failure_policy_spec_valid(policy)))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        const u16 policy_id = file->add_failure_policy(policy);
                        if (policy_id == 0)
                            return frontend_error(
                                FrontendError::TooManyItems, span_from(*kw.value()), kw_text);
                        if (is_timeout_policy) {
                            stmt.forward_timeout_failure_policy_id = policy_id;
                            stmt.has_forward_timeout_failure_policy = true;
                        } else {
                            stmt.forward_failure_policy_id = policy_id;
                            stmt.has_forward_failure_policy = true;
                        }
                    } else if (kw_text.eq({"target_transform", 16})) {
                        if (stmt.has_forward_target_transform)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        if (stmt.has_forward_set_path || stmt.has_forward_set_body ||
                            stmt.forward_set_headers.len != 0)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        if (cur().type == TokenType::RBrace)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(cur()), kw_text);
                        ForwardTargetTransformSpec transform{};
                        bool have_strip_prefix = false;
                        bool have_replace_prefix = false;
                        bool have_mode = false;
                        while (true) {
                            auto field = expect(TokenType::Ident);
                            if (!field) return core::make_unexpected(field.error());
                            const Str field_name = field.value()->text;
                            auto fcolon = expect(TokenType::Colon);
                            if (!fcolon) return core::make_unexpected(fcolon.error());
                            bool* seen = nullptr;
                            if (field_name.eq({"mode", 4})) {
                                seen = &have_mode;
                                auto dot = expect(TokenType::Dot);
                                if (!dot) return core::make_unexpected(dot.error());
                                auto mode = expect(TokenType::Ident);
                                if (!mode) return core::make_unexpected(mode.error());
                                if (mode.value()->text.eq({"rawPrefix", 9}))
                                    transform.mode = ForwardTargetTransformMode::RawPrefix;
                                else if (mode.value()->text.eq({"normalizedPrefix", 16}))
                                    transform.mode = ForwardTargetTransformMode::NormalizedPrefix;
                                else if (!mode.value()->text.eq({"cleanPrefix", 11}))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*mode.value()),
                                                          mode.value()->text);
                            } else if (field_name.eq({"strip_prefix", 12})) {
                                seen = &have_strip_prefix;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                transform.strip_prefix = value.value()->text;
                            } else if (field_name.eq({"replace_prefix", 14})) {
                                seen = &have_replace_prefix;
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                transform.replace_prefix = value.value()->text;
                            } else {
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            }
                            if (*seen)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*field.value()),
                                                      field_name);
                            *seen = true;
                            if (!take(TokenType::Comma)) break;
                            if (cur().type == TokenType::RBrace) break;
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                        if (!have_strip_prefix || !have_replace_prefix ||
                            !forward_target_transform_spec_valid(transform))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*rbrace.value()),
                                                  kw_text);
                        stmt.forward_target_transform = transform;
                        stmt.has_forward_target_transform = true;
                    } else if (kw_text.eq({"set_path", 8})) {
                        if (stmt.has_forward_set_path)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        if (stmt.has_forward_target_transform)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                        auto value = parse_expr();
                        if (!value) return core::make_unexpected(value.error());
                        if (value->kind == AstExprKind::StrLit) {
                            stmt.forward_set_path = value->str_value;
                        } else {
                            auto owned = alloc_expr(value.value());
                            if (!owned) return core::make_unexpected(owned.error());
                            stmt.forward_set_path_expr = owned.value();
                        }
                        stmt.has_forward_set_path = true;
                    } else if (kw_text.eq({"set_body", 8})) {
                        if (stmt.has_forward_set_body)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        if (stmt.has_forward_target_transform)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                        auto value = parse_expr();
                        if (!value) return core::make_unexpected(value.error());
                        if (value->kind == AstExprKind::StrLit) {
                            stmt.forward_set_body = value->str_value;
                        } else {
                            auto owned = alloc_expr(value.value());
                            if (!owned) return core::make_unexpected(owned.error());
                            stmt.forward_set_body_expr = owned.value();
                        }
                        stmt.has_forward_set_body = true;
                    } else if (kw_text.eq({"set_header", 10})) {
                        // set_header: { "Name": "Value", ... } — request-header
                        // overrides applied to the outbound proxied request. Same
                        // dict grammar + validation as response(headers:).
                        if (stmt.forward_set_headers.len != 0)
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        if (stmt.has_forward_target_transform)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        if (cur().type == TokenType::RBrace)  // empty dict → omit the kwarg
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(cur()));
                        while (true) {
                            auto key_tok = expect(TokenType::StringLit);
                            if (!key_tok) return core::make_unexpected(key_tok.error());
                            auto kcolon = expect(TokenType::Colon);
                            if (!kcolon) return core::make_unexpected(kcolon.error());
                            auto val_tok = expect(TokenType::StringLit);
                            if (!val_tok) return core::make_unexpected(val_tok.error());
                            AstHeaderKV pair{key_tok.value()->text, val_tok.value()->text};
                            // Reuse the shared validator: tchar key, control-free
                            // value, and the framing names (Content-Length /
                            // Transfer-Encoding / Connection) reserved — those are
                            // runtime-managed for requests too.
                            const auto vr = validate_response_header(
                                pair.key.ptr, pair.key.len, pair.value.ptr, pair.value.len);
                            if (vr != HttpHeaderValidation::Ok) {
                                const bool is_value_err =
                                    vr == HttpHeaderValidation::InvalidValueChar;
                                const Token& where =
                                    is_value_err ? *val_tok.value() : *key_tok.value();
                                const Str detail = is_value_err ? pair.value : pair.key;
                                return frontend_error(
                                    FrontendError::UnsupportedSyntax, span_from(where), detail);
                            }
                            for (u32 i = 0; i < stmt.forward_set_headers.len; i++) {
                                if (http_header_name_eq_ci(
                                        stmt.forward_set_headers[i].key.ptr,
                                        stmt.forward_set_headers[i].key.len.value(),
                                        pair.key.ptr,
                                        pair.key.len.value())) {
                                    return frontend_error(FrontendError::UnexpectedToken,
                                                          span_from(*key_tok.value()),
                                                          pair.key);
                                }
                            }
                            if (!stmt.forward_set_headers.push(pair))
                                return frontend_error(FrontendError::TooManyItems,
                                                      span_from(*key_tok.value()));
                            if (!take(TokenType::Comma)) break;
                            if (cur().type == TokenType::RBrace) break;  // trailing comma
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                    } else {
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                    }
                    if ((stmt.has_forward_request_policy || stmt.has_forward_target_transform) &&
                        (stmt.has_forward_set_path || stmt.has_forward_set_body ||
                         stmt.forward_set_headers.len != 0))
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, span_from(*kw.value()), kw_text);
                }
                if (stmt.forward_load_balance.policy == LoadBalancePolicy::None)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(start),
                                          lit_str("forward requires load_balance: .roundRobin, "
                                                  ".leastRequests, .consistentHash or backend: N"));
                if (stmt.forward_load_balance.policy == LoadBalancePolicy::ExplicitBackend) {
                    if (!stmt.forward_hash_key || stmt.forward_hash_seed)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(start),
                                              lit_str("backend: cannot be combined with hash "
                                                      "arguments"));
                } else if ((stmt.forward_load_balance.policy == LoadBalancePolicy::ConsistentHash)
                               ? (!stmt.forward_hash_key || !stmt.forward_hash_seed)
                               : (stmt.forward_hash_key || stmt.forward_hash_seed))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(start),
                                          lit_str("consistentHash requires hash_key and hash_seed; "
                                                  "other policies forbid them"));
                if (stmt.has_forward_timeout_failure_policy &&
                    (!stmt.has_forward_response_policy || !stmt.has_forward_failure_policy))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        span_from(start),
                        lit_str(
                            "timeout_failure_policy requires response_policy and failure_policy"));
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return stmt;
            }

            // `return websocket(<name>)` — proxy to a WebSocket upstream. Recognized
            // CONTEXTUALLY (ident text `websocket` followed by `(`), not via a reserved
            // keyword, so `.websocket` variant literals and identifiers named `websocket`
            // still parse — mirrors how `response` is handled. Phase 0 lowers to the SAME
            // ForwardUpstream terminator as `forward`: the runtime auto-establishes the
            // full-duplex passthrough tunnel when the client requested an Upgrade and the
            // upstream answers 101 (a non-upgrade request just proxies normally, so the
            // route is safe with no edge guard). Terminate mode uses the contextual
            // `{ message in ... }` trailing block parsed below.
            // NOTE: for now `websocket(x)` is indistinguishable from `forward(x)` after
            // parse — the keyword is intent/documentation only. A distinct WS-only route
            // marker is a later phase if "a forward that must NOT tunnel" is ever needed.
            if (cur().type == TokenType::Ident && cur().text.eq({"websocket", 9}) &&
                peek().type == TokenType::LParen) {
#if RUT_ENABLE_WEBSOCKET
                advance();  // consume `websocket`
                auto lparen = expect(TokenType::LParen);
                if (!lparen) return core::make_unexpected(lparen.error());
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                // Optional `, maxMessageSize: <IntLit><b|kb|mb|gb>` — the per-message reassembly
                // cap for terminate mode. ByteSize lexes as IntLit + a separate unit Ident
                // (mirrors @throttle's bandwidth parse). Only meaningful with a message-handler
                // block (terminate); rejected on the bare passthrough form below.
                i64 ws_max_size = 0;
                bool ws_has_subprotocol = false;
                while (cur().type == TokenType::Comma) {
                    advance();  // consume `,`
                    auto kw = expect(TokenType::Ident);
                    if (!kw) return core::make_unexpected(kw.error());
                    if (kw.value()->text.eq({"subprotocol", 11})) {
                        if (ws_has_subprotocol)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(start));
                        if (!expect(TokenType::Colon))
                            return frontend_error(FrontendError::UnexpectedToken, span_from(start));
                        auto value = expect(TokenType::StringLit);
                        if (!value) return core::make_unexpected(value.error());
                        ws_has_subprotocol = true;
                        stmt.ws_subprotocol = value.value()->text;
                        stmt.ws_subprotocol_span = span_from(*value.value());
                        continue;
                    }
                    if (ws_max_size != 0 || !kw.value()->text.eq({"maxMessageSize", 14}))
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                    if (!expect(TokenType::Colon))
                        return frontend_error(FrontendError::UnexpectedToken, span_from(start));
                    auto num = expect(TokenType::IntLit);
                    if (!num) return core::make_unexpected(num.error());
                    auto parsed_amount = parse_integer_literal<INT64_MAX>(*num.value());
                    if (!parsed_amount) return core::make_unexpected(parsed_amount.error());
                    const u64 kAmount = parsed_amount.value().to_u64();
                    auto unit = expect(TokenType::Ident);
                    if (!unit) return core::make_unexpected(unit.error());
                    const Str u = unit.value()->text;
                    u64 mult = 0;
                    if (u.eq({"b", 1}))
                        mult = 1;
                    else if (u.eq({"kb", 2}))
                        mult = 1024;
                    else if (u.eq({"mb", 2}))
                        mult = 1024ull * 1024;
                    else if (u.eq({"gb", 2}))
                        mult = 1024ull * 1024 * 1024;
                    else
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, span_from(start), u);
                    u64 bytes = 0;
                    if (mul_overflow(kAmount, mult, &bytes) || bytes == 0)
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                    if (bytes > range_constant<kWsMaxMessageCapacity>().to_u64()) {
                        const Span kValueSpan{num.value()->start,
                                              unit.value()->end,
                                              num.value()->line,
                                              num.value()->col};
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, kValueSpan, kWsMaxMessageSizeDetail);
                    }
                    range_int<1, kWsMaxMessageCapacity + 1> size;
                    if (!size.try_set(bytes))
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                    ws_max_size = size.value();
                }
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                stmt.name = name.value()->text;
                stmt.ws_max_message_size = ws_max_size;
                // A trailing `{ name in ... }` block makes this TERMINATE mode (the gateway
                // parses/inspects each message); a bare `websocket(x)` stays the passthrough
                // ForwardUpstream tunnel. The block is the per-message handler; its
                // body is stored on then_stmt (reused like For) and parsed with message
                // verdict statements in addition to ordinary let bindings.
                if (cur().type == TokenType::LBrace) {
                    auto lbrace = expect(TokenType::LBrace);
                    if (!lbrace) return core::make_unexpected(lbrace.error());
                    if (cur().type != TokenType::Ident)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(cur()),
                                              kWsTrailingBlockDetail);
                    stmt.ws_parameter_name = cur().text;
                    advance();  // consume the callback parameter
                    if (cur().type != TokenType::KwIn)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(cur()),
                                              kWsTrailingBlockDetail);
                    advance();  // consume `in`
                    auto body = parse_ws_message_body(*lbrace.value());
                    if (!body) return core::make_unexpected(body.error());
                    auto body_ptr = alloc_stmt(body.value());
                    if (!body_ptr) return core::make_unexpected(body_ptr.error());
                    stmt.kind = AstStmtKind::WsTerminate;
                    stmt.then_stmt = body_ptr.value();
                    stmt.span = Span{start.start, body.value().span.end, start.line, start.col};
                    while (cur().type == TokenType::Ident && peek().type == TokenType::Colon) {
                        const bool kOpen = cur().text.eq(lit_str("onOpen"));
                        const bool kClose = cur().text.eq(lit_str("onClose"));
                        if ((!kOpen && !kClose) || (kOpen ? stmt.ws_open_body : stmt.ws_close_body))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(cur()));
                        advance<2>();
                        auto brace = expect(TokenType::LBrace);
                        if (!brace) return core::make_unexpected(brace.error());
                        auto parameter = expect(TokenType::Ident);
                        if (!parameter) return core::make_unexpected(parameter.error());
                        auto in = expect(TokenType::KwIn);
                        if (!in) return core::make_unexpected(in.error());
                        const bool kSaved = ws_lifecycle_body;
                        ws_lifecycle_body = true;
                        auto hook = parse_ws_message_body(*brace.value());
                        ws_lifecycle_body = kSaved;
                        if (!hook) return core::make_unexpected(hook.error());
                        auto hook_ptr = alloc_stmt(hook.value());
                        if (!hook_ptr) return core::make_unexpected(hook_ptr.error());
                        if (kOpen) {
                            stmt.ws_open_body = hook_ptr.value();
                            stmt.ws_open_parameter = parameter.value()->text;
                        } else {
                            stmt.ws_close_body = hook_ptr.value();
                            stmt.ws_close_parameter = parameter.value()->text;
                        }
                        stmt.span.end = hook->span.end;
                    }
                    return stmt;
                }
                // Passthrough form (no block): maxMessageSize only governs terminate-mode
                // reassembly, so it's meaningless here — reject rather than silently ignore it.
                if (ws_max_size != 0 || ws_has_subprotocol)
                    return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                stmt.kind = AstStmtKind::ForwardUpstream;
                stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return stmt;
#else
                // WebSocket tunnel support is compiled out (RUT_ENABLE_WEBSOCKET=0): the
                // runtime has no 101/tunnel path, so reject `websocket(...)` at compile
                // time rather than silently lowering it to a plain forward that can never
                // establish the full-duplex tunnel.
                return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
#endif
            }

            // Contextual test payload builder; no globally reserved keyword.
            if (cur().type == TokenType::Ident && cur().text.eq({"workload", 8}) &&
                peek().type == TokenType::LParen) {
                advance();
                auto open = expect(TokenType::LParen);
                if (!open) return core::make_unexpected(open.error());
                auto label = expect(TokenType::Ident);
                if (!label) return core::make_unexpected(label.error());
                if (!label.value()->text.eq({"bytes", 5}))
                    return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                auto colon = expect(TokenType::Colon);
                if (!colon) return core::make_unexpected(colon.error());
                auto count = expect(TokenType::IntLit);
                if (!count) return core::make_unexpected(count.error());
                auto parsed = parse_status_i32(*count.value());
                if (!parsed) return core::make_unexpected(parsed.error());
                range_int<1, 1048577> bytes;
                if (!bytes.try_set(parsed.value()))
                    return frontend_error(FrontendError::InvalidInteger, span_from(start));
                auto close = expect(TokenType::RParen);
                if (!close) return core::make_unexpected(close.error());
                stmt.status_code = 200;
                stmt.workload_body_bytes = bytes.to<u32>();
                stmt.response_headers.push(
                    {{"Content-Type", 12}, {"application/octet-stream", 24}});
                stmt.span = Span{start.start, close.value()->end, start.line, start.col};
                return stmt;
            }

            // Peek for the response builder. We recognise `response`
            // by the literal identifier text; no dedicated keyword yet
            // because `response` is also a valid identifier elsewhere.
            const Token& candidate = cur();
            const bool is_builder = candidate.type == TokenType::Ident &&
                                    candidate.text.eq({"response", 8}) &&
                                    peek().type == TokenType::LParen;
            if (is_builder) {
                advance();  // consume `response`
                auto lparen = expect(TokenType::LParen);
                if (!lparen) return core::make_unexpected(lparen.error());
                if (cur().type == TokenType::Ident) {
                    stmt.name = cur().text;
                    stmt.status_code = 0;
                    stmt.returns_response_local = false;
                    advance();
                } else {
                    auto status = expect(TokenType::IntLit);
                    if (!status) return core::make_unexpected(status.error());
                    auto parsed = parse_status_i32(*status.value());
                    if (!parsed) return core::make_unexpected(parsed.error());
                    if (!range_int(parsed.value()).to(&stmt.status_code))
                        return frontend_error(FrontendError::InvalidStatusCode,
                                              span_from(*status.value()),
                                              status.value()->text);
                }
                // Optional kwargs: `body: "<StringLit>"` and/or
                // `headers: { "K": "V", ... }`. Any order, each at
                // most once. An explicit empty dict (`headers: {}`) is
                // a parse error — write no kwarg instead.
                bool seen_headers = false;
                while (take(TokenType::Comma)) {
                    auto kw = expect(TokenType::Ident);
                    if (!kw) return core::make_unexpected(kw.error());
                    const Str kw_text = kw.value()->text;
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    if (kw_text.eq({"body", 4})) {
                        if (stmt.has_response_body) {
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        }
                        if (cur().type == TokenType::Ident && cur().text.eq({"b", 1}) &&
                            peek().type == TokenType::StringLit) {
                            auto body = parse_response_body_literal();
                            if (!body) return core::make_unexpected(body.error());
                            stmt.response_body = body.value();
                        } else if (cur().type == TokenType::Ident) {
                            stmt.response_body_local = cur().text;
                            advance();
                        } else {
                            auto body_tok = expect(TokenType::StringLit);
                            if (!body_tok) return core::make_unexpected(body_tok.error());
                            // Lexer strips the surrounding quotes but keeps the
                            // raw spelling; `b"..."` is the exact-byte form.
                            stmt.response_body = body_tok.value()->text;
                        }
                        stmt.has_response_body = true;
                    } else if (kw_text.eq({"headers", 7})) {
                        if (seen_headers) {
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                        }
                        seen_headers = true;
                        auto lbrace = expect(TokenType::LBrace);
                        if (!lbrace) return core::make_unexpected(lbrace.error());
                        // Empty dict is rejected — omit the kwarg
                        // instead to express "no custom headers".
                        if (cur().type == TokenType::RBrace) {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(cur()));
                        }
                        while (true) {
                            Token key_span_tok = cur();
                            Str resolved_key{};
                            if (take(TokenType::Dot)) {
                                auto case_tok = expect(TokenType::Ident);
                                if (!case_tok) return core::make_unexpected(case_tok.error());
                                key_span_tok = *case_tok.value();
                                if (!resolve_http_response_header_case(case_tok.value()->text,
                                                                       &resolved_key))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(key_span_tok),
                                                          case_tok.value()->text);
                            } else {
                                auto key_tok = expect(TokenType::StringLit);
                                if (!key_tok) return core::make_unexpected(key_tok.error());
                                key_span_tok = *key_tok.value();
                                resolved_key = key_tok.value()->text;
                            }
                            auto kcolon = expect(TokenType::Colon);
                            if (!kcolon) return core::make_unexpected(kcolon.error());
                            Token val_span_tok = cur();
                            Str resolved_val{};
                            if (take(TokenType::Dot)) {
                                auto case_tok = expect(TokenType::Ident);
                                if (!case_tok) return core::make_unexpected(case_tok.error());
                                val_span_tok = *case_tok.value();
                                if (!http_header_name_is_content_type(resolved_key) ||
                                    !resolve_http_content_type_case(case_tok.value()->text,
                                                                    &resolved_val))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(val_span_tok),
                                                          case_tok.value()->text);
                            } else {
                                auto val_tok = expect(TokenType::StringLit);
                                if (!val_tok) return core::make_unexpected(val_tok.error());
                                val_span_tok = *val_tok.value();
                                resolved_val = val_tok.value()->text;
                            }
                            AstHeaderKV pair{resolved_key, resolved_val};
                            // Delegate byte-level validation to the
                            // shared HTTP header validator so the
                            // compiler and the runtime's public
                            // add_response_header_set apply identical
                            // rules (HTTP tchar grammar on keys,
                            // control-char reject on values,
                            // framing/hop-by-hop names reserved).
                            const auto result = validate_response_header(
                                pair.key.ptr, pair.key.len, pair.value.ptr, pair.value.len);
                            if (result != HttpHeaderValidation::Ok) {
                                // Point the span at the offending
                                // token: value-specific failures go
                                // to val_span_tok so the error message
                                // highlights the bad value, not the
                                // key. Key-side failures (empty,
                                // invalid char, reserved name) keep
                                // the key-token span and detail.
                                const bool is_value_err =
                                    result == HttpHeaderValidation::InvalidValueChar;
                                const Token& where = is_value_err ? val_span_tok : key_span_tok;
                                const Str detail = is_value_err ? pair.value : pair.key;
                                return frontend_error(
                                    FrontendError::UnsupportedSyntax, span_from(where), detail);
                            }
                            // Reject duplicate keys (case-insensitive
                            // per HTTP) so { "X": "1", "x": "2" } is a
                            // parse error instead of emitting two
                            // contradictory singletons.
                            for (u32 i = 0; i < stmt.response_headers.len; i++) {
                                if (http_header_name_eq_ci(stmt.response_headers[i].key.ptr,
                                                           stmt.response_headers[i].key.len.value(),
                                                           pair.key.ptr,
                                                           pair.key.len.value())) {
                                    return frontend_error(FrontendError::UnexpectedToken,
                                                          span_from(key_span_tok),
                                                          pair.key);
                                }
                            }
                            if (!stmt.response_headers.push(pair)) {
                                return frontend_error(FrontendError::TooManyItems,
                                                      span_from(key_span_tok));
                            }
                            if (!take(TokenType::Comma)) break;
                            // Trailing comma before `}` is allowed.
                            if (cur().type == TokenType::RBrace) break;
                        }
                        auto rbrace = expect(TokenType::RBrace);
                        if (!rbrace) return core::make_unexpected(rbrace.error());
                    } else {
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*kw.value()), kw_text);
                    }
                }
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return stmt;
            }

            // Response builder local: `return resp`. Analyze verifies that the
            // identifier was initialized by `response(status)` and folds its
            // bounded header mutations into the ReturnStatus terminator.
            if (cur().type == TokenType::Ident) {
                const Token response_local = cur();
                advance();
                stmt.name = response_local.text;
                stmt.returns_response_local = true;
                stmt.span = Span{start.start, response_local.end, start.line, start.col};
                return stmt;
            }

            // Legacy `return <IntLit>`.
            auto status = expect(TokenType::IntLit);
            if (!status) return core::make_unexpected(status.error());
            auto parsed = parse_status_i32(*status.value());
            if (!parsed) return core::make_unexpected(parsed.error());
            if (!range_int(parsed.value()).to(&stmt.status_code))
                return frontend_error(FrontendError::InvalidStatusCode,
                                      span_from(*status.value()),
                                      status.value()->text);
            stmt.span = Span{start.start, status.value()->end, start.line, start.col};
            return stmt;
        }
        if (take(TokenType::KwWait)) {
            if (cur().type == TokenType::Ident && cur().text.eq({"any", 3}) &&
                peek().type == TokenType::LBrace) {
                const Token any_tok = cur();
                advance();
                auto lbrace = expect(TokenType::LBrace);
                if (!lbrace) return core::make_unexpected(lbrace.error());
                AstStatement stmt{};
                stmt.kind = AstStmtKind::WaitAny;
                stmt.span = Span{start.start, any_tok.end, start.line, start.col};
                while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                    AstStatement::MatchArm arm{};
                    arm.span = span_from(cur());
                    if (cur().type == TokenType::Ident && peek().type == TokenType::Eq) {
                        const Token bind_tok = cur();
                        advance<2>();
                        arm.bind_value = true;
                        arm.bind_name = bind_tok.text;
                    }
                    auto event = parse_expr();
                    if (!event) return core::make_unexpected(event.error());
                    auto event_ptr = alloc_expr(event.value());
                    if (!event_ptr) return core::make_unexpected(event_ptr.error());
                    arm.pattern = event_ptr.value();
                    auto arrow = expect(TokenType::Arrow);
                    if (!arrow) return core::make_unexpected(arrow.error());
                    auto body_lbrace = expect(TokenType::LBrace);
                    if (!body_lbrace) return core::make_unexpected(body_lbrace.error());
                    auto body = parse_braced_stmt_body(*body_lbrace.value());
                    if (!body) return core::make_unexpected(body.error());
                    auto body_ptr = alloc_stmt(body.value());
                    if (!body_ptr) return core::make_unexpected(body_ptr.error());
                    arm.stmt = body_ptr.value();
                    arm.span =
                        Span{arm.span.start, body.value().span.end, arm.span.line, arm.span.col};
                    if (!stmt.match_arms.push(arm))
                        return frontend_error(FrontendError::TooManyItems, arm.span);
                }
                auto rbrace = expect(TokenType::RBrace);
                if (!rbrace) return core::make_unexpected(rbrace.error());
                stmt.span = Span{start.start, rbrace.value()->end, start.line, start.col};
                return stmt;
            }
            auto lparen = expect(TokenType::LParen);
            if (!lparen) return core::make_unexpected(lparen.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Wait;
            if (const Token* rparen = take(TokenType::RParen)) {
                stmt.wait_event_kind = WaitEventKind::Any;
                stmt.span = Span{start.start, rparen->end, start.line, start.col};
                return stmt;
            }

            // Accepts either a bare IntLit (milliseconds, legacy form) or
            // a DurLit (digits + ms/s/m/h suffix). u64 accumulator +
            // UINT32_MAX cap — the yield payload is 32 bits wide, so
            // waits up to ~49 days are expressible.
            const Token* arg = nullptr;
            if (const Token* t = take(TokenType::IntLit)) {
                arg = t;
            } else if (const Token* t = take(TokenType::DurLit)) {
                arg = t;
            } else {
                auto op = parse_expr();
                if (!op) return core::make_unexpected(op.error());
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
                stmt.expr = op.value();
                stmt.wait_event_kind = WaitEventKind::Any;
                stmt.has_wait_expr = true;
                stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
                return stmt;
            }
            auto ms = parse_wait_duration(*arg);
            if (!ms) return core::make_unexpected(ms.error());
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            stmt.wait_event_kind = WaitEventKind::Timer;
            stmt.status_code =
                ms.value().to<decltype(stmt.status_code)>();  // reused field: ms to sleep
            stmt.span = Span{start.start, rparen.value()->end, start.line, start.col};
            return stmt;
        }
        if (take(TokenType::KwIf)) {
            const bool is_const = take(TokenType::KwConst) != nullptr;
            // `if let name = expr { ... } else { ... }` — value-binding form
            // (Swift-identical surface). Parsed exactly like `guard let`: the
            // binding name is captured on `stmt.name`, `bind_value` marks the
            // If as a let-binding, and `stmt.expr` holds the bound expression
            // (analyze lowers it to `HasValue(expr)` and narrows the binding
            // into the then-branch scope only). A plain `if cond { }` leaves
            // bind_value false and `stmt.expr` as the boolean condition.
            bool is_let = false;
            Str let_name{};
            if (!is_const && take(TokenType::KwLet)) {
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                let_name = name.value()->text;
                is_let = true;
                auto eq = expect(TokenType::Eq);
                if (!eq) return core::make_unexpected(eq.error());
            }
            auto cond = parse_expr();
            if (!cond) return core::make_unexpected(cond.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            auto then_stmt = parse_braced_stmt_body(*lbrace.value());
            if (!then_stmt) return core::make_unexpected(then_stmt.error());
            auto kw_else = expect(TokenType::KwElse);
            if (!kw_else) return core::make_unexpected(kw_else.error());
            auto else_lbrace = expect(TokenType::LBrace);
            if (!else_lbrace) return core::make_unexpected(else_lbrace.error());
            auto else_stmt = parse_braced_stmt_body(*else_lbrace.value());
            if (!else_stmt) return core::make_unexpected(else_stmt.error());
            auto then_ptr = alloc_stmt(then_stmt.value());
            if (!then_ptr) return core::make_unexpected(then_ptr.error());
            auto else_ptr = alloc_stmt(else_stmt.value());
            if (!else_ptr) return core::make_unexpected(else_ptr.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::If;
            stmt.is_const = is_const;
            stmt.bind_value = is_let;
            stmt.name = let_name;
            stmt.expr = cond.value();
            stmt.then_stmt = then_ptr.value();
            stmt.else_stmt = else_ptr.value();
            stmt.span = Span{start.start, else_stmt->span.end, start.line, start.col};
            return stmt;
        }
        if (cur().type == TokenType::Ident && cur().text.eq({"inline", 6}) &&
            peek().type == TokenType::KwFor) {
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(cur()),
                                  lit_str("use 'for', not 'inline for'"));
        }
        if (take(TokenType::KwFor)) {
            auto var_name = expect(TokenType::Ident);
            if (!var_name) return core::make_unexpected(var_name.error());
            auto in_kw = take(TokenType::KwIn);
            if (!in_kw)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*var_name.value()),
                                      lit_str("for loop expects 'in' after iterator name"));
            auto iter_expr = parse_expr();
            if (!iter_expr) return core::make_unexpected(iter_expr.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            auto body = parse_braced_stmt_body(*lbrace.value(), /*allow_tuple_let=*/true);
            if (!body) return core::make_unexpected(body.error());
            auto body_ptr = alloc_stmt(body.value());
            if (!body_ptr) return core::make_unexpected(body_ptr.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::For;
            stmt.name = var_name.value()->text;
            stmt.expr = iter_expr.value();
            stmt.then_stmt = body_ptr.value();
            stmt.span = Span{start.start, body->span.end, start.line, start.col};
            return stmt;
        }
        if (take(TokenType::KwMatch)) {
            const bool is_const = take(TokenType::KwConst) != nullptr;
            auto subject = parse_expr();
            if (!subject) return core::make_unexpected(subject.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Match;
            stmt.is_const = is_const;
            stmt.expr = subject.value();
            while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                if (cur().type == TokenType::Ident && cur().text.eq({"case", 4}))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kCaseDetail);
                AstStatement::MatchArm arm{};
                arm.span = span_from(cur());
                if (take(TokenType::Underscore)) {
                    arm.is_wildcard = true;
                } else {
                    auto pattern = parse_arm_pattern_expr();
                    if (!pattern) return core::make_unexpected(pattern.error());
                    auto pattern_ptr = alloc_expr(pattern.value());
                    if (!pattern_ptr) return core::make_unexpected(pattern_ptr.error());
                    arm.pattern = pattern_ptr.value();
                }
                if (take(TokenType::KwIf)) {
                    auto guard = parse_expr();
                    if (!guard) return core::make_unexpected(guard.error());
                    auto guard_ptr = alloc_expr(guard.value());
                    if (!guard_ptr) return core::make_unexpected(guard_ptr.error());
                    arm.has_guard = true;
                    arm.guard = guard_ptr.value();
                }
                if (cur().type == TokenType::Colon)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kMatchColonDetail);
                auto arrow = expect(TokenType::Arrow);
                if (!arrow) return core::make_unexpected(arrow.error());
                const bool saved_dot_stop = arm_body_stops_cross_line_dot;
                arm_body_stops_cross_line_dot = arm_body_needs_dot_stop();
                auto arm_stmt = parse_stmt();
                arm_body_stops_cross_line_dot = saved_dot_stop;
                if (!arm_stmt) return core::make_unexpected(arm_stmt.error());
                if (arm_stmt->kind == AstStmtKind::Let || arm_stmt->kind == AstStmtKind::Guard) {
                    return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
                }
                auto arm_ptr = alloc_stmt(arm_stmt.value());
                if (!arm_ptr) return core::make_unexpected(arm_ptr.error());
                arm.stmt = arm_ptr.value();
                arm.span.end = arm_ptr.value()->span.end;
                if (!stmt.match_arms.push(arm))
                    return frontend_error(FrontendError::TooManyItems, arm.span);
            }
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (stmt.match_arms.len == 0)
                return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
            stmt.span = Span{start.start, rbrace.value()->end, start.line, start.col};
            return stmt;
        }
        // Bare `forward <name>` is no longer accepted — use
        // `return forward(<name>)` instead so the terminator is
        // explicit and consistent with `return response(...)`.
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        // Contextual statement: a cache named notify can still use notify.set(...).
        if (cur().type == TokenType::Ident && cur().text.eq(lit_str("notify")) &&
            peek().type == TokenType::LParen) {
            advance<2>();  // notify(
            auto target = parse_expr();
            if (!target) return core::make_unexpected(target.error());
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            auto owned = alloc_expr(target.value());
            if (!owned) return core::make_unexpected(owned.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Notify;
            stmt.notify_target = owned.value();
            auto operation = parse_expr();
            if (!operation) return core::make_unexpected(operation.error());
            stmt.expr = operation.value();
            stmt.span = Span{start.start, operation->span.end, start.line, start.col};
            return stmt;
        }
        // Bare method-call statement (`buckets.set(k, v)`): the only
        // expression form accepted in statement position. Analyze restricts
        // it further (cache state writes only, before guards/waits).
        if (cur().type == TokenType::Ident || cur().type == TokenType::KwFire) {
            const Token start_tok = cur();
            auto expr = parse_expr();
            if (!expr) return core::make_unexpected(expr.error());
            if (expr->kind == AstExprKind::MethodCall || expr->kind == AstExprKind::Fire) {
                AstStatement stmt{};
                stmt.kind = AstStmtKind::Expr;
                stmt.expr = expr.value();
                stmt.span = expr->span;
                return stmt;
            }
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(start_tok), start_tok.text);
        }
        return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
    }

    FrontendResult<AstItem> parse_state_decl() {
        auto kw = expect(TokenType::KwLet);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        auto eq = expect(TokenType::Eq);
        if (!eq) return core::make_unexpected(eq.error());
        auto init = parse_expr();
        if (!init) return core::make_unexpected(init.error());
        auto init_ptr = alloc_expr(init.value());
        if (!init_ptr) return core::make_unexpected(init_ptr.error());
        AstItem item{};
        item.kind = AstItemKind::State;
        item.state.name = name.value()->text;
        item.state.init = init_ptr.value();
        item.state.span =
            Span{kw.value()->start, init->span.end, kw.value()->line, kw.value()->col};
        item.span = item.state.span;
        return item;
    }

    FrontendResult<bool> parse_health_status_array(u64* statuses, Str name) {
        auto bracket = expect(TokenType::LBracket);
        if (!bracket) return core::make_unexpected(bracket.error());
        while (cur().type != TokenType::RBracket) {
            auto literal = expect(TokenType::IntLit);
            if (!literal) return core::make_unexpected(literal.error());
            auto parsed = parse_integer_literal<599>(*literal.value());
            if (!parsed) return core::make_unexpected(parsed.error());
            const u32 kStatus = parsed.value().to<u32>();
            range_int<200, 600> status;
            if (!status.try_set(kStatus) ||
                PassiveHealthPolicy::contains(statuses, status.to<u16>()))
                return frontend_error(
                    FrontendError::InvalidInteger, span_from(*literal.value()), name);
            const auto ordinal = status - range_constant<200>();
            const auto bit = bounded_remainder<64>(ordinal.to_u64());
            statuses[ordinal.divided_by<64>().index()] |= u64{1} << bit.to_u64();
            if (!take(TokenType::Comma)) break;
        }
        auto end = expect(TokenType::RBracket);
        if (!end) return core::make_unexpected(end.error());
        return true;
    }

    FrontendResult<AstItem> parse_upstream() {
        auto kw = expect(TokenType::KwUpstream);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        AstItem item{};
        item.kind = AstItemKind::Upstream;
        item.upstream.name = name.value()->text;
        u32 end_off = name.value()->end;
        // Optional address after the name. Two forms:
        //   `at "<host>:<port>"`          — single string literal
        //   `{ host: "...", port: N }`    — dict form; order-independent,
        //                                    both fields required
        // `at` is a contextual keyword — we peek for an Ident with
        // exactly that text rather than reserving it globally. Keeps
        // `at` available as a user identifier elsewhere.
        const Token& after_name = cur();
        const bool is_at_keyword =
            after_name.type == TokenType::Ident && after_name.text.eq({"at", 2});
        if (is_at_keyword) {
            advance();  // consume `at`
            auto lit = expect(TokenType::StringLit);
            if (!lit) return core::make_unexpected(lit.error());
            item.upstream.has_address = true;
            item.upstream.host_lit = lit.value()->text;
            item.upstream.addr_span = span_from(*lit.value());
            // port_is_set stays false — analyze splits host_lit into
            // (ip, port) for the `at "..."` form.
            end_off = lit.value()->end;
        } else if (cur().type == TokenType::LBrace) {
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            // has_address is set at the end of the block once we know whether
            // host/port (or backends) were actually present: a block carrying
            // only `health_check` is a name-only upstream with no address
            // (pre-bound by the host application at runtime).
            // Span the whole `{ ... }` block so analyze-time
            // diagnostics (bad host, missing field, out-of-range port)
            // highlight the address site rather than the bare name.
            // We extend addr_span.end to the closing brace below once
            // we've consumed it.
            item.upstream.addr_span = span_from(*lbrace.value());
            bool seen_minimum_healthy_weight_percent = false;
            bool seen_connect_attempts = false;
            bool seen_connect_timeout = false;
            bool seen_response_header_timeout = false;
            bool seen_response_body_idle_timeout = false;
            bool seen_write_timeout = false;
            bool seen_protocol = false;
            bool seen_host = false;
            bool seen_port = false;
            // Empty dict (`upstream foo {}`) is a parse error — omit
            // the braces entirely if no address is being declared.
            if (cur().type == TokenType::RBrace) {
                return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()));
            }
            while (true) {
                const bool protocol_field = cur().type == TokenType::KwProtocol;
                const bool tls_field = cur().type == TokenType::KwTls;
                auto field = expect(protocol_field ? TokenType::KwProtocol
                                    : tls_field    ? TokenType::KwTls
                                                   : TokenType::Ident);
                if (!field) return core::make_unexpected(field.error());
                const Str field_name = field.value()->text;
                auto colon = expect(TokenType::Colon);
                if (!colon) return core::make_unexpected(colon.error());
                if (field_name.eq({"protocol", 8})) {
                    if (seen_protocol)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_protocol = true;
                    auto dot = expect(TokenType::Dot);
                    if (!dot) return core::make_unexpected(dot.error());
                    auto value = expect(TokenType::Ident);
                    if (!value) return core::make_unexpected(value.error());
                    if (value.value()->text.eq({"http2", 5}))
                        item.upstream.http2 = true;
                    else if (!value.value()->text.eq({"http11", 6}))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*value.value()),
                                              value.value()->text);
                } else if (field_name.eq({"tls", 3})) {
                    auto& tls = item.upstream.tls;
                    if (tls.enabled)
                        return frontend_error(FrontendError::UnexpectedToken,
                                              span_from(*field.value()));
                    tls.enabled = true;
                    auto brace = expect(TokenType::LBrace);
                    if (!brace) return core::make_unexpected(brace.error());
                    u32 seen = 0;
                    while (true) {
                        auto key = expect(TokenType::Ident);
                        if (!key) return core::make_unexpected(key.error());
                        auto separator = expect(TokenType::Colon);
                        if (!separator) return core::make_unexpected(separator.error());
                        auto value = expect(TokenType::StringLit);
                        if (!value) return core::make_unexpected(value.error());
                        char* dst = nullptr;
                        u32 capacity = 0, bit = 0;
                        if (key.value()->text.eq({"ca", 2})) {
                            dst = tls.ca;
                            capacity = sizeof(tls.ca);
                            bit = 1;
                        } else if (key.value()->text.eq({"server_name", 11})) {
                            dst = tls.server_name;
                            capacity = sizeof(tls.server_name);
                            bit = 2;
                        } else if (key.value()->text.eq({"cert", 4})) {
                            dst = tls.cert;
                            capacity = sizeof(tls.cert);
                            bit = 4;
                        } else if (key.value()->text.eq({"key", 3})) {
                            dst = tls.key;
                            capacity = sizeof(tls.key);
                            bit = 8;
                        } else {
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*key.value()));
                        }
                        const Str kText = value.value()->text;
                        constexpr auto kFieldCapacity =
                            range_constant<sizeof(tls.ca)>()
                                .max(range_constant<sizeof(tls.cert)>())
                                .max(range_constant<sizeof(tls.key)>())
                                .max(range_constant<sizeof(tls.server_name)>());
                        range_int<1, kFieldCapacity.value()> length;
                        if ((seen & bit) || !length.try_set(kText.len.value()) ||
                            length >= capacity)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*value.value()));
                        constexpr auto kOne = range_constant<1>();
                        const auto last = length - kOne;
                        range_int<0, (kFieldCapacity - kOne).value()> slot;
                        do {
                            const char byte = kText.ptr[slot.index()];
                            const u8 kByte = byte_value(byte);
                            if (kByte < 32 || kByte == 127 || kByte == '\\')
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*value.value()));
                            if (bit == 2 &&
                                !((kByte >= 'a' && kByte <= 'z') ||
                                  (kByte >= 'A' && kByte <= 'Z') ||
                                  (kByte >= '0' && kByte <= '9') || kByte == '.' || kByte == '-'))
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*value.value()));
                            dst[slot.index()] = byte;
                        } while (slot.try_set_at_most(slot + kOne, last));
                        dst[length.index()] = 0;
                        seen |= bit;
                        if (cur().type == TokenType::RBrace) break;
                        if (cur().type == TokenType::Comma) advance();
                        if (cur().type == TokenType::RBrace) break;
                    }
                    auto end = expect(TokenType::RBrace);
                    if (!end) return core::make_unexpected(end.error());
                    if ((seen & 3u) != 3u || ((seen & 12u) != 0 && (seen & 12u) != 12u))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*brace.value()));
                } else if (field_name.eq({"host", 4})) {
                    if (seen_host)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto lit = expect(TokenType::StringLit);
                    if (!lit) return core::make_unexpected(lit.error());
                    item.upstream.host_lit = lit.value()->text;
                    seen_host = true;
                } else if (field_name.eq({"port", 4})) {
                    if (seen_port)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto lit = expect(TokenType::IntLit);
                    if (!lit) return core::make_unexpected(lit.error());
                    // Parse digits into u32; analyze range-checks to
                    // 1..65535 with a friendlier diagnostic. Pre-multiply
                    // overflow check prevents long literals (20+ digits
                    // with the right leading byte) from silently
                    // wrapping past 2^64 and landing below 0xffffffff —
                    // the post-multiply guard alone isn't enough.
                    auto parsed_v = parse_integer_literal<UINT32_MAX>(*lit.value());
                    if (!parsed_v) return core::make_unexpected(parsed_v.error());
                    const u32 kV = parsed_v.value().to<u32>();
                    item.upstream.port_lit = kV;
                    item.upstream.port_is_set = true;
                    seen_port = true;
                } else if (field_name.eq({"connect_timeout", 15})) {
                    if (seen_connect_timeout)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_connect_timeout = true;
                    auto dur = expect(TokenType::DurLit);
                    if (!dur) return core::make_unexpected(dur.error());
                    const u32 ms = dur_lit_to_ms(dur.value()->text);
                    range_int<1, TimerWheel::kSlots> seconds;
                    if (ms % 1000 != 0 || !seconds.try_set(ms / 1000))
                        return frontend_error(
                            FrontendError::UnsupportedSyntax,
                            span_from(*dur.value()),
                            lit_str("connect_timeout requires whole seconds from 1s to 63s"));
                    item.upstream.connect_timeout_seconds = seconds.to<u8>();
                } else if (field_name.eq({"response_header_timeout", 23})) {
                    if (seen_response_header_timeout)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_response_header_timeout = true;
                    auto value = expect(TokenType::DurLit);
                    if (!value) return core::make_unexpected(value.error());
                    u8 seconds = 0;
                    if (!dur_lit_to_exact_response_read_seconds(value.value()->text, &seconds))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*value.value()),
                                              value.value()->text);
                    item.upstream.response_header_timeout_seconds = seconds;
                } else if (field_name.eq({"response_body_idle_timeout", 26})) {
                    if (seen_response_body_idle_timeout)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_response_body_idle_timeout = true;
                    auto value = expect(TokenType::DurLit);
                    if (!value) return core::make_unexpected(value.error());
                    u8 seconds = 0;
                    if (!dur_lit_to_exact_response_read_seconds(value.value()->text, &seconds))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*value.value()),
                                              value.value()->text);
                    item.upstream.response_body_idle_timeout_seconds = seconds;
                } else if (field_name.eq({"write_timeout", 13})) {
                    if (seen_write_timeout)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_write_timeout = true;
                    auto value = expect(TokenType::DurLit);
                    if (!value) return core::make_unexpected(value.error());
                    u8 seconds = 0;
                    if (!dur_lit_to_exact_response_read_seconds(value.value()->text, &seconds))
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*value.value()),
                                              value.value()->text);
                    item.upstream.write_timeout_seconds = seconds;
                } else if (field_name.eq({"connect_attempts", 16})) {
                    if (seen_connect_attempts)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_connect_attempts = true;
                    auto lit = expect(TokenType::IntLit);
                    if (!lit) return core::make_unexpected(lit.error());
                    auto attempts =
                        parse_integer_literal<AstUpstreamDecl::kMaxBackends>(*lit.value());
                    if (!attempts) return core::make_unexpected(attempts.error());
                    if (attempts.value().value() == 0)
                        return frontend_error(
                            FrontendError::InvalidInteger, span_from(*lit.value()), field_name);
                    item.upstream.connect_attempts = attempts.value().to<u8>();
                } else if (field_name.eq({"minimum_healthy_weight_percent", 30})) {
                    if (seen_minimum_healthy_weight_percent)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    seen_minimum_healthy_weight_percent = true;
                    auto lit = expect(TokenType::IntLit);
                    if (!lit) return core::make_unexpected(lit.error());
                    auto parsed_percent = parse_integer_literal<100>(*lit.value());
                    if (!parsed_percent) return core::make_unexpected(parsed_percent.error());

                    item.upstream.minimum_healthy_weight_percent = parsed_percent.value().to<u8>();
                } else if (field_name.eq({"failover", 8})) {
                    if (item.upstream.failover_count != 0)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto open = expect(TokenType::LBracket);
                    if (!open) return core::make_unexpected(open.error());
                    if (cur().type == TokenType::RBracket)
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()));
                    while (true) {
                        auto endpoint = expect(TokenType::StringLit);
                        if (!endpoint) return core::make_unexpected(endpoint.error());
                        range_int<0, AstUpstreamDecl::kMaxBackendsCap> slot;
                        if (!slot.try_set(item.upstream.failover_count) ||
                            slot.value() >= file->limits.max_upstream_backends)
                            return frontend_error(FrontendError::TooManyItems,
                                                  span_from(*endpoint.value()));
                        slot.at(item.upstream.failover_lits) = endpoint.value()->text;
                        item.upstream.failover_count =
                            (slot + range_constant<1>())
                                .to<decltype(item.upstream.failover_count)>();
                        if (!take(TokenType::Comma) || cur().type == TokenType::RBracket) break;
                    }
                    auto close = expect(TokenType::RBracket);
                    if (!close) return core::make_unexpected(close.error());
                } else if (field_name.eq({"backends", 8})) {
                    // String arrays retain equal weights; dictionary entries bind each
                    // endpoint directly to its literal weight in declaration order.
                    if (item.upstream.backend_count > 0)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto lbrk = expect(TokenType::LBracket);
                    if (!lbrk) return core::make_unexpected(lbrk.error());
                    if (cur().type == TokenType::RBracket)
                        return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()));
                    bool dictionary = false;
                    while (true) {
                        auto endpoint = expect(TokenType::StringLit);
                        if (!endpoint) return core::make_unexpected(endpoint.error());
                        range_int<0, AstUpstreamDecl::kMaxBackendsCap> slot;
                        if (!slot.try_set(item.upstream.backend_count) ||
                            slot.value() >= file->limits.max_upstream_backends)
                            return frontend_error(FrontendError::TooManyItems,
                                                  span_from(*endpoint.value()));
                        const auto next_count = slot + range_constant<1>();
                        const bool has_weight = take(TokenType::Colon);
                        if (slot == 0) dictionary = has_weight;
                        if (has_weight != dictionary)
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*endpoint.value()),
                                                  field_name);
                        if (dictionary) {
                            checked_index_range<AstUpstreamDecl::kMaxBackendsCap> prior;
                            if (!decltype(prior)::try_make(slot.value(), &prior))
                                return frontend_error(FrontendError::TooManyItems,
                                                      span_from(*endpoint.value()));
                            for (const auto index : prior) {
                                if (index.at(item.upstream.backend_lits).eq(endpoint.value()->text))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*endpoint.value()),
                                                          field_name);
                            }
                            auto lit = expect(TokenType::IntLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            auto parsed_weight = parse_integer_literal<65535>(*lit.value());
                            if (!parsed_weight) return core::make_unexpected(parsed_weight.error());

                            slot.at(item.upstream.backend_weights) =
                                parsed_weight.value().to<u16>();
                            item.upstream.weight_count =
                                next_count.to<decltype(item.upstream.weight_count)>();
                        }
                        slot.at(item.upstream.backend_lits) = endpoint.value()->text;
                        item.upstream.backend_count =
                            next_count.to<decltype(item.upstream.backend_count)>();
                        if (!take(TokenType::Comma) || cur().type == TokenType::RBracket) break;
                    }
                    auto rbrk = expect(TokenType::RBracket);
                    if (!rbrk) return core::make_unexpected(rbrk.error());
                } else if (field_name.eq({"passive_health", 14})) {
                    auto& policy = item.upstream.passive_health;
                    if (policy.enabled)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto open = expect(TokenType::LBrace);
                    if (!open) return core::make_unexpected(open.error());
                    u32 seen = 0;
                    while (cur().type != TokenType::RBrace) {
                        auto key = expect(TokenType::Ident);
                        if (!key) return core::make_unexpected(key.error());
                        const Str kName = key.value()->text;
                        range_int<0, 7> index = range_constant<6>();
                        if (kName.eq({"tcp_failures", 12})) index = range_constant<0>();
                        if (kName.eq({"timeouts", 8})) index = range_constant<1>();
                        if (kName.eq({"http_failures", 13})) index = range_constant<2>();
                        if (kName.eq({"successes", 9})) index = range_constant<3>();
                        if (kName.eq({"healthy_statuses", 16})) index = range_constant<4>();
                        if (kName.eq({"unhealthy_statuses", 18})) index = range_constant<5>();
                        if (index == 6 || (seen & (1u << index.to_u64())))
                            return frontend_error(
                                FrontendError::UnexpectedToken, span_from(*key.value()), kName);
                        seen |= 1u << index.to_u64();
                        auto colon = expect(TokenType::Colon);
                        if (!colon) return core::make_unexpected(colon.error());
                        if (index < 4) {
                            auto literal = expect(TokenType::IntLit);
                            if (!literal) return core::make_unexpected(literal.error());
                            auto parsed_value = parse_integer_literal<255>(*literal.value());
                            if (!parsed_value) return core::make_unexpected(parsed_value.error());
                            const u8 kValue = parsed_value.value().to<u8>();
                            if (index == 0) policy.tcp_failures = kValue;
                            if (index == 1) policy.timeouts = kValue;
                            if (index == 2) policy.http_failures = kValue;
                            if (index == 3) policy.successes = kValue;
                        } else {
                            auto* statuses =
                                index == 4 ? policy.healthy_statuses : policy.unhealthy_statuses;
                            auto parsed = parse_health_status_array(statuses, kName);
                            if (!parsed) return core::make_unexpected(parsed.error());
                        }
                        if (cur().type == TokenType::Comma) advance();
                    }
                    auto close = expect(TokenType::RBrace);
                    if (!close) return core::make_unexpected(close.error());
                    policy.enabled = true;
                    if (seen != 63u || !policy.valid())
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*field.value()),
                                              field_name);
                } else if (field_name.eq({"health_check", 12})) {
                    // Active health requires a path and interval. Status defaults to
                    // 200, and each consecutive-outcome threshold defaults to one.
                    if (item.upstream.hc_enabled)
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                    auto hc_lbrace = expect(TokenType::LBrace);
                    if (!hc_lbrace) return core::make_unexpected(hc_lbrace.error());
                    bool seen_path = false;
                    bool hc_seen_host = false;
                    bool seen_https_sni = false;
                    bool seen_headers = false;
                    bool seen_interval = false;
                    bool seen_unhealthy_interval = false;
                    bool seen_concurrency = false;
                    bool seen_status = false;
                    bool seen_statuses = false;
                    bool seen_unhealthy_statuses = false;
                    bool seen_type = false;
                    bool seen_timeout = false;
                    bool seen_failure_threshold = false;
                    bool seen_success_threshold = false;
                    bool seen_tcp_failures = false;
                    bool seen_timeouts = false;
                    bool seen_http_failures = false;
                    bool seen_initial_success = false;
                    while (true) {
                        auto hc_field = expect(TokenType::Ident);
                        if (!hc_field) return core::make_unexpected(hc_field.error());
                        const Str hc_key = hc_field.value()->text;
                        auto hc_colon = expect(TokenType::Colon);
                        if (!hc_colon) return core::make_unexpected(hc_colon.error());
                        if (hc_key.eq({"require_initial_success", 23})) {
                            if (seen_initial_success)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            if (take(TokenType::KwTrue))
                                item.upstream.hc_require_initial_success = true;
                            else if (take(TokenType::KwFalse))
                                item.upstream.hc_require_initial_success = false;
                            else
                                return frontend_error(
                                    FrontendError::UnexpectedToken, span_from(cur()), hc_key);
                            seen_initial_success = true;
                        } else if (hc_key.eq({"type", 4})) {
                            if (seen_type)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto dot = expect(TokenType::Dot);
                            if (!dot) return core::make_unexpected(dot.error());
                            auto value = expect(TokenType::Ident);
                            if (!value) return core::make_unexpected(value.error());
                            if (value.value()->text.eq({"tcp", 3}))
                                item.upstream.hc_type = ActiveHealthType::Tcp;
                            else if (value.value()->text.eq({"http", 4}))
                                item.upstream.hc_type = ActiveHealthType::Http;
                            else
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*value.value()),
                                                      hc_key);
                            seen_type = true;
                        } else if (hc_key.eq({"timeout", 7})) {
                            if (seen_timeout)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto duration = expect(TokenType::DurLit);
                            if (!duration) return core::make_unexpected(duration.error());
                            const u32 kTimeout = dur_lit_to_ms(duration.value()->text);
                            if (!kTimeout || !valid_active_health_timeout(kTimeout))
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*duration.value()),
                                                      hc_key);
                            item.upstream.hc_timeout_ms = kTimeout;
                            seen_timeout = true;
                        } else if (hc_key.eq({"headers", 7})) {
                            if (seen_headers)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            seen_headers = true;
                            auto open = expect(TokenType::LBrace);
                            if (!open) return core::make_unexpected(open.error());
                            ActiveHealthHeaders headers{};
                            while (cur().type != TokenType::RBrace) {
                                auto name = expect(TokenType::StringLit);
                                if (!name) return core::make_unexpected(name.error());
                                auto colon = expect(TokenType::Colon);
                                if (!colon) return core::make_unexpected(colon.error());
                                auto value = expect(TokenType::StringLit);
                                if (!value) return core::make_unexpected(value.error());
                                range_int<0, ActiveHealthHeaders::kMaxCount> slot;
                                if (!slot.try_set(headers.count) ||
                                    name.value()->text.len.value() >
                                        range_constant<ActiveHealthHeaders::kMaxName>().value())
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*name.value()),
                                                          hc_key);
                                auto& entry = slot.at(headers.entries);
                                headers.count =
                                    (slot + range_constant<1>()).to<decltype(headers.count)>();
                                if (!name.value()->text.len.to(&entry.name_len))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*name.value()),
                                                          hc_key);
                                const i64 name_len = range_int{entry.name_len}.value();
                                for (i64 i = 0; i < name_len; ++i)
                                    entry.name[i] = name.value()->text.ptr[i];
                                if (!headers.valid())
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*name.value()),
                                                          hc_key);
                                slot.at(item.upstream.hc_header_names) = name.value()->text;
                                slot.at(item.upstream.hc_header_values) = value.value()->text;
                                item.upstream.hc_header_count = headers.count;
                                if (!take(TokenType::Comma)) break;
                            }
                            auto close = expect(TokenType::RBrace);
                            if (!close) return core::make_unexpected(close.error());
                        } else if (hc_key.eq({"https_sni", 9})) {
                            if (seen_https_sni)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto name = expect(TokenType::StringLit);
                            if (!name) return core::make_unexpected(name.error());
                            if (!valid_probe_tls_name(name.value()->text))
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*name.value()),
                                                      hc_key);
                            item.upstream.hc_https_sni_lit = name.value()->text;
                            seen_https_sni = true;
                        } else if (hc_key.eq({"host", 4})) {
                            if (hc_seen_host)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto host = expect(TokenType::StringLit);
                            if (!host) return core::make_unexpected(host.error());
                            if (!active_health_host_valid(host.value()->text))
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*host.value()),
                                                      host.value()->text);
                            item.upstream.hc_host_lit = host.value()->text;
                            hc_seen_host = true;
                        } else if (hc_key.eq({"path", 4})) {
                            if (seen_path)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto lit = expect(TokenType::StringLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            // The probe writes this verbatim into
                            // `GET <path> HTTP/1.1`, so it must be an
                            // origin-form target that cannot inject spaces or
                            // control bytes into the request line. A bare
                            // "healthz" would emit a malformed request line
                            // that origins reject — marking an otherwise
                            // healthy backend down. Reject at parse time
                            // (consistent with the other health_check
                            // validations) rather than silently truncating
                            // at runtime.
                            const Str path_text = lit.value()->text;
                            if (path_text.len.value() == 0 || path_text.ptr[0] != '/')
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*lit.value()),
                                                      path_text);
                            for (i64 i = 0; i < path_text.len.value(); i++) {
                                const unsigned char ch = byte_value(path_text.ptr[i]);
                                if (ch <= 0x20 || ch == 0x7f)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          span_from(*lit.value()),
                                                          path_text);
                            }
                            item.upstream.hc_path_lit = path_text;
                            seen_path = true;
                        } else if (hc_key.eq({"interval", 8})) {
                            if (seen_interval)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto dur = expect(TokenType::DurLit);
                            if (!dur) return core::make_unexpected(dur.error());
                            const u32 kIntervalMs = dur_lit_to_ms(dur.value()->text);
                            bool zero_literal = true;
                            for (i64 i = 0; i < dur.value()->text.len.value(); ++i) {
                                const char kCh = dur.value()->text.ptr[i];
                                if (kCh < '0' || kCh > '9') break;
                                if (kCh != '0') zero_literal = false;
                            }
                            if (kIntervalMs == 0 && !zero_literal)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*dur.value()),
                                                      dur.value()->text);
                            item.upstream.hc_interval_ms = kIntervalMs;
                            seen_interval = true;
                        } else if (hc_key.eq({"unhealthy_interval", 18})) {
                            if (seen_unhealthy_interval)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto dur = expect(TokenType::DurLit);
                            if (!dur) return core::make_unexpected(dur.error());
                            const u32 interval = dur_lit_to_ms(dur.value()->text);
                            if (interval == 0)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*dur.value()),
                                                      dur.value()->text);
                            item.upstream.hc_unhealthy_interval_ms = interval;
                            seen_unhealthy_interval = true;
                        } else if (hc_key.eq({"concurrency", 11})) {
                            if (seen_concurrency)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto lit = expect(TokenType::IntLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            auto parsed =
                                parse_integer_literal<AstUpstreamDecl::kMaxBackends>(*lit.value());
                            if (!parsed) return core::make_unexpected(parsed.error());
                            if (parsed.value().value() == 0)
                                return frontend_error(FrontendError::InvalidInteger,
                                                      span_from(*lit.value()),
                                                      lit.value()->text);
                            item.upstream.hc_concurrency = parsed.value().to<u8>();
                            seen_concurrency = true;
                        } else if (hc_key.eq({"status", 6})) {
                            if (seen_status || seen_statuses)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto lit = expect(TokenType::IntLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            // Accumulate in u64 with a pre-multiply overflow
                            // guard (mirrors the port literal above). A status
                            // literal that overflows u32 and wraps back into
                            // the valid HTTP range — e.g. 4294967496 -> 200 —
                            // must be rejected, not silently narrowed past the
                            // range check below.
                            auto parsed_sv = parse_integer_literal<65535>(*lit.value());
                            if (!parsed_sv) return core::make_unexpected(parsed_sv.error());
                            const u16 kSv = parsed_sv.value().to<u16>();
                            // The probe path parses the upstream reply with
                            // HttpResponseParser, which rejects any response
                            // outside 100..599 BEFORE the equality check — so an
                            // out-of-range expected status (e.g. 0, 99, 600) can
                            // never match and the backend could never be marked
                            // healthy. Reject it here.
                            if (kSv < 100 || kSv > 599)
                                return frontend_error(FrontendError::InvalidInteger,
                                                      span_from(*lit.value()),
                                                      lit.value()->text);
                            item.upstream.hc_expected_status = kSv;
                            seen_status = true;
                        } else if (hc_key.eq({"healthy_statuses", 16})) {
                            if (seen_statuses || seen_status)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto& statuses = item.upstream.hc_healthy_statuses;
                            auto parsed = parse_health_status_array(statuses.words, hc_key);
                            if (!parsed) return core::make_unexpected(parsed.error());
                            if (statuses.empty())
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            seen_statuses = true;
                        } else if (hc_key.eq({"unhealthy_statuses", 18})) {
                            if (seen_unhealthy_statuses)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto& statuses = item.upstream.hc_unhealthy_statuses;
                            auto parsed = parse_health_status_array(statuses.words, hc_key);
                            if (!parsed) return core::make_unexpected(parsed.error());
                            if (statuses.empty())
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            seen_unhealthy_statuses = true;
                        } else if (hc_key.eq({"tcp_failures", 12}) || hc_key.eq({"timeouts", 8}) ||
                                   hc_key.eq({"http_failures", 13})) {
                            const bool kTcp = hc_key.eq({"tcp_failures", 12});
                            const bool kTimeout = hc_key.eq({"timeouts", 8});
                            bool& seen = kTcp ? seen_tcp_failures
                                              : (kTimeout ? seen_timeouts : seen_http_failures);
                            if (seen)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto lit = expect(TokenType::IntLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            auto value =
                                parse_integer_literal<ActiveHealthThresholds::kMax>(*lit.value());
                            if (!value) return core::make_unexpected(value.error());
                            auto& thresholds = item.upstream.hc_thresholds;
                            (kTcp ? thresholds.tcp_failures
                                  : (kTimeout ? thresholds.timeouts : thresholds.http_failures)) =
                                value.value().to<u8>();
                            thresholds.failures = 0;
                            seen = true;
                        } else if (hc_key.eq({"failure_threshold", 17}) ||
                                   hc_key.eq({"success_threshold", 17})) {
                            const bool kFailure = hc_key.eq({"failure_threshold", 17});
                            bool& seen = kFailure ? seen_failure_threshold : seen_success_threshold;
                            if (seen)
                                return frontend_error(FrontendError::UnexpectedToken,
                                                      span_from(*hc_field.value()),
                                                      hc_key);
                            auto lit = expect(TokenType::IntLit);
                            if (!lit) return core::make_unexpected(lit.error());
                            auto parsed_value =
                                parse_integer_literal<ActiveHealthThresholds::kMax>(*lit.value());
                            if (!parsed_value) return core::make_unexpected(parsed_value.error());
                            const u8 kValue = parsed_value.value().to<u8>();
                            if (kValue == 0)
                                return frontend_error(FrontendError::InvalidInteger,
                                                      span_from(*lit.value()),
                                                      lit.value()->text);
                            auto& thresholds = item.upstream.hc_thresholds;
                            (kFailure ? thresholds.failures : thresholds.successes) = kValue;
                            seen = true;
                        } else {
                            return frontend_error(FrontendError::UnexpectedToken,
                                                  span_from(*hc_field.value()),
                                                  hc_key);
                        }
                        if (cur().type == TokenType::Comma) advance();
                        if (cur().type == TokenType::RBrace) break;  // trailing comma
                    }
                    auto hc_rbrace = expect(TokenType::RBrace);
                    if (!hc_rbrace) return core::make_unexpected(hc_rbrace.error());
                    if ((seen_failure_threshold &&
                         (seen_tcp_failures || seen_timeouts || seen_http_failures)) ||
                        !item.upstream.hc_thresholds.valid())
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*field.value()),
                                              {"health_check", 12});
                    const bool kTcp = item.upstream.hc_type == ActiveHealthType::Tcp;
                    if ((kTcp && item.upstream.hc_thresholds.http_failures) || !seen_interval ||
                        (!kTcp && !seen_path) ||
                        (kTcp && (seen_path || seen_status || hc_seen_host || seen_https_sni ||
                                  seen_headers || seen_statuses || seen_unhealthy_statuses))) {
                        const Str kDetail = !seen_interval ? Str{"interval", 8}
                                            : kTcp         ? Str{"type", 4}
                                                           : Str{"path", 4};
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, span_from(*field.value()), kDetail);
                    }
                    if (kTcp || seen_statuses) item.upstream.hc_expected_status = 0;
                    if (!kTcp && item.upstream.hc_thresholds.classified() && !seen_statuses &&
                        item.upstream.hc_expected_status < 200)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*field.value()),
                                              {"status", 6});
                    if (seen_unhealthy_statuses) {
                        const auto& unhealthy = item.upstream.hc_unhealthy_statuses;
                        const auto& healthy = item.upstream.hc_healthy_statuses;
                        if ((!seen_statuses &&
                             (item.upstream.hc_expected_status < 200 ||
                              unhealthy.contains(item.upstream.hc_expected_status))))
                            return frontend_error(FrontendError::UnsupportedSyntax,
                                                  span_from(*field.value()),
                                                  {"unhealthy_statuses", 18});
                        for (u32 i = 0; i < ActiveHealthStatuses::kWords; ++i)
                            if (healthy.words[i] & unhealthy.words[i])
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      span_from(*field.value()),
                                                      {"unhealthy_statuses", 18});
                    }
                    item.upstream.hc_enabled = true;
                } else {
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(*field.value()), field_name);
                }
                // Field separator is optional: the DSL accepts both comma-
                // separated (`{ host: "x", port: N }`) and newline-laid-out
                // (`{ backends: [...]\n health_check: {...} }`) blocks. The
                // lexer drops newlines, so we stop only at the closing brace
                // and let the next iteration parse the following `field:`.
                if (cur().type == TokenType::Comma) advance();
                if (cur().type == TokenType::RBrace) break;
            }
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (item.upstream.failover_count != 0 && item.upstream.backend_count == 0)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, item.upstream.addr_span, {"failover", 8});
            if (item.upstream.hc_enabled && item.upstream.hc_interval_ms == 0 &&
                (item.upstream.hc_unhealthy_interval_ms == 0 ||
                 !item.upstream.passive_health.enabled || item.upstream.hc_require_initial_success))
                return frontend_error(
                    FrontendError::UnsupportedSyntax, item.upstream.addr_span, {"interval", 8});
            if (item.upstream.passive_health.enabled && item.upstream.http2)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      item.upstream.addr_span,
                                      {"passive_health", 14});
            if (item.upstream.backend_count > 0) {
                // `backends:` is mutually exclusive with host/port — mixing
                // them is ambiguous about which is the primary endpoint.
                if (seen_host || seen_port)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          item.upstream.addr_span);
            } else if (!seen_host && !seen_port &&
                       (seen_protocol || item.upstream.hc_enabled ||
                        item.upstream.passive_health.enabled ||
                        seen_minimum_healthy_weight_percent || seen_connect_attempts ||
                        seen_connect_timeout || seen_response_header_timeout ||
                        seen_response_body_idle_timeout || seen_write_timeout)) {
                // Protocol-only and health-check-only upstreams are
                // addressless declarations. The host application binds the
                // address at runtime (pre-bound slot); populate_route_config
                // applies the protocol/health metadata without replacing the
                // pre-bound endpoint.
            } else if (!seen_host || !seen_port) {
                // Name the specific missing field in the detail so the
                // diagnostic tells the user what to add. Point the
                // span at the address block (the `{` we captured),
                // not the closing brace. If both are missing, call
                // out "host" first since order in the dict is
                // host-then-port; the user will see "port" missing
                // after fixing the host.
                const Str detail = !seen_host ? Str{"host", 4} : Str{"port", 4};
                return frontend_error(
                    FrontendError::UnsupportedSyntax, item.upstream.addr_span, detail);
            }
            end_off = rbrace.value()->end;
            // Stretch the addr_span to cover the full `{ ... }` block
            // so analyze diagnostics point at the whole address site.
            item.upstream.addr_span.end = rbrace.value()->end;
            // An address is present iff host+port or a backends list was given;
            // a health-check-only block leaves this false (name-only upstream).
            item.upstream.has_address =
                (item.upstream.backend_count > 0) || (seen_host && seen_port);
        }
        item.span = Span{kw.value()->start, end_off, kw.value()->line, kw.value()->col};
        item.upstream.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_listen() {
        auto kw = expect(TokenType::KwListen);
        if (!kw) return core::make_unexpected(kw.error());
        ListenerAddress address = ListenerAddress::IPv4Wildcard;
        u32 ipv4_host = 0;
        Span exact_address_span{};
        const Token* port_token = nullptr;
        if (take(TokenType::Colon) != nullptr) {
            auto port = expect(TokenType::IntLit);
            if (!port) return core::make_unexpected(port.error());
            port_token = port.value();
        } else {
            address = ListenerAddress::IPv4Exact;
            const Token* octets[4]{};
            auto first = expect(TokenType::IntLit);
            if (!first) return core::make_unexpected(first.error());
            octets[0] = first.value();
            constexpr range_int<0, 3> kPreviousOctets[] = {
                range_constant<0>(), range_constant<1>(), range_constant<2>()};
            for (const auto previous : kPreviousOctets) {
                auto dot = expect_adjacent(TokenType::Dot, *previous.at(octets));
                if (!dot) return core::make_unexpected(dot.error());
                auto octet = expect_adjacent(TokenType::IntLit, *dot.value());
                if (!octet) return core::make_unexpected(octet.error());
                const auto next = previous + range_constant<1>();
                next.at(octets) = octet.value();
            }
            for (const auto* token : octets) {
                auto octet = parse_bounded_decimal(*token, 255u, true);
                if (!octet) return core::make_unexpected(octet.error());
                range_int<0, 0x1000000LL> prefix;
                range_int<0, 256> byte;
                if (!prefix.try_set(ipv4_host) || !byte.try_set(octet.value()))
                    return frontend_error(
                        FrontendError::InvalidInteger, span_from(*token), token->text);
                ipv4_host = (prefix.scaled_by<256>() + byte).to<decltype(ipv4_host)>();
            }
            exact_address_span =
                Span{octets[0]->start, octets[3]->end, octets[0]->line, octets[0]->col};
            auto exact_colon = expect_adjacent(TokenType::Colon, *octets[3]);
            if (!exact_colon) return core::make_unexpected(exact_colon.error());
            auto port = expect_adjacent(TokenType::IntLit, *exact_colon.value());
            if (!port) return core::make_unexpected(port.error());
            port_token = port.value();
        }

        auto port = parse_bounded_decimal(*port_token, 65535u, false);
        if (!port) return core::make_unexpected(port.error());
        if (address == ListenerAddress::IPv4Exact && ipv4_host == 0u)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  exact_address_span,
                                  kListenerWildcardSpellingDetail);
        const bool timer_on_next_line = cur().line > port_token->line && is_timer_decl_start();
        if ((cur().type == TokenType::Ident && !timer_on_next_line) ||
            cur().type == TokenType::Comma)
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);

        AstItem item{};
        item.kind = AstItemKind::Listen;
        item.listen.address = address;
        item.listen.port = port.value();
        item.listen.ipv4_host = ipv4_host;
        item.listen.span =
            Span{kw.value()->start, port_token->end, kw.value()->line, kw.value()->col};
        item.span = item.listen.span;
        return item;
    }

    FrontendResult<AstItem> parse_access_log() {
        auto kw = expect(TokenType::Ident);
        if (!kw) return core::make_unexpected(kw.error());
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());

        auto path_field = expect(TokenType::Ident);
        if (!path_field) return core::make_unexpected(path_field.error());
        if (!path_field.value()->text.eq({"path", 4}))
            return frontend_error(FrontendError::UnexpectedToken,
                                  span_from(*path_field.value()),
                                  path_field.value()->text);
        auto path_colon = expect(TokenType::Colon);
        if (!path_colon) return core::make_unexpected(path_colon.error());
        auto path = expect(TokenType::StringLit);
        if (!path) return core::make_unexpected(path.error());
        for (i64 i = 0; i < path.value()->text.len.value(); i++) {
            if (path.value()->text.ptr[i] == '\\')
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(*path.value()), path.value()->text);
        }
        auto path_comma = expect(TokenType::Comma);
        if (!path_comma) return core::make_unexpected(path_comma.error());

        auto format_field = expect(TokenType::Ident);
        if (!format_field) return core::make_unexpected(format_field.error());
        if (!format_field.value()->text.eq({"format", 6}))
            return frontend_error(FrontendError::UnexpectedToken,
                                  span_from(*format_field.value()),
                                  format_field.value()->text);
        auto format_colon = expect(TokenType::Colon);
        if (!format_colon) return core::make_unexpected(format_colon.error());
        auto format = expect(TokenType::Ident);
        if (!format) return core::make_unexpected(format.error());
        AccessLogFormatProfile format_profile = AccessLogFormatProfile::None;
        if (format.value()->text.eq({"downstreamRequestBytes", 22})) {
            format_profile = AccessLogFormatProfile::DownstreamRequestBytesLine;
        } else if (format.value()->text.eq({"downstreamHost", 14})) {
            format_profile = AccessLogFormatProfile::DownstreamHost;
        } else {
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*format.value()), format.value()->text);
        }
        auto format_comma = expect(TokenType::Comma);
        if (!format_comma) return core::make_unexpected(format_comma.error());

        auto publication_field = expect(TokenType::Ident);
        if (!publication_field) return core::make_unexpected(publication_field.error());
        if (!publication_field.value()->text.eq({"publication", 11}))
            return frontend_error(FrontendError::UnexpectedToken,
                                  span_from(*publication_field.value()),
                                  publication_field.value()->text);
        auto publication_colon = expect(TokenType::Colon);
        if (!publication_colon) return core::make_unexpected(publication_colon.error());
        auto publication = expect(TokenType::Ident);
        if (!publication) return core::make_unexpected(publication.error());
        if (!publication.value()->text.eq({"live", 4}))
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(*publication.value()),
                                  publication.value()->text);
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());

        const Span path_span = span_from(*path.value());
        range_int<1, __int128_t{UINT32_MAX} + 1> path_start, path_col;
        range_int<0, UINT32_MAX> path_end;
        if (!path_start.try_set(path_span.start) || !path_col.try_set(path_span.col) ||
            !path_end.try_set(path_span.end))
            return frontend_error(FrontendError::UnexpectedToken, path_span, path.value()->text);
        const Span quoted_path{(path_start - range_constant<1>()).to<decltype(path_span.start)>(),
                               (path_end + range_constant<1>()).to<decltype(path_span.end)>(),
                               path_span.line,
                               (path_col - range_constant<1>()).to<decltype(path_span.col)>()};

        AstItem item{};
        item.kind = AstItemKind::AccessLog;
        item.access_log.span =
            Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.access_log.path_field_span = Span{path_field.value()->start,
                                               quoted_path.end,
                                               path_field.value()->line,
                                               path_field.value()->col};
        item.access_log.path_token_span = quoted_path;
        item.access_log.path_span = path_span;
        item.access_log.path = path.value()->text;
        item.access_log.format_field_span = Span{format_field.value()->start,
                                                 format.value()->end,
                                                 format_field.value()->line,
                                                 format_field.value()->col};
        item.access_log.format_value_span = span_from(*format.value());
        item.access_log.format = format_profile;
        item.access_log.publication_field_span = Span{publication_field.value()->start,
                                                      publication.value()->end,
                                                      publication_field.value()->line,
                                                      publication_field.value()->col};
        item.access_log.publication_value_span = span_from(*publication.value());
        item.access_log.publication = AccessLogPublicationProfile::LiveEachRecord;
        item.span = item.access_log.span;
        return item;
    }

    FrontendResult<AstStatement> parse_func_body_stmt() {
        if (ws_lifecycle_body && cur().type == TokenType::KwReturn) return parse_stmt();
        if (cur().type == TokenType::KwFor)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(cur()),
                                  lit_str("static for loops are supported only in route bodies"));
        if (cur().type == TokenType::KwReturn && peek().type == TokenType::IntLit)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(cur()),
                                  kStatusReturnInMiddlewareDetail);
        if (take(TokenType::KwGuard)) {
            return parse_func_guard_stmt(prev());
        }
        if (cur().type == TokenType::Ident && cur().text.eq(lit_str("respond")) &&
            (peek().type == TokenType::IntLit || peek().type == TokenType::Ident)) {
            return parse_stmt();
        }
        if (take(TokenType::KwIf)) {
            // `if let name = expr { ... } else { ... }` — value-binding form,
            // parsed like `guard let` (see the route-block If site for the full
            // rationale). Binding name on `stmt.name`, `bind_value` set, bound
            // expr on `stmt.expr`.
            bool is_let = false;
            Str let_name{};
            if (take(TokenType::KwLet)) {
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                let_name = name.value()->text;
                is_let = true;
                auto eq = expect(TokenType::Eq);
                if (!eq) return core::make_unexpected(eq.error());
            }
            auto cond = parse_expr();
            if (!cond) return core::make_unexpected(cond.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            const bool kNestedThen = cur().type == TokenType::LBrace;
            // Retain lets and guards in the arm.
            if (!kNestedThen && !rewind())
                return frontend_error(FrontendError::UnexpectedToken, span_from(cur()));
            auto then_stmt = parse_func_body_stmt();
            if (!then_stmt) return core::make_unexpected(then_stmt.error());
            if (kNestedThen) {
                auto closing = expect(TokenType::RBrace);
                if (!closing) return core::make_unexpected(closing.error());
            }
            auto kw_else = expect(TokenType::KwElse);
            if (!kw_else) return core::make_unexpected(kw_else.error());
            auto else_lbrace = expect(TokenType::LBrace);
            if (!else_lbrace) return core::make_unexpected(else_lbrace.error());
            const bool kNestedElse = cur().type == TokenType::LBrace;
            if (!kNestedElse && !rewind())
                return frontend_error(FrontendError::UnexpectedToken, span_from(cur()));
            auto else_stmt = parse_func_body_stmt();
            if (!else_stmt) return core::make_unexpected(else_stmt.error());
            if (kNestedElse) {
                auto closing = expect(TokenType::RBrace);
                if (!closing) return core::make_unexpected(closing.error());
            }
            AstStatement stmt{};
            stmt.kind = AstStmtKind::If;
            stmt.bind_value = is_let;
            stmt.name = let_name;
            stmt.expr = cond.value();
            auto then_ptr = alloc_stmt(then_stmt.value());
            if (!then_ptr) return core::make_unexpected(then_ptr.error());
            auto else_ptr = alloc_stmt(else_stmt.value());
            if (!else_ptr) return core::make_unexpected(else_ptr.error());
            stmt.then_stmt = then_ptr.value();
            stmt.else_stmt = else_ptr.value();
            stmt.span =
                Span{cond->span.start, else_stmt->span.end, cond->span.line, cond->span.col};
            return stmt;
        }
        if (take(TokenType::KwMatch)) {
            const bool is_const = take(TokenType::KwConst) != nullptr;
            auto subject = parse_expr();
            if (!subject) return core::make_unexpected(subject.error());
            auto lbrace = expect(TokenType::LBrace);
            if (!lbrace) return core::make_unexpected(lbrace.error());
            AstStatement stmt{};
            stmt.kind = AstStmtKind::Match;
            stmt.is_const = is_const;
            stmt.expr = subject.value();
            while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                if (cur().type == TokenType::Ident && cur().text.eq({"case", 4}))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kCaseDetail);
                AstStatement::MatchArm arm{};
                arm.span = span_from(cur());
                if (take(TokenType::Underscore)) {
                    arm.is_wildcard = true;
                } else {
                    auto pattern = parse_arm_pattern_expr();
                    if (!pattern) return core::make_unexpected(pattern.error());
                    auto pattern_ptr = alloc_expr(pattern.value());
                    if (!pattern_ptr) return core::make_unexpected(pattern_ptr.error());
                    arm.pattern = pattern_ptr.value();
                }
                if (take(TokenType::KwIf)) {
                    auto guard = parse_expr();
                    if (!guard) return core::make_unexpected(guard.error());
                    auto guard_ptr = alloc_expr(guard.value());
                    if (!guard_ptr) return core::make_unexpected(guard_ptr.error());
                    arm.has_guard = true;
                    arm.guard = guard_ptr.value();
                }
                if (cur().type == TokenType::Colon)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), kMatchColonDetail);
                auto arrow = expect(TokenType::Arrow);
                if (!arrow) return core::make_unexpected(arrow.error());
                const bool saved_dot_stop = arm_body_stops_cross_line_dot;
                arm_body_stops_cross_line_dot = arm_body_needs_dot_stop();
                auto arm_stmt = parse_func_body_stmt();
                arm_body_stops_cross_line_dot = saved_dot_stop;
                if (!arm_stmt) return core::make_unexpected(arm_stmt.error());
                auto arm_ptr = alloc_stmt(arm_stmt.value());
                if (!arm_ptr) return core::make_unexpected(arm_ptr.error());
                arm.stmt = arm_ptr.value();
                arm.span.end = arm_ptr.value()->span.end;
                if (!stmt.match_arms.push(arm))
                    return frontend_error(FrontendError::TooManyItems, arm.span);
            }
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (stmt.match_arms.len == 0)
                return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
            stmt.span = Span{
                subject->span.start, rbrace.value()->end, subject->span.line, subject->span.col};
            return stmt;
        }
        if (cur().type == TokenType::LBrace) {
            const Token start = cur();
            advance();
            AstStatement block{};
            block.kind = AstStmtKind::Block;
            while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
                if (cur().type == TokenType::KwFor)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        span_from(cur()),
                        lit_str("static for loops are supported only in route bodies"));
                if (cur().type == TokenType::KwReturn && peek().type == TokenType::IntLit)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(cur()),
                                          kStatusReturnInMiddlewareDetail);
                if (cur().type == TokenType::KwLet) {
                    auto inner = parse_stmt();
                    if (!inner) return core::make_unexpected(inner.error());
                    auto inner_ptr = alloc_stmt(inner.value());
                    if (!inner_ptr) return core::make_unexpected(inner_ptr.error());
                    if (!push_block_stmt(block, inner_ptr.value()))
                        return frontend_error(FrontendError::TooManyItems, inner->span);
                    continue;
                }
                if (cur().type == TokenType::KwGuard) {
                    take(TokenType::KwGuard);
                    auto inner = parse_func_guard_stmt(prev());
                    if (!inner) return core::make_unexpected(inner.error());
                    auto inner_ptr = alloc_stmt(inner.value());
                    if (!inner_ptr) return core::make_unexpected(inner_ptr.error());
                    if (!push_block_stmt(block, inner_ptr.value()))
                        return frontend_error(FrontendError::TooManyItems, inner->span);
                    continue;
                }
                if (cur().type == TokenType::KwIf) {
                    auto inner = parse_func_body_stmt();
                    if (!inner) return core::make_unexpected(inner.error());
                    auto inner_ptr = alloc_stmt(inner.value());
                    if (!inner_ptr) return core::make_unexpected(inner_ptr.error());
                    if (!push_block_stmt(block, inner_ptr.value()))
                        return frontend_error(FrontendError::TooManyItems, inner->span);
                    break;
                }
                if (cur().type == TokenType::KwMatch) {
                    auto inner = parse_func_body_stmt();
                    if (!inner) return core::make_unexpected(inner.error());
                    auto inner_ptr = alloc_stmt(inner.value());
                    if (!inner_ptr) return core::make_unexpected(inner_ptr.error());
                    if (!push_block_stmt(block, inner_ptr.value()))
                        return frontend_error(FrontendError::TooManyItems, inner->span);
                    break;
                }
                auto expr = parse_expr();
                if (!expr) return core::make_unexpected(expr.error());
                AstStatement expr_stmt{};
                expr_stmt.kind = AstStmtKind::Expr;
                expr_stmt.expr = expr.value();
                expr_stmt.span = expr->span;
                auto expr_ptr = alloc_stmt(expr_stmt);
                if (!expr_ptr) return core::make_unexpected(expr_ptr.error());
                if (!block.block_stmts.push(expr_ptr.value()))
                    return frontend_error(FrontendError::TooManyItems, expr->span);
                const bool response_mutation =
                    expr->kind == AstExprKind::MethodCall && expr->lhs != nullptr &&
                    expr->lhs->kind == AstExprKind::Ident &&
                    (expr->name.eq({"set", 3}) || expr->name.eq({"add", 3}) ||
                     expr->name.eq({"remove", 6}));
                if (response_mutation) continue;
                break;
            }
            auto rbrace = expect(TokenType::RBrace);
            if (!rbrace) return core::make_unexpected(rbrace.error());
            if (block.block_stmts.len == 0)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*rbrace.value()),
                                      kEmptyBlockDetail);
            block.span = Span{start.start, rbrace.value()->end, start.line, start.col};
            return block;
        }
        auto expr = parse_expr();
        if (!expr) return core::make_unexpected(expr.error());
        AstStatement expr_stmt{};
        expr_stmt.kind = AstStmtKind::Expr;
        expr_stmt.expr = expr.value();
        expr_stmt.span = expr->span;
        return expr_stmt;
    }

    [[nodiscard]] static bool is_range_int_base_name(Str name) {
        return name.eq(lit_str("Int")) || name.eq(lit_str("i8")) || name.eq(lit_str("u8")) ||
               name.eq(lit_str("i16")) || name.eq(lit_str("u16")) || name.eq(lit_str("i32")) ||
               name.eq(lit_str("u32")) || name.eq(lit_str("i64")) || name.eq(lit_str("u64")) ||
               name.eq(lit_str("int"));
    }

    [[nodiscard]] FrontendResult<AstExpr> make_binary_expr(AstExprKind kind,
                                                           const AstExpr& lhs,
                                                           const AstExpr& rhs) {
        auto lhs_ptr = alloc_expr(lhs);
        if (!lhs_ptr) return core::make_unexpected(lhs_ptr.error());
        auto rhs_ptr = alloc_expr(rhs);
        if (!rhs_ptr) return core::make_unexpected(rhs_ptr.error());
        AstExpr expr{};
        expr.kind = kind;
        expr.lhs = lhs_ptr.value();
        expr.rhs = rhs_ptr.value();
        expr.span = Span{lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.col};
        return expr;
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_range_bound_atom(i64 depth) {
        if (depth > 32) return frontend_error(FrontendError::TooManyItems, span_from(cur()));
        if (const Token* lparen = take(TokenType::LParen)) {
            const NestedDelimiterGuard kNested(this);
            auto inner = parse_range_bound_expr(depth + 1);
            if (!inner) return core::make_unexpected(inner.error());
            auto rparen = expect(TokenType::RParen);
            if (!rparen) return core::make_unexpected(rparen.error());
            inner->span = Span{lparen->start, rparen.value()->end, lparen->line, lparen->col};
            return inner;
        }
        if (const Token* tok = take(TokenType::IntLit)) {
            return integer_expression(*tok, false, span_from(*tok));
        }
        if (const Token* ident = take(TokenType::Ident)) {
            AstExpr expr{};
            expr.kind = AstExprKind::Ident;
            expr.name = ident->text;
            expr.span = span_from(*ident);
            return expr;
        }
        if (cur().type == TokenType::Eof)
            return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
        return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_range_bound_unary_expr(i64 depth = 0) {
        if (depth > 32) return frontend_error(FrontendError::TooManyItems, span_from(cur()));
        if (const Token* plus = take(TokenType::Plus)) {
            auto operand = parse_range_bound_unary_expr(depth + 1);
            if (!operand) return core::make_unexpected(operand.error());
            operand->span.start = plus->start;
            operand->span.line = plus->line;
            operand->span.col = plus->col;
            return operand;
        }
        if (const Token* minus = take(TokenType::Minus)) {
            if (cur().type == TokenType::IntLit) return parse_fused_negative_int_lit(*minus);
            auto operand = parse_range_bound_unary_expr(depth + 1);
            if (!operand) return core::make_unexpected(operand.error());
            AstExpr zero{};
            zero.kind = AstExprKind::IntLit;
            zero.int_value = 0;
            zero.span = span_from(*minus);
            return make_binary_expr(AstExprKind::Sub, zero, operand.value());
        }
        return parse_range_bound_atom(depth);
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_range_bound_mul_expr(i64 depth = 0) {
        auto lhs = parse_range_bound_unary_expr(depth);
        if (!lhs) return core::make_unexpected(lhs.error());
        while (take(TokenType::Star)) {
            auto rhs = parse_range_bound_unary_expr(depth);
            if (!rhs) return core::make_unexpected(rhs.error());
            auto mul = make_binary_expr(AstExprKind::Mul, lhs.value(), rhs.value());
            if (!mul) return core::make_unexpected(mul.error());
            lhs = mul.value();
        }
        return lhs.value();
    }

    [[nodiscard]] FrontendResult<AstExpr> parse_range_bound_expr(i64 depth = 0) {
        auto lhs = parse_range_bound_mul_expr(depth);
        if (!lhs) return core::make_unexpected(lhs.error());
        while (true) {
            AstExprKind kind = AstExprKind::Ident;
            if (take(TokenType::Plus))
                kind = AstExprKind::Add;
            else if (take(TokenType::Minus))
                kind = AstExprKind::Sub;
            else
                break;
            auto rhs = parse_range_bound_mul_expr(depth);
            if (!rhs) return core::make_unexpected(rhs.error());
            auto combined = make_binary_expr(kind, lhs.value(), rhs.value());
            if (!combined) return core::make_unexpected(combined.error());
            lhs = combined.value();
        }
        return lhs.value();
    }

    [[nodiscard]] FrontendResult<AstTypeRef> parse_range_int_type_after_lt(Str base_name) {
        auto lo = parse_range_bound_expr();
        if (!lo) return core::make_unexpected(lo.error());
        bool half_open = false;
        if (take(TokenType::DotDotLt)) {
            half_open = true;
        } else if (!take(TokenType::DotDotDot) && !take(TokenType::Comma)) {
            if (cur().type == TokenType::Eof)
                return frontend_error(FrontendError::UnexpectedEof, span_from(cur()));
            return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
        }
        auto hi = parse_range_bound_expr();
        if (!hi) return core::make_unexpected(hi.error());
        auto gt = expect(TokenType::Gt);
        if (!gt) return core::make_unexpected(gt.error());
        auto lo_ptr = alloc_expr(lo.value());
        if (!lo_ptr) return core::make_unexpected(lo_ptr.error());
        auto hi_ptr = alloc_expr(hi.value());
        if (!hi_ptr) return core::make_unexpected(hi_ptr.error());
        AstTypeRef out{};
        out.name = base_name;
        out.is_range_int = true;
        out.range_half_open = half_open;
        out.range_lo = lo_ptr.value();
        out.range_hi = hi_ptr.value();
        return out;
    }

    [[nodiscard]] FrontendResult<AstTypeRef> parse_func_type_ref() {
        AstTypeRef out{};
        // Surface sugar: `[T]` desugars to `Array<T>`. Recurses for nested
        // forms like `[[Int]]` → `Array<Array<Int>>`. The "Array" name here
        // uses a C-string literal with static storage duration, matching the
        // pattern for other internal names (e.g., `Str{"Self", 4}`).
        if (const Token* lbracket = take(TokenType::LBracket)) {
            auto elem = parse_func_type_ref();
            if (!elem) return core::make_unexpected(elem.error());
            auto rbracket = expect(TokenType::RBracket);
            if (!rbracket) return core::make_unexpected(rbracket.error());
            out.name = Str{"Array", 5};
            auto elem_ptr = alloc_type(elem.value());
            if (!elem_ptr) return core::make_unexpected(elem_ptr.error());
            if (!out.type_arg_namespaces.push(elem->namespace_name))
                return frontend_error(FrontendError::TooManyItems, span_from(*lbracket));
            if (!out.type_arg_names.push(elem->name))
                return frontend_error(FrontendError::TooManyItems, span_from(*lbracket));
            if (!out.type_args.push(elem_ptr.value()))
                return frontend_error(FrontendError::TooManyItems, span_from(*lbracket));
            return out;
        }
        if (take(TokenType::LParen)) {
            out.is_tuple = true;
            while (true) {
                auto elem = parse_func_type_ref();
                if (!elem) return core::make_unexpected(elem.error());
                if (!elem->is_tuple && !elem->is_range_int && elem->type_args.len == 0 &&
                    elem->name.len.value() != 0) {
                    if (!out.tuple_elem_names.push(elem->name))
                        return frontend_error(FrontendError::TooManyItems, Span{});
                } else {
                    if (!out.tuple_elem_names.push({}))
                        return frontend_error(FrontendError::TooManyItems, Span{});
                }
                auto elem_ptr = alloc_type(elem.value());
                if (!elem_ptr) return core::make_unexpected(elem_ptr.error());
                if (!out.tuple_elem_types.push(elem_ptr.value()))
                    return frontend_error(FrontendError::TooManyItems, Span{});
                if (take(TokenType::RParen)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            if (out.tuple_elem_types.len < 2)
                return frontend_error(FrontendError::UnsupportedSyntax, span_from(prev()));
            return out;
        }
        auto type_name = expect(TokenType::Ident);
        if (!type_name) return core::make_unexpected(type_name.error());
        out.name = type_name.value()->text;
        if (take(TokenType::Dot)) {
            out.namespace_name = out.name;
            auto member_name = expect(TokenType::Ident);
            if (!member_name) return core::make_unexpected(member_name.error());
            out.name = member_name.value()->text;
        }
        if (out.namespace_name.empty() && is_range_int_base_name(out.name) && take(TokenType::Lt)) {
            return parse_range_int_type_after_lt(out.name);
        }
        if (take(TokenType::Lt)) {
            while (true) {
                auto type_arg = parse_func_type_ref();
                if (!type_arg) return core::make_unexpected(type_arg.error());
                if (!out.type_arg_namespaces.push(type_arg->namespace_name))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_name.value()));
                if (!out.type_arg_names.push(type_arg->name))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_name.value()));
                auto type_arg_ptr = alloc_type(type_arg.value());
                if (!type_arg_ptr) return core::make_unexpected(type_arg_ptr.error());
                if (!out.type_args.push(type_arg_ptr.value()))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_name.value()));
                if (take(TokenType::Gt)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }
        return out;
    }

    FrontendResult<AstItem> parse_func() {
        auto kw = expect(TokenType::KwFunc);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());

        auto item = make_mapped<AstItem>();
        if (!item) return frontend_error(FrontendError::OutOfMemory, span_from(*kw.value()));
        AstItem& out = *item;
        out.kind = AstItemKind::Func;
        out.func.name = name.value()->text;
        out.func.span = span_from(*kw.value());

        auto append_constraint = [&](AstFunctionDecl::TypeParamDecl& target,
                                     Str constraint_namespace,
                                     Str constraint_name,
                                     Span span) -> FrontendResult<void> {
            target.has_constraint = true;
            if (target.constraints.len == 0) {
                target.constraint_namespace = constraint_namespace;
                target.constraint = constraint_name;
            }
            if (!target.constraint_namespaces.push(constraint_namespace))
                return frontend_error(FrontendError::TooManyItems, span);
            if (!target.constraints.push(constraint_name))
                return frontend_error(FrontendError::TooManyItems, span);
            return {};
        };

        if (take(TokenType::Lt)) {
            while (true) {
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                AstFunctionDecl::TypeParamDecl decl{};
                decl.name = type_param.value()->text;
                if (take(TokenType::Colon)) {
                    while (true) {
                        auto constraint = expect(TokenType::Ident);
                        if (!constraint) return core::make_unexpected(constraint.error());
                        Str constraint_namespace{};
                        Str constraint_name = constraint.value()->text;
                        if (take(TokenType::Dot)) {
                            constraint_namespace = constraint_name;
                            auto member = expect(TokenType::Ident);
                            if (!member) return core::make_unexpected(member.error());
                            constraint_name = member.value()->text;
                        }
                        auto appended = append_constraint(decl,
                                                          constraint_namespace,
                                                          constraint_name,
                                                          span_from(*constraint.value()));
                        if (!appended) return core::make_unexpected(appended.error());
                        if (cur().type != TokenType::Comma || peek(1).type == TokenType::Gt) break;
                        auto comma = expect(TokenType::Comma);
                        if (!comma) return core::make_unexpected(comma.error());
                    }
                }
                if (!out.func.type_params.push(decl))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_param.value()));
                if (take(TokenType::Gt)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }

        auto lparen = expect(TokenType::LParen);
        if (!lparen) return core::make_unexpected(lparen.error());

        if (!take(TokenType::RParen)) {
            while (true) {
                const bool has_underscore = take(TokenType::Underscore) != nullptr;
                auto param_name = expect(TokenType::Ident);
                if (!param_name) return core::make_unexpected(param_name.error());
                auto colon = expect(TokenType::Colon);
                if (!colon) return core::make_unexpected(colon.error());
                auto type_ref = parse_func_type_ref();
                if (!type_ref) return core::make_unexpected(type_ref.error());
                AstFunctionDecl::ParamDecl param{};
                param.name = param_name.value()->text;
                param.type = type_ref.value();
                param.has_underscore_label = has_underscore;
                if (!out.func.params.push(param))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*param_name.value()));
                if (take(TokenType::RParen)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }

        if (take(TokenType::ThinArrow)) {
            auto ret_type = parse_func_type_ref();
            if (!ret_type) return core::make_unexpected(ret_type.error());
            out.func.has_return_type = true;
            out.func.return_type = ret_type.value();
        }
        if (take(TokenType::KwWhere)) {
            while (true) {
                auto constraint = expect(TokenType::Ident);
                if (!constraint) return core::make_unexpected(constraint.error());
                Str constraint_namespace{};
                Str constraint_name = constraint.value()->text;
                if (take(TokenType::Dot)) {
                    constraint_namespace = constraint_name;
                    auto member = expect(TokenType::Ident);
                    if (!member) return core::make_unexpected(member.error());
                    constraint_name = member.value()->text;
                }
                auto lparen = expect(TokenType::LParen);
                if (!lparen) return core::make_unexpected(lparen.error());
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());

                AstFunctionDecl::TypeParamDecl* target = nullptr;
                for (u32 ti = 0; ti < out.func.type_params.len; ti++) {
                    if (out.func.type_params[ti].name.eq(type_param.value()->text)) {
                        target = &out.func.type_params[ti];
                        break;
                    }
                }
                if (target == nullptr)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*type_param.value()),
                                          type_param.value()->text);
                auto appended = append_constraint(
                    *target, constraint_namespace, constraint_name, span_from(*constraint.value()));
                if (!appended) return core::make_unexpected(appended.error());

                if (!take(TokenType::Comma)) break;
            }
        }
        AstStatement body_stmt{};
        if (take(TokenType::Arrow)) {
            auto body = parse_expr();
            if (!body) return core::make_unexpected(body.error());
            body_stmt.kind = AstStmtKind::Expr;
            body_stmt.expr = body.value();
            body_stmt.span = body->span;
        } else {
            const bool saved_in_function_body = in_function_body;
            in_function_body = true;
            auto body = parse_func_body_stmt();
            in_function_body = saved_in_function_body;
            if (!body) return core::make_unexpected(body.error());
            body_stmt = body.value();
        }
        auto body_ptr = alloc_stmt(body_stmt);
        if (!body_ptr) return core::make_unexpected(body_ptr.error());

        out.func.body = body_ptr.value();
        out.span =
            Span{kw.value()->start, body_ptr.value()->span.end, kw.value()->line, kw.value()->col};
        out.func.span = out.span;
        return out;
    }

    FrontendResult<AstItem> parse_variant() {
        auto kw = expect(TokenType::KwVariant);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());

        AstItem item{};
        item.kind = AstItemKind::Variant;
        item.variant.name = name.value()->text;
        item.variant.span =
            Span{kw.value()->start, kw.value()->end, kw.value()->line, kw.value()->col};

        if (take(TokenType::Lt)) {
            while (true) {
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                if (!item.variant.type_params.push(type_param.value()->text))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_param.value()));
                if (take(TokenType::Gt)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }

        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());

        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto case_name = expect(TokenType::Ident);
            if (!case_name) return core::make_unexpected(case_name.error());
            AstVariantDecl::CaseDecl case_decl{};
            case_decl.name = case_name.value()->text;
            if (take(TokenType::LParen)) {
                auto payload_type = parse_func_type_ref();
                if (!payload_type) return core::make_unexpected(payload_type.error());
                case_decl.has_payload = true;
                case_decl.payload_type = payload_type.value();
                auto rparen = expect(TokenType::RParen);
                if (!rparen) return core::make_unexpected(rparen.error());
            }
            if (!item.variant.cases.push(case_decl))
                return frontend_error(FrontendError::TooManyItems, span_from(*case_name.value()));
            take(TokenType::Comma);
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (item.variant.cases.len == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        item.span = Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.variant.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_protocol() {
        auto kw = expect(TokenType::KwProtocol);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        AstItem item{};
        item.kind = AstItemKind::Protocol;
        item.protocol.name = name.value()->text;
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            if (cur().type == TokenType::Ident && cur().text.eq({"type", 4})) {
                auto type_kw = expect(TokenType::Ident);
                if (!type_kw) return core::make_unexpected(type_kw.error());
                auto assoc_name = expect(TokenType::Ident);
                if (!assoc_name) return core::make_unexpected(assoc_name.error());
                AstProtocolDecl::AssociatedTypeDecl assoc{};
                assoc.name = assoc_name.value()->text;
                if (!item.protocol.associated_types.push(assoc))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*assoc_name.value()));
                continue;
            }
            auto func_kw = expect(TokenType::KwFunc);
            if (!func_kw) return core::make_unexpected(func_kw.error());
            auto method_name = expect(TokenType::Ident);
            if (!method_name) return core::make_unexpected(method_name.error());
            AstProtocolDecl::MethodDecl method{};
            method.name = method_name.value()->text;
            auto lparen = expect(TokenType::LParen);
            if (!lparen) return core::make_unexpected(lparen.error());
            if (!take(TokenType::RParen)) {
                while (true) {
                    const bool has_underscore = take(TokenType::Underscore) != nullptr;
                    auto param_name = expect(TokenType::Ident);
                    if (!param_name) return core::make_unexpected(param_name.error());
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    auto type_ref = parse_func_type_ref();
                    if (!type_ref) return core::make_unexpected(type_ref.error());
                    AstProtocolDecl::MethodDecl::ParamDecl param{};
                    param.name = param_name.value()->text;
                    param.type = type_ref.value();
                    param.has_underscore_label = has_underscore;
                    if (!method.params.push(param))
                        return frontend_error(FrontendError::TooManyItems,
                                              span_from(*param_name.value()));
                    if (take(TokenType::RParen)) break;
                    auto comma = expect(TokenType::Comma);
                    if (!comma) return core::make_unexpected(comma.error());
                }
            }
            if (take(TokenType::ThinArrow)) {
                auto ret_type = parse_func_type_ref();
                if (!ret_type) return core::make_unexpected(ret_type.error());
                method.has_return_type = true;
                method.return_type = ret_type.value();
            }
            if (take(TokenType::Arrow)) {
                auto body = parse_expr();
                if (!body) return core::make_unexpected(body.error());
                AstStatement body_stmt{};
                body_stmt.kind = AstStmtKind::Expr;
                body_stmt.expr = body.value();
                body_stmt.span = body->span;
                auto body_ptr = alloc_stmt(body_stmt);
                if (!body_ptr) return core::make_unexpected(body_ptr.error());
                method.default_body = body_ptr.value();
            } else if (cur().type == TokenType::LBrace) {
                const bool saved_in_function_body = in_function_body;
                in_function_body = true;
                auto body = parse_func_body_stmt();
                in_function_body = saved_in_function_body;
                if (!body) return core::make_unexpected(body.error());
                auto body_ptr = alloc_stmt(body.value());
                if (!body_ptr) return core::make_unexpected(body_ptr.error());
                method.default_body = body_ptr.value();
            }
            if (!item.protocol.methods.push(method))
                return frontend_error(FrontendError::TooManyItems, span_from(*method_name.value()));
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        item.span = Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.protocol.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_impl() {
        auto target = parse_func_type_ref();
        if (!target) return core::make_unexpected(target.error());
        auto kw = expect(TokenType::KwImpl);
        if (!kw) return core::make_unexpected(kw.error());
        AstItem item{};
        item.kind = AstItemKind::Impl;
        item.impl_decl.target = target.value();
        while (true) {
            auto proto = expect(TokenType::Ident);
            if (!proto) return core::make_unexpected(proto.error());
            Str proto_namespace{};
            Str proto_name = proto.value()->text;
            if (take(TokenType::Dot)) {
                proto_namespace = proto_name;
                auto member = expect(TokenType::Ident);
                if (!member) return core::make_unexpected(member.error());
                proto_name = member.value()->text;
            }
            if (!item.impl_decl.protocol_namespaces.push(proto_namespace))
                return frontend_error(FrontendError::TooManyItems, span_from(*proto.value()));
            if (!item.impl_decl.protocols.push(proto_name))
                return frontend_error(FrontendError::TooManyItems, span_from(*proto.value()));
            if (!take(TokenType::Comma)) break;
        }
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            if (cur().type == TokenType::Ident && cur().text.eq({"type", 4})) {
                auto type_kw = expect(TokenType::Ident);
                if (!type_kw) return core::make_unexpected(type_kw.error());
                auto assoc_name = expect(TokenType::Ident);
                if (!assoc_name) return core::make_unexpected(assoc_name.error());
                auto eq = expect(TokenType::Eq);
                if (!eq) return core::make_unexpected(eq.error());
                auto type_ref = parse_func_type_ref();
                if (!type_ref) return core::make_unexpected(type_ref.error());
                AstImplDecl::AssociatedTypeBinding assoc{};
                assoc.name = assoc_name.value()->text;
                assoc.type = type_ref.value();
                if (!item.impl_decl.associated_types.push(assoc))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*assoc_name.value()));
                continue;
            }
            auto method = parse_func();
            if (!method) return core::make_unexpected(method.error());
            if (method->kind != AstItemKind::Func)
                return frontend_error(FrontendError::UnsupportedSyntax, item.span);
            if (!item.impl_decl.methods.push(method->func))
                return frontend_error(FrontendError::TooManyItems, span_from(*kw.value()));
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        item.span = Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.impl_decl.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_import() {
        auto kw = expect(TokenType::KwImport);
        if (!kw) return core::make_unexpected(kw.error());
        AstItem item{};
        item.kind = AstItemKind::Import;
        if (cur().type == TokenType::Ident && cur().text.eq(lit_str("Crypto"))) {
            const Token& module = consume().at(toks->tokens.data);
            item.import_decl.path = lit_str("@rut/Crypto.rut");
            item.import_decl.is_system_crypto = true;
            item.import_decl.has_namespace_alias = true;
            item.import_decl.namespace_alias = lit_str("Crypto");
            item.span = Span{kw.value()->start, module.end, kw.value()->line, kw.value()->col};
            item.import_decl.span = item.span;
            return item;
        }
        if (take(TokenType::LBrace)) {
            item.import_decl.selective = true;
            while (true) {
                auto name = expect(TokenType::Ident);
                if (!name) return core::make_unexpected(name.error());
                AstImportDecl::SelectedName selected{};
                selected.name = name.value()->text;
                if (take(TokenType::KwAs)) {
                    auto alias = expect(TokenType::Ident);
                    if (!alias) return core::make_unexpected(alias.error());
                    selected.has_alias = true;
                    selected.alias = alias.value()->text;
                }
                if (!item.import_decl.selected_names.push(selected))
                    return frontend_error(FrontendError::TooManyItems, span_from(*name.value()));
                if (take(TokenType::RBrace)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
            auto from_kw = expect(TokenType::Ident);
            if (!from_kw) return core::make_unexpected(from_kw.error());
            if (!from_kw.value()->text.eq({"from", 4}))
                return frontend_error(FrontendError::UnexpectedToken,
                                      span_from(*from_kw.value()),
                                      from_kw.value()->text);
        } else if (take(TokenType::Star)) {
            auto as_kw = expect(TokenType::KwAs);
            if (!as_kw) return core::make_unexpected(as_kw.error());
            auto alias = expect(TokenType::Ident);
            if (!alias) return core::make_unexpected(alias.error());
            item.import_decl.has_namespace_alias = true;
            item.import_decl.namespace_alias = alias.value()->text;
            auto from_kw = expect(TokenType::Ident);
            if (!from_kw) return core::make_unexpected(from_kw.error());
            if (!from_kw.value()->text.eq({"from", 4}))
                return frontend_error(FrontendError::UnexpectedToken,
                                      span_from(*from_kw.value()),
                                      from_kw.value()->text);
        }
        auto path = expect(TokenType::StringLit);
        if (!path) return core::make_unexpected(path.error());
        item.import_decl.path = path.value()->text;
        item.span = Span{kw.value()->start, path.value()->end, kw.value()->line, kw.value()->col};
        item.import_decl.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_using() {
        auto kw = expect(TokenType::KwUsing);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        auto eq = expect(TokenType::Eq);
        if (!eq) return core::make_unexpected(eq.error());
        auto first = expect(TokenType::Ident);
        if (!first) return core::make_unexpected(first.error());
        AstItem item{};
        item.kind = AstItemKind::Using;
        item.using_decl.name = name.value()->text;
        if (!item.using_decl.target_parts.push(first.value()->text))
            return frontend_error(FrontendError::TooManyItems, span_from(*first.value()));
        while (take(TokenType::Dot)) {
            auto part = expect(TokenType::Ident);
            if (!part) return core::make_unexpected(part.error());
            if (!item.using_decl.target_parts.push(part.value()->text))
                return frontend_error(FrontendError::TooManyItems, span_from(*part.value()));
        }
        if (item.using_decl.target_parts.len < 2)
            return frontend_error(
                FrontendError::UnsupportedSyntax,
                Span{kw.value()->start, cur().start, kw.value()->line, kw.value()->col});
        item.span = Span{kw.value()->start, prev().end, kw.value()->line, kw.value()->col};
        item.using_decl.span = item.span;
        return item;
    }

    FrontendResult<AstItem> parse_type_alias() {
        auto type_kw = expect(TokenType::Ident);
        if (!type_kw) return core::make_unexpected(type_kw.error());
        if (!type_kw.value()->text.eq({"type", 4}))
            return frontend_error(
                FrontendError::UnexpectedToken, span_from(*type_kw.value()), type_kw.value()->text);
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());

        AstItem item{};
        item.kind = AstItemKind::TypeAlias;
        item.span = span_from(*type_kw.value());
        item.type_alias.span = item.span;
        item.type_alias.name = name.value()->text;

        if (take(TokenType::Lt)) {
            while (true) {
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                if (!item.type_alias.type_params.push(type_param.value()->text))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_param.value()));
                if (take(TokenType::Gt)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }

        if (take(TokenType::Eq)) {
            auto target = parse_func_type_ref();
            if (!target) return core::make_unexpected(target.error());
            item.type_alias.target = target.value();
            return item;
        }

        auto match_kw = expect(TokenType::KwMatch);
        if (!match_kw) return core::make_unexpected(match_kw.error());
        item.type_alias.is_match = true;
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            if (cur().type == TokenType::Ident && cur().text.eq({"case", 4}))
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(cur()), kCaseDetail);
            const Token arm_start = cur();
            AstTypeAliasDecl::ArmDecl arm{};
            if (take(TokenType::Underscore)) {
                arm.is_wildcard = true;
            } else {
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                arm.type_param = type_param.value()->text;
                if (take(TokenType::Dot)) {
                    auto associated_name = expect(TokenType::Ident);
                    if (!associated_name) return core::make_unexpected(associated_name.error());
                    arm.associated_name = associated_name.value()->text;
                }
                if (take(TokenType::EqEq)) {
                    arm.is_type_equality = true;
                    auto rhs_type_param = expect(TokenType::Ident);
                    if (!rhs_type_param) return core::make_unexpected(rhs_type_param.error());
                    arm.rhs_type_param = rhs_type_param.value()->text;
                    if (take(TokenType::Dot)) {
                        auto rhs_associated_name = expect(TokenType::Ident);
                        if (!rhs_associated_name)
                            return core::make_unexpected(rhs_associated_name.error());
                        arm.rhs_associated_name = rhs_associated_name.value()->text;
                    }
                } else {
                    if (arm.associated_name.len.value() != 0)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*type_param.value()));
                    auto colon = expect(TokenType::Colon);
                    if (!colon) return core::make_unexpected(colon.error());
                    auto constraint = expect(TokenType::Ident);
                    if (!constraint) return core::make_unexpected(constraint.error());
                    arm.constraint = constraint.value()->text;
                    if (take(TokenType::Dot)) {
                        arm.constraint_namespace = arm.constraint;
                        auto member = expect(TokenType::Ident);
                        if (!member) return core::make_unexpected(member.error());
                        arm.constraint = member.value()->text;
                    }
                }
            }
            auto arrow = expect(TokenType::Arrow);
            if (!arrow) return core::make_unexpected(arrow.error());
            auto target = parse_func_type_ref();
            if (!target) return core::make_unexpected(target.error());
            arm.type = target.value();
            if (!item.type_alias.arms.push(arm))
                return frontend_error(FrontendError::TooManyItems, span_from(arm_start));
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (item.type_alias.arms.len == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        return item;
    }

    FrontendResult<AstItem> parse_struct() {
        auto kw = expect(TokenType::KwStruct);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        AstItem item{};
        item.kind = AstItemKind::Struct;
        item.struct_decl.name = name.value()->text;
        item.struct_decl.span =
            Span{kw.value()->start, kw.value()->end, kw.value()->line, kw.value()->col};
        if (take(TokenType::Lt)) {
            while (true) {
                auto type_param = expect(TokenType::Ident);
                if (!type_param) return core::make_unexpected(type_param.error());
                if (!item.struct_decl.type_params.push(type_param.value()->text))
                    return frontend_error(FrontendError::TooManyItems,
                                          span_from(*type_param.value()));
                if (take(TokenType::Gt)) break;
                auto comma = expect(TokenType::Comma);
                if (!comma) return core::make_unexpected(comma.error());
            }
        }
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());

        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto field_name = expect_field_name();
            if (!field_name) return core::make_unexpected(field_name.error());
            auto colon = expect(TokenType::Colon);
            if (!colon) return core::make_unexpected(colon.error());
            auto field_type = parse_func_type_ref();
            if (!field_type) return core::make_unexpected(field_type.error());
            AstStructDecl::FieldDecl field{};
            field.name = field_name.value()->text;
            field.type = field_type.value();
            if (range_int{item.struct_decl.fields.len}.value() >= file->limits.max_struct_fields ||
                !item.struct_decl.fields.push(field))
                return frontend_error(FrontendError::TooManyItems, span_from(*field_name.value()));
            take(TokenType::Comma);
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (item.struct_decl.fields.len == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        item.span = Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.struct_decl.span = item.span;
        return item;
    }

    static bool is_method_keyword(TokenType t) {
        return t == TokenType::KwGet || t == TokenType::KwPost || t == TokenType::KwPut ||
               t == TokenType::KwDelete || t == TokenType::KwPatch || t == TokenType::KwHead ||
               t == TokenType::KwOptions;
    }

    FrontendResult<AstDecorator> parse_decorator_atom() {
        auto at = expect(TokenType::At);
        if (!at) return core::make_unexpected(at.error());
        auto name_tok = expect(TokenType::Ident);
        if (!name_tok) return core::make_unexpected(name_tok.error());
        return frontend_error(
            FrontendError::UnsupportedSyntax,
            Span{at.value()->start, name_tok.value()->end, at.value()->line, at.value()->col},
            lit_str("decorators are deprecated"));
    }

    // Convert a DurLit token ("500ms"/"5s"/"2m"/"1h") to whole seconds, rounding
    // up sub-second values to 1. Returns 0 on a malformed literal.
    static u32 dur_lit_to_seconds(Str t) {
        range_int<0, __int128_t{UINT32_MAX} + 1> digits;
        StrLength i;
        for (; i < t.len.value(); i++) {
            range_int<0, 10> digit;
            if (!digit.try_set(t.ptr[i.index()] - '0')) break;
            if (!digits.try_set((digits.scaled_by<10>() + digit).value())) return 0;
        }
        const Str kUnit = t.slice(i.value(), t.len.value());
        decltype(digits.scaled_by<3600>()) secs;
        if (kUnit.eq({"ms", 2}))
            secs =
                (digits + range_constant<999>()).divided_by<1000>();  // round sub-second up to 1s
        else if (kUnit.eq({"s", 1}))
            secs = digits;
        else if (kUnit.eq({"m", 1}))
            secs = digits.scaled_by<60>();
        else if (kUnit.eq({"h", 1}))
            secs = digits.scaled_by<3600>();
        else
            return 0;
        if (secs == 0 && digits > 0) secs = range_constant<1>();  // e.g. 1ms → 1s
        return secs.min(range_constant<UINT32_MAX>()).to<decltype(dur_lit_to_seconds(t))>();
    }

    // Cache lifetimes and rate-limit windows are checked against their
    // respective destination widths. Milliseconds round up to whole seconds.
    template <typename Seconds>
    [[nodiscard]] static bool dur_lit_to_rate_limit_seconds(Str t, Seconds* out) {
        if (out == nullptr) return false;
        u64 digits = 0;
        StrLength cursor;
        while (cursor < t.len.value()) {
            range_int<0, INT64_MAX> slot;
            if (!slot.try_set(cursor.value())) return false;
            range_int<0, 10> digit;
            const auto decimal = range_int{t.ptr[slot.index()]} - range_constant<'0'>();
            if (!digit.try_set(decimal.value())) break;
            u64 shifted;
            if (mul_overflow(digits, u64{10}, &shifted) ||
                add_overflow(shifted, digit.to_u64(), &digits))
                return false;
            cursor = slot + range_constant<1>();
        }
        range_int<0, INT64_MAX> unit_slot;
        if (digits == 0 || cursor >= t.len.value() || !unit_slot.try_set(cursor.value()))
            return false;
        const Str unit{t.ptr + unit_slot.index(), (t.len - unit_slot).max(range_constant<0>())};
        if (unit.eq({"ms", 2})) {
            const auto round_up = bounded_remainder<1000>(digits).min(range_constant<1>());
            return (bounded_quotient<1000>(digits) + round_up).to(out);
        }
        if (unit.eq({"s", 1})) {
            range_int<1, __int128_t{INT64_MAX} + 1> seconds;
            return seconds.try_set(digits) && seconds.to(out);
        }
        if (unit.eq({"m", 1})) {
            range_int<1, INT64_MAX / 60 + 1> minutes;
            return minutes.try_set(digits) && minutes.scaled_by<60>().to(out);
        }
        if (unit.eq({"h", 1})) {
            range_int<1, INT64_MAX / 3600 + 1> hours;
            return hours.try_set(digits) && hours.scaled_by<3600>().to(out);
        }
        return false;
    }

    // Convert a duration literal to the exact whole-second representation used
    // by response_read_timeout. This intentionally does not share the rounded
    // decorator conversion above and never clamps or saturates.
    static bool dur_lit_to_exact_response_read_seconds(Str t, u8* out) {
        if (out == nullptr) return false;
        // 63 seconds can be written as at most 63000 in any supported unit.
        range_int<0, 63001> digits;
        StrLength cursor;
        while (cursor < t.len.value()) {
            range_int<0, INT64_MAX> body;
            if (!body.try_set(cursor.value())) return false;
            const auto byte = range_int{byte_value(t.ptr[body.index()])};
            range_int<0, 10> digit;
            if (!digit.try_set((byte - range_constant<'0'>()).value())) break;
            if (!digits.try_set((digits.scaled_by<10>() + digit).value())) return false;
            if (!cursor.try_set_at_most(body + range_constant<1>(), t.len)) return false;
        }
        const auto factor = duration_factor(t.slice(cursor.value(), t.len.value()));
        const auto milliseconds = digits * factor;
        const auto seconds = milliseconds.divided_by<1000>();
        range_int<1, 64> checked;
        if (seconds.scaled_by<1000>() != milliseconds.value() || !checked.try_set(seconds.value()))
            return false;
        *out = checked.to<u8>();
        return true;
    }

    // Parse one official (built-in) decorator: `@name(args)`. Only a fixed
    // whitelist is accepted — there are no user-defined decorators. Unknown
    // names are a parse error.
    // Parse one @rateLimit `by:` key source into `spec`: `ip`, or one of
    // header/query/cookie/param("name"). Sources are plain identifiers.
    FrontendResult<bool> parse_rate_limit_source(RateLimitKeySpec& spec, Span deco_span) {
        auto src = expect(TokenType::Ident);
        if (!src) return core::make_unexpected(src.error());
        const Str kName = src.value()->text;
        if (kName.eq({"ip", 2})) {
            if (!spec.add(RateLimitKeyKind::Ip, nullptr, 0))
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*src.value()),
                                      kRateLimitKeyCountDetail);
            return true;
        }
        RateLimitKeyKind kind;
        if (kName.eq({"header", 6}))
            kind = RateLimitKeyKind::Header;
        else if (kName.eq({"query", 5}))
            kind = RateLimitKeyKind::Query;
        else if (kName.eq({"cookie", 6}))
            kind = RateLimitKeyKind::Cookie;
        else if (kName.eq({"param", 5}))
            kind = RateLimitKeyKind::Param;
        else
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*src.value()), kRateLimitSourcesDetail);
        if (!expect(TokenType::LParen))
            return frontend_error(FrontendError::UnexpectedToken, deco_span, kName);
        auto arg = expect(TokenType::StringLit);
        if (!arg) return core::make_unexpected(arg.error());
        if (!expect(TokenType::RParen))
            return frontend_error(FrontendError::UnexpectedToken, deco_span, kName);
        if (arg.value()->text.len.value() >
            range_constant<RateLimitKeyComponent::kMaxName>().value())
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(*arg.value()),
                                  lit_str("rate-limit key names must be at most 32 bytes"));
        const i64 name_len = range_int{arg.value()->text.len.value()}.to<i64>();
        if (!spec.add(kind, arg.value()->text.ptr, name_len))
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(*src.value()),
                                  kRateLimitKeyCountDetail);
        return true;
    }

    FrontendResult<AstDecorator> parse_official_decorator() {
        auto at = expect(TokenType::At);
        if (!at) return core::make_unexpected(at.error());
        auto name_tok = expect(TokenType::Ident);
        if (!name_tok) return core::make_unexpected(name_tok.error());
        AstDecorator deco{};
        deco.name = name_tok.value()->text;
        deco.span =
            Span{at.value()->start, name_tok.value()->end, at.value()->line, at.value()->col};

        if (deco.name.eq(lit_str("host"))) {
            if (!expect(TokenType::LParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span);
            auto host = expect(TokenType::StringLit);
            if (!host || !route_host_pattern_valid(host.value()->text) ||
                !expect(TokenType::RParen))
                return frontend_error(
                    FrontendError::UnsupportedSyntax,
                    deco.span,
                    lit_str(
                        "@host requires one DNS name, bracketed IPv6 literal or edge wildcard"));
            deco.route_host = host.value()->text;
            return deco;
        }
        if (deco.name.eq(lit_str("cache"))) {
            constexpr Str kDetail = lit_str("@cache requires ttl: a duration from 1s to 24h");
            if (!expect(TokenType::LParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, kDetail);
            auto label = expect(TokenType::Ident);
            if (!label || !label.value()->text.eq(lit_str("ttl")) || !expect(TokenType::Colon))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, kDetail);
            auto duration = expect(TokenType::DurLit);
            if (!duration) return core::make_unexpected(duration.error());
            const Str text = duration.value()->text;
            if ((text.len.value() >= 2 &&
                 Str{text.ptr + text.len.value() - 2, 2}.eq(lit_str("ms"))) ||
                !dur_lit_to_rate_limit_seconds(text, &deco.http_cache_ttl) ||
                deco.http_cache_ttl == 0 || deco.http_cache_ttl > 86400 ||
                !expect(TokenType::RParen))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, kDetail);
            return deco;
        }
        if (deco.name.eq(lit_str("compress"))) {
            constexpr Str kDetail = lit_str(
                "@compress accepts optional encodings: [.zstd, .br, .gzip, .deflate], minSize, "
                "gzip, br, zstd, deflate, and level arguments");
            RouteCompressConfig cfg{};
            cfg.enabled_mask = RouteCompressConfig::kDefaultMask;
            if (cur().type == TokenType::LParen) {
                advance();
                bool seen_encodings = false;
                bool seen_min_size = false;
                bool seen_gzip = false;
                bool seen_br = false;
                bool seen_zstd = false;
                bool seen_deflate = false;
                bool seen_level = false;
                while (cur().type != TokenType::RParen) {
                    auto label = expect(TokenType::Ident);
                    if (!label || !expect(TokenType::Colon))
                        return frontend_error(FrontendError::UnsupportedSyntax, deco.span, kDetail);
                    const Str key = label.value()->text;
                    if (key.eq(lit_str("encodings"))) {
                        if (seen_encodings || seen_gzip || seen_br || seen_zstd || seen_deflate)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        seen_encodings = true;
                        if (!expect(TokenType::LBracket))
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        u64 list_mask = 0;
                        while (cur().type != TokenType::RBracket) {
                            auto item = expect_policy_case(lit_str(".gzip .br .zstd .deflate"));
                            if (!item) return core::make_unexpected(item.error());
                            u64 bit = 0;
                            if (item.value()->text.eq(lit_str("gzip")))
                                bit = range_int{RouteCompressConfig::kGzip}.to_u64();
                            else if (item.value()->text.eq(lit_str("br")))
                                bit = range_int{RouteCompressConfig::kBrotli}.to_u64();
                            else if (item.value()->text.eq(lit_str("zstd")))
                                bit = range_int{RouteCompressConfig::kZstd}.to_u64();
                            else if (item.value()->text.eq(lit_str("deflate")))
                                bit = range_int{RouteCompressConfig::kDeflate}.to_u64();
                            if (bit == 0 || (list_mask & bit) != 0)
                                return frontend_error(
                                    FrontendError::UnsupportedSyntax, deco.span, kDetail);
                            list_mask |= bit;
                            if (cur().type == TokenType::Comma) {
                                advance();
                                if (cur().type == TokenType::RBracket)
                                    return frontend_error(
                                        FrontendError::UnsupportedSyntax, deco.span, kDetail);
                            } else if (cur().type != TokenType::RBracket) {
                                return frontend_error(
                                    FrontendError::UnexpectedToken, deco.span, kDetail);
                            }
                        }
                        range_int<0, 256> narrowed_mask;
                        if (!expect(TokenType::RBracket) || list_mask == 0 ||
                            !narrowed_mask.try_set(list_mask))
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        cfg.enabled_mask = narrowed_mask.to<u8>();
                    } else if (key.eq(lit_str("minSize"))) {
                        if (seen_min_size)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        seen_min_size = true;
                        auto num = expect(TokenType::IntLit);
                        if (!num) return core::make_unexpected(num.error());
                        auto parsed_res =
                            parse_integer_literal<RouteCompressConfig::kMaxMinLength>(*num.value());
                        if (!parsed_res) return core::make_unexpected(parsed_res.error());
                        cfg.min_length = parsed_res.value().template to<i64>();
                    } else if (key.eq(lit_str("level"))) {
                        if (seen_level)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        seen_level = true;
                        auto num = expect(TokenType::IntLit);
                        if (!num) return core::make_unexpected(num.error());
                        auto parsed_res = parse_integer_literal<9>(*num.value());
                        if (!parsed_res) return core::make_unexpected(parsed_res.error());
                        const i64 parsed = parsed_res.value().template to<i64>();
                        if (parsed < 1)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        cfg.gzip_level = parsed_res.value().template to<u8>();
                        cfg.brotli_quality = parsed_res.value().template to<u8>();
                        cfg.zstd_level =
                            parsed_res.value().min(range_constant<5>()).template to<u8>();
                    } else {
                        u8 bit = 0;
                        bool* seen = nullptr;
                        if (key.eq(lit_str("gzip"))) {
                            bit = RouteCompressConfig::kGzip;
                            seen = &seen_gzip;
                        } else if (key.eq(lit_str("br"))) {
                            bit = RouteCompressConfig::kBrotli;
                            seen = &seen_br;
                        } else if (key.eq(lit_str("zstd"))) {
                            bit = RouteCompressConfig::kZstd;
                            seen = &seen_zstd;
                        } else if (key.eq(lit_str("deflate"))) {
                            bit = RouteCompressConfig::kDeflate;
                            seen = &seen_deflate;
                        } else {
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        }
                        if (*seen || seen_encodings)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        *seen = true;
                        bool flag = false;
                        if (cur().type == TokenType::KwTrue) {
                            flag = true;
                            advance();
                        } else if (cur().type == TokenType::KwFalse) {
                            flag = false;
                            advance();
                        } else {
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                        }
                        const u64 cur_mask = range_int{cfg.enabled_mask}.to_u64();
                        const u64 bit_mask = range_int{bit}.to_u64();
                        range_int<0, 256> updated_mask;
                        if (updated_mask.try_set(flag ? (cur_mask | bit_mask)
                                                      : (cur_mask & ~bit_mask))) {
                            cfg.enabled_mask = updated_mask.to<u8>();
                        }
                    }
                    if (cur().type == TokenType::Comma) {
                        advance();
                        if (cur().type == TokenType::RParen)
                            return frontend_error(
                                FrontendError::UnsupportedSyntax, deco.span, kDetail);
                    } else if (cur().type != TokenType::RParen) {
                        return frontend_error(FrontendError::UnexpectedToken, deco.span, kDetail);
                    }
                }
                if (!expect(TokenType::RParen))
                    return frontend_error(FrontendError::UnexpectedToken, deco.span, kDetail);
            }
            if (!cfg.enabled() || !cfg.valid())
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      deco.span,
                                      lit_str("@compress requires at least one enabled encoding"));
            deco.compress = cfg;
            return deco;
        }
        if (deco.name.eq({"rateLimit", 9})) {
            // @rateLimit(limit: <IntLit>, window: <DurLit>)
            if (!expect(TokenType::LParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto kw = expect(TokenType::Ident);
            if (!kw || !kw.value()->text.eq({"limit", 5}))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            if (!expect(TokenType::Colon))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto lim = expect(TokenType::IntLit);
            if (!lim) return core::make_unexpected(lim.error());
            auto parsed_maxv = parse_integer_literal<INT64_MAX>(*lim.value());
            if (!parsed_maxv) return core::make_unexpected(parsed_maxv.error());
            const i64 kMaxv = parsed_maxv.value().template to<i64>();
            if (!expect(TokenType::Comma))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto win_kw = expect(TokenType::Ident);
            if (!win_kw || !win_kw.value()->text.eq({"window", 6}))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            if (!expect(TokenType::Colon))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto dur = expect(TokenType::DurLit);
            if (!dur) return core::make_unexpected(dur.error());
            i64 kWin = 0;
            if (kMaxv == 0)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*lim.value()),
                                      lit_str("rate-limit limit must be greater than zero"));
            if (!dur_lit_to_rate_limit_seconds(dur.value()->text, &kWin))
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*dur.value()),
                                      lit_str("rate-limit window must round up to between 1 and "
                                              "9223372036854775807 seconds"));
            // Optional trailing named args, in any order:
            //   by: <key>     — single source or [list]; `ip` or
            //                    header/query/cookie/param("name"). Default per-IP.
            //   scope: shard|global — enforcement scope. Default shard.
            Span burst_span = deco.span;
            while (take(TokenType::Comma)) {
                auto arg = expect(TokenType::Ident);
                if (!arg) return core::make_unexpected(arg.error());
                if (!expect(TokenType::Colon))
                    return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
                if (arg.value()->text.eq({"by", 2})) {
                    if (take(TokenType::LBracket)) {
                        bool first = true;
                        while (cur().type != TokenType::RBracket) {
                            if (!first && !take(TokenType::Comma))
                                return frontend_error(
                                    FrontendError::UnexpectedToken, deco.span, deco.name);
                            first = false;
                            auto s = parse_rate_limit_source(deco.rate_limit_key, deco.span);
                            if (!s) return core::make_unexpected(s.error());
                        }
                        if (!expect(TokenType::RBracket))
                            return frontend_error(
                                FrontendError::UnexpectedToken, deco.span, deco.name);
                    } else {
                        auto s = parse_rate_limit_source(deco.rate_limit_key, deco.span);
                        if (!s) return core::make_unexpected(s.error());
                    }
                } else if (arg.value()->text.eq({"scope", 5})) {
                    auto sv = expect(TokenType::Ident);
                    if (!sv) return core::make_unexpected(sv.error());
                    if (sv.value()->text.eq({"shard", 5}))
                        deco.rate_limit_scope = RateLimitScope::Shard;
                    else if (sv.value()->text.eq({"global", 6}))
                        deco.rate_limit_scope = RateLimitScope::Global;
                    else
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              span_from(*sv.value()),
                                              kRateLimitScopesDetail);
                } else if (arg.value()->text.eq({"burst", 5})) {
                    auto bv = expect(TokenType::IntLit);
                    if (!bv) return core::make_unexpected(bv.error());
                    burst_span = span_from(*bv.value());
                    auto parsed_b = parse_integer_literal<INT64_MAX>(*bv.value());
                    if (!parsed_b) return core::make_unexpected(parsed_b.error());
                    const i64 kB = parsed_b.value().template to<i64>();
                    deco.rate_limit_burst = kB;
                } else {
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*arg.value()),
                                          kRateLimitArgsDetail);
                }
            }
            if (!expect(TokenType::RParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            const i64 burst = deco.rate_limit_burst == 0 ? kMaxv : deco.rate_limit_burst;
            if (!rate_limit_params_representable(kMaxv, kWin, burst))
                return frontend_error(
                    FrontendError::UnsupportedSyntax,
                    burst_span,
                    lit_str("rate-limit burst is too large for this limit and window"));
            deco.rate_limit_max = kMaxv;
            deco.rate_limit_window_sec = kWin;
            return deco;
        }

        if (deco.name.eq(lit_str("requestBodyLimit"))) {
            if (!expect(TokenType::LParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto label = expect(TokenType::Ident);
            if (!label || !label.value()->text.eq(lit_str("max")) || !expect(TokenType::Colon))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto amount = expect(TokenType::IntLit);
            if (!amount) return core::make_unexpected(amount.error());
            auto parsed = parse_integer_literal<UINT32_MAX>(*amount.value());
            if (!parsed) return core::make_unexpected(parsed.error());
            auto unit = expect(TokenType::Ident);
            if (!unit) return core::make_unexpected(unit.error());
            const Str kUnit = unit.value()->text;
            range_int<1, 0x40000000LL + 1> mult;
            const auto kAmount = parsed.value();
            if (!mult.try_set(byte_size_multiplier(kUnit).value()) || kAmount == 0 ||
                kAmount.value() > UINT32_MAX / mult.value())
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
            bool received_bytes = false;
            if (take(TokenType::Comma)) {
                auto mode_label = expect(TokenType::Ident);
                if (!mode_label || !mode_label.value()->text.eq(lit_str("mode")) ||
                    !expect(TokenType::Colon) || !expect(TokenType::Dot))
                    return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
                auto mode_val = expect(TokenType::Ident);
                if (!mode_val) return core::make_unexpected(mode_val.error());
                if (mode_val.value()->text.eq(lit_str("receivedBytes"))) {
                    received_bytes = true;
                } else if (!mode_val.value()->text.eq(lit_str("contentLength"))) {
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(*mode_val.value()), deco.name);
                }
            }
            if (!expect(TokenType::RParen))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
            range_int<0, __int128_t{UINT32_MAX} + 1> bytes;
            if (!bytes.try_set((kAmount * mult).value()))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
            deco.request_body_limit = bytes.to<u32>();
            deco.request_body_limit_received_bytes = received_bytes;
            return deco;
        }

        if (deco.name.eq({"throttle", 8})) {
            // @throttle(downstream: <IntLit><b|kb|mb|gb>, window: <DurLit>)
            if (!expect(TokenType::LParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            // `downstream` is a reserved keyword (KwDownstream), not an Ident.
            if (!expect(TokenType::KwDownstream))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
            if (!expect(TokenType::Colon))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto num = expect(TokenType::IntLit);
            if (!num) return core::make_unexpected(num.error());
            auto parsed_amount = parse_integer_literal<UINT32_MAX>(*num.value());
            if (!parsed_amount) return core::make_unexpected(parsed_amount.error());
            const auto kAmount = parsed_amount.value();
            // ByteSize unit — a separate identifier token (e.g. "5mb" lexes as
            // IntLit "5" + Ident "mb"; the duration lexer doesn't claim it).
            auto unit = expect(TokenType::Ident);
            if (!unit) return core::make_unexpected(unit.error());
            const Str kUnit2 = unit.value()->text;
            range_int<1, 0x40000000LL + 1> mult;
            if (!mult.try_set(byte_size_multiplier(kUnit2).value()))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, kUnit2);
            const auto kBytes = (kAmount * mult).to_u64();
            if (!expect(TokenType::Comma))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto win_kw = expect(TokenType::Ident);
            if (!win_kw || !win_kw.value()->text.eq({"window", 6}))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            if (!expect(TokenType::Colon))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            auto dur = expect(TokenType::DurLit);
            if (!dur) return core::make_unexpected(dur.error());
            const u32 kWin = dur_lit_to_seconds(dur.value()->text);
            if (kWin == 0)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, deco.span, dur.value()->text);
            if (!expect(TokenType::RParen))
                return frontend_error(FrontendError::UnexpectedToken, deco.span, deco.name);
            range_int<1, __int128_t{UINT32_MAX} + 1> bps;
            if (!bps.try_set(kBytes / kWin))
                return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
            deco.throttle_down_bps = bps.to<u32>();
            return deco;
        }
        // Unknown decorator name — only the official whitelist is allowed.
        return frontend_error(FrontendError::UnsupportedSyntax, deco.span, deco.name);
    }

    bool is_use_chain_start() const {
        return cur().type == TokenType::Ident && cur().text.eq({"use", 3}) &&
               peek().type == TokenType::Ident && peek().text.eq({"chain", 5}) &&
               peek(2).type == TokenType::Ident;
    }

    bool is_chain_decl_start() const {
        return cur().type == TokenType::Ident && cur().text.eq({"chain", 5}) &&
               peek().type == TokenType::Ident && peek(2).type == TokenType::LBrace;
    }

    FrontendResult<AstChainUse> parse_use_chain() {
        auto use = expect(TokenType::Ident);
        if (!use) return core::make_unexpected(use.error());
        if (!use.value()->text.eq({"use", 3})) {
            return frontend_error(FrontendError::UnexpectedToken, span_from(*use.value()));
        }
        auto chain = expect(TokenType::Ident);
        if (!chain) return core::make_unexpected(chain.error());
        if (!chain.value()->text.eq({"chain", 5})) {
            return frontend_error(FrontendError::UnexpectedToken, span_from(*chain.value()));
        }
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        AstChainUse chain_use{};
        chain_use.name = name.value()->text;
        chain_use.span =
            Span{use.value()->start, name.value()->end, use.value()->line, use.value()->col};
        return chain_use;
    }

    FrontendResult<AstItem> parse_chain() {
        auto kw = expect(TokenType::Ident);
        if (!kw) return core::make_unexpected(kw.error());
        if (!kw.value()->text.eq({"chain", 5}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(*kw.value()));
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());

        AstItem item{};
        item.kind = AstItemKind::Chain;
        item.chain.name = name.value()->text;
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            AstChainDecl::Step step{};
            const Token start = cur();
            if (cur().type == TokenType::Ident && cur().text.eq({"before", 6})) {
                advance();
                step.kind = AstChainStepKind::Before;
            } else if (cur().type == TokenType::Ident && cur().text.eq({"after", 5})) {
                advance();
                step.kind = AstChainStepKind::After;
            } else {
                return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
            }
            auto call = parse_expr();
            if (!call) return core::make_unexpected(call.error());
            step.call = call.value();
            if (step.kind == AstChainStepKind::Before && take(TokenType::KwElse)) {
                auto status = expect(TokenType::IntLit);
                if (!status) return core::make_unexpected(status.error());
                auto status_value = parse_integer_literal<UINT32_MAX>(*status.value());
                if (!status_value) return core::make_unexpected(status_value.error());
                const u32 kParsedStatus = status_value.value().to<u32>();
                step.has_else = true;
                step.else_status = kParsedStatus;
                step.span = Span{start.start, status.value()->end, start.line, start.col};
            } else {
                step.span = Span{start.start, call->span.end, start.line, start.col};
            }
            if (!item.chain.steps.push(step))
                return frontend_error(FrontendError::TooManyItems, step.span);
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (item.chain.steps.len == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        item.span = Span{kw.value()->start, rbrace.value()->end, kw.value()->line, kw.value()->col};
        item.chain.span = item.span;
        return item;
    }

    static bool binding_matches(Str pattern, bool is_wildcard, Str path) {
        if (is_wildcard) return true;
        if (path.len.value() < pattern.len.value()) return false;
        for (i64 i = 0; i < pattern.len.value(); i++) {
            if (path.ptr[i] != pattern.ptr[i]) return false;
        }
        return true;
    }

    FrontendResult<AstItem> parse_route_entry(const Token& kw_route, bool allow_any_method) {
        AstItem item{};
        item.kind = AstItemKind::Route;
        const Token* method = nullptr;
        if (allow_any_method && cur().type == TokenType::StringLit) {
            item.route.method_is_any = true;
        } else {
            if (cur().type == TokenType::Ident && cur().text.eq({"ANY", 3}))
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(cur()),
                                      lit_str("`ANY` is not a route keyword; omit the method"));
            if (!is_method_keyword(cur().type))
                return frontend_error(FrontendError::UnexpectedToken, span_from(cur()), cur().text);
            method = &consume().at(toks->tokens.data);
        }
        auto path = expect(TokenType::StringLit);
        if (!path) return core::make_unexpected(path.error());
        while (is_use_chain_start()) {
            auto chain_name = parse_use_chain();
            if (!chain_name) return core::make_unexpected(chain_name.error());
            if (!item.route.chains.push(chain_name.value()))
                return frontend_error(FrontendError::TooManyItems, span_from(cur()));
        }
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto stmt = parse_stmt(/*allow_tuple_let=*/true);
            if (!stmt) return core::make_unexpected(stmt.error());
            auto stmt_ptr = alloc_stmt(stmt.value());
            if (!stmt_ptr) return core::make_unexpected(stmt_ptr.error());
            if (!push_route_stmt(item.route.statements, stmt_ptr.value()))
                return frontend_error(FrontendError::TooManyItems, stmt.value().span);
            // Break/continue parse here so analyze can report the dedicated
            // "only inside a static for-loop body" diagnostic instead of a
            // generic unexpected-token error.
            if (stmt->kind != AstStmtKind::Let && stmt->kind != AstStmtKind::Guard &&
                stmt->kind != AstStmtKind::Wait && stmt->kind != AstStmtKind::For &&
                stmt->kind != AstStmtKind::Expr && stmt->kind != AstStmtKind::Notify &&
                stmt->kind != AstStmtKind::Break && stmt->kind != AstStmtKind::Continue &&
                stmt->kind != AstStmtKind::Assign)
                break;
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (item.route.statements.len == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        item.span = Span{kw_route.start, rbrace.value()->end, kw_route.line, kw_route.col};
        item.route.span = item.span;
        item.route.body_span = Span{
            lbrace.value()->start, rbrace.value()->end, lbrace.value()->line, lbrace.value()->col};
        if (method != nullptr) item.route.method = std::to_underlying(method->type);
        item.route.path = path.value()->text;
        return item;
    }

    FrontendResult<AstItem> parse_route() {
        auto kw = expect(TokenType::KwRoute);
        if (!kw) return core::make_unexpected(kw.error());
        if (cur().type == TokenType::Ident && cur().text.eq({"exact", 5})) {
            advance();
            return parse_exact_strict_local_response(*kw.value());
        }
        return parse_route_entry(*kw.value(), true);
    }

    struct ParsedStrictLocalResponseBlock {
        StrictLocalResponsePolicySpec policy{};
        const Token* outer_rbrace = nullptr;
    };

    FrontendResult<ParsedStrictLocalResponseBlock> parse_strict_local_response_block(
        const Token& start, u32 method_slot, Str head_mode_error) {
        auto outer_lbrace = expect(TokenType::LBrace);
        if (!outer_lbrace) return core::make_unexpected(outer_lbrace.error());
        auto ret = expect(TokenType::KwReturn);
        if (!ret) return core::make_unexpected(ret.error());
        auto builder = expect(TokenType::Ident);
        if (!builder) return core::make_unexpected(builder.error());
        if (!builder.value()->text.eq({"local_response", 14}))
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(*builder.value()),
                                  builder.value()->text);
        auto lparen = expect(TokenType::LParen);
        if (!lparen) return core::make_unexpected(lparen.error());
        auto object_lbrace = expect(TokenType::LBrace);
        if (!object_lbrace) return core::make_unexpected(object_lbrace.error());

        StrictLocalResponsePolicySpec policy{};
        u32 fields = 0;
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto name = expect_field_name();
            if (!name) return core::make_unexpected(name.error());
            auto colon = expect(TokenType::Colon);
            if (!colon) return core::make_unexpected(colon.error());

            u32 bit = 0;
            const Str field = name.value()->text;
            if (field.eq({"version", 7})) {
                bit = 1u << 0u;
                auto value = expect_policy_case(lit_str(".http11"));
                if (!value) return core::make_unexpected(value.error());
                if (!value.value()->text.eq({"http11", 6}))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
                policy.version = StrictLocalResponseVersion::Http11;
            } else if (field.eq({"status", 6})) {
                bit = 1u << 1u;
                auto value = expect(TokenType::IntLit);
                if (!value) return core::make_unexpected(value.error());
                auto parsed_status = parse_integer_literal<UINT32_MAX>(*value.value());
                if (!parsed_status) return core::make_unexpected(parsed_status.error());
                u16 status;
                if (!parsed_status.value().to(&status) ||
                    !strict_local_response_status_supported(status))
                    return frontend_error(FrontendError::InvalidStatusCode,
                                          span_from(*value.value()));
                policy.status_code = status;
            } else if (field.eq({"reason", 6})) {
                bit = 1u << 2u;
                auto value = expect(TokenType::StringLit);
                if (!value) return core::make_unexpected(value.error());
                policy.reason = value.value()->text;
            } else if (field.eq({"server", 6})) {
                bit = 1u << 3u;
                auto value = expect(TokenType::StringLit);
                if (!value) return core::make_unexpected(value.error());
                policy.server = value.value()->text;
            } else if (field.eq({"date", 4})) {
                bit = 1u << 4u;
                auto value = expect_policy_case(lit_str(".current"));
                if (!value) return core::make_unexpected(value.error());
                if (!value.value()->text.eq({"current", 7}))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
                policy.date = StrictLocalResponseDate::Current;
            } else if (field.eq({"content_type", 12})) {
                bit = 1u << 5u;
                auto value = expect(TokenType::StringLit);
                if (!value) return core::make_unexpected(value.error());
                policy.content_type = value.value()->text;
            } else if (field.eq({"connection", 10})) {
                bit = 1u << 6u;
                auto value = expect_policy_case(lit_str(".request"));
                if (!value) return core::make_unexpected(value.error());
                if (!value.value()->text.eq({"request", 7}))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
                policy.connection = StrictLocalResponseConnection::Request;
            } else if (field.eq({"head_mode", 9})) {
                bit = 1u << 7u;
                auto value = expect_policy_case(lit_str(".reject .suppressBody"));
                if (!value) return core::make_unexpected(value.error());
                if (value.value()->text.eq({"reject", 6}))
                    policy.head_mode = StrictLocalResponseHeadMode::Reject;
                else if (value.value()->text.eq({"suppressBody", 12}))
                    policy.head_mode = StrictLocalResponseHeadMode::SuppressBody;
                else
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
            } else if (field.eq({"body", 4})) {
                bit = 1u << 8u;
                auto value = parse_strict_local_response_body_literal();
                if (!value) return core::make_unexpected(value.error());
                policy.body = value.value();
            } else if (field.eq({"header_names", 12})) {
                bit = 1u << 9u;
                auto value = expect_policy_case(lit_str(".lowercase"));
                if (!value) return core::make_unexpected(value.error());
                if (!value.value()->text.eq({"lowercase", 9}))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
            } else if (field.eq({"connection_header", 17})) {
                bit = 1u << 10u;
                auto value = expect_policy_case(lit_str(".closeOnly"));
                if (!value) return core::make_unexpected(value.error());
                if (!value.value()->text.eq({"closeOnly", 9}))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*value.value()),
                                          value.value()->text);
            } else if (field.eq({"header_order", 12})) {
                bit = 1u << 11u;
                auto value = expect_policy_case(lit_str(".dateServerLength .lengthTypeDateServer"));
                if (!value) return core::make_unexpected(value.error());
                const Str v = value.value()->text;
                if (v.eq({"dateServerLength", 16})) {
                    policy.header_order = StrictLocalResponseHeaderOrder::DateServerLength;
                } else if (v.eq({"lengthTypeDateServer", 20})) {
                    policy.header_order = StrictLocalResponseHeaderOrder::LengthTypeDateServer;
                } else {
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(*value.value()), v);
                }
            } else {
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(*name.value()), field);
            }
            if ((fields & bit) != 0)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(*name.value()), field);
            fields = fields | bit;
            take(TokenType::Comma);
        }
        // `header_names`/`connection_header`/`header_order` are optional as a
        // closed trio (docs/envoy-converter.md; envoy-pr-plan.md PR5): any one
        // present requires all three. `content_type` (bit 5) is otherwise
        // always required, except the empty-body no-route layout
        // (`date_server_length`), which requires it to be absent instead.
        static constexpr u16 kEnvoyGroupBits = (1u << 9u) | (1u << 10u) | (1u << 11u);
        if ((fields & kEnvoyGroupBits) != 0 && (fields & kEnvoyGroupBits) != kEnvoyGroupBits)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(cur()),
                                  lit_str("header_names, connection_header and header_order "
                                          "must be used together"));
        u32 required = 0x1ffu;
        if ((fields & kEnvoyGroupBits) == kEnvoyGroupBits) {
            required = required | kEnvoyGroupBits;
            if (policy.header_order == StrictLocalResponseHeaderOrder::DateServerLength)
                required = required & ~(1u << 5u);
        }
        if (fields != required)
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(cur()), lit_str("missing field"));
        auto object_rbrace = expect(TokenType::RBrace);
        if (!object_rbrace) return core::make_unexpected(object_rbrace.error());
        auto rparen = expect(TokenType::RParen);
        if (!rparen) return core::make_unexpected(rparen.error());
        auto outer_rbrace = expect(TokenType::RBrace);
        if (!outer_rbrace) return core::make_unexpected(outer_rbrace.error());

        if ((method_slot == kRouteMethodAny || method_slot == kRouteMethodHead) &&
            policy.head_mode != StrictLocalResponseHeadMode::SuppressBody)
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(start), head_mode_error);
        if (!strict_local_response_policy_spec_valid(policy))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(start));
        return ParsedStrictLocalResponseBlock{policy, outer_rbrace.value()};
    }

    FrontendResult<AstItem> parse_unmatched() {
        const Token start = cur();
        if (start.type != TokenType::Ident || !start.text.eq({"unmatched", 9}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(start), start.text);
        advance();

        AstItem item{};
        item.kind = AstItemKind::Unmatched;
        item.unmatched.method_is_any = cur().type == TokenType::LBrace;
        if (item.unmatched.method_is_any) {
            item.unmatched.method_slot = kRouteMethodAny;
        } else if (is_method_keyword(cur().type)) {
            item.unmatched.method = std::to_underlying(cur().type);
            switch (cur().type) {
                case TokenType::KwGet:
                    item.unmatched.method_slot = kRouteMethodGet;
                    break;
                case TokenType::KwPost:
                    item.unmatched.method_slot = kRouteMethodPost;
                    break;
                case TokenType::KwPut:
                    item.unmatched.method_slot = kRouteMethodPut;
                    break;
                case TokenType::KwDelete:
                    item.unmatched.method_slot = kRouteMethodDelete;
                    break;
                case TokenType::KwPatch:
                    item.unmatched.method_slot = kRouteMethodPatch;
                    break;
                case TokenType::KwHead:
                    item.unmatched.method_slot = kRouteMethodHead;
                    break;
                case TokenType::KwOptions:
                    item.unmatched.method_slot = kRouteMethodOptions;
                    break;
                default:
                    return frontend_error(
                        FrontendError::UnexpectedToken, span_from(cur()), cur().text);
            }
            advance();
        } else if (cur().type == TokenType::Ident &&
                   (cur().text.eq({"CONNECT", 7}) || cur().text.eq({"connect", 7}) ||
                    cur().text.eq({"TRACE", 5}) || cur().text.eq({"trace", 5}))) {
            item.unmatched.method = std::to_underlying(TokenType::Ident);
            item.unmatched.method_slot =
                cur().text.len.value() == 7 ? kRouteMethodConnect : kRouteMethodTrace;
            advance();
        } else {
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), cur().text);
        }

        const u32 slot = item.unmatched.method_slot;
        static_assert(kRouteMethodSlots == kStrictLocalResponseMethodSlots);
        if (slot >= kStrictLocalResponseMethodSlots)
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(start), start.text);
        if (file->unmatched_policy_ids[slot] != 0)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(start),
                                  lit_str("duplicate unmatched method selector"));

        StrictLocalResponseParseTransaction transaction(file);
        auto parsed = parse_strict_local_response_block(
            start, slot, lit_str("ANY and HEAD unmatched policies must suppress body"));
        if (!parsed) return core::make_unexpected(parsed.error());
        const u16 policy_id = file->add_strict_local_response_policy(parsed->policy);
        if (policy_id == 0) return frontend_error(FrontendError::TooManyItems, span_from(start));
        file->unmatched_policy_ids[slot] = policy_id;
        item.unmatched.policy_id = policy_id;
        item.span = Span{start.start, parsed->outer_rbrace->end, start.line, start.col};
        item.unmatched.span = item.span;
        transaction.commit();
        return item;
    }

    FrontendResult<AstItem> parse_pre_route() {
        const Token start = cur();
        if (start.type != TokenType::Ident || !start.text.eq({"pre_route", 9}))
            return frontend_error(FrontendError::UnexpectedToken, span_from(start), start.text);
        advance();

        AstItem item{};
        item.kind = AstItemKind::PreRoute;
        u32 slot = kRouteMethodSlotInvalid;
        if (is_method_keyword(cur().type)) {
            item.pre_route.method = std::to_underlying(cur().type);
            switch (cur().type) {
                case TokenType::KwGet:
                    slot = kRouteMethodGet;
                    break;
                case TokenType::KwPost:
                    slot = kRouteMethodPost;
                    break;
                case TokenType::KwPut:
                    slot = kRouteMethodPut;
                    break;
                case TokenType::KwDelete:
                    slot = kRouteMethodDelete;
                    break;
                case TokenType::KwPatch:
                    slot = kRouteMethodPatch;
                    break;
                case TokenType::KwHead:
                    slot = kRouteMethodHead;
                    break;
                case TokenType::KwOptions:
                    slot = kRouteMethodOptions;
                    break;
                default:
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, span_from(cur()), cur().text);
            }
            advance();
        } else if (cur().type == TokenType::Ident &&
                   (cur().text.eq({"CONNECT", 7}) || cur().text.eq({"connect", 7}) ||
                    cur().text.eq({"TRACE", 5}) || cur().text.eq({"trace", 5}))) {
            item.pre_route.method = std::to_underlying(TokenType::Ident);
            slot = cur().text.len.value() == 7 ? kRouteMethodConnect : kRouteMethodTrace;
            advance();
        } else {
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(cur()), cur().text);
        }

        static_assert(kRouteMethodSlots == kStrictLocalResponseMethodSlots);
        range_int<1, kStrictLocalResponseMethodSlots> method_slot;
        if (!method_slot.try_set(slot))
            return frontend_error(FrontendError::UnsupportedSyntax, span_from(start), start.text);
        if (file->pre_route_policy_ids[slot] != 0)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  span_from(start),
                                  lit_str("duplicate pre-route method selector"));

        StrictLocalResponseParseTransaction transaction(file);
        auto parsed = parse_strict_local_response_block(
            start, slot, lit_str("HEAD pre-route policies must suppress body"));
        if (!parsed) return core::make_unexpected(parsed.error());
        const u16 policy_id = file->add_strict_local_response_policy(parsed->policy);
        if (policy_id == 0) return frontend_error(FrontendError::TooManyItems, span_from(start));
        file->pre_route_policy_ids[slot] = policy_id;
        item.pre_route.method_slot = method_slot.to<u8>();
        item.pre_route.policy_id = policy_id;
        item.span = Span{start.start, parsed->outer_rbrace->end, start.line, start.col};
        item.pre_route.span = item.span;
        transaction.commit();
        return item;
    }

    FrontendResult<AstItem> parse_exact_strict_local_response(const Token& kw_route) {
        const Token start = kw_route;
        AstItem item{};
        item.kind = AstItemKind::ExactStrictLocalResponse;
        ExactPathView path_view = ExactPathView::Raw;
        if (cur().type == TokenType::Ident && cur().text.eq({"slash_normalized", 16})) {
            path_view = ExactPathView::SlashNormalized;
            advance();
        }
        u32 method_slot = kRouteMethodAny;
        item.exact_strict_local_response.method_is_any = cur().type == TokenType::StringLit;
        if (!item.exact_strict_local_response.method_is_any) {
            if (cur().type == TokenType::Ident && cur().text.eq({"ANY", 3}))
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(cur()),
                                      lit_str("omit the method for exact ANY"));
            if (is_method_keyword(cur().type)) {
                item.exact_strict_local_response.method = std::to_underlying(cur().type);
                switch (cur().type) {
                    case TokenType::KwGet:
                        method_slot = kRouteMethodGet;
                        break;
                    case TokenType::KwPost:
                        method_slot = kRouteMethodPost;
                        break;
                    case TokenType::KwPut:
                        method_slot = kRouteMethodPut;
                        break;
                    case TokenType::KwDelete:
                        method_slot = kRouteMethodDelete;
                        break;
                    case TokenType::KwPatch:
                        method_slot = kRouteMethodPatch;
                        break;
                    case TokenType::KwHead:
                        method_slot = kRouteMethodHead;
                        break;
                    case TokenType::KwOptions:
                        method_slot = kRouteMethodOptions;
                        break;
                    default:
                        return frontend_error(
                            FrontendError::UnexpectedToken, span_from(cur()), cur().text);
                }
                advance();
            } else if (cur().type == TokenType::Ident &&
                       (cur().text.eq({"CONNECT", 7}) || cur().text.eq({"connect", 7}) ||
                        cur().text.eq({"TRACE", 5}) || cur().text.eq({"trace", 5}))) {
                item.exact_strict_local_response.method = std::to_underlying(TokenType::Ident);
                method_slot = cur().text.len.value() == 7 ? kRouteMethodConnect : kRouteMethodTrace;
                advance();
            } else {
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(cur()), cur().text);
            }
        }

        auto path = expect(TokenType::StringLit);
        if (!path) return core::make_unexpected(path.error());
        ExactStrictLocalResponseBinding binding{};
        binding.path_view = path_view;
        range_int<1, kMaxExactStrictLocalResponsePathLen + 1> path_len;
        if (!path_len.try_set(path.value()->text.len.value()) ||
            !range_int(method_slot).to(&binding.method))
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*path.value()), path.value()->text);
        binding.path_len = path_len.to<u8>();
        for (i64 i = 0; i < path_len.value(); i++) {
            if (!exact_strict_local_response_path_byte_valid(path.value()->text.ptr[i]))
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(*path.value()), path.value()->text);
            binding.path[i] = path.value()->text.ptr[i];
        }
        if (binding.path[0] != '/')
            return frontend_error(
                FrontendError::UnsupportedSyntax, span_from(*path.value()), path.value()->text);
        if (binding.path_view == ExactPathView::SlashNormalized) {
            char normalized[kMaxExactPathViewLen]{};
            u32 normalized_len = 0;
            if (binding.path_len == 1 ||
                normalize_exact_path_slashes({binding.path, binding.path_len},
                                             normalized,
                                             sizeof(normalized),
                                             &normalized_len) !=
                    ExactPathNormalizationResult::Success ||
                normalized_len != binding.path_len)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, span_from(*path.value()), path.value()->text);
            const i64 normalized_count = range_int{normalized_len}.value();
            for (i64 i = 0; i < normalized_count; i++) {
                if (normalized[i] != binding.path[i])
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*path.value()),
                                          path.value()->text);
            }
        }
        for (u32 i = 0; i < file->exact_strict_local_response_bindings.len; i++) {
            const auto& existing = file->exact_strict_local_response_bindings[i];
            if (existing.method != binding.method || existing.path_view != binding.path_view ||
                existing.path_len != binding.path_len)
                continue;
            bool same = true;
            for (i64 k = 0; k < path_len.value(); k++)
                if (existing.path[k] != binding.path[k]) same = false;
            if (same)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*path.value()),
                                      lit_str("duplicate exact local-response selector"));
        }

        StrictLocalResponseParseTransaction transaction(file);
        auto parsed = parse_strict_local_response_block(
            start, method_slot, lit_str("ANY and HEAD exact policies must suppress body"));
        if (!parsed) return core::make_unexpected(parsed.error());
        const u16 policy_id = file->add_strict_local_response_policy(parsed->policy);
        if (policy_id == 0) return frontend_error(FrontendError::TooManyItems, span_from(start));
        binding.policy_id = policy_id;
        if (!file->exact_strict_local_response_bindings.push(binding))
            return frontend_error(FrontendError::TooManyItems, span_from(start));
        item.exact_strict_local_response.binding = binding;
        item.span = Span{start.start, parsed->outer_rbrace->end, start.line, start.col};
        item.exact_strict_local_response.span = item.span;
        transaction.commit();
        return item;
    }

    // Convert a DurLit token ("5s", "100ms", "1m", "1h") to milliseconds. 0 = bad
    // unit / numeric magnitude beyond u32. Conversion preserves sub-second values.
    static u32 dur_lit_to_ms(Str t) {
        BoundedDecimal digits;
        StrLength cursor;
        while (cursor < t.len.value()) {
            range_int<0, INT64_MAX> body;
            if (!body.try_set(cursor.value())) return 0;
            range_int<0, 10> digit;
            if (!digit.try_set((range_int{t.ptr[body.index()]} - range_constant<'0'>()).value()))
                break;
            if (!digits.try_set((digits.scaled_by<10>() + digit).value())) return 0;
            if (!cursor.try_set_at_most(body + range_constant<1>(), t.len)) return 0;
        }
        // Timer configuration saturates after scaling, while wait rejects overflow.
        const auto factor = duration_factor(t.slice(cursor.value(), t.len.value()));
        BoundedDecimal milliseconds;
        return milliseconds.try_set((digits * factor).value())
                   ? milliseconds.to<decltype(UINT32_MAX)>()
                   : UINT32_MAX;
    }

    // `timer <name>[, every:/after: <duration>][, shard: N] { <body> }`.
    bool is_timer_decl_start() const {
        return cur().type == TokenType::Ident && cur().text.eq(lit_str("timer")) &&
               peek().type == TokenType::Ident;
    }

    FrontendResult<AstItem> parse_timer() {
        // `timer` is a contextual keyword (an Ident, not reserved). The top-level
        // dispatch only routes here when cur() is the `timer` identifier.
        auto kw = expect(TokenType::Ident);
        if (!kw) return core::make_unexpected(kw.error());
        const Token& kw_timer = *kw.value();
        AstItem item{};
        item.kind = AstItemKind::Timer;
        auto name = expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        // No scheduling option means a manually scheduled callback. A shard
        // selector can still restrict which shard may create an instance.
        u32 interval_ms = 0;
        const auto parse_shard = [&](const Token& option) -> FrontendResult<void> {
            if (!option.text.eq(lit_str("shard")))
                return frontend_error(
                    FrontendError::UnexpectedToken, span_from(option), option.text);
            auto colon = expect(TokenType::Colon);
            if (!colon) return core::make_unexpected(colon.error());
            auto shard = expect(TokenType::IntLit);
            if (!shard) return core::make_unexpected(shard.error());
            auto value = parse_integer_literal<65535>(*shard.value());
            if (!value)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      span_from(*shard.value()),
                                      shard.value()->text);
            item.timer.shard = value.value().to<i32>();
            return {};
        };
        if (take(TokenType::Comma)) {
            auto option = expect(TokenType::Ident);
            if (!option) return core::make_unexpected(option.error());
            if (option.value()->text.eq(lit_str("every")) ||
                option.value()->text.eq(lit_str("after"))) {
                item.timer.one_shot = option.value()->text.eq(lit_str("after"));
                auto colon = expect(TokenType::Colon);
                if (!colon) return core::make_unexpected(colon.error());
                auto duration = expect(TokenType::DurLit);
                if (!duration) return core::make_unexpected(duration.error());
                interval_ms = dur_lit_to_ms(duration.value()->text);
                if (interval_ms == 0)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          span_from(*duration.value()),
                                          duration.value()->text);
                if (take(TokenType::Comma)) {
                    auto selector = expect(TokenType::Ident);
                    if (!selector) return core::make_unexpected(selector.error());
                    auto parsed = parse_shard(*selector.value());
                    if (!parsed) return core::make_unexpected(parsed.error());
                }
            } else {
                auto parsed = parse_shard(*option.value());
                if (!parsed) return core::make_unexpected(parsed.error());
            }
        }
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            auto stmt = parse_stmt();
            if (!stmt) return core::make_unexpected(stmt.error());
            auto stmt_ptr = alloc_stmt(stmt.value());
            if (!stmt_ptr) return core::make_unexpected(stmt_ptr.error());
            if (!push_route_stmt(item.timer.statements, stmt_ptr.value()))
                return frontend_error(FrontendError::TooManyItems, span_from(cur()));
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        item.span = Span{kw_timer.start, rbrace.value()->end, kw_timer.line, kw_timer.col};
        item.timer.span = item.span;
        item.timer.body_span = Span{
            lbrace.value()->start, rbrace.value()->end, lbrace.value()->line, lbrace.value()->col};
        item.timer.name = name.value()->text;
        item.timer.interval_ms = interval_ms;
        return item;
    }

    // Block form: route { @binding "pattern"...  @entry-decorator method "path" { stmts } ... }
    // Pushes one AstItem::Route per entry into file->items; bindings are matched against entry
    // paths and merged into each entry's `decorators` list at parse time.
    FrontendResult<u32> parse_route_block() {
        auto kw = expect(TokenType::KwRoute);
        if (!kw) return core::make_unexpected(kw.error());
        auto lbrace = expect(TokenType::LBrace);
        if (!lbrace) return core::make_unexpected(lbrace.error());

        struct PendingBinding {
            AstDecorator decorator{};
            Str pattern{};
            bool is_wildcard = false;
        };
        static constexpr u32 kMaxBindings = AstRouteDecl::kMaxDecorators;
        FixedVec<PendingBinding, kMaxBindings> bindings;
        FixedVec<AstChainUse, AstRouteDecl::kMaxChains> group_chains;

        // Phase 1: route-block bindings. Decorator bindings use
        // `@ident "pattern"`; core chains use `use chain name` and apply to
        // every entry in the block.
        bool parsing_bindings = true;
        while (parsing_bindings) {
            if (cur().type == TokenType::At && peek().type == TokenType::Ident &&
                peek(2).type == TokenType::StringLit) {
                auto deco = parse_decorator_atom();
                if (!deco) return core::make_unexpected(deco.error());
                auto pat = expect(TokenType::StringLit);
                if (!pat) return core::make_unexpected(pat.error());
                PendingBinding pb{};
                pb.decorator = deco.value();
                pb.pattern = pat.value()->text;
                pb.is_wildcard = pb.pattern.len.value() == 1 && pb.pattern.ptr[0] == '*';
                if (!bindings.push(pb))
                    return frontend_error(FrontendError::TooManyItems, deco->span);
                continue;
            }
            if (is_use_chain_start()) {
                auto chain_name = parse_use_chain();
                if (!chain_name) return core::make_unexpected(chain_name.error());
                if (!group_chains.push(chain_name.value()))
                    return frontend_error(FrontendError::TooManyItems, span_from(cur()));
                continue;
            }
            parsing_bindings = false;
        }

        // Phase 2: entries (with optional entry-prefix decorators).
        range_int<0, AstFile::kMaxItemsCap + 1> emitted;
        while (cur().type != TokenType::RBrace && cur().type != TokenType::Eof) {
            FixedVec<AstDecorator, AstRouteDecl::kMaxDecorators> entry_decorators;
            while (cur().type == TokenType::At) {
                auto deco = parse_decorator_atom();
                if (!deco) return core::make_unexpected(deco.error());
                if (!entry_decorators.push(deco.value()))
                    return frontend_error(FrontendError::TooManyItems, deco->span);
            }
            auto entry = parse_route_entry(*kw.value(), false);
            if (!entry) return core::make_unexpected(entry.error());
            FixedVec<AstChainUse, AstRouteDecl::kMaxChains> entry_chains = entry->route.chains;
            entry->route.chains.len = 0;
            for (u32 i = 0; i < group_chains.len; i++) {
                if (!entry->route.chains.push(group_chains[i]))
                    return frontend_error(FrontendError::TooManyItems, entry->span);
            }
            for (u32 i = 0; i < entry_chains.len; i++) {
                if (!entry->route.chains.push(entry_chains[i]))
                    return frontend_error(FrontendError::TooManyItems, entry->span);
            }
            for (u32 i = 0; i < bindings.len; i++) {
                if (binding_matches(
                        bindings[i].pattern, bindings[i].is_wildcard, entry->route.path)) {
                    if (!entry->route.decorators.push(bindings[i].decorator))
                        return frontend_error(FrontendError::TooManyItems,
                                              bindings[i].decorator.span);
                }
            }
            for (u32 i = 0; i < entry_decorators.len; i++) {
                if (!entry->route.decorators.push(entry_decorators[i]))
                    return frontend_error(FrontendError::TooManyItems, entry_decorators[i].span);
            }
            if (!push_file_item(entry.value()))
                return frontend_error(FrontendError::TooManyItems, entry->span);
            if (!emitted.try_set((emitted + range_constant<1>()).value()))
                return frontend_error(FrontendError::TooManyItems, entry->span);
        }
        auto rbrace = expect(TokenType::RBrace);
        if (!rbrace) return core::make_unexpected(rbrace.error());
        if (emitted == 0)
            return frontend_error(FrontendError::UnexpectedToken, span_from(*rbrace.value()));
        return emitted.to<decltype(file->items.len)>();
    }
};

}  // namespace

[[nodiscard]] FrontendResult<MappedUnique<AstFile>> parse_file(const LexedTokens& tokens,
                                                               AstLimits limits) {
    Parser::TokenCount token_count;
    if (!token_count.try_set(tokens.tokens.len))
        return frontend_error(tokens.tokens.len == 0 ? FrontendError::UnexpectedEof
                                                     : FrontendError::TooManyTokens);
    const auto last = token_count - range_constant<1>();
    if (last.at(tokens.tokens.data).type != TokenType::Eof)
        return frontend_error(FrontendError::UnexpectedEof,
                              Parser::span_from(last.at(tokens.tokens.data)));
    auto file = make_mapped<AstFile>();
    if (!file) return frontend_error(FrontendError::OutOfMemory);
    if (limits.max_upstream_backends == 0 ||
        limits.max_upstream_backends > range_constant<AstUpstreamDecl::kMaxBackends>().value())
        limits.max_upstream_backends = AstUpstreamDecl::kMaxBackends;
    if (limits.max_items == 0 || limits.max_items > AstFile::kMaxItemsCap)
        limits.max_items = AstFile::kMaxItemsCap;
    if (limits.max_expr_pool == 0 || limits.max_expr_pool > AstFile::kMaxExprPoolCap)
        limits.max_expr_pool = AstFile::kMaxExprPoolCap;
    if (limits.max_stmt_pool == 0 || limits.max_stmt_pool > AstFile::kMaxStmtPoolCap)
        limits.max_stmt_pool = AstFile::kMaxStmtPoolCap;
    if (limits.max_type_pool == 0 || limits.max_type_pool > AstFile::kMaxTypePoolCap)
        limits.max_type_pool = AstFile::kMaxTypePoolCap;
    if (limits.max_route_statements == 0 ||
        limits.max_route_statements > AstRouteDecl::kMaxStatementsCap)
        limits.max_route_statements = AstRouteDecl::kMaxStatementsCap;
    if (limits.max_block_statements == 0 ||
        limits.max_block_statements > AstStatement::kMaxBlockStatementsCap)
        limits.max_block_statements = AstStatement::kMaxBlockStatementsCap;
    if (limits.max_upstream_backends == 0 ||
        limits.max_upstream_backends > AstUpstreamDecl::kMaxBackendsCap)
        limits.max_upstream_backends = AstUpstreamDecl::kMaxBackendsCap;
    if (limits.max_struct_fields == 0 || limits.max_struct_fields > AstStructDecl::kMaxFieldsCap)
        limits.max_struct_fields = AstStructDecl::kMaxFieldsCap;
    file->limits = limits;
    Parser p{};
    p.toks = &tokens;
    p.token_count = token_count;
    p.file = file.get();
    if (p.cur().type == TokenType::KwPackage) {
        auto kw = p.expect(TokenType::KwPackage);
        if (!kw) return core::make_unexpected(kw.error());
        auto name = p.expect(TokenType::Ident);
        if (!name) return core::make_unexpected(name.error());
        file->has_package_decl = true;
        file->package_name = name.value()->text;
        file->package_span =
            Span{kw.value()->start, name.value()->end, kw.value()->line, kw.value()->col};
    }
    while (p.cur().type != TokenType::Eof) {
        FrontendResult<AstItem> item = frontend_error(
            FrontendError::UnexpectedToken, Parser::span_from(p.cur()), p.cur().text);
        switch (p.cur().type) {
            case TokenType::KwListen:
                item = p.parse_listen();
                break;
            case TokenType::KwUpstream:
                item = p.parse_upstream();
                break;
            case TokenType::KwFunc:
                item = p.parse_func();
                break;
            case TokenType::KwStruct:
                item = p.parse_struct();
                break;
            case TokenType::KwProtocol:
                item = p.parse_protocol();
                break;
            case TokenType::KwImport:
                item = p.parse_import();
                break;
            case TokenType::KwUsing:
                item = p.parse_using();
                break;
            case TokenType::KwVariant:
                item = p.parse_variant();
                break;
            case TokenType::KwLet:
                item = p.parse_state_decl();
                break;
            case TokenType::KwRoute:
                if (p.peek().type == TokenType::LBrace) {
                    auto block = p.parse_route_block();
                    if (!block) return core::make_unexpected(block.error());
                    continue;
                }
                item = p.parse_route();
                break;
            case TokenType::At: {
                // Official decorators prefixing a single route:
                //   @rateLimit(limit: N per 1m)
                //   route GET "/path" { ... }
                FixedVec<AstDecorator, AstRouteDecl::kMaxDecorators> decos;
                while (p.cur().type == TokenType::At) {
                    auto d = p.parse_official_decorator();
                    if (!d) return core::make_unexpected(d.error());
                    if (!decos.push(d.value()))
                        return frontend_error(FrontendError::TooManyItems, d.value().span);
                }
                if (p.cur().type != TokenType::KwRoute || p.peek().type == TokenType::LBrace)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, Parser::span_from(p.cur()), p.cur().text);
                if (p.peek().type == TokenType::Ident && p.peek().text.eq({"exact", 5}))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        Parser::span_from(p.peek()),
                        lit_str("exact local responses do not accept decorators"));
                auto r = p.parse_route();
                if (!r) return core::make_unexpected(r.error());
                AstItem route_item = r.value();
                for (u32 k = 0; k < decos.len; k++) {
                    if (!route_item.route.decorators.push(decos[k]))
                        return frontend_error(FrontendError::TooManyItems, decos[k].span);
                }
                item = route_item;
                break;
            }
            default:
                if (p.cur().type == TokenType::Ident && p.cur().text.eq({"accessLog", 9})) {
                    item = p.parse_access_log();
                    break;
                }
                if (p.cur().type == TokenType::Ident && p.cur().text.eq({"pre_route", 9})) {
                    item = p.parse_pre_route();
                    break;
                }
                if (p.cur().type == TokenType::Ident && p.cur().text.eq({"unmatched", 9})) {
                    item = p.parse_unmatched();
                    break;
                }
                if (p.is_chain_decl_start()) {
                    item = p.parse_chain();
                    break;
                }
                if (p.cur().type == TokenType::Ident && p.cur().text.eq({"type", 4})) {
                    item = p.parse_type_alias();
                    break;
                }
                // `timer <name>, every: ...` — contextual top-level declaration.
                // peek == Ident (the timer name) disambiguates from a bare `timer`
                // identifier used elsewhere.
                if (p.is_timer_decl_start()) {
                    item = p.parse_timer();
                    break;
                }
                if (p.cur().type == TokenType::Ident || p.cur().type == TokenType::LParen) {
                    item = p.parse_impl();
                    break;
                }
                if (p.cur().type == TokenType::KwVar)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        Parser::span_from(p.cur()),
                        lit_str("var is allowed only inside func/handler bodies"));
                if (p.cur().type == TokenType::Eof)
                    return frontend_error(FrontendError::UnexpectedEof, Parser::span_from(p.cur()));
                return frontend_error(
                    FrontendError::UnexpectedToken, Parser::span_from(p.cur()), p.cur().text);
        }
        if (!item) return core::make_unexpected(item.error());
        if (!p.push_file_item(item.value()))
            return frontend_error(FrontendError::TooManyItems, item.value().span);
    }
    return file;
}

}  // namespace rut
