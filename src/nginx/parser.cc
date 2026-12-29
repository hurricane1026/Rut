#include "rut/nginx/parser.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/range_int.h"
#include "rut/common/strict_local_response.h"

namespace rut::nginx {
namespace {

constexpr auto kOne = range_int<1, 2>{};

template <i64 Begin, __int128_t End>
[[nodiscard]] constexpr bool append_decimal_digit(range_int<Begin, End>& value, char digit) {
    range_int<0, 10> admitted_digit;
    const auto code = range_int{byte_value(digit)};
    return admitted_digit.try_set((code - range_int<'0', '1'>{}).value()) &&
           value.try_set((value.template scaled_by<10>() + admitted_digit).value());
}

[[nodiscard]] bool unquoted_span(Span quoted, Span* output) {
    Span inner{0, 0, quoted.line, 0};
    if (!(range_int{quoted.start} + kOne).to(&inner.start) ||
        !(range_int{quoted.end} - kOne).to(&inner.end) ||
        !(range_int{quoted.col} + kOne).to(&inner.col))
        return false;
    *output = inner;
    return true;
}

auto oversized_source() {
    return frontend_error(
        FrontendError::TooManyItems, {}, lit_str("source position exceeds 32 bits"));
}

enum class TokenKind : u8 { Word, LBrace, RBrace, Semicolon, End, InvalidSpan };

struct Token {
    TokenKind kind = TokenKind::End;
    Str text{};
    Span span{};
};

class Lexer {
    using SourcePosition = range_int<0, UINT32_MAX>;
    using SpanCoordinate = range_int<0, __int128_t{UINT32_MAX} + 1>;

public:
    explicit Lexer(Str source) : source_(source) {}

    Token next() {
        skip_space_and_comments();
        return next_unskipped();
    }

    // nginx quote handling is deliberately not part of the general lexer in
    // this bounded frontend. Only an accepted `return 200` asks for one raw
    // quoted lexeme so its complete source range can be validated without
    // decoding or normalizing it.
    Token next_local_return_body() {
        skip_space_and_comments();
        if (pos_ >= source_.len.value() || source_.ptr[pos_.index()] != '"')
            return next_unskipped();

        const auto start = pos_;
        const auto line = range_int{line_};
        const auto col = range_int{col_};
        advance();
        while (pos_ < source_.len.value()) {
            const char ch = source_.ptr[pos_.index()];
            if (ch == '\\') {
                advance();
                if (pos_ < source_.len.value()) advance();
                continue;
            }
            advance();
            if (ch == '"') break;
        }
        return token(TokenKind::Word, start, line, col);
    }

private:
    [[nodiscard]] Token token(TokenKind kind,
                              SourcePosition start,
                              SpanCoordinate line,
                              SpanCoordinate col) const {
        u32 first, last;
        first = 0;
        last = 0;
        if (!start.to(&first) || !pos_.to(&last)) return {TokenKind::InvalidSpan, {}, {}};
        return {kind,
                kind == TokenKind::End ? Str{} : source_.slice(start.value(), pos_.value()),
                Span{first, last, line.to<decltype(Span::line)>(), col.to<decltype(Span::col)>()}};
    }

    Token next_unskipped() {
        if (pos_ >= source_.len.value())
            return token(TokenKind::End, pos_, range_int{line_}, range_int{col_});

        const auto start = pos_;
        const auto line = range_int{line_};
        const auto col = range_int{col_};
        const char c = source_.ptr[pos_.index()];
        if (c == '{' || c == '}' || c == ';') {
            advance();
            const TokenKind kind = c == '{'   ? TokenKind::LBrace
                                   : c == '}' ? TokenKind::RBrace
                                              : TokenKind::Semicolon;
            return token(kind, start, line, col);
        }

        while (pos_ < source_.len.value()) {
            const char ch = source_.ptr[pos_.index()];
            if (ch == '#' || ch == '{' || ch == '}' || ch == ';' || is_space(ch)) break;
            advance();
        }
        return token(TokenKind::Word, start, line, col);
    }
    static bool is_space(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
    }

    void advance() {
        // Every call consumes an existing byte, and the entry points leave
        // room for one-based line and column positions at end of input.
        if (source_.ptr[pos_.index()] == '\n') {
            line_ = (range_int(line_) + kOne)
                        .min(range_int<UINT32_MAX, __int128_t{UINT32_MAX} + 1>{})
                        .to<u32>();
            col_ = 1;
        } else {
            col_ = (range_int(col_) + kOne)
                       .min(range_int<UINT32_MAX, __int128_t{UINT32_MAX} + 1>{})
                       .to<u32>();
        }
        if (!pos_.try_set((pos_ + kOne).value()))
            RUT_TRAP("nginx source position exceeds admitted input");
    }

    void skip_space_and_comments() {
        for (;;) {
            while (pos_ < source_.len.value() && is_space(source_.ptr[pos_.index()])) advance();
            if (pos_ >= source_.len.value() || source_.ptr[pos_.index()] != '#') return;
            while (pos_ < source_.len.value() && source_.ptr[pos_.index()] != '\n') advance();
        }
    }

    Str source_{};
    SourcePosition pos_;
    u32 line_ = 1;
    u32 col_ = 1;
};

[[nodiscard]] constexpr bool eq(Str a, const char* b, i64 n) {
    if (a.len.value() != n) return false;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (a.ptr[i.index()] != b[i.index()]) return false;
    }
    return true;
}

constexpr bool contains(Str a, char needle) {
    for (::safecpp::range_int<0> i; i < a.len.value(); ++i) {
        if (a.ptr[i.index()] == needle) return true;
    }
    return false;
}

bool parse_canonical_ipv4_endpoint(Str endpoint, u32* ipv4_host, Str* port) {
    if (endpoint.ptr == nullptr || ipv4_host == nullptr || port == nullptr) return false;
    range_int<0, 17> pos;
    range_int<0, __int128_t{UINT32_MAX} + 1> address;
    checked_index_range<4> octets;
    if (!decltype(octets)::try_make(4, &octets)) return false;
    for (const auto octet : octets) {
        const auto start = pos;
        range_int<0, 256> value;
        while (pos < endpoint.len.value() && endpoint.ptr[pos.index()] >= '0' &&
               endpoint.ptr[pos.index()] <= '9') {
            if ((pos - start) == 3) return false;
            if (!append_decimal_digit(value, endpoint.ptr[pos.index()])) return false;
            if (!pos.try_set((pos + kOne).value())) return false;
        }
        const auto digits = pos - start;
        if (digits == 0 || (digits > 1 && endpoint.ptr[start.index()] == '0')) return false;
        const char delimiter = octet == 3u ? ':' : '.';
        if (pos >= endpoint.len.value() || endpoint.ptr[pos.index()] != delimiter) return false;
        if (!address.try_set((address.scaled_by<256>() + value).value())) return false;
        if (!pos.try_set((pos + kOne).value())) return false;
    }
    if (pos == endpoint.len.value()) return false;
    *ipv4_host = address.to<decltype(Listen::ipv4_host)>();
    *port = endpoint.slice(pos.value(), endpoint.len.value());
    return true;
}

static_assert(kMaxProxyPassUriLen == kMaxForwardTargetTransformPrefixLen);
static_assert(kMaxProxyLocationPathLen <= kMaxForwardTargetTransformPrefixLen);
static_assert(kMaxExactLocalReturnPathLen == kMaxExactStrictLocalResponsePathLen);

constexpr bool clean_path_segment_byte_is_unreserved(char value) {
    const u8 byte = byte_value(value);
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' || byte == '~';
}

template <i64 MaxLen, i64 StartBegin, __int128_t StartEnd, i64 EndBegin, __int128_t EndEnd>
    requires(StartBegin >= 1 && StartEnd <= MaxLen + 2 && EndBegin >= 0 && EndEnd <= MaxLen + 2)
[[nodiscard]] bool segment_is_dot_segment(Str s,
                                          range_int<StartBegin, StartEnd> segment_start,
                                          range_int<EndBegin, EndEnd> segment_end) {
    const auto segment_len = segment_end - segment_start;
    if (segment_len == 0) return true;
    if (segment_len != 1 && segment_len != 2) return false;
    const auto last = (segment_end - kOne).min(range_constant<MaxLen - 1>());
    range_int<0, MaxLen> b0;
    if (!b0.try_set_at_most(segment_start, last) || s.ptr[b0.index()] != '.') return false;
    if (segment_len == 1) return true;
    range_int<0, MaxLen> b1;
    return !b1.try_set_at_most(segment_start + kOne, last) || s.ptr[b1.index()] == '.';
}

bool proxy_pass_uri_is_clean(Str uri) {
    if (uri.ptr == nullptr || uri.len.value() == 0 ||
        uri.len.value() > range_constant<kMaxProxyPassUriLen>().value() || uri.ptr[0] != '/' ||
        (uri.len.value() > 1 &&
         uri.ptr[(uri.len.max(range_int<1, 2>{}) - range_int<1, 2>{}).index()] != '/'))
        return false;
    if (uri.len.value() == 1) return true;

    range_int<1, kMaxProxyPassUriLen + 1> segment_start = kOne;
    checked_index_range<kMaxProxyPassUriLen> bytes;
    if (!decltype(bytes)::try_make(uri.len.value(), &bytes)) return false;
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (uri.ptr[i.index()] != '/') {
            if (!clean_path_segment_byte_is_unreserved(uri.ptr[i.index()])) return false;
            continue;
        }

        if (segment_is_dot_segment<kMaxProxyPassUriLen>(uri, segment_start, i)) return false;
        segment_start = i + kOne;
    }
    return true;
}

bool proxy_location_path_is_clean(Str path) {
    if (path.ptr == nullptr || path.len.value() == 0 ||
        path.len.value() > range_constant<kMaxProxyLocationPathLen>().value() ||
        path.ptr[0] != '/' ||
        (path.len.value() > 1 &&
         path.ptr[(path.len.max(range_int<1, 2>{}) - range_int<1, 2>{}).index()] != '/'))
        return false;
    if (path.len.value() == 1) return true;

    range_int<1, kMaxProxyLocationPathLen + 1> segment_start = kOne;
    checked_index_range<kMaxProxyLocationPathLen> bytes;
    if (!decltype(bytes)::try_make(path.len.value(), &bytes)) return false;
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (path.ptr[i.index()] != '/') {
            if (!clean_path_segment_byte_is_unreserved(path.ptr[i.index()])) return false;
            continue;
        }

        if (segment_is_dot_segment<kMaxProxyLocationPathLen>(path, segment_start, i)) return false;
        segment_start = i + kOne;
    }
    return true;
}

bool exact_local_return_path_is_clean(Str path) {
    if (path.ptr == nullptr || path.len.value() < 2 ||
        path.len.value() > range_constant<kMaxExactLocalReturnPathLen>().value() ||
        path.ptr[0] != '/')
        return false;

    range_int<1, kMaxExactLocalReturnPathLen + 1> segment_start = kOne;
    checked_index_range<kMaxExactLocalReturnPathLen> bytes;
    if (!decltype(bytes)::try_make(path.len.value(), &bytes)) return false;
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (path.ptr[i.index()] != '/') {
            if (!clean_path_segment_byte_is_unreserved(path.ptr[i.index()])) return false;
            continue;
        }

        if (segment_is_dot_segment<kMaxExactLocalReturnPathLen>(path, segment_start, i))
            return false;
        segment_start = i + kOne;
    }

    // A single trailing slash is part of the clean bounded profile. Otherwise
    // the final segment must be non-empty and cannot be a dot segment.
    if (segment_start.value() == path.len.value()) return true;
    return !segment_is_dot_segment<kMaxExactLocalReturnPathLen>(path, segment_start, bytes.size());
}

bool access_log_path_is_clean(Str path) {
    if (path.ptr == nullptr || path.len.value() < 2 ||
        path.len.value() > range_constant<kMaxAccessLogPathLen>().value() || path.ptr[0] != '/' ||
        path.ptr[(path.len.max(range_int<1, 2>{}) - range_int<1, 2>{}).index()] == '/' ||
        eq(path, "/dev/stderr", 11))
        return false;

    range_int<1, kMaxAccessLogPathLen + 2> segment_start = kOne;
    range_int<2, kMaxAccessLogPathLen + 1> length;
    if (!length.try_set(path.len.value())) return false;
    checked_index_range<kMaxAccessLogPathLen + 1> bytes;
    if (!decltype(bytes)::try_make((length + kOne).value(), &bytes)) return false;
    for (const auto i : bytes) {
        if (i == 0) continue;
        if (i != path.len.value() && path.ptr[i.index()] != '/') {
            const u8 byte = byte_value(path.ptr[i.index()]);
            if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                  (byte >= '0' && byte <= '9') || byte == '.' || byte == '_' || byte == '-'))
                return false;
            continue;
        }
        if (segment_is_dot_segment<kMaxAccessLogPathLen>(path, segment_start, i)) return false;
        segment_start = i + kOne;
    }
    return true;
}

auto invalid(Span span, Str detail) {
    return frontend_error(FrontendError::UnexpectedToken, span, detail);
}

auto invalid_integer(Span span, Str detail) {
    return frontend_error(FrontendError::InvalidInteger, span, detail);
}

auto unsupported(Span span, Str detail) {
    return frontend_error(FrontendError::UnsupportedSyntax, span, detail);
}

auto missing(Span span, Str detail) {
    return frontend_error(FrontendError::UnexpectedEof, span, detail);
}

struct ParsedLocation {
    bool exact = false;
    Location proxy{};
    ExactLocalReturnLocation local{};
    ExactNoContentReturnLocation no_content{};
    ExactAbsoluteRedirectLocation redirect{};
};

struct ParsedLocalReturn {
    bool no_content = false;
    LocalReturn local{};
    NoContentReturn no_content_response{};
};

class Parser {
public:
    explicit Parser(Str source) : source_(source), lexer_(source) { advance(); }

    FrontendResult<Server> run() {
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("server fragment is empty"));
        if (cur_.kind != TokenKind::Word) return invalid(cur_.span, lit_str("expected server"));
        if (eq(cur_.text, "http", 4) || eq(cur_.text, "events", 6))
            return unsupported(cur_.span, lit_str("http/events wrappers are unsupported"));
        if (!eq(cur_.text, "server", 6)) return invalid(cur_.span, lit_str("expected server"));

        auto parsed = parse_server();
        if (!parsed) return core::make_unexpected(parsed.error());
        if (cur_.kind != TokenKind::End) {
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "server", 6))
                return unsupported(cur_.span, lit_str("multiple servers are unsupported"));
            return invalid(cur_.span, lit_str("trailing unexpected tokens"));
        }
        return parsed.value();
    }

    FrontendResult<HttpProfile> run_http_profile() {
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("http profile is empty"));
        if (cur_.kind != TokenKind::Word || !eq(cur_.text, "http", 4))
            return unsupported(cur_.span, lit_str("expected bounded http profile"));
        const Span start = cur_.span;
        advance();
        if (!expect(TokenKind::LBrace, lit_str("expected '{' after http")))
            return core::make_unexpected(error_);

        LogFormat format{};
        AccessLog access{};
        if (cur_.kind == TokenKind::Word && eq(cur_.text, "access_log", 10)) {
            auto parsed_access = parse_access_log_off();
            if (!parsed_access) return core::make_unexpected(parsed_access.error());
            access = parsed_access.value();
        } else {
            if (cur_.kind == TokenKind::End)
                return missing(cur_.span, lit_str("missing log_format in http profile"));
            if (cur_.kind != TokenKind::Word || !eq(cur_.text, "log_format", 10))
                return unsupported(cur_.span, lit_str("expected one log_format before access_log"));
            auto parsed_format = parse_log_format();
            if (!parsed_format) return core::make_unexpected(parsed_format.error());
            format = parsed_format.value();

            if (cur_.kind == TokenKind::End)
                return missing(cur_.span, lit_str("missing access_log in http profile"));
            if (cur_.kind != TokenKind::Word || !eq(cur_.text, "access_log", 10)) {
                if (cur_.kind == TokenKind::Word && eq(cur_.text, "log_format", 10))
                    return unsupported(cur_.span, lit_str("duplicate log_format is unsupported"));
                return unsupported(cur_.span, lit_str("expected one access_log after log_format"));
            }
            auto parsed_access = parse_access_log();
            if (!parsed_access) return core::make_unexpected(parsed_access.error());
            access = parsed_access.value();
        }

        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing server in http profile"));
        if (cur_.kind != TokenKind::Word || !eq(cur_.text, "server", 6)) {
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "access_log", 10))
                return unsupported(cur_.span, lit_str("duplicate access_log is unsupported"));
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "log_format", 10))
                return unsupported(cur_.span, lit_str("duplicate log_format is unsupported"));
            return unsupported(cur_.span, lit_str("expected one server after access_log"));
        }
        auto server = parse_server();
        if (!server) return core::make_unexpected(server.error());

        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing '}' for http profile"));
        if (cur_.kind != TokenKind::RBrace) {
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "server", 6))
                return unsupported(cur_.span, lit_str("multiple servers are unsupported"));
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "access_log", 10))
                return unsupported(cur_.span, lit_str("duplicate access_log is unsupported"));
            if (cur_.kind == TokenKind::Word && eq(cur_.text, "log_format", 10))
                return unsupported(cur_.span, lit_str("duplicate log_format is unsupported"));
            return unsupported(cur_.span, lit_str("unknown http directive"));
        }
        const Span end = cur_.span;
        advance();
        if (cur_.kind != TokenKind::End)
            return invalid(cur_.span, lit_str("trailing unexpected tokens after http profile"));

        HttpProfile result{};
        result.source = source_;
        result.span = Span{start.start, end.end, start.line, start.col};
        result.log_format = format;
        result.access_log = access;
        result.server = server.value();
        return result;
    }

    FrontendResult<NginxHttpConfig> run_nginx_http_config() {
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("nginx configuration is empty"));
        if (cur_.kind != TokenKind::Word || !eq(cur_.text, "events", 6))
            return unsupported(cur_.span, lit_str("expected leading events block"));
        const Span events_start = cur_.span;
        advance();
        if (!expect(TokenKind::LBrace, lit_str("expected '{' after events")))
            return core::make_unexpected(error_);
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing '}' for events block"));
        if (cur_.kind != TokenKind::RBrace)
            return unsupported(cur_.span, lit_str("events directives are unsupported"));
        const Span events_end = cur_.span;
        advance();

        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing http profile after events"));
        if (cur_.kind != TokenKind::Word || !eq(cur_.text, "http", 4))
            return unsupported(cur_.span, lit_str("expected one http profile after events"));
        const Span http_origin = cur_.span;
        if (range_int{http_origin.start}.to<i64>() > source_.len.value())
            return invalid(http_origin, lit_str("http source origin is out of bounds"));
        const Str http_source = source_.slice(http_origin.start, source_.len.value());
        Parser http_parser(http_source);
        auto parsed = http_parser.run_http_profile();
        if (!parsed) {
            Diagnostic diagnostic = parsed.error();
            if (range_int{diagnostic.span.start}.to<i64>() > http_source.len.value() ||
                range_int{diagnostic.span.end}.to<i64>() > http_source.len.value() ||
                diagnostic.span.start > diagnostic.span.end || diagnostic.span.line == 0 ||
                diagnostic.span.col == 0)
                return invalid(http_origin, lit_str("http diagnostic span is out of bounds"));
            if (!(range_int{diagnostic.span.start} + range_int{http_origin.start})
                     .to(&diagnostic.span.start) ||
                !(range_int{diagnostic.span.end} + range_int{http_origin.start})
                     .to(&diagnostic.span.end))
                return invalid(http_origin, lit_str("http diagnostic offset overflow"));
            constexpr auto one = range_constant<1>();
            if (diagnostic.span.line == 1) {
                if (http_origin.line == 0 || http_origin.col == 0 ||
                    !(range_int{diagnostic.span.col} + range_int{http_origin.col} - one)
                         .to(&diagnostic.span.col))
                    return invalid(http_origin, lit_str("http diagnostic column overflow"));
                diagnostic.span.line = http_origin.line;
            } else if (http_origin.line == 0 ||
                       !(range_int{diagnostic.span.line} + range_int{http_origin.line} - one)
                            .to(&diagnostic.span.line)) {
                return invalid(http_origin, lit_str("http diagnostic line overflow"));
            }
            return core::make_unexpected(diagnostic);
        }

        const HttpProfile http = parsed.value();
        decltype(http_origin.start) http_end = 0;
        if (range_int{http.span.start}.to<i64>() > http_source.len.value() ||
            range_int{http.span.end}.to<i64>() > http_source.len.value() ||
            http.span.start > http.span.end ||
            !(range_int{http_origin.start} + range_int{http.span.end}).to(&http_end))
            return invalid(http_origin, lit_str("http span is out of bounds"));
        NginxHttpConfig result{};
        result.source = source_;
        result.span = Span{events_start.start, http_end, events_start.line, events_start.col};
        result.events_span =
            Span{events_start.start, events_end.end, events_start.line, events_start.col};
        result.http_span = Span{http_origin.start, http_end, http_origin.line, http_origin.col};
        result.http = http;
        return result;
    }

private:
    FrontendResult<Server> parse_server() {
        const Span start = cur_.span;
        advance();
        if (!expect(TokenKind::LBrace, lit_str("expected '{' after server")))
            return core::make_unexpected(error_);

        Server result{};
        result.span = start;
        bool have_listen = false;
        bool have_proxy_location = false;
        bool have_exact_location = false;
        range_int<0, 3> location_count;
        while (cur_.kind != TokenKind::RBrace && cur_.kind != TokenKind::End) {
            if (cur_.kind != TokenKind::Word) {
                return invalid(cur_.span, lit_str("expected server directive"));
            }
            if (eq(cur_.text, "listen", 6)) {
                if (have_listen) return unsupported(cur_.span, lit_str("duplicate listen"));
                auto parsed = parse_listen();
                if (!parsed) return core::make_unexpected(parsed.error());
                result.listen = parsed.value();
                have_listen = true;
            } else if (eq(cur_.text, "location", 8)) {
                if (location_count == 2)
                    return unsupported(cur_.span, lit_str("third location is unsupported"));
                const Span location_span = cur_.span;
                auto parsed = parse_location();
                if (!parsed) return core::make_unexpected(parsed.error());
                if (parsed.value().exact) {
                    if (have_exact_location)
                        return unsupported(location_span, lit_str("duplicate exact location"));
                    if (parsed.value().local.present)
                        result.exact_local_return = parsed.value().local;
                    else if (parsed.value().no_content.present)
                        result.exact_no_content_return = parsed.value().no_content;
                    else
                        result.exact_absolute_redirect = parsed.value().redirect;
                    have_exact_location = true;
                } else {
                    if (have_proxy_location)
                        return unsupported(location_span, lit_str("duplicate location"));
                    result.location = parsed.value().proxy;
                    have_proxy_location = true;
                }
                if (!location_count.try_set((location_count + kOne).value()))
                    RUT_TRAP("nginx location count exceeds admitted profile");
            } else if (eq(cur_.text, "proxy_read_timeout", 18)) {
                return unsupported(cur_.span,
                                   lit_str("proxy_read_timeout is unsupported at server level"));
            } else if (eq(cur_.text, "proxy_hide_header", 17)) {
                return unsupported(cur_.span,
                                   lit_str("proxy_hide_header is unsupported at server level"));
            } else {
                return unsupported(cur_.span, lit_str("unknown server directive"));
            }
        }
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing '}' for server"));
        result.span.end = cur_.span.end;
        advance();
        if (!have_listen) return unsupported(result.span, lit_str("missing listen"));
        if (!have_proxy_location) {
            if (have_exact_location) {
                const Span exact_span =
                    result.exact_local_return.present        ? result.exact_local_return.span
                    : result.exact_no_content_return.present ? result.exact_no_content_return.span
                                                             : result.exact_absolute_redirect.span;
                return unsupported(exact_span,
                                   lit_str("exact location requires a root proxy fallback"));
            }
            return unsupported(result.span, lit_str("missing location"));
        }
        if (have_exact_location && !eq(result.location.path, "/", 1))
            return unsupported(result.location.path_span,
                               lit_str("exact location requires location / proxy fallback"));
        // nginx rejects TRACE during request processing before location
        // selection for every accepted proxy-location server in this bounded
        // model.  Keep the provenance at the semantic server level so the
        // profile has one invariant independent of the root-vs-transformed
        // fallback, optional exact location, and declaration order.
        result.pre_route_trace.profile = ImplicitPreRouteProfile::Nginx1297PreLocationTrace405;
        result.pre_route_trace.span = result.span;
        return result;
    }
    bool expect(TokenKind kind, Str detail) {
        if (cur_.kind == kind) {
            advance();
            return true;
        }
        error_ = cur_.kind == TokenKind::End
                     ? Diagnostic{FrontendError::UnexpectedEof, cur_.span, detail}
                     : Diagnostic{FrontendError::UnexpectedToken, cur_.span, detail};
        return false;
    }

    void advance() { cur_ = lexer_.next(); }

    FrontendResult<LogFormat> parse_log_format() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("log_format requires a name and format"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("log_format requires a name"));
        const Token name = cur_;
        if (!eq(name.text, "compat", 6))
            return unsupported(name.span, lit_str("only log_format name compat is supported"));

        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("log_format requires an exact format"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("log_format requires an exact format"));
        const Token value = cur_;
        if (!eq(value.text, "\"$request_length\"", 17))
            return unsupported(value.span,
                               lit_str("only exact quoted $request_length format is supported"));

        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after log_format"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return unsupported(cur_.span, lit_str("log_format options are unsupported"));
            return invalid(cur_.span, lit_str("expected ';' after log_format"));
        }
        const Span end = cur_.span;
        advance();
        Span inner_span;
        if (!unquoted_span(value.span, &inner_span))
            return invalid(value.span, lit_str("log_format span overflow"));
        return LogFormat{LogFormatProfile::RequestLengthOnly,
                         name.text,
                         name.span,
                         value.text.slice(1, (value.text.len - kOne).value()),
                         inner_span,
                         value.span,
                         Span{start.start, end.end, start.line, start.col}};
    }

    FrontendResult<AccessLog> parse_access_log() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("access_log requires a destination and format"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("access_log requires a destination"));
        const Token path = cur_;
        if (!access_log_path_is_clean(path.text))
            return unsupported(path.span,
                               lit_str("access_log destination is outside the bounded file-path "
                                       "profile"));

        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("access_log requires format reference compat"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("access_log requires format reference compat"));
        const Token reference = cur_;
        if (!eq(reference.text, "compat", 6))
            return unsupported(reference.span, lit_str("access_log must reference format compat"));

        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after access_log"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return unsupported(cur_.span, lit_str("access_log options are unsupported"));
            return invalid(cur_.span, lit_str("expected ';' after access_log"));
        }
        const Span end = cur_.span;
        advance();
        return AccessLog{AccessLogDestinationProfile::FilePath,
                         path.text,
                         path.span,
                         reference.text,
                         reference.span,
                         Span{start.start, end.end, start.line, start.col}};
    }

    FrontendResult<AccessLog> parse_access_log_off() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("access_log off requires a semicolon"));
        if (cur_.kind != TokenKind::Word || !eq(cur_.text, "off", 3)) {
            // Preserve the original diagnostic for a file-path access_log that
            // appears before log_format. The dedicated off spelling is the only
            // new leading form; all existing path diagnostics remain anchored at
            // the access_log directive.
            if (cur_.kind == TokenKind::Word && cur_.text.len.value() > 0 &&
                cur_.text.ptr[0] == '/')
                return unsupported(start, lit_str("expected one log_format before access_log"));
            return unsupported(cur_.span, lit_str("access_log off requires literal off"));
        }
        const Token off = cur_;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after access_log off"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return unsupported(cur_.span, lit_str("access_log off options are unsupported"));
            return invalid(cur_.span, lit_str("expected ';' after access_log off"));
        }
        const Span end = cur_.span;
        advance();
        return AccessLog{AccessLogDestinationProfile::Off,
                         off.text,
                         off.span,
                         {},
                         {},
                         Span{start.start, end.end, start.line, start.col}};
    }

    FrontendResult<Listen> parse_listen() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("listen requires a port"));
        const Token port = cur_;
        if (contains(port.text, '$'))
            return unsupported(port.span, lit_str("variables are unsupported"));
        static constexpr char kIpv4WildcardPrefix[] = "0.0.0.0:";
        static constexpr char kAsteriskWildcardPrefix[] = "*:";
        static constexpr char kExactLoopbackPrefix[] = "127.0.0.1:";
        ListenerAddress address = ListenerAddress::IPv4Wildcard;
        u32 ipv4_host = 0;
        Str port_text = port.text;
        if (port_text.len.value() >=
                (range_constant<sizeof(kIpv4WildcardPrefix)>() - range_constant<1>()).value() &&
            port_text.slice(0, sizeof(kIpv4WildcardPrefix) - 1u).eq(lit_str(kIpv4WildcardPrefix))) {
            port_text = port_text.slice(sizeof(kIpv4WildcardPrefix) - 1u, port_text.len.value());
        } else if (port_text.len.value() >=
                       (range_constant<sizeof(kAsteriskWildcardPrefix)>() - range_constant<1>())
                           .value() &&
                   port_text.slice(0, sizeof(kAsteriskWildcardPrefix) - 1u)
                       .eq(lit_str(kAsteriskWildcardPrefix))) {
            port_text =
                port_text.slice(sizeof(kAsteriskWildcardPrefix) - 1u, port_text.len.value());
        } else if (port_text.len.value() >=
                       (range_constant<sizeof(kExactLoopbackPrefix)>() - range_constant<1>())
                           .value() &&
                   port_text.slice(0, sizeof(kExactLoopbackPrefix) - 1u)
                       .eq(lit_str(kExactLoopbackPrefix))) {
            address = ListenerAddress::IPv4Exact;
            ipv4_host = 0x7f000001u;
            port_text = port_text.slice(sizeof(kExactLoopbackPrefix) - 1u, port_text.len.value());
        } else {
            u32 parsed_ipv4 = 0u;
            Str parsed_port{};
            if (parse_canonical_ipv4_endpoint(port_text, &parsed_ipv4, &parsed_port) &&
                parsed_ipv4 != 0u) {
                address = ListenerAddress::IPv4Exact;
                ipv4_host = parsed_ipv4;
                port_text = parsed_port;
            }
        }
        u16 value = 0;
        if (!parse_port(port_text, &value))
            return invalid_integer(port.span, lit_str("invalid listen port"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after listen"));
        if (cur_.kind == TokenKind::Word &&
            (eq(cur_.text, "listen", 6) || eq(cur_.text, "location", 8) ||
             eq(cur_.text, "server", 6)))
            return invalid(cur_.span, lit_str("expected ';' after listen"));
        if (cur_.kind != TokenKind::Word && cur_.kind != TokenKind::Semicolon)
            return invalid(cur_.span, lit_str("expected ';' after listen"));
        if (cur_.kind != TokenKind::Semicolon)
            return unsupported(cur_.span, lit_str("listen options are unsupported"));
        const Span end = cur_.span;
        advance();
        Listen result{};
        result.port = value;
        result.span = Span{start.start, end.end, start.line, start.col};
        result.address = address;
        result.ipv4_host = ipv4_host;
        result.value = port.text;
        result.value_span = port.span;
        return result;
    }

    FrontendResult<ParsedLocation> parse_location() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("location requires a path"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("location requires a path"));
        if (eq(cur_.text, "=", 1)) return parse_exact_location(start);
        const Token path = cur_;
        if (eq(path.text, "^~", 2) || eq(path.text, "~", 1) || eq(path.text, "~*", 2) ||
            (path.text.len.value() != 0 && path.text.ptr[0] == '@'))
            return unsupported(path.span, lit_str("location modifiers are unsupported"));
        if (contains(path.text, '$'))
            return unsupported(path.span, lit_str("variables are unsupported"));
        if (!proxy_location_path_is_clean(path.text))
            return unsupported(path.span,
                               lit_str("location path is outside the bounded clean proxy profile"));
        advance();
        if (!expect(TokenKind::LBrace, lit_str("expected '{' after location path")))
            return core::make_unexpected(error_);

        ParsedLocation parsed{};
        Location& result = parsed.proxy;
        result.path = path.text;
        result.path_span = path.span;
        bool have_proxy = false;
        bool have_proxy_read_timeout = false;
        bool have_proxy_hide_header = false;
        while (cur_.kind != TokenKind::RBrace && cur_.kind != TokenKind::End) {
            if (cur_.kind != TokenKind::Word)
                return invalid(cur_.span, lit_str("expected location directive"));
            if (eq(cur_.text, "proxy_pass", 10)) {
                if (have_proxy) return unsupported(cur_.span, lit_str("duplicate proxy_pass"));
                auto proxy = parse_proxy_pass();
                if (!proxy) return core::make_unexpected(proxy.error());
                result.proxy_pass = proxy.value();
                have_proxy = true;
            } else if (eq(cur_.text, "proxy_read_timeout", 18)) {
                if (!eq(path.text, "/", 1))
                    return unsupported(
                        cur_.span,
                        lit_str("proxy_read_timeout is unsupported in transformed locations"));
                if (have_proxy_read_timeout)
                    return unsupported(cur_.span, lit_str("duplicate proxy_read_timeout"));
                auto timeout = parse_proxy_read_timeout();
                if (!timeout) return core::make_unexpected(timeout.error());
                result.proxy_read_timeout = timeout.value();
                have_proxy_read_timeout = true;
            } else if (eq(cur_.text, "proxy_buffering", 15)) {
                if (!eq(path.text, "/", 1))
                    return unsupported(
                        cur_.span,
                        lit_str("proxy_buffering is unsupported in transformed locations"));
                if (result.proxy_buffering.present)
                    return unsupported(cur_.span, lit_str("duplicate proxy_buffering"));
                auto buffering = parse_proxy_buffering();
                if (!buffering) return core::make_unexpected(buffering.error());
                result.proxy_buffering = buffering.value();
            } else if (eq(cur_.text, "proxy_hide_header", 17)) {
                if (have_proxy_hide_header)
                    return unsupported(cur_.span, lit_str("duplicate proxy_hide_header"));
                auto header = parse_proxy_hide_header();
                if (!header) return core::make_unexpected(header.error());
                result.proxy_hide_header = header.value();
                have_proxy_hide_header = true;
            } else if (eq(cur_.text, "location", 8)) {
                return unsupported(cur_.span, lit_str("nested locations are unsupported"));
            } else if (eq(cur_.text, "return", 6)) {
                return unsupported(cur_.span, lit_str("return is unsupported in proxy locations"));
            } else {
                return unsupported(cur_.span, lit_str("unknown location directive"));
            }
        }
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing '}' for location"));
        const Span end = cur_.span;
        advance();
        if (!have_proxy) return unsupported(end, lit_str("missing proxy_pass"));
        const bool is_root = eq(result.path, "/", 1);
        if (is_root && result.proxy_pass.has_uri)
            return unsupported(result.proxy_pass.uri_span,
                               lit_str("location / cannot use a proxy_pass URI"));
        result.span = Span{start.start, end.end, start.line, start.col};
        return parsed;
    }

    FrontendResult<ParsedLocation> parse_exact_location(Span start) {
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("exact location requires a path"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("exact location requires a path"));
        const Token path = cur_;
        if (contains(path.text, '$'))
            return unsupported(path.span, lit_str("variables are unsupported"));
        if (has_adjacent_comment(path.span))
            return unsupported(
                path.span, lit_str("exact local return path is outside the bounded clean profile"));
        const bool is_absolute_redirect = eq(path.text, "/old", 4);
        const bool is_local_return =
            !is_absolute_redirect && exact_local_return_path_is_clean(path.text);
        if (!is_local_return && !is_absolute_redirect)
            return unsupported(
                path.span, lit_str("exact local return path is outside the bounded clean profile"));
        advance();
        if (!expect(TokenKind::LBrace, lit_str("expected '{' after exact location path")))
            return core::make_unexpected(error_);

        ParsedLocation parsed{};
        parsed.exact = true;
        ExactLocalReturnLocation& local = parsed.local;
        ExactNoContentReturnLocation& no_content = parsed.no_content;
        ExactAbsoluteRedirectLocation& redirect = parsed.redirect;
        if (!is_local_return) {
            redirect.present = true;
            redirect.path = path.text;
            redirect.path_span = path.span;
        }
        bool have_return = false;
        while (cur_.kind != TokenKind::RBrace && cur_.kind != TokenKind::End) {
            if (cur_.kind != TokenKind::Word)
                return invalid(cur_.span, lit_str("expected exact location directive"));
            if (eq(cur_.text, "return", 6)) {
                if (have_return)
                    return unsupported(cur_.span, lit_str("duplicate return directive"));
                if (is_local_return) {
                    auto response = parse_local_return();
                    if (!response) return core::make_unexpected(response.error());
                    if (response.value().no_content) {
                        no_content.present = true;
                        no_content.path = path.text;
                        no_content.path_span = path.span;
                        no_content.response = response.value().no_content_response;
                    } else {
                        local.present = true;
                        local.path = path.text;
                        local.path_span = path.span;
                        local.response = response.value().local;
                    }
                } else {
                    auto response = parse_absolute_redirect();
                    if (!response) return core::make_unexpected(response.error());
                    redirect.response = response.value();
                }
                have_return = true;
            } else if (eq(cur_.text, "proxy_pass", 10)) {
                return unsupported(cur_.span,
                                   lit_str("proxy_pass is unsupported in exact locations"));
            } else if (eq(cur_.text, "proxy_hide_header", 17)) {
                return unsupported(cur_.span,
                                   lit_str("proxy_hide_header is unsupported in exact locations"));
            } else if (eq(cur_.text, "proxy_buffering", 15)) {
                return unsupported(cur_.span,
                                   lit_str("proxy_buffering is unsupported in exact locations"));
            } else if (eq(cur_.text, "location", 8)) {
                return unsupported(cur_.span, lit_str("nested locations are unsupported"));
            } else {
                return unsupported(cur_.span, lit_str("unknown exact location directive"));
            }
        }
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("missing '}' for exact location"));
        const Span end = cur_.span;
        advance();
        if (!have_return)
            return unsupported(end, lit_str("missing return directive in exact location"));
        if (local.present)
            local.span = Span{start.start, end.end, start.line, start.col};
        else if (no_content.present)
            no_content.span = Span{start.start, end.end, start.line, start.col};
        else
            redirect.span = Span{start.start, end.end, start.line, start.col};
        return parsed;
    }

    FrontendResult<AbsoluteRedirect> parse_absolute_redirect() {
        constexpr Str kTarget = lit_str("http://redirect.example/new");
        constexpr u32 kAuthorityOffset = 7;
        constexpr u32 kAuthorityLen = 16;
        constexpr u32 kPathOffset = kAuthorityOffset + kAuthorityLen;

        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("return requires status and target"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("return requires status and target"));
        const Token status = cur_;
        const bool is_301 = eq(status.text, "301", 3);
        const bool is_302 = eq(status.text, "302", 3);
        if (!is_301 && !is_302)
            return unsupported(status.span,
                               lit_str("only redirect status 301 or 302 is supported"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("return requires an absolute target"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("return requires an absolute target"));
        const Token target = cur_;
        if (!target.text.eq(kTarget))
            return unsupported(
                target.span,
                lit_str("only redirect target http://redirect.example/new is supported"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after return"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return invalid(cur_.span, lit_str("return accepts exactly status and target"));
            return invalid(cur_.span, lit_str("expected ';' after return"));
        }
        const Span end = cur_.span;
        advance();
        Span authority_span{0, 0, target.span.line, 0};
        Span path_span{0, target.span.end, target.span.line, 0};
        const auto authority_offset = range_constant<kAuthorityOffset>();
        const auto authority_end = authority_offset + range_constant<kAuthorityLen>();
        const auto path_offset = range_constant<kPathOffset>();
        const auto source_start = range_int{target.span.start};
        const auto source_col = range_int{target.span.col};
        if (!(source_start + authority_offset).to(&authority_span.start) ||
            !(source_start + authority_end).to(&authority_span.end) ||
            !(source_col + authority_offset).to(&authority_span.col) ||
            !(source_start + path_offset).to(&path_span.start) ||
            !(source_col + path_offset).to(&path_span.col))
            return invalid(target.span, lit_str("redirect span overflow"));
        return AbsoluteRedirect{
            is_301 ? u16{301} : u16{302},
            status.text,
            status.span,
            target.text,
            target.span,
            target.text.slice(kAuthorityOffset, kAuthorityOffset + kAuthorityLen),
            authority_span,
            target.text.slice(kPathOffset, target.text.len.value()),
            path_span,
            Span{start.start, end.end, start.line, start.col}};
    }

    [[nodiscard]] bool has_adjacent_comment(Span span) const {
        range_int<0, UINT32_MAX> slot;
        return slot.try_set(span.end) && slot < source_.len.value() &&
               source_.ptr[slot.index()] == '#';
    }

    FrontendResult<ParsedLocalReturn> parse_local_return() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("return requires status and body"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("return requires status and body"));
        const Token status = cur_;
        if (eq(status.text, "204", 3)) {
            if (has_adjacent_comment(status.span))
                return unsupported(status.span,
                                   lit_str("return 204 status adjacent comment is unsupported"));
            advance();
            if (cur_.kind == TokenKind::End)
                return missing(cur_.span, lit_str("expected ';' after return 204"));
            if (cur_.kind != TokenKind::Semicolon) {
                if (cur_.kind == TokenKind::Word) {
                    if (contains(cur_.text, '$'))
                        return unsupported(cur_.span, lit_str("variables are unsupported"));
                    return unsupported(cur_.span,
                                       lit_str("return 204 body or target is unsupported"));
                }
                return invalid(cur_.span, lit_str("expected ';' after return 204"));
            }
            const Span end = cur_.span;
            advance();
            ParsedLocalReturn result{};
            result.no_content = true;
            result.no_content_response = NoContentReturn{
                204, status.span, Span{start.start, end.end, start.line, start.col}};
            return result;
        }
        if (!eq(status.text, "200", 3))
            return unsupported(status.span, lit_str("only return status 200 is supported"));
        cur_ = lexer_.next_local_return_body();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("return requires a literal body"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("return requires a literal body"));
        const Token body = cur_;
        if (!local_return_body_valid(body.text))
            return unsupported(
                body.span,
                lit_str(
                    "return body must match the bounded 1..4093-byte safe quoted ASCII grammar"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after return"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return invalid(cur_.span, lit_str("return accepts exactly status and body"));
            return invalid(cur_.span, lit_str("expected ';' after return"));
        }
        const Span end = cur_.span;
        advance();
        ParsedLocalReturn result{};
        Span inner_span;
        if (!unquoted_span(body.span, &inner_span))
            return invalid(body.span, lit_str("return body span overflow"));
        result.local = LocalReturn{200,
                                   body.text.slice(1, (body.text.len - kOne).value()),
                                   inner_span,
                                   Span{start.start, end.end, start.line, start.col}};
        return result;
    }

    static bool local_return_body_valid(Str text) {
        if (text.len.value() < 3 || text.ptr[0] != '"' ||
            text.ptr[(text.len.max(range_int<1, 2>{}) - range_int<1, 2>{}).index()] != '"')
            return false;
        range_int<3, kMaxLocalReturnBodyLen + 3> quoted_length;
        if (!quoted_length.try_set(text.len.value())) return false;
        checked_index_range<kMaxLocalReturnBodyLen + 2> bytes;
        if (!decltype(bytes)::try_make((quoted_length - kOne).value(), &bytes)) return false;
        for (const auto i : bytes) {
            if (i == 0) continue;
            const u8 value = byte_value(text.ptr[i.index()]);
            if (value == 0x20) {
                if (i == 1 || (i + range_constant<2>()).value() == quoted_length.value())
                    return false;
                continue;
            }
            if (value < 0x21 || value > 0x7e || text.ptr[i.index()] == '"' ||
                text.ptr[i.index()] == '\\' || text.ptr[i.index()] == '$' ||
                text.ptr[i.index()] == '#' || text.ptr[i.index()] == '{' ||
                text.ptr[i.index()] == '}' || text.ptr[i.index()] == ';')
                return false;
        }
        return true;
    }

    FrontendResult<ProxyReadTimeout> parse_proxy_read_timeout() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("proxy_read_timeout requires a value"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("proxy_read_timeout requires a value"));
        if (eq(cur_.text, "proxy_pass", 10) || eq(cur_.text, "proxy_read_timeout", 18) ||
            eq(cur_.text, "proxy_hide_header", 17) || eq(cur_.text, "location", 8) ||
            eq(cur_.text, "server", 6))
            return invalid(cur_.span, lit_str("proxy_read_timeout requires a value"));
        const Token value = cur_;
        if (contains(value.text, '$'))
            return invalid_integer(value.span, lit_str("invalid proxy_read_timeout value"));

        u32 seconds = 0;
        const TimeoutParseStatus status = parse_timeout_seconds(value.text, &seconds);
        if (status == TimeoutParseStatus::Invalid)
            return invalid_integer(value.span, lit_str("invalid proxy_read_timeout value"));
        if (status == TimeoutParseStatus::Unsupported)
            return unsupported(value.span, lit_str("proxy_read_timeout value form is unsupported"));
        range_int<1, 64> timeout_seconds;
        if (!timeout_seconds.try_set(seconds))
            return unsupported(value.span,
                               lit_str("only proxy_read_timeout 1s through 63s is supported"));

        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after proxy_read_timeout"));
        if (cur_.kind == TokenKind::Word &&
            (eq(cur_.text, "proxy_pass", 10) || eq(cur_.text, "proxy_read_timeout", 18) ||
             eq(cur_.text, "proxy_hide_header", 17) || eq(cur_.text, "location", 8) ||
             eq(cur_.text, "server", 6)))
            return invalid(cur_.span, lit_str("expected ';' after proxy_read_timeout"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return invalid(cur_.span, lit_str("proxy_read_timeout accepts exactly one value"));
            return invalid(cur_.span, lit_str("expected ';' after proxy_read_timeout"));
        }
        const Span end = cur_.span;
        advance();
        return ProxyReadTimeout{
            true,
            timeout_seconds.scaled_by<1000>().to<decltype(ProxyReadTimeout::milliseconds)>(),
            Span{start.start, end.end, start.line, start.col},
            value.span};
    }

    FrontendResult<ProxyBuffering> parse_proxy_buffering() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("proxy_buffering requires a value"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("proxy_buffering requires a value"));
        const Token value = cur_;
        if (!eq(value.text, "on", 2) && !eq(value.text, "off", 3))
            return unsupported(value.span,
                               lit_str("only literal proxy_buffering on or off is recognized"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after proxy_buffering"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return unsupported(cur_.span, lit_str("proxy_buffering accepts exactly one value"));
            return invalid(cur_.span, lit_str("expected ';' after proxy_buffering"));
        }
        const Span end = cur_.span;
        advance();
        ProxyBuffering result{true, Span{start.start, end.end, start.line, start.col}, value.span};
        result.value =
            eq(value.text, "off", 3) ? ProxyBufferingValue::Off : ProxyBufferingValue::On;
        return result;
    }

    FrontendResult<ProxyHideHeader> parse_proxy_hide_header() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("proxy_hide_header requires a name"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("proxy_hide_header requires a name"));
        if (eq(cur_.text, "proxy_pass", 10) || eq(cur_.text, "proxy_read_timeout", 18) ||
            eq(cur_.text, "proxy_hide_header", 17) || eq(cur_.text, "location", 8) ||
            eq(cur_.text, "server", 6))
            return invalid(cur_.span, lit_str("proxy_hide_header requires a name"));
        const Token name = cur_;
        if (!valid_proxy_hide_header_name(name.text))
            return unsupported(name.span,
                               lit_str("proxy_hide_header name is outside the bounded header-name "
                                       "profile"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after proxy_hide_header"));
        if (cur_.kind != TokenKind::Semicolon) {
            if (cur_.kind == TokenKind::Word)
                return invalid(cur_.span, lit_str("proxy_hide_header accepts exactly one name"));
            return invalid(cur_.span, lit_str("expected ';' after proxy_hide_header"));
        }
        const Span end = cur_.span;
        advance();
        return ProxyHideHeader{
            true, name.text, name.span, Span{start.start, end.end, start.line, start.col}};
    }

    FrontendResult<ProxyPass> parse_proxy_pass() {
        const Span start = cur_.span;
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("proxy_pass requires an upstream"));
        if (cur_.kind != TokenKind::Word)
            return invalid(cur_.span, lit_str("proxy_pass requires an upstream"));
        const Token url = cur_;
        if (contains(url.text, '$'))
            return unsupported(url.span, lit_str("variables are unsupported"));
        ProxyPass result{};
        const UrlParseStatus url_status = parse_url(url.text, url.span, result);
        if (url_status == UrlParseStatus::InvalidInteger)
            return invalid_integer(url.span, lit_str("invalid upstream IPv4 address or port"));
        if (url_status == UrlParseStatus::InvalidUri)
            return unsupported(result.uri_span,
                               lit_str("proxy_pass URI is outside the bounded clean profile"));
        if (url_status != UrlParseStatus::Ok)
            return unsupported(url.span, lit_str("only literal IPv4 HTTP upstreams are supported"));
        advance();
        if (cur_.kind == TokenKind::End)
            return missing(cur_.span, lit_str("expected ';' after proxy_pass"));
        if (cur_.kind != TokenKind::Semicolon)
            return invalid(cur_.span, lit_str("expected ';' after proxy_pass"));
        const Span end = cur_.span;
        advance();
        result.span = Span{start.start, end.end, start.line, start.col};
        return result;
    }

    static bool parse_port(Str text, u16* out) {
        if (text.len.value() == 0) return false;
        range_int<0, 65536> value;
        for (::safecpp::range_int<0> i; i < text.len.value(); ++i) {
            if (text.ptr[i.index()] < '0' || text.ptr[i.index()] > '9') return false;
            if (!append_decimal_digit(value, text.ptr[i.index()])) return false;
        }
        if (value.value() == 0) return false;
        *out = value.to<u16>();
        return true;
    }

    enum class TimeoutParseStatus : u8 { Ok, Unsupported, Invalid };

    static TimeoutParseStatus parse_timeout_seconds(Str text, u32* out) {
        if (text.len.value() == 0) return TimeoutParseStatus::Invalid;
        for (::safecpp::range_int<0> i; i < text.len.value(); ++i) {
            if (text.ptr[i.index()] == '"' || text.ptr[i.index()] == '\'' ||
                text.ptr[i.index()] == '\\')
                return TimeoutParseStatus::Unsupported;
        }
        if (text.ptr[0] < '0' || text.ptr[0] > '9') return TimeoutParseStatus::Invalid;

        range_int<0, kI64ExclusiveEnd> pos;
        while (pos < text.len.value() && text.ptr[pos.index()] >= '0' &&
               text.ptr[pos.index()] <= '9')
            ++pos;
        const auto last = text.len.max(range_constant<1>()) - range_constant<1>();
        if (pos == last.value() && text.ptr[last.index()] == 's') {
            if (text.ptr[0] == '0' && pos > 1) return TimeoutParseStatus::Unsupported;
            if (pos > 2) {
                *out = 64;
                return TimeoutParseStatus::Ok;
            }
            range_int<0, 100> seconds;
            // At most two decimal digits reach this loop.
            for (::safecpp::range_int<0> i; i < pos.value(); ++i)
                if (!append_decimal_digit(seconds, text.ptr[i.index()]))
                    return TimeoutParseStatus::Invalid;
            *out = seconds.to<u32>();
            return TimeoutParseStatus::Ok;
        }
        for (auto i = ::rut::checked_loop_start(pos.value()); i < text.len.value(); ++i) {
            if (text.ptr[i.index()] == '.') return TimeoutParseStatus::Invalid;
        }
        // nginx accepts bare seconds, other units, quoted values, and compound
        // time values. They are deliberately excluded from this bounded slice.
        return TimeoutParseStatus::Unsupported;
    }

    enum class UrlParseStatus : u8 { Ok, InvalidInteger, InvalidUri, Unsupported };

    static bool parser_proxy_pass_replacement_uri_is_modeled(Str uri) {
        return (uri.ptr != nullptr && uri.len.value() == 2 && uri.ptr[0] == '/' &&
                uri.ptr[1] == '?') ||
               proxy_pass_replacement_uri_is_clean(uri);
    }

    static UrlParseStatus parse_url(Str text, Span span, ProxyPass& out) {
        constexpr Str kPrefix = lit_str("http://");
        if (text.len.value() <= kPrefix.len.value() ||
            !text.slice(0, kPrefix.len.value()).eq(kPrefix))
            return UrlParseStatus::Unsupported;
        using UrlPos = range_int<0, __int128_t{UINT32_MAX} + 1>;
        UrlPos limit;
        if (!limit.try_set(text.len.value())) return UrlParseStatus::InvalidInteger;
        UrlPos pos;
        if (!pos.try_set(kPrefix.len.value())) return UrlParseStatus::Unsupported;
        const auto peek = [&](char* byte) {
            range_int<0, UINT32_MAX> slot;
            if (pos >= limit.value() || !slot.try_set(pos.value())) return false;
            *byte = text.ptr[slot.index()];
            return true;
        };
        char byte = 0;
        if (!peek(&byte) || byte < '0' || byte > '9') return UrlParseStatus::Unsupported;
        for (const auto octet : ::safecpp::checked_index_range<4>::constant<4>()) {
            if (pos.value() >= limit.value()) return UrlParseStatus::InvalidInteger;
            range_int<0, 256> value;
            u8 digits = 0;
            while (peek(&byte) && byte >= '0' && byte <= '9') {
                if (digits == 3) return UrlParseStatus::InvalidInteger;
                if (!append_decimal_digit(value, byte)) return UrlParseStatus::InvalidInteger;
                if (!pos.try_set((pos + kOne).value())) return UrlParseStatus::InvalidInteger;
                digits = (range_int(digits) + kOne).min(range_int<3, 4>{}).to<u8>();
            }
            if (digits == 0) return UrlParseStatus::InvalidInteger;
            out.address[octet.index()] = value.to<u8>();
            if (octet.value() < 3) {
                if (!peek(&byte)) return UrlParseStatus::InvalidInteger;
                if (!pos.try_set((pos + kOne).value())) return UrlParseStatus::InvalidInteger;
                if (byte != '.') return UrlParseStatus::InvalidInteger;
            }
        }
        if (!peek(&byte)) return UrlParseStatus::InvalidInteger;
        if (!pos.try_set((pos + kOne).value())) return UrlParseStatus::InvalidInteger;
        if (byte != ':') return UrlParseStatus::InvalidInteger;
        const i64 port_start = pos.value();
        while (peek(&byte) && byte >= '0' && byte <= '9') {
            if (!pos.try_set((pos + kOne).value())) return UrlParseStatus::InvalidInteger;
        }
        if (port_start == pos.value()) return UrlParseStatus::InvalidInteger;
        if (!parse_port(text.slice(port_start, pos.value()), &out.port))
            return UrlParseStatus::InvalidInteger;
        if (pos.value() == limit.value()) return UrlParseStatus::Ok;
        if (!peek(&byte) || byte != '/') return UrlParseStatus::InvalidInteger;
        out.uri = text.slice(pos.value(), limit.value());
        out.uri_span = Span{0, span.end, span.line, 0};
        if (!(range_int(span.start) + pos).to(&out.uri_span.start) ||
            !(range_int(span.col) + pos).to(&out.uri_span.col))
            return UrlParseStatus::InvalidInteger;
        if (!parser_proxy_pass_replacement_uri_is_modeled(out.uri))
            return UrlParseStatus::InvalidUri;
        out.has_uri = true;
        return UrlParseStatus::Ok;
    }

    Str source_{};
    Lexer lexer_;
    Token cur_{};
    Diagnostic error_{};
};

}  // namespace

bool proxy_pass_replacement_uri_is_clean(Str uri) {
    // Preserve the existing path-only grammar and validation branch unchanged.
    if (proxy_pass_uri_is_clean(uri)) return true;
    if (uri.ptr == nullptr || uri.len.value() < 3 ||
        uri.len.value() > range_constant<kMaxProxyPassUriLen>().value())
        return false;

    range_int<0, __int128_t{kMaxProxyPassUriLen} + 1> query_delimiter;
    while (query_delimiter < uri.len.value() && uri.ptr[query_delimiter.index()] != '?')
        ++query_delimiter;
    return query_delimiter < uri.len.value() &&
           proxy_pass_uri_is_clean(uri.slice(0, query_delimiter.value())) &&
           forward_target_transform_replacement_prefix(uri);
}

FrontendResult<Server> parse(Str source) {
    if (source.len.value() >= range_constant<UINT32_MAX>().value()) return oversized_source();
    return Parser(source).run();
}

FrontendResult<HttpProfile> parse_http_profile(Str source) {
    if (source.len.value() >= range_constant<UINT32_MAX>().value()) return oversized_source();
    return Parser(source).run_http_profile();
}

FrontendResult<NginxHttpConfig> parse_nginx_http_config(Str source) {
    if (source.len.value() >= range_constant<UINT32_MAX>().value()) return oversized_source();
    return Parser(source).run_nginx_http_config();
}

}  // namespace rut::nginx
