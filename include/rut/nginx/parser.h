#pragma once

#include "rut/common/listener_address.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/compiler/diagnostic.h"
#include "safecpp/checked_index_range.h"

namespace rut::nginx {

// The shared bounded readable-view grammar for the one-name proxy_hide_header
// slice. Callers must establish that the view is readable before invoking it.
inline bool valid_proxy_hide_header_name(Str name) {
    if (name.ptr == nullptr || name.len.value() < 3 || name.len.value() > 46 ||
        (name.ptr[0] != 'X' && name.ptr[0] != 'x') || name.ptr[1] != '-')
        return false;
    const auto lower = [](char c) -> char {
        range_int<'A', 'Z' + 1> upper;
        if (upper.try_set(byte_value(c))) return (upper + range_constant<'a' - 'A'>()).to<char>();
        return c;
    };
    if ((name.len.value() == 5 && lower(name.ptr[2]) == 'p' && lower(name.ptr[3]) == 'a' &&
         lower(name.ptr[4]) == 'd') ||
        (name.len.value() >= 8 && lower(name.ptr[2]) == 'a' && lower(name.ptr[3]) == 'c' &&
         lower(name.ptr[4]) == 'c' && lower(name.ptr[5]) == 'e' && lower(name.ptr[6]) == 'l' &&
         name.ptr[7] == '-'))
        return false;
    for (::safecpp::range_int<2> i; i < name.len.value(); ++i) {
        const char c = name.ptr[i.index()];
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool digit = c >= '0' && c <= '9';
        if (!alpha && !digit && c != '_' && c != '-') return false;
    }
    return true;
}

struct Listen {
    u16 port = 0;
    Span span{};
    // Address and port are normalized semantic startup metadata. `value`
    // borrows the complete endpoint token from the nginx source and
    // `value_span` pins that token's provenance.
    ListenerAddress address = ListenerAddress::IPv4Wildcard;
    u32 ipv4_host = 0;
    Str value{};
    Span value_span{};
};

// The bounded proxy replacement-URI slice accepts an absolute clean replacement
// path, optionally followed by one literal `?` and a possibly empty static query.
// `uri` and `uri_span` below retain the complete configured replacement target,
// including that delimiter and query. This limit intentionally matches the ordinary RUT
// forward-target transform capacity; wider nginx URI and normalization semantics
// remain unsupported.
static constexpr u32 kMaxProxyPassUriLen = 128;

// Validate the current lowering grammar for the complete bounded replacement
// URI retained by ProxyPass. The parser additionally models exact `/?`; the
// converter privately admits only its proven exact-loopback `/api/` composition
// after complete provenance and listener validation. Callers must provide a
// readable view; converter callers establish source provenance before invoking
// it.
bool proxy_pass_replacement_uri_is_clean(Str uri);

struct ProxyPass {
    u8 address[4]{};
    u16 port = 0;
    bool has_uri = false;
    Str uri{};
    Span uri_span{};
    Span span{};
};

struct ProxyReadTimeout {
    bool present = false;
    u32 milliseconds = 0;
    Span span{};
    Span value_span{};
};

enum class ProxyBufferingValue : u8 {
    On,
    Off,
};

// Explicit proxy buffering retains provenance for the bounded verified lowering
// profile; broader buffering modes and runtime semantics remain unsupported.
struct ProxyBuffering {
    bool present = false;
    Span span{};
    Span value_span{};
    ProxyBufferingValue value = ProxyBufferingValue::On;
};

// One bounded response-header suppression directive. `name` borrows the exact
// unquoted source token; spans retain the complete directive and name token.
// Lowering support is intentionally separate from parser/model admission.
struct ProxyHideHeader {
    bool present = false;
    Str name{};
    Span name_span{};
    Span span{};
};

// A proxy location prefix must fit completely in the runtime request-path
// observation buffer, including its trailing slash. The runtime reserves one
// byte for termination, so the semantic model admits at most 63 source bytes.
// Broader nginx location-selection and normalization semantics remain
// unsupported.
static constexpr u32 kMaxProxyLocationPathLen = 63;

// Existing bounded prefix-location proxy action. This remains separate from
// the exact local-return action below so source order cannot change their
// semantic roles.
struct Location {
    Str path{};
    Span path_span{};
    Span span{};
    ProxyPass proxy_pass{};
    ProxyReadTimeout proxy_read_timeout{};
    ProxyBuffering proxy_buffering{};
    ProxyHideHeader proxy_hide_header{};
};

// This bounded local-response slice borrows one non-empty raw quoted body of at
// most 4093 bytes from source. It accepts safe printable ASCII bytes plus any
// number of internal ASCII spaces between non-space endpoints; escapes,
// variables, controls, and broader nginx quoted-string semantics remain outside
// the model.
static constexpr u32 kMaxLocalReturnBodyLen = 4093;

struct LocalReturn {
    u16 status = 0;
    Str body{};
    Span body_span{};
    Span span{};
};

// Exact local-return paths use the ordinary RUT exact-selector capacity.  This
// parser slice is deliberately narrower than the runtime byte grammar: only
// clean absolute ASCII-unreserved paths are admitted, and exact `/` remains
// outside the proven nginx-compatibility profile.
static constexpr u32 kMaxExactLocalReturnPathLen = 62;

struct ExactLocalReturnLocation {
    bool present = false;
    Str path{};
    Span path_span{};
    Span span{};
    LocalReturn response{};
};

// A distinct bounded nginx semantic action for literal `return 204;`.  It is
// intentionally not represented as an empty-body LocalReturn: ordinary RUT
// status-only responses have different observable framing.  The accepted
// location uses the bounded clean exact-path profile above; lowering decides
// which modeled paths it can faithfully emit as the public strict no-content
// policy.
struct NoContentReturn {
    u16 status = 0;
    Span status_span{};
    Span span{};
};

struct ExactNoContentReturnLocation {
    bool present = false;
    Str path{};
    Span path_span{};
    Span span{};
    NoContentReturn response{};
};

// A distinct semantic action for the bounded literal 301/302 absolute redirect
// slice.
// The status lexeme, complete target, and its authority/path decomposition
// borrow directly from the nginx source so later lowering never needs to
// reinterpret source text.
struct AbsoluteRedirect {
    u16 status = 0;
    Str status_lexeme{};
    Span status_span{};
    Str target{};
    Span target_span{};
    Str authority{};
    Span authority_span{};
    Str path{};
    Span path_span{};
    Span span{};
};

struct ExactAbsoluteRedirectLocation {
    bool present = false;
    Str path{};
    Span path_span{};
    Span span{};
    AbsoluteRedirect response{};
};

// Closed canonical profiles for implicit nginx behavior that precedes route
// selection.  This is semantic-model metadata, not an nginx directive or a
// runtime mode; the converter owns every emitted policy byte for each profile.
enum class ImplicitPreRouteProfile : u8 {
    None,
    Nginx1297PreLocationTrace405,
};

// nginx rejects TRACE during request processing, before location selection, in
// every accepted bounded root-proxy fragment. `span` is the complete semantic
// server span whose accepted shape establishes that fact; using one server-
// level provenance convention keeps root-only and exact-root models identical.
struct ImplicitPreRouteTrace {
    ImplicitPreRouteProfile profile = ImplicitPreRouteProfile::None;
    Span span{};
};

struct Server {
    Span span{};
    Listen listen{};
    // `location` is always the proxy fallback, independent of declaration
    // order. At most one exact selector/action is populated by the parser.
    Location location{};
    ExactLocalReturnLocation exact_local_return{};
    ExactNoContentReturnLocation exact_no_content_return{};
    ExactAbsoluteRedirectLocation exact_absolute_redirect{};
    ImplicitPreRouteTrace pre_route_trace{};
};

// The first bounded access-log compatibility slice accepts one clean absolute
// path token. This is a syntax/semantic destination classification only: the
// parser does not inspect or claim the type of the eventual filesystem node.
static constexpr u32 kMaxAccessLogPathLen = 255;

enum class LogFormatProfile : u8 {
    None,
    RequestLengthOnly,
};

struct LogFormat {
    LogFormatProfile profile = LogFormatProfile::None;
    Str name{};
    Span name_span{};
    // `value` is the exact inner value while `token_span` includes quotes.
    Str value{};
    Span value_span{};
    Span token_span{};
    Span span{};
};

enum class AccessLogDestinationProfile : u8 {
    None,
    FilePath,
    // The exact unquoted `off` token is borrowed through AccessLog::path.
    Off,
};

struct AccessLog {
    AccessLogDestinationProfile destination_profile = AccessLogDestinationProfile::None;
    Str path{};
    Span path_span{};
    Str format_name{};
    Span format_name_span{};
    Span span{};
};

// One deliberately bounded `http` profile. All Str fields, including `source`,
// borrow the caller-owned input. Child spans are absolute within that complete
// source; later lowering must independently revalidate any externally forged
// model before reading those borrows.
struct HttpProfile {
    Str source{};
    Span span{};
    LogFormat log_format{};
    AccessLog access_log{};
    Server server{};
};

// One complete-file envelope accepted by the staged nginx frontend. `source`
// borrows the complete caller buffer; the outer spans use complete-file
// coordinates, while `http` retains its existing suffix-local source/span
// contract over the original source beginning at the `h` in `http`.
struct NginxHttpConfig {
    Str source{};
    Span span{};
    Span events_span{};
    Span http_span{};
    HttpProfile http{};
};

// Parse exactly one minimal nginx server fragment. The returned model borrows
// strings from source; the caller owns the source storage for its lifetime.
FrontendResult<Server> parse(Str source);

// Parse only the explicitly bounded request-length http profile documented by
// HttpProfile. This is not a general nginx.conf grammar.
FrontendResult<HttpProfile> parse_http_profile(Str source);

// Parse exactly one empty events block followed by one bounded logged HTTP
// profile. This is not general nginx.conf support.
FrontendResult<NginxHttpConfig> parse_nginx_http_config(Str source);

}  // namespace rut::nginx
