#pragma once

#include "rut/common/types.h"
#include "rut/compiler/diagnostic.h"
#include "rut/envoy/json.h"

namespace rut::envoy {

// Envoy v3 bootstrap semantic model for the first converter milestone
// (docs/envoy-converter.md, "Semantic model boundary for the first
// increment"). The model represents exactly one HTTP listener, one wildcard
// virtual host with a bounded ordered list of routes (`kMaxEnvoyRoutes`), and
// a bounded set of STATIC clusters (`kMaxEnvoyClusters`) each with one IPv4
// endpoint. Every field outside that boundary is a source-located diagnostic.
//
// String values borrow the raw bytes of the JSON source; the document must
// stay readable while the model is used. Only escape-free strings are
// admitted, so a borrowed slice is always the literal value.

static constexpr u32 kMaxEnvoyNameLen = 128;
static constexpr i64 kMaxEnvoyRoutes = 32;
static constexpr i64 kMaxEnvoyClusters = 128;
static constexpr i64 kMaxEnvoyVirtualHosts = 128;
static constexpr i64 kMaxEnvoyDomainsPerVhost = 8;
static constexpr i64 kMaxEnvoyEndpointsPerCluster = 16;
static constexpr i64 kMaxEnvoyWeightedClusters = 16;
static constexpr i64 kMaxEnvoyHeaderMatchers = 8;
static constexpr i64 kMaxEnvoyQueryMatchers = 8;
static constexpr i64 kMaxEnvoyRewriteLen = 128;
static constexpr i64 kMaxEnvoyHostLen = 253;

// Every proto3 JSON field is accepted in both its lowerCamelCase and its
// snake_case spelling. Both spellings present at once is a duplicate-field
// diagnostic.
// Effective transport is always TCP: protocol may be omitted, "TCP", or integer 0.
struct SocketAddress {
    // Host byte order; 0 is the IPv4 wildcard (when !is_ipv6).
    u32 ipv4_host = 0;
    // Network byte order 16-byte IPv6 address (when is_ipv6 is true).
    bool is_ipv6 = false;
    u8 ipv6_bytes[16]{};
    u16 port = 0;
    Str address_text{};
    Span address_span{};
    Span port_span{};
    Span span{};
};

// Proto3 JSON `google.protobuf.Duration`: decimal seconds with an `s`
// suffix. The model admits whole seconds and up to three fractional digits.
struct Duration {
    u32 milliseconds = 0;
    Str text{};
    Span span{};
};

enum class RouteMatchKind : u8 {
    Prefix,
    Path,
};

// Codex sweep-11 review: these two bounds and `dispatchable_match_len` live
// here, not as file-local constants in `src/envoy/parser.cc`, specifically
// so both `parse_route_match` (`src/envoy/parser.cc`) and the public
// `lower_to_rut(model, capabilities)` overload's `validate()`
// (`src/envoy/converter.cc`) apply the exact same bound to a hand-built or
// mutated model -- a single shared definition is the only way the two call
// sites can't drift apart. `kMaxRouteMatchLen` is Envoy's own outer ceiling
// for the admitted charset.
constexpr u32 kMaxRouteMatchLen = 64u;

// Codex sweep-8 review (P1): the runtime's per-connection request-path
// buffer (`ConnectionBase::req_path`, `include/rut/runtime/
// connection_base.h`, `kMaxReqPathLen = 64`) holds at most 63 usable bytes
// -- `on_header_received` (`src/runtime/callbacks.cc`) clamps
// `copy_len = sizeof(conn.req_path) - 1` and NUL-terminates, so any real
// request whose path is 64+ bytes gets silently truncated to exactly the
// first 63 bytes for ROUTE DISPATCH (the trie lookup that selects which
// node's handler runs). `req.pathOnly`, evaluated INSIDE that handler, is
// computed separately by re-scanning the raw, untruncated request bytes
// (`rut_helper_req_path_only`, `src/jit/runtime_helpers.cc`) -- it never
// reads the truncated copy. These two views of the same request agree for
// every path under 64 bytes, but a node/exact-path comparison text of
// exactly 63 bytes creates a real gap: any genuinely longer real request
// that happens to start with those same 63 bytes truncates, for dispatch
// purposes, into something byte-identical to that node's own bare literal,
// even though `req.pathOnly` inside the handler still sees the full,
// untruncated (and therefore unequal) path. A `prefix` ending in `/` whose
// stripped node text is exactly 63 bytes (i.e. a 64-byte declared prefix)
// or an exact `path` whose literal is exactly 63 bytes therefore admits a
// configuration where Rut's dispatch and its own handler body can disagree
// about whether a crafted request matches this node's bare literal --
// exactly the ambiguity Envoy's own byte-exact matching never has, since it
// never truncates. Bounding admitted match text to 62 bytes keeps the
// longest anything can grow to (63, one more than admitted) still short of
// the 64-byte point where the runtime's copy starts truncating, so the
// dispatch view and `req.pathOnly` can never disagree: only a node/exact-
// path text of exactly 63 bytes can ever be reproduced by truncating some
// longer real request (truncation always yields exactly 63 bytes when it
// happens at all, so it can only collide with a declared text of that same
// length), so bounding admitted text at 62 bytes rules the dangerous length
// out entirely, not merely narrows it. Both `parse_route_match` and
// `validate()` must apply this same bound (see the file comment above).
constexpr u32 kMaxDispatchableMatchLen = 62u;

// The RUT node text a `prefix` lowers to (see `strip_trailing_slash`,
// `src/envoy/converter.cc`): "/" stays "/"; anything else drops the
// trailing slash that a valid prefix's shape (checked separately, before
// this is ever called) already guarantees is there.
inline i64 prefix_node_text_len(Str prefix) {
    if (prefix.eq(lit_str("/"))) return 1u;
    return (prefix.len - ::rut::range_constant<1>()).value();
}

// Exactly one of `prefix` / `path` is set, selected by `kind`. Both admit
// only printable ASCII (0x21-0x7e) excluding `?`, `#` and `%`
// (`kMaxRouteMatchLen` = 64 bytes is Envoy's own outer ceiling for this
// charset), but the *effective* length limit is tighter and differs per
// kind, driven by dispatch safety (`kMaxDispatchableMatchLen` = 62; see its
// doc comment above for the full derivation from `ConnectionBase::req_path`'s
// 63 usable bytes, `include/rut/runtime/connection_base.h`):
//   - `path` (an exact match): admits at most 62 bytes; 63 or 64 bytes pass
//     the charset/outer-ceiling check but are rejected for dispatch safety.
//   - `prefix`: either exactly "/" (always admitted, length 1), or starts
//     and ends with "/" and admits at most 63 raw bytes -- the trailing
//     slash is stripped to produce the RUT node text
//     (`strip_trailing_slash`, `src/envoy/converter.cc`), so a 63-byte raw
//     prefix yields a 62-byte node text (admitted) while a 64-byte raw
//     prefix yields a 63-byte node text (rejected for dispatch safety, even
//     though 64 raw bytes alone would pass the outer ceiling). A raw prefix
//     that does neither -- like "/api", not ending in "/" -- has no
//     segment-equivalent RUT meaning and is rejected outright regardless of
//     length (before either length check ever applies).
//   - `path` must start with "/".
enum class ValueMatchKind : u8 {
    Present,
    Exact,
};

struct HeaderMatcher {
    Str name{};
    ValueMatchKind kind = ValueMatchKind::Present;
    Str exact_value{};
    bool present_expected = true;
    bool invert_match = false;
    Span span{};
};

struct QueryParamMatcher {
    Str name{};
    ValueMatchKind kind = ValueMatchKind::Present;
    Str exact_value{};
    bool present_expected = true;
    Span span{};
};

struct RouteMatch {
    RouteMatchKind kind = RouteMatchKind::Prefix;
    Str prefix{};
    Span prefix_span{};
    Str path{};
    Span path_span{};
    const HeaderMatcher* headers = nullptr;
    i64 headers_len = 0;
    const QueryParamMatcher* query_parameters = nullptr;
    i64 query_parameters_len = 0;
    Span span{};
};

// The effective length to compare against `kMaxDispatchableMatchLen` for
// `match`: a prefix's stripped node text length, or an exact path's own
// (unmodified) length. The caller must already have confirmed the match's
// shape (prefix is "/" or starts and ends with '/'; path starts with '/')
// before calling this -- `prefix_node_text_len` assumes it.
inline i64 dispatchable_match_len(const RouteMatch& match) {
    return match.kind == RouteMatchKind::Prefix ? prefix_node_text_len(match.prefix)
                                                : match.path.len.value();
}

enum class RouteActionKind : u8 {
    Forward,
    DirectResponse,
    Redirect,
};

// `envoy.config.route.v3.DirectResponseAction`. Only `body.inline_string` is
// modeled; other `DataSource` variants (`inline_bytes`, `filename`, ...) are
// unsupported fields. The body is optional and bounded to 4096 bytes.
struct DirectResponse {
    u16 status = 0;
    bool has_body = false;
    Str inline_string{};
    Span span{};
};

// `envoy.config.route.v3.RedirectAction`. `response_code` is resolved from its
// proto3 JSON enum name to the numeric HTTP status it names.
struct Redirect {
    Str path_redirect{};
    Str host_redirect{};
    Str prefix_rewrite{};
    bool https_redirect = false;
    bool strip_query = false;
    u16 response_code = 0;
    Span span{};
};

struct WeightedClusterEntry {
    Str name{};
    Span name_span{};
    u16 weight = 0;
    Span span{};
};

struct RouteAction {
    RouteActionKind kind = RouteActionKind::Forward;
    // Forward (`route.cluster`) only.
    Str cluster{};
    Span cluster_span{};
    // Forward (`route.weighted_clusters`) only; mutually exclusive with `cluster`.
    const WeightedClusterEntry* weighted_clusters = nullptr;
    i64 weighted_clusters_len = 0;
    Span weighted_clusters_span{};
    // Optional path/host rewrites on Forward routes.
    Str prefix_rewrite{};
    Span prefix_rewrite_span{};
    Str host_rewrite_literal{};
    Span host_rewrite_literal_span{};
    // `timeout` is optional today only in the sense that its absence is a
    // capability gap (Envoy's implicit 15s default); the converter requires
    // an explicit "0s" (docs/envoy-converter.md, "milestone-S"). Forward
    // only.
    bool timeout_present = false;
    Duration timeout{};
    DirectResponse direct_response{};
    Redirect redirect{};
    Span span{};
};

struct Route {
    RouteMatch match{};
    RouteAction action{};
    Span span{};
};

struct VirtualHost {
    Str name{};
    Span name_span{};
    // `domains` holds 1..kMaxEnvoyDomainsPerVhost domain patterns. When
    // `domains == nullptr && domains_len == 0` and `domains_span` is non-zero
    // (hand-built model), represents `["*"]`.
    const Str* domains = nullptr;
    i64 domains_len = 0;
    Span domains_span{};
    // Order preserved from the source array; Envoy selects the first
    // matching route.
    FixedVec<Route, kMaxEnvoyRoutes> routes{};
    Span span{};
};

struct ExtraVirtualHost {
    Str name{};
    Span name_span{};
    const Str* domains = nullptr;
    i64 domains_len = 0;
    Span domains_span{};
    const Route* routes = nullptr;
    i64 routes_len = 0;
    Span span{};
};

struct RouteConfiguration {
    Str name{};
    Span name_span{};
    bool ignore_port_in_host_matching = false;
    Span ignore_port_in_host_matching_span{};
    VirtualHost virtual_host{};
    const ExtraVirtualHost* extra_virtual_hosts = nullptr;
    i64 extra_virtual_hosts_len = 0;
    Span span{};
};

// `Auto` exists only to name the proto3 enum's zero value; the parser never
// accepts it. `codec_type` must be explicit `HTTP1`: `AUTO` (the default,
// including when the field is omitted) lets Envoy sniff the cleartext
// HTTP/2 preface on a plaintext listener, and this converter is HTTP/1-only.
enum class CodecType : u8 {
    Auto,
    Http1,
};

struct RouterFilter {
    Str name{};
    Span name_span{};
    bool has_typed_config = false;
    Span typed_config_span{};
    // Only valid inside the router filter's typed_config. Removes
    // x-envoy-upstream-service-time and x-envoy-expected-rq-timeout-ms from
    // the upstream-facing behavior (docs/envoy-converter.md, "milestone-S").
    bool suppress_envoy_headers = false;
    bool suppress_envoy_headers_present = false;
    Span suppress_envoy_headers_span{};
    Span span{};
};

struct HttpConnectionManager {
    Str stat_prefix{};
    Span stat_prefix_span{};
    // Required; always CodecType::Http1 and codec_type_present == true after
    // a successful parse (see CodecType).
    CodecType codec_type = CodecType::Auto;
    bool codec_type_present = false;
    Span codec_type_span{};
    // Must be present and false: with the Envoy default (true) the upstream
    // request carries a random x-request-id that Rut does not generate.
    Span generate_request_id_span{};
    bool strip_trailing_host_dot = false;
    Span strip_trailing_host_dot_span{};
    RouteConfiguration route_config{};
    RouterFilter router{};
    Span type_url_span{};
    Span span{};
};

struct FilterChain {
    Str filter_name{};
    Span filter_name_span{};
    HttpConnectionManager hcm{};
    Span span{};
};

struct Listener {
    Str name{};
    Span name_span{};
    SocketAddress address{};
    FilterChain filter_chain{};
    Span span{};
};

struct Endpoint {
    SocketAddress address{};
    // 0 means unset (default equal weight); 1..65535 is explicit load_balancing_weight.
    u16 weight = 0;
    Span span{};
};

// Effective load balancing is always ROUND_ROBIN: lb_policy/lbPolicy may be
// omitted, "ROUND_ROBIN", or integer 0. Other policies are rejected while parsing.
struct Cluster {
    Str name{};
    Span name_span{};
    // `type` omitted means STATIC (proto3 enum default); an explicit value
    // must be "STATIC".
    bool type_present = false;
    Span type_span{};
    Duration connect_timeout{};
    bool load_assignment_name_present = false;
    Str load_assignment_name{};
    Span load_assignment_name_span{};
    // Primary endpoint (always mirrors endpoints[0] when endpoints_len > 0).
    Endpoint endpoint{};
    // Full endpoint list when parsed from JSON (1..kMaxEnvoyEndpointsPerCluster).
    // When endpoints_len == 0 (hand-built single-endpoint model), `endpoint` is used.
    const Endpoint* endpoints = nullptr;
    i64 endpoints_len = 0;
    Span span{};
};

struct Bootstrap {
    Listener listener{};
    // Names are unique among the declared clusters; every Forward route's
    // `cluster` must name one of them.
    FixedVec<Cluster, kMaxEnvoyClusters> clusters{};
    Span span{};
};

// Parse one complete Envoy v3 bootstrap in proto3 JSON encoding into the
// bounded semantic model. `doc` receives the JSON tree and must outlive the
// returned model; the model borrows `source` through it. Everything outside
// the milestone boundary fails closed with the offending field's span.
FrontendResult<Bootstrap> parse_bootstrap_json(Str source, JsonDocument& doc);

}  // namespace rut::envoy
