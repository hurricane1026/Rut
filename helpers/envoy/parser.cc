#include "rut/envoy/parser.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/route_host.h"
#include "safecpp/checked_index_range.h"

namespace rut::envoy {
namespace {

auto invalid(Span span, Str detail) {
    return frontend_error(FrontendError::UnexpectedToken, span, detail);
}

auto unsupported(Span span, Str detail) {
    return frontend_error(FrontendError::UnsupportedSyntax, span, detail);
}

auto missing(Span span, Str detail) {
    return frontend_error(FrontendError::UnexpectedEof, span, detail);
}

constexpr Str kHcmTypeUrl = lit_str(
    "type.googleapis.com/"
    "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager");
constexpr Str kRouterTypeUrl =
    lit_str("type.googleapis.com/envoy.extensions.filters.http.router.v3.Router");
constexpr Str kHcmFilterName = lit_str("envoy.filters.network.http_connection_manager");
constexpr Str kRouterFilterName = lit_str("envoy.filters.http.router");

// One supported proto3 JSON field with both accepted spellings. `camel` is
// empty when the proto field name has no underscore, so both spellings are
// the same token.
struct Field {
    Str snake;
    Str camel;
};

constexpr Field field(const char* snake,
                      u32 snake_len,
                      const char* camel = nullptr,
                      u32 camel_len = 0) {
    return Field{Str{snake, snake_len}, Str{camel, camel_len}};
}

#define RUT_FIELD(snake) field(snake, sizeof(snake) - 1u)
#define RUT_FIELD2(snake, camel) field(snake, sizeof(snake) - 1u, camel, sizeof(camel) - 1u)

constexpr Field kStaticResources = RUT_FIELD2("static_resources", "staticResources");
constexpr Field kListeners = RUT_FIELD("listeners");
constexpr Field kClusters = RUT_FIELD("clusters");
constexpr Field kName = RUT_FIELD("name");
constexpr Field kAddress = RUT_FIELD("address");
constexpr Field kFilterChains = RUT_FIELD2("filter_chains", "filterChains");
constexpr Field kSocketAddress = RUT_FIELD2("socket_address", "socketAddress");
constexpr Field kProtocol = RUT_FIELD("protocol");
constexpr Field kLbPolicy = RUT_FIELD2("lb_policy", "lbPolicy");
constexpr Field kPortValue = RUT_FIELD2("port_value", "portValue");
constexpr Field kFilters = RUT_FIELD("filters");
constexpr Field kTypedConfig = RUT_FIELD2("typed_config", "typedConfig");
constexpr Field kTypeUrl = RUT_FIELD("@type");
constexpr Field kStatPrefix = RUT_FIELD2("stat_prefix", "statPrefix");
constexpr Field kCodecType = RUT_FIELD2("codec_type", "codecType");
constexpr Field kGenerateRequestId = RUT_FIELD2("generate_request_id", "generateRequestId");
constexpr Field kRouteConfig = RUT_FIELD2("route_config", "routeConfig");
constexpr Field kHttpFilters = RUT_FIELD2("http_filters", "httpFilters");
constexpr Field kVirtualHosts = RUT_FIELD2("virtual_hosts", "virtualHosts");
constexpr Field kDomains = RUT_FIELD("domains");
constexpr Field kRoutes = RUT_FIELD("routes");
constexpr Field kMatch = RUT_FIELD("match");
constexpr Field kRoute = RUT_FIELD("route");
constexpr Field kPrefix = RUT_FIELD("prefix");
constexpr Field kCluster = RUT_FIELD("cluster");
constexpr Field kType = RUT_FIELD("type");
constexpr Field kConnectTimeout = RUT_FIELD2("connect_timeout", "connectTimeout");
constexpr Field kLoadAssignment = RUT_FIELD2("load_assignment", "loadAssignment");
constexpr Field kClusterName = RUT_FIELD2("cluster_name", "clusterName");
constexpr Field kEndpoints = RUT_FIELD("endpoints");
constexpr Field kLbEndpoints = RUT_FIELD2("lb_endpoints", "lbEndpoints");
constexpr Field kEndpoint = RUT_FIELD("endpoint");
constexpr Field kTimeout = RUT_FIELD("timeout");
constexpr Field kSuppressEnvoyHeaders =
    RUT_FIELD2("suppress_envoy_headers", "suppressEnvoyHeaders");
constexpr Field kPath = RUT_FIELD("path");
constexpr Field kDirectResponse = RUT_FIELD2("direct_response", "directResponse");
constexpr Field kStatus = RUT_FIELD("status");
constexpr Field kBody = RUT_FIELD("body");
constexpr Field kInlineString = RUT_FIELD2("inline_string", "inlineString");
constexpr Field kRedirect = RUT_FIELD("redirect");
constexpr Field kPathRedirect = RUT_FIELD2("path_redirect", "pathRedirect");
constexpr Field kHostRedirect = RUT_FIELD2("host_redirect", "hostRedirect");
constexpr Field kResponseCode = RUT_FIELD2("response_code", "responseCode");
constexpr Field kPrefixRewrite = RUT_FIELD2("prefix_rewrite", "prefixRewrite");
constexpr Field kHostRewriteLiteral = RUT_FIELD2("host_rewrite_literal", "hostRewriteLiteral");
constexpr Field kWeightedClusters = RUT_FIELD2("weighted_clusters", "weightedClusters");
constexpr Field kTotalWeight = RUT_FIELD2("total_weight", "totalWeight");
constexpr Field kWeight = RUT_FIELD("weight");
constexpr Field kHeaders = RUT_FIELD("headers");
constexpr Field kQueryParameters = RUT_FIELD2("query_parameters", "queryParameters");
constexpr Field kExactMatch = RUT_FIELD2("exact_match", "exactMatch");
constexpr Field kStringMatch = RUT_FIELD2("string_match", "stringMatch");
constexpr Field kExact = RUT_FIELD("exact");
constexpr Field kPresentMatch = RUT_FIELD2("present_match", "presentMatch");
constexpr Field kInvertMatch = RUT_FIELD2("invert_match", "invertMatch");
constexpr Field kHttpsRedirect = RUT_FIELD2("https_redirect", "httpsRedirect");
constexpr Field kStripQuery = RUT_FIELD2("strip_query", "stripQuery");
constexpr Field kLoadBalancingWeight = RUT_FIELD2("load_balancing_weight", "loadBalancingWeight");
constexpr Field kIgnorePortInHostMatching =
    RUT_FIELD2("ignore_port_in_host_matching", "ignorePortInHostMatching");
constexpr Field kStripTrailingHostDot =
    RUT_FIELD2("strip_trailing_host_dot", "stripTrailingHostDot");

#undef RUT_FIELD
#undef RUT_FIELD2

// Route match text (`prefix` / `path`): printable ASCII excluding the
// reserved characters that would make a plain-string match ambiguous with
// query/fragment/percent-encoding, bounded to a small fixed length.
//
// `kMaxRouteMatchLen` (the outer charset ceiling) and `kMaxDispatchableMatchLen`
// (the tighter, dispatch-safe bound -- see its doc comment in
// `include/rut/envoy/parser.h` for the full derivation from
// `ConnectionBase::req_path`'s 63 usable bytes) both live in `parser.h`, not
// here: the public `lower_to_rut(model, capabilities)` overload's
// `validate()` (`src/envoy/converter.cc`) must apply the exact same bounds
// to a hand-built or mutated model, and a single shared definition is the
// only way the two call sites can't drift apart (Codex sweep-11 review).

bool route_match_byte_ok(char c) {
    const auto b = static_cast<unsigned char>(c);
    return b >= 0x21u && b <= 0x7eu && c != '?' && c != '#' && c != '%';
}

bool prefix_shape_ok(Str text) {
    if (text.eq(lit_str("/"))) return true;
    return text.len.value() >= 2u && text.ptr[0] == '/' &&
           text.ptr[(text.len - ::rut::range_constant<1>())
                        .max(::rut::range_constant<0>())
                        .index()] == '/';
}

bool path_shape_ok(Str text) {
    return text.len.value() >= 1u && text.ptr[0] == '/';
}

bool field_matches(const Field& f, Str key) {
    return key.eq(f.snake) || (f.camel.len != 0u && key.eq(f.camel));
}

bool header_token_byte_ok(char c) {
    const auto b = byte_value(c);
    if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')) return true;
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' ||
           c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' ||
           c == '~';
}

bool safe_literal_value_ok(Str text) {
    if (text.len == 0u) return true;
    for (const char *p = text.ptr, *end = p + text.len.value(); p != end; ++p) {
        const auto b = byte_value(*p);
        if (b < 0x20u || b > 0x7eu || *p == '"' || *p == '\\') return false;
    }
    return true;
}

bool safe_host_pattern_ok(Str text) {
    if (text.len == 0u || text.len.value() > kMaxEnvoyHostLen) return false;
    if (text.eq(lit_str("*"))) return true;
    return route_host_pattern_valid(text);
}

class Parser {
public:
    explicit Parser(JsonDocument& doc) : doc_(doc) {}

    FrontendResult<Bootstrap> run() {
        const u32 root = doc_.root;
        auto root_object = expect_object(root, lit_str("bootstrap must be a JSON object"));
        if (!root_object) return core::make_unexpected(root_object.error());
        const Field allowed[] = {kStaticResources};
        if (auto r = reject_unknown(root, allowed, 1u); !r) return core::make_unexpected(r.error());

        auto static_resources =
            required(root, kStaticResources, lit_str("static_resources is required"));
        if (!static_resources) return core::make_unexpected(static_resources.error());
        Bootstrap bootstrap{};
        bootstrap.span = doc_.at(root).span;
        if (auto r = parse_static_resources(static_resources.value(), &bootstrap); !r)
            return core::make_unexpected(r.error());

        auto check_route_clusters = [&](const Route* routes, i64 count) -> FrontendResult<bool> {
            for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> ri; ri < count; ++ri) {
                const Route& route = routes[ri.index()];
                if (route.action.kind != RouteActionKind::Forward) continue;
                if (route.action.weighted_clusters_len > 0) {
                    for (::safecpp::range_int<0, kMaxEnvoyWeightedClusters + 1> wi;
                         wi < route.action.weighted_clusters_len;
                         ++wi) {
                        const WeightedClusterEntry& entry =
                            route.action.weighted_clusters[wi.index()];
                        bool declared = false;
                        for (const Cluster& cluster : bootstrap.clusters) {
                            if (entry.name.eq(cluster.name)) {
                                declared = true;
                                break;
                            }
                        }
                        if (!declared)
                            return invalid(
                                entry.name_span,
                                lit_str("weighted cluster does not name a declared cluster"));
                    }
                    continue;
                }
                bool declared = false;
                for (const Cluster& cluster : bootstrap.clusters) {
                    if (route.action.cluster.eq(cluster.name)) {
                        declared = true;
                        break;
                    }
                }
                if (!declared)
                    return invalid(route.action.cluster_span,
                                   lit_str("route cluster does not name a declared cluster"));
            }
            return true;
        };

        const RouteConfiguration& rc = bootstrap.listener.filter_chain.hcm.route_config;
        if (auto r = check_route_clusters(rc.virtual_host.routes.data, rc.virtual_host.routes.len);
            !r)
            return core::make_unexpected(r.error());
        for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < rc.extra_virtual_hosts_len;
             ++vi) {
            const ExtraVirtualHost& evh = rc.extra_virtual_hosts[vi.index()];
            if (auto r = check_route_clusters(evh.routes, evh.routes_len); !r)
                return core::make_unexpected(r.error());
        }
        return bootstrap;
    }

private:
    // ── Generic field helpers ────────────────────────────────────────

    FrontendResult<bool> expect_object(u32 node, Str detail) {
        if (node == kJsonNoNode || doc_.at(node).kind != JsonKind::Object)
            return invalid(node == kJsonNoNode ? Span{} : doc_.at(node).span, detail);
        return true;
    }

    FrontendResult<bool> expect_array(u32 node, Str detail) {
        if (node == kJsonNoNode || doc_.at(node).kind != JsonKind::Array)
            return invalid(doc_.at(node).span, detail);
        return true;
    }

    // Every member of `object` must match one of `allowed`; anything else is
    // an unsupported field pointing at its key. Escaped keys never reach
    // here: the JSON layer rejects them outright before a document exists.
    FrontendResult<bool> reject_unknown(u32 object, const Field* allowed, u32 allowed_len) {
        const JsonNode& parent = doc_.at(object);
        for (auto child = range_int{parent.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            const JsonNode& member = doc_.at(child.to<unsigned>());
            bool known = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < allowed_len && !known; ++i)
                known = field_matches(allowed[i.index()], member.key);
            if (!known) return unsupported(member.key_span, lit_str("unsupported field"));
        }
        return true;
    }

    // Find a field by either spelling. Both spellings present is a duplicate.
    FrontendResult<u32> optional(u32 object, const Field& f) {
        const u32 snake = doc_.member(object, f.snake);
        const u32 camel = f.camel.len == 0u ? kJsonNoNode : doc_.member(object, f.camel);
        if (snake != kJsonNoNode && camel != kJsonNoNode)
            return invalid(doc_.at(camel).key_span,
                           lit_str("field given in both snake_case and camelCase"));
        return snake != kJsonNoNode ? snake : camel;
    }

    FrontendResult<u32> required(u32 object, const Field& f, Str detail) {
        auto node = optional(object, f);
        if (!node) return node;
        if (node.value() == kJsonNoNode) return missing(doc_.at(object).span, detail);
        return node;
    }

    // A single-element array: the milestone admits exactly one listener,
    // filter chain, filter, virtual host, route, http filter, locality and
    // endpoint.
    FrontendResult<u32> single_element(u32 array, Str empty_detail, Str many_detail) {
        auto ok = expect_array(array, lit_str("expected a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        if (node.child_count == 0u) return missing(node.span, empty_detail);
        if (node.child_count > 1u)
            return unsupported(doc_.at(doc_.at(node.first_child).next_sibling).span, many_detail);
        return node.first_child;
    }

    FrontendResult<Str> plain_string(u32 node, Str detail) {
        const JsonNode& n = doc_.at(node);
        if (n.kind != JsonKind::String) return invalid(n.span, detail);
        if (n.has_escape) return unsupported(n.span, lit_str("escaped strings are unsupported"));
        return n.raw;
    }

    FrontendResult<Str> name_string(u32 node, bool allow_empty, Str detail) {
        auto s = plain_string(node, detail);
        if (!s) return s;
        if (s.value().len == 0u && !allow_empty) return invalid(doc_.at(node).span, detail);
        if (s.value().len > kMaxEnvoyNameLen)
            return unsupported(doc_.at(node).span, lit_str("name exceeds the bounded length"));
        return s;
    }

    FrontendResult<bool> expect_type_url(u32 object, Str expected, Str detail, Span* out) {
        auto url = required(object, kTypeUrl, lit_str("typed_config requires @type"));
        if (!url) return core::make_unexpected(url.error());
        auto text = plain_string(url.value(), lit_str("@type must be a string"));
        if (!text) return core::make_unexpected(text.error());
        if (!text.value().eq(expected)) return unsupported(doc_.at(url.value()).span, detail);
        *out = doc_.at(url.value()).span;
        return true;
    }

    // ── Leaf value parsers ───────────────────────────────────────────

    // These fields have a single supported effective value. Preserve the
    // omitted-field behavior while accepting its explicit ProtoJSON enum form.
    FrontendResult<bool> default_enum(u32 object, Field field, Str name, Str detail) {
        auto value = optional(object, field);
        if (!value) return core::make_unexpected(value.error());
        if (value.value() == kJsonNoNode) return true;
        const JsonNode& node = doc_.at(value.value());
        if (node.kind == JsonKind::String) {
            auto text = plain_string(value.value(), detail);
            if (!text) return core::make_unexpected(text.error());
            if (text.value().eq(name)) return true;
            return unsupported(node.span, detail);
        }
        u32 number = 0;
        if (!json_u32(node, &number)) return invalid(node.span, detail);
        if (number == 0u) return true;
        return unsupported(node.span, detail);
    }

    FrontendResult<bool> parse_socket_address(u32 address_node, SocketAddress* out) {
        auto ok = expect_object(address_node, lit_str("address must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kSocketAddress};
        if (auto r = reject_unknown(address_node, allowed, 1u); !r) return r;
        auto socket = required(
            address_node, kSocketAddress, lit_str("only socket_address addresses are supported"));
        if (!socket) return core::make_unexpected(socket.error());
        ok = expect_object(socket.value(), lit_str("socket_address must be an object"));
        if (!ok) return ok;
        const Field allowed_socket[] = {kAddress, kPortValue, kProtocol};
        if (auto r = reject_unknown(socket.value(), allowed_socket, 3u); !r) return r;
        if (auto r = default_enum(socket.value(),
                                  kProtocol,
                                  lit_str("TCP"),
                                  lit_str("socket_address.protocol must be TCP or integer 0"));
            !r)
            return r;

        auto address =
            required(socket.value(), kAddress, lit_str("socket_address.address is required"));
        if (!address) return core::make_unexpected(address.error());
        auto text = plain_string(address.value(), lit_str("address must be a string"));
        if (!text) return core::make_unexpected(text.error());
        u32 host = 0;
        u8 ipv6[16]{};
        bool is_ipv6 = false;
        if (!parse_ipv4(text.value(), &host)) {
            if (!parse_ipv6(text.value(), ipv6))
                return unsupported(doc_.at(address.value()).span,
                                   lit_str("only dotted IPv4 or IPv6 literal addresses are "
                                           "supported"));
            is_ipv6 = true;
        }

        auto port =
            required(socket.value(), kPortValue, lit_str("socket_address.port_value is required"));
        if (!port) return core::make_unexpected(port.error());
        u32 port_value = 0;
        if (!json_u32(doc_.at(port.value()), &port_value))
            return invalid(doc_.at(port.value()).span,
                           lit_str("port_value must be a non-negative integer"));
        if (port_value == 0u || port_value > 65535u)
            return invalid(doc_.at(port.value()).span, lit_str("port_value must be in 1..65535"));

        out->ipv4_host = is_ipv6 ? 0u : host;
        out->is_ipv6 = is_ipv6;
        if (is_ipv6) __builtin_memcpy(out->ipv6_bytes, ipv6, sizeof(out->ipv6_bytes));
        out->port = static_cast<u16>(port_value);
        out->address_text = text.value();
        out->address_span = doc_.at(address.value()).span;
        out->port_span = doc_.at(port.value()).span;
        out->span = doc_.at(address_node).span;
        return true;
    }

    static bool parse_ipv6(Str text, u8 out[16]) {
        if (text.len < 2 || text.len > 45 || text.ptr == nullptr) return false;
        const char* cursor = text.ptr;
        const char* const end = cursor + text.len.value();

        u16 head[8]{};
        u16 tail[8]{};
        ::safecpp::range_int<0, 9> head_count;
        ::safecpp::range_int<0, 9> tail_count;
        bool saw_double_colon = false;

        if (cursor + 1 < end && cursor[0] == ':' && cursor[1] == ':') {
            saw_double_colon = true;
            cursor += 2;
            if (cursor == end) {
                __builtin_memset(out, 0, 16);
                return true;
            }
        } else if (*cursor == ':') {
            return false;
        }

        while (cursor < end) {
            // Check for embedded IPv4 tail (e.g. ::ffff:127.0.0.1).
            bool has_dot = false;
            for (const char* scan = cursor; scan < end; ++scan) {
                if (*scan == ':') break;
                if (*scan == '.') {
                    has_dot = true;
                    break;
                }
            }
            if (has_dot) {
                i64 rem_len = 0;
                if (sub_overflow(end - cursor, 0, &rem_len) || rem_len < 7 || rem_len > 15)
                    return false;
                decltype(SocketAddress::ipv4_host) v4 = 0;
                range_int<0, 16> rem_len_checked;
                if (!rem_len_checked.try_set(rem_len) ||
                    !parse_ipv4(Str{cursor, rem_len_checked}, &v4))
                    return false;
                const u16 hi = bounded_remainder<65536>(shift_right_bits<16>(v4)).to<u16>();
                const u16 lo = bounded_remainder<65536>(v4).to<u16>();
                if (!saw_double_colon) {
                    if (head_count.value() > 6) return false;
                    head[head_count.index()] = hi;
                    ++head_count;
                    head[head_count.index()] = lo;
                    ++head_count;
                } else {
                    if (tail_count.value() > 6) return false;
                    tail[tail_count.index()] = hi;
                    ++tail_count;
                    tail[tail_count.index()] = lo;
                    ++tail_count;
                }
                cursor = end;
                break;
            }

            // Parse 1..4 hex digits.
            i64 group = 0;
            ::safecpp::range_int<0, 5> digits;
            while (cursor < end && *cursor != ':') {
                const char c = *cursor;
                i64 nibble = -1;
                if (c >= '0' && c <= '9') {
                    if (sub_overflow(range_int{byte_value(c)}.value(),
                                     range_constant<byte_value('0')>().value(),
                                     &nibble))
                        return false;
                } else if (c >= 'a' && c <= 'f') {
                    if (sub_overflow(range_int{byte_value(c)}.value(),
                                     range_constant<byte_value('a')>().value(),
                                     &nibble) ||
                        !try_add_to(&nibble, 10))
                        return false;
                } else if (c >= 'A' && c <= 'F') {
                    if (sub_overflow(range_int{byte_value(c)}.value(),
                                     range_constant<byte_value('A')>().value(),
                                     &nibble) ||
                        !try_add_to(&nibble, 10))
                        return false;
                } else {
                    return false;
                }
                if (digits == 4) return false;
                if (mul_overflow(group, 16, &group) || !try_add_to(&group, nibble)) return false;
                ++digits;
                ++cursor;
            }
            if (digits == 0) return false;
            u16 word = 0;
            if (!range_int{group}.to(&word)) return false;
            if (!saw_double_colon) {
                if (head_count == 8) return false;
                head[head_count.index()] = word;
                ++head_count;
            } else {
                if (tail_count == 8) return false;
                tail[tail_count.index()] = word;
                ++tail_count;
            }
            if (cursor == end) break;
            // Must be ':' here.
            ++cursor;
            if (cursor == end) return false;  // trailing single ':'
            if (*cursor == ':') {
                if (saw_double_colon) return false;  // second '::'
                saw_double_colon = true;
                ++cursor;
                if (cursor == end) break;  // trailing '::' is valid (e.g. fe80::)
            }
        }

        i64 total_groups = 0;
        if (add_overflow(head_count.value(), tail_count.value(), &total_groups)) return false;
        if (saw_double_colon) {
            if (total_groups >= 8) return false;
        } else {
            if (total_groups != 8) return false;
        }

        u16 words[8]{};
        for (::safecpp::range_int<0, 9> i; i < head_count.value(); ++i) {
            words[i.index()] = head[i.index()];
        }
        i64 tail_start = 0;
        if (sub_overflow(8, tail_count.value(), &tail_start)) return false;
        for (::safecpp::range_int<0, 9> i; i < tail_count.value(); ++i) {
            i64 dst = 0;
            ::safecpp::range_int<0, 8> dst_ri;
            if (add_overflow(tail_start, i.value(), &dst) || !dst_ri.try_set(dst)) return false;
            words[dst_ri.index()] = tail[i.index()];
        }
        for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
            i64 hi_idx = 0;
            i64 lo_idx = 0;
            ::safecpp::range_int<0, 16> hi_ri;
            ::safecpp::range_int<0, 16> lo_ri;
            if (mul_overflow(i.value(), 2, &hi_idx) || add_overflow(hi_idx, 1, &lo_idx) ||
                !hi_ri.try_set(hi_idx) || !lo_ri.try_set(lo_idx))
                return false;
            out[hi_ri.index()] =
                bounded_remainder<256>(shift_right_bits<8>(words[i.index()])).to<u8>();
            out[lo_ri.index()] = bounded_remainder<256>(words[i.index()]).to<u8>();
        }
        return true;
    }

    static bool parse_ipv4(Str text, u32* out) {
        if (text.len < 7 || text.len > 15) return false;
        const char* cursor = text.ptr;
        const char* const end = cursor + text.len.value();
        u32 address = 0;
        for (const auto octet : ::safecpp::checked_index_range<4>::constant<4>()) {
            const char* const start = cursor;
            i64 value = 0;
            while (cursor != end && *cursor >= '0' && *cursor <= '9') {
                if (cursor - start == 3 || !append_decimal_digit(*cursor, &value) || value > 255u)
                    return false;
                ++cursor;
            }
            if (cursor == start || (cursor != start + 1 && *start == '0')) return false;
            if (octet.to<unsigned>() < 3u) {
                if (cursor == end || *cursor != '.') return false;
                ++cursor;
            }
            if (mul_overflow(address, 256u, &address) || !try_add_to(&address, value)) return false;
        }
        if (cursor != end) return false;
        *out = address;
        return true;
    }

    static bool append_decimal_digit(char digit, i64* value) {
        i64 part = 0;
        return !sub_overflow(digit, '0', &part) && !mul_overflow(*value, 10u, value) &&
               try_add_to(value, part);
    }

    FrontendResult<bool> parse_duration(u32 node, Duration* out, bool allow_zero) {
        auto text = plain_string(node, lit_str("duration must be a string like \"5s\""));
        if (!text) return core::make_unexpected(text.error());
        const Str s = text.value();
        const Span span = doc_.at(node).span;
        const auto format_error = [span] {
            return invalid(span, lit_str("duration must be decimal seconds with an s suffix"));
        };
        if (s.len < 2) return format_error();
        const char* const suffix = s.ptr + s.len.value() - 1;
        if (*suffix != 's') return format_error();
        const char* cursor = s.ptr;
        i64 seconds = 0;
        while (cursor != suffix && *cursor >= '0' && *cursor <= '9') {
            if (!append_decimal_digit(*cursor, &seconds) ||
                seconds > range_constant<UINT32_MAX>().divided_by<1000>().value())
                return unsupported(span, lit_str("duration is too large"));
            ++cursor;
        }
        if (cursor == s.ptr || (cursor != s.ptr + 1 && *s.ptr == '0')) return format_error();
        i64 millis = 0;
        if (cursor != suffix && *cursor == '.') {
            ++cursor;
            const char* const fraction_start = cursor;
            i64 scale = 100;
            while (cursor != suffix && *cursor >= '0' && *cursor <= '9') {
                if (scale == 0)
                    return unsupported(
                        span, lit_str("durations finer than milliseconds are unsupported"));
                i64 part = 0;
                if (sub_overflow(*cursor, '0', &part) || mul_overflow(part, scale, &part) ||
                    !try_add_to(&millis, part))
                    return unsupported(span, lit_str("duration is too large"));
                scale = divide_const<10>(scale);
                ++cursor;
            }
            if (cursor == fraction_start) return format_error();
        }
        if (cursor != suffix) return format_error();
        i64 total = 0;
        decltype(out->milliseconds) milliseconds = 0;
        if (mul_overflow(seconds, 1000u, &total) || !try_add_to(&total, millis) ||
            !range_int{total}.to(&milliseconds))
            return unsupported(span, lit_str("duration is too large"));
        if (!allow_zero && total == 0) return invalid(span, lit_str("duration must be positive"));
        out->milliseconds = milliseconds;
        out->text = s;
        out->span = span;
        return true;
    }

    // ── Resources ────────────────────────────────────────────────────

    FrontendResult<bool> parse_static_resources(u32 node, Bootstrap* out) {
        auto ok = expect_object(node, lit_str("static_resources must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kListeners, kClusters};
        if (auto r = reject_unknown(node, allowed, 2u); !r) return r;

        auto listeners =
            required(node, kListeners, lit_str("static_resources.listeners is required"));
        if (!listeners) return core::make_unexpected(listeners.error());
        auto listener = single_element(listeners.value(),
                                       lit_str("at least one listener is required"),
                                       lit_str("multiple listeners are unsupported"));
        if (!listener) return core::make_unexpected(listener.error());
        if (auto r = parse_listener(listener.value(), &out->listener); !r) return r;

        // Clusters are optional at the JSON level, both an omitted field and
        // an empty array: an Envoy bootstrap whose routes are all
        // `direct_response`/`redirect` needs no upstream cluster at all. The
        // converter's `validate` (src/envoy/converter.cc) requires a
        // declared cluster only once a route's action is known to be
        // `Forward`.
        auto clusters = optional(node, kClusters);
        if (!clusters) return core::make_unexpected(clusters.error());
        if (clusters.value() == kJsonNoNode) return true;
        return parse_clusters(clusters.value(), &out->clusters);
    }

    // A bounded, ordered list of clusters (`kMaxEnvoyClusters`); names must be
    // unique. The (kMaxEnvoyClusters + 1)th element is rejected at its own
    // span rather than the array's. An empty array is allowed (see
    // `parse_static_resources`); the resulting empty `out` fails later, at
    // the point a `Forward` route action needs a declared cluster.
    FrontendResult<bool> parse_clusters(u32 array, FixedVec<Cluster, kMaxEnvoyClusters>* out) {
        auto ok = expect_array(array, lit_str("expected a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        for (auto child = range_int{node.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            if (out->full())
                return unsupported(doc_.at(child.to<unsigned>()).span,
                                   lit_str("more than 128 clusters are unsupported"));
            Cluster cluster{};
            if (auto r = parse_cluster(child.to<unsigned>(), &cluster); !r) return r;
            for (const Cluster& seen : *out) {
                if (seen.name.eq(cluster.name))
                    return invalid(cluster.name_span, lit_str("duplicate cluster name"));
            }
            out->push(cluster);
        }
        return true;
    }

    FrontendResult<bool> parse_listener(u32 node, Listener* out) {
        auto ok = expect_object(node, lit_str("listener must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kAddress, kFilterChains};
        if (auto r = reject_unknown(node, allowed, 3u); !r) return r;
        out->span = doc_.at(node).span;

        auto name = optional(node, kName);
        if (!name) return core::make_unexpected(name.error());
        if (name.value() != kJsonNoNode) {
            auto text = name_string(name.value(), true, lit_str("listener name must be a string"));
            if (!text) return core::make_unexpected(text.error());
            out->name = text.value();
            out->name_span = doc_.at(name.value()).span;
        }

        auto address = required(node, kAddress, lit_str("listener address is required"));
        if (!address) return core::make_unexpected(address.error());
        if (auto r = parse_socket_address(address.value(), &out->address); !r) return r;

        auto chains = required(node, kFilterChains, lit_str("listener filter_chains is required"));
        if (!chains) return core::make_unexpected(chains.error());
        auto chain = single_element(chains.value(),
                                    lit_str("at least one filter chain is required"),
                                    lit_str("multiple filter chains are unsupported"));
        if (!chain) return core::make_unexpected(chain.error());
        return parse_filter_chain(chain.value(), &out->filter_chain);
    }

    FrontendResult<bool> parse_filter_chain(u32 node, FilterChain* out) {
        auto ok = expect_object(node, lit_str("filter chain must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kFilters};
        if (auto r = reject_unknown(node, allowed, 1u); !r) return r;
        out->span = doc_.at(node).span;

        auto filters = required(node, kFilters, lit_str("filter chain filters is required"));
        if (!filters) return core::make_unexpected(filters.error());
        auto filter = single_element(filters.value(),
                                     lit_str("at least one network filter is required"),
                                     lit_str("additional network filters are unsupported"));
        if (!filter) return core::make_unexpected(filter.error());
        const u32 f = filter.value();
        ok = expect_object(f, lit_str("network filter must be an object"));
        if (!ok) return ok;
        const Field allowed_filter[] = {kName, kTypedConfig};
        if (auto r = reject_unknown(f, allowed_filter, 2u); !r) return r;

        auto name = required(f, kName, lit_str("network filter name is required"));
        if (!name) return core::make_unexpected(name.error());
        auto text = name_string(name.value(), false, lit_str("filter name must be a string"));
        if (!text) return core::make_unexpected(text.error());
        if (!text.value().eq(kHcmFilterName))
            return unsupported(
                doc_.at(name.value()).span,
                lit_str("only the HTTP connection manager network filter is supported"));
        out->filter_name = text.value();
        out->filter_name_span = doc_.at(name.value()).span;

        auto typed = required(f, kTypedConfig, lit_str("network filter typed_config is required"));
        if (!typed) return core::make_unexpected(typed.error());
        return parse_hcm(typed.value(), &out->hcm);
    }

    FrontendResult<bool> parse_hcm(u32 node, HttpConnectionManager* out) {
        auto ok = expect_object(node, lit_str("typed_config must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kTypeUrl,
                                 kStatPrefix,
                                 kCodecType,
                                 kGenerateRequestId,
                                 kStripTrailingHostDot,
                                 kRouteConfig,
                                 kHttpFilters};
        if (auto r = reject_unknown(node, allowed, 7u); !r) return r;
        out->span = doc_.at(node).span;
        if (auto r =
                expect_type_url(node,
                                kHcmTypeUrl,
                                lit_str("typed_config @type must be the v3 HttpConnectionManager"),
                                &out->type_url_span);
            !r)
            return r;

        auto stat_prefix = required(node, kStatPrefix, lit_str("stat_prefix is required"));
        if (!stat_prefix) return core::make_unexpected(stat_prefix.error());
        auto prefix_text = name_string(
            stat_prefix.value(), false, lit_str("stat_prefix must be a non-empty string"));
        if (!prefix_text) return core::make_unexpected(prefix_text.error());
        out->stat_prefix = prefix_text.value();
        out->stat_prefix_span = doc_.at(stat_prefix.value()).span;

        // codec_type must be explicit HTTP1. AUTO (the proto3 default, so
        // also the omitted-field behavior) makes Envoy sniff the connection
        // preface and serve downstream HTTP/2 on a plaintext listener; this
        // converter is HTTP/1-only and downstream HTTP/2 is out of scope
        // (docs/envoy-converter.md), so admitting AUTO would silently drop
        // support for h2c clients Envoy would have served.
        auto codec =
            required(node,
                     kCodecType,
                     lit_str("codec_type is required; only HTTP1 is supported (fix-it: add "
                             "\"codec_type\": \"HTTP1\")"));
        if (!codec) return core::make_unexpected(codec.error());
        auto text = plain_string(codec.value(), lit_str("codec_type must be a string"));
        if (!text) return core::make_unexpected(text.error());
        if (!text.value().eq(lit_str("HTTP1")))
            return unsupported(
                doc_.at(codec.value()).span,
                lit_str("only codec_type HTTP1 is supported; AUTO permits downstream HTTP/2, "
                        "which this converter does not implement"));
        out->codec_type = CodecType::Http1;
        out->codec_type_present = true;
        out->codec_type_span = doc_.at(codec.value()).span;

        auto gen = required(node,
                            kGenerateRequestId,
                            lit_str("generate_request_id: false is required; Rut does not generate "
                                    "x-request-id"));
        if (!gen) return core::make_unexpected(gen.error());
        const JsonNode& gen_node = doc_.at(gen.value());
        if (gen_node.kind != JsonKind::Bool)
            return invalid(gen_node.span, lit_str("generate_request_id must be a boolean"));
        if (gen_node.bool_value)
            return unsupported(gen_node.span,
                               lit_str("generate_request_id: true is unsupported; Rut does not "
                                       "generate x-request-id"));
        out->generate_request_id_span = gen_node.span;

        auto strip_dot = optional(node, kStripTrailingHostDot);
        if (!strip_dot) return core::make_unexpected(strip_dot.error());
        if (strip_dot.value() != kJsonNoNode) {
            const JsonNode& snode = doc_.at(strip_dot.value());
            if (snode.kind != JsonKind::Bool)
                return invalid(snode.span, lit_str("strip_trailing_host_dot must be a boolean"));
            out->strip_trailing_host_dot = snode.bool_value;
            out->strip_trailing_host_dot_span = snode.span;
        }

        auto route_config =
            required(node, kRouteConfig, lit_str("inline route_config is required"));
        if (!route_config) return core::make_unexpected(route_config.error());
        if (auto r = parse_route_configuration(route_config.value(), &out->route_config); !r)
            return r;

        auto http_filters = required(node, kHttpFilters, lit_str("http_filters is required"));
        if (!http_filters) return core::make_unexpected(http_filters.error());
        auto filter = single_element(http_filters.value(),
                                     lit_str("http_filters must end with the router filter"),
                                     lit_str("HTTP filters other than the router are unsupported"));
        if (!filter) return core::make_unexpected(filter.error());
        return parse_router_filter(filter.value(), &out->router);
    }

    FrontendResult<bool> parse_router_filter(u32 node, RouterFilter* out) {
        auto ok = expect_object(node, lit_str("http filter must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kTypedConfig};
        if (auto r = reject_unknown(node, allowed, 2u); !r) return r;
        out->span = doc_.at(node).span;

        auto name = required(node, kName, lit_str("http filter name is required"));
        if (!name) return core::make_unexpected(name.error());
        auto text = name_string(name.value(), false, lit_str("filter name must be a string"));
        if (!text) return core::make_unexpected(text.error());
        if (!text.value().eq(kRouterFilterName))
            return unsupported(doc_.at(name.value()).span,
                               lit_str("HTTP filters other than the router are unsupported"));
        out->name = text.value();
        out->name_span = doc_.at(name.value()).span;

        auto typed = optional(node, kTypedConfig);
        if (!typed) return core::make_unexpected(typed.error());
        if (typed.value() == kJsonNoNode) return true;
        ok = expect_object(typed.value(), lit_str("typed_config must be an object"));
        if (!ok) return ok;
        const Field allowed_typed[] = {kTypeUrl, kSuppressEnvoyHeaders};
        if (auto r = reject_unknown(typed.value(), allowed_typed, 2u); !r) return r;
        Span url_span{};
        if (auto r = expect_type_url(typed.value(),
                                     kRouterTypeUrl,
                                     lit_str("router typed_config @type must be the v3 Router"),
                                     &url_span);
            !r)
            return r;
        out->has_typed_config = true;
        out->typed_config_span = doc_.at(typed.value()).span;

        auto suppress = optional(typed.value(), kSuppressEnvoyHeaders);
        if (!suppress) return core::make_unexpected(suppress.error());
        if (suppress.value() != kJsonNoNode) {
            const JsonNode& node_value = doc_.at(suppress.value());
            if (node_value.kind != JsonKind::Bool)
                return invalid(node_value.span,
                               lit_str("suppress_envoy_headers must be a boolean"));
            out->suppress_envoy_headers = node_value.bool_value;
            out->suppress_envoy_headers_present = true;
            out->suppress_envoy_headers_span = node_value.span;
        }
        return true;
    }

    FrontendResult<bool> parse_route_configuration(u32 node, RouteConfiguration* out) {
        auto ok = expect_object(node, lit_str("route_config must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kVirtualHosts, kIgnorePortInHostMatching};
        if (auto r = reject_unknown(node, allowed, 3u); !r) return r;
        out->span = doc_.at(node).span;

        auto name = optional(node, kName);
        if (!name) return core::make_unexpected(name.error());
        if (name.value() != kJsonNoNode) {
            auto text =
                name_string(name.value(), true, lit_str("route_config name must be a string"));
            if (!text) return core::make_unexpected(text.error());
            out->name = text.value();
            out->name_span = doc_.at(name.value()).span;
        }

        auto ignore_port = optional(node, kIgnorePortInHostMatching);
        if (!ignore_port) return core::make_unexpected(ignore_port.error());
        if (ignore_port.value() != kJsonNoNode) {
            const JsonNode& pnode = doc_.at(ignore_port.value());
            if (pnode.kind != JsonKind::Bool)
                return invalid(pnode.span,
                               lit_str("ignore_port_in_host_matching must be a boolean"));
            out->ignore_port_in_host_matching = pnode.bool_value;
            out->ignore_port_in_host_matching_span = pnode.span;
        }

        auto hosts = required(node, kVirtualHosts, lit_str("virtual_hosts is required"));
        if (!hosts) return core::make_unexpected(hosts.error());
        auto hosts_ok = expect_array(hosts.value(), lit_str("expected a JSON array"));
        if (!hosts_ok) return core::make_unexpected(hosts_ok.error());
        const JsonNode& hosts_node = doc_.at(hosts.value());
        if (hosts_node.child_count == 0u)
            return missing(hosts_node.span, lit_str("at least one virtual host is required"));
        if (hosts_node.child_count > kMaxEnvoyVirtualHosts) {
            // Point at the (kMaxEnvoyVirtualHosts + 1)th element.
            auto cursor = hosts_node.first_child;
            for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> idx;
                 idx < kMaxEnvoyVirtualHosts && cursor != kJsonNoNode;
                 ++idx) {
                cursor = doc_.at(cursor).next_sibling;
            }
            return unsupported(cursor != kJsonNoNode ? doc_.at(cursor).span : hosts_node.span,
                               lit_str("more than 128 virtual hosts are unsupported"));
        }

        // Parse primary virtual host (index 0).
        const auto first_host = hosts_node.first_child;
        if (auto r = parse_virtual_host(first_host, &out->virtual_host); !r) return r;

        if (hosts_node.child_count > 1u) {
            i64 extra_count = 0;
            if (sub_overflow(range_int{hosts_node.child_count}.value(), 1, &extra_count))
                return invalid(hosts_node.span, lit_str("invalid virtual host count"));
            ExtraVirtualHost* extras = doc_.aux_alloc<ExtraVirtualHost>(extra_count);
            if (extras == nullptr)
                return frontend_error(FrontendError::OutOfMemory,
                                      hosts_node.span,
                                      lit_str("virtual host pool exhausted"));
            i64 extra_idx = 0;
            for (auto child = range_int{doc_.at(first_host).next_sibling}; child != kJsonNoNode;
                 child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
                if (auto r = parse_extra_virtual_host(child.to<unsigned>(), &extras[extra_idx]); !r)
                    return r;
                if (!try_add_to(&extra_idx, 1))
                    return invalid(hosts_node.span, lit_str("virtual host index overflow"));
            }
            out->extra_virtual_hosts = extras;
            out->extra_virtual_hosts_len = extra_count;
        }
        return true;
    }

    FrontendResult<bool> parse_domains_array(decltype(kJsonNoNode) array,
                                             const Str** out_domains,
                                             i64* out_len,
                                             Span* out_span) {
        auto ok = expect_array(array, lit_str("expected a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        if (node.child_count == 0u)
            return missing(node.span, lit_str("virtual host domains must not be empty"));
        if (node.child_count > kMaxEnvoyDomainsPerVhost)
            return unsupported(node.span,
                               lit_str("more than 8 domains per virtual host are "
                                       "unsupported"));
        Str* domains = doc_.aux_alloc<Str>(range_int{node.child_count}.value());
        if (domains == nullptr)
            return frontend_error(
                FrontendError::OutOfMemory, node.span, lit_str("domain pool exhausted"));
        i64 idx = 0;
        for (auto child = range_int{node.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            auto domain_text =
                plain_string(child.to<unsigned>(), lit_str("domain must be a string"));
            if (!domain_text) return core::make_unexpected(domain_text.error());
            if (!safe_host_pattern_ok(domain_text.value()))
                return unsupported(
                    doc_.at(child.to<unsigned>()).span,
                    lit_str("domain must be \"*\", a valid DNS name, edge wildcard, or bracketed "
                            "IPv6 literal"));
            domains[idx] = domain_text.value();
            if (!try_add_to(&idx, 1)) return invalid(node.span, lit_str("domain index overflow"));
        }
        *out_domains = domains;
        *out_len = idx;
        *out_span = node.span;
        return true;
    }

    FrontendResult<bool> parse_virtual_host(u32 node, VirtualHost* out) {
        auto ok = expect_object(node, lit_str("virtual host must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kDomains, kRoutes};
        if (auto r = reject_unknown(node, allowed, 3u); !r) return r;
        out->span = doc_.at(node).span;

        auto name = required(node, kName, lit_str("virtual host name is required"));
        if (!name) return core::make_unexpected(name.error());
        auto text = name_string(
            name.value(), false, lit_str("virtual host name must be a non-empty string"));
        if (!text) return core::make_unexpected(text.error());
        out->name = text.value();
        out->name_span = doc_.at(name.value()).span;

        auto domains = required(node, kDomains, lit_str("virtual host domains is required"));
        if (!domains) return core::make_unexpected(domains.error());
        if (auto r = parse_domains_array(
                domains.value(), &out->domains, &out->domains_len, &out->domains_span);
            !r)
            return r;

        auto routes = required(node, kRoutes, lit_str("virtual host routes is required"));
        if (!routes) return core::make_unexpected(routes.error());
        return parse_routes(routes.value(), &out->routes);
    }

    FrontendResult<bool> parse_extra_virtual_host(decltype(kJsonNoNode) node,
                                                  ExtraVirtualHost* out) {
        auto ok = expect_object(node, lit_str("virtual host must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kDomains, kRoutes};
        if (auto r = reject_unknown(node, allowed, 3u); !r) return r;
        out->span = doc_.at(node).span;

        auto name = required(node, kName, lit_str("virtual host name is required"));
        if (!name) return core::make_unexpected(name.error());
        auto text = name_string(
            name.value(), false, lit_str("virtual host name must be a non-empty string"));
        if (!text) return core::make_unexpected(text.error());
        out->name = text.value();
        out->name_span = doc_.at(name.value()).span;

        auto domains = required(node, kDomains, lit_str("virtual host domains is required"));
        if (!domains) return core::make_unexpected(domains.error());
        if (auto r = parse_domains_array(
                domains.value(), &out->domains, &out->domains_len, &out->domains_span);
            !r)
            return r;

        auto routes_node_id = required(node, kRoutes, lit_str("virtual host routes is required"));
        if (!routes_node_id) return core::make_unexpected(routes_node_id.error());
        auto arr_ok = expect_array(routes_node_id.value(), lit_str("expected a JSON array"));
        if (!arr_ok) return core::make_unexpected(arr_ok.error());
        const JsonNode& arr = doc_.at(routes_node_id.value());
        if (arr.child_count == 0u)
            return missing(arr.span, lit_str("at least one route is required"));
        if (arr.child_count > kMaxEnvoyRoutes)
            return unsupported(arr.span, lit_str("more than 32 routes are unsupported"));
        Route* routes = doc_.aux_alloc<Route>(range_int{arr.child_count}.value());
        if (routes == nullptr)
            return frontend_error(
                FrontendError::OutOfMemory, arr.span, lit_str("route pool exhausted"));
        i64 idx = 0;
        for (auto child = range_int{arr.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            if (auto r = parse_route(child.to<unsigned>(), &routes[idx]); !r) return r;
            if (!try_add_to(&idx, 1)) return invalid(arr.span, lit_str("route index overflow"));
        }
        out->routes = routes;
        out->routes_len = idx;
        return true;
    }

    // A bounded, ordered list of routes (`kMaxEnvoyRoutes`). Order is
    // preserved from the source array; the list is not checked for shadowing
    // here (that is a lowering-time concern, PR 8). The (kMaxEnvoyRoutes +
    // 1)th element is rejected at its own span rather than the array's.
    FrontendResult<bool> parse_routes(u32 array, FixedVec<Route, kMaxEnvoyRoutes>* out) {
        auto ok = expect_array(array, lit_str("expected a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        if (node.child_count == 0u)
            return missing(node.span, lit_str("at least one route is required"));
        for (auto child = range_int{node.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            if (out->full())
                return unsupported(doc_.at(child.to<unsigned>()).span,
                                   lit_str("more than 32 routes are unsupported"));
            Route route{};
            if (auto r = parse_route(child.to<unsigned>(), &route); !r) return r;
            out->push(route);
        }
        return true;
    }

    FrontendResult<bool> parse_route(u32 node, Route* out) {
        auto ok = expect_object(node, lit_str("route must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kMatch, kRoute, kDirectResponse, kRedirect};
        if (auto r = reject_unknown(node, allowed, 4u); !r) return r;
        out->span = doc_.at(node).span;

        auto match = required(node, kMatch, lit_str("route match is required"));
        if (!match) return core::make_unexpected(match.error());
        if (auto r = parse_route_match(match.value(), &out->match); !r) return r;

        auto route_action = optional(node, kRoute);
        if (!route_action) return core::make_unexpected(route_action.error());
        auto direct_response = optional(node, kDirectResponse);
        if (!direct_response) return core::make_unexpected(direct_response.error());
        auto redirect = optional(node, kRedirect);
        if (!redirect) return core::make_unexpected(redirect.error());

        range_int<0, 4> present{};
        if (route_action.value() != kJsonNoNode) ++present;
        if (direct_response.value() != kJsonNoNode) ++present;
        if (redirect.value() != kJsonNoNode) ++present;
        if (present == 0u)
            return missing(
                doc_.at(node).span,
                lit_str("only route actions with route, direct_response, or redirect are "
                        "supported"));
        if (present > 1u)
            return invalid(
                doc_.at(node).span,
                lit_str("route must set exactly one of route, direct_response, or redirect"));

        if (route_action.value() != kJsonNoNode)
            return parse_forward_action(route_action.value(), &out->action);
        if (direct_response.value() != kJsonNoNode)
            return parse_direct_response_action(direct_response.value(), &out->action);
        return parse_redirect_action(redirect.value(), &out->action);
    }

    FrontendResult<bool> parse_header_matchers(decltype(kJsonNoNode) array, RouteMatch* out) {
        auto ok = expect_array(array, lit_str("headers must be a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        if (node.child_count == 0u) return true;
        if (node.child_count > kMaxEnvoyHeaderMatchers)
            return unsupported(node.span, lit_str("more than 8 header matchers are unsupported"));
        HeaderMatcher* list = doc_.aux_alloc<HeaderMatcher>(range_int{node.child_count}.value());
        if (list == nullptr)
            return frontend_error(
                FrontendError::OutOfMemory, node.span, lit_str("header matcher pool exhausted"));
        i64 idx = 0;
        for (auto child = range_int{node.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            const auto h = child.to<unsigned>();
            auto h_ok = expect_object(h, lit_str("header matcher must be an object"));
            if (!h_ok) return h_ok;
            const Field allowed[] = {kName, kExactMatch, kStringMatch, kPresentMatch, kInvertMatch};
            if (auto r = reject_unknown(h, allowed, 5u); !r) return r;

            HeaderMatcher matcher{};
            matcher.span = doc_.at(h).span;
            auto name = required(h, kName, lit_str("header matcher name is required"));
            if (!name) return core::make_unexpected(name.error());
            auto name_text =
                name_string(name.value(), false, lit_str("header matcher name must be a string"));
            if (!name_text) return core::make_unexpected(name_text.error());
            for (const char *p = name_text.value().ptr, *e = p + name_text.value().len.value();
                 p != e;
                 ++p) {
                if (!header_token_byte_ok(*p))
                    return unsupported(doc_.at(name.value()).span,
                                       lit_str("header matcher name must be a valid HTTP token"));
            }
            matcher.name = name_text.value();

            auto exact = optional(h, kExactMatch);
            if (!exact) return core::make_unexpected(exact.error());
            auto string_match = optional(h, kStringMatch);
            if (!string_match) return core::make_unexpected(string_match.error());
            auto present = optional(h, kPresentMatch);
            if (!present) return core::make_unexpected(present.error());
            auto invert = optional(h, kInvertMatch);
            if (!invert) return core::make_unexpected(invert.error());

            range_int<0, 4> specifier_count{};
            if (exact.value() != kJsonNoNode) ++specifier_count;
            if (string_match.value() != kJsonNoNode) ++specifier_count;
            if (present.value() != kJsonNoNode) ++specifier_count;
            if (specifier_count > 1u)
                return invalid(
                    doc_.at(h).span,
                    lit_str("header matcher must set at most one of exact_match, string_match, "
                            "or present_match"));

            if (exact.value() != kJsonNoNode) {
                auto val = plain_string(exact.value(), lit_str("exact_match must be a string"));
                if (!val) return core::make_unexpected(val.error());
                if (!safe_literal_value_ok(val.value()))
                    return unsupported(doc_.at(exact.value()).span,
                                       lit_str("header matcher value contains unsupported bytes"));
                matcher.kind = ValueMatchKind::Exact;
                matcher.exact_value = val.value();
            } else if (string_match.value() != kJsonNoNode) {
                auto sm_ok =
                    expect_object(string_match.value(), lit_str("string_match must be an object"));
                if (!sm_ok) return sm_ok;
                const Field allowed_sm[] = {kExact};
                if (auto r = reject_unknown(string_match.value(), allowed_sm, 1u); !r) return r;
                auto ex = required(
                    string_match.value(), kExact, lit_str("only string_match.exact is supported"));
                if (!ex) return core::make_unexpected(ex.error());
                auto val = plain_string(ex.value(), lit_str("string_match.exact must be a string"));
                if (!val) return core::make_unexpected(val.error());
                if (!safe_literal_value_ok(val.value()))
                    return unsupported(doc_.at(ex.value()).span,
                                       lit_str("header matcher value contains unsupported bytes"));
                matcher.kind = ValueMatchKind::Exact;
                matcher.exact_value = val.value();
            } else if (present.value() != kJsonNoNode) {
                const JsonNode& pnode = doc_.at(present.value());
                if (pnode.kind != JsonKind::Bool)
                    return invalid(pnode.span, lit_str("present_match must be a boolean"));
                matcher.kind = ValueMatchKind::Present;
                matcher.present_expected = pnode.bool_value;
            } else {
                matcher.kind = ValueMatchKind::Present;
                matcher.present_expected = true;
            }

            if (invert.value() != kJsonNoNode) {
                const JsonNode& inode = doc_.at(invert.value());
                if (inode.kind != JsonKind::Bool)
                    return invalid(inode.span, lit_str("invert_match must be a boolean"));
                matcher.invert_match = inode.bool_value;
            }

            list[idx] = matcher;
            if (!try_add_to(&idx, 1))
                return invalid(node.span, lit_str("header matcher index overflow"));
        }
        out->headers = list;
        out->headers_len = idx;
        return true;
    }

    FrontendResult<bool> parse_query_matchers(decltype(kJsonNoNode) array, RouteMatch* out) {
        auto ok = expect_array(array, lit_str("query_parameters must be a JSON array"));
        if (!ok) return core::make_unexpected(ok.error());
        const JsonNode& node = doc_.at(array);
        if (node.child_count == 0u) return true;
        if (node.child_count > kMaxEnvoyQueryMatchers)
            return unsupported(node.span,
                               lit_str("more than 8 query parameter matchers are unsupported"));
        QueryParamMatcher* list =
            doc_.aux_alloc<QueryParamMatcher>(range_int{node.child_count}.value());
        if (list == nullptr)
            return frontend_error(
                FrontendError::OutOfMemory, node.span, lit_str("query matcher pool exhausted"));
        i64 idx = 0;
        for (auto child = range_int{node.first_child}; child != kJsonNoNode;
             child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
            const auto q = child.to<unsigned>();
            auto q_ok = expect_object(q, lit_str("query parameter matcher must be an object"));
            if (!q_ok) return q_ok;
            const Field allowed[] = {kName, kStringMatch, kExactMatch, kPresentMatch};
            if (auto r = reject_unknown(q, allowed, 4u); !r) return r;

            QueryParamMatcher matcher{};
            matcher.span = doc_.at(q).span;
            auto name = required(q, kName, lit_str("query parameter name is required"));
            if (!name) return core::make_unexpected(name.error());
            auto name_text = name_string(
                name.value(), false, lit_str("query parameter name must be a non-empty string"));
            if (!name_text) return core::make_unexpected(name_text.error());
            if (!safe_literal_value_ok(name_text.value()))
                return unsupported(doc_.at(name.value()).span,
                                   lit_str("query parameter name contains unsupported bytes"));
            matcher.name = name_text.value();

            auto exact = optional(q, kExactMatch);
            if (!exact) return core::make_unexpected(exact.error());
            auto string_match = optional(q, kStringMatch);
            if (!string_match) return core::make_unexpected(string_match.error());
            auto present = optional(q, kPresentMatch);
            if (!present) return core::make_unexpected(present.error());

            range_int<0, 4> specifier_count{};
            if (exact.value() != kJsonNoNode) ++specifier_count;
            if (string_match.value() != kJsonNoNode) ++specifier_count;
            if (present.value() != kJsonNoNode) ++specifier_count;
            if (specifier_count > 1u)
                return invalid(
                    doc_.at(q).span,
                    lit_str("query parameter matcher must set at most one of string_match, "
                            "exact_match, or present_match"));

            if (exact.value() != kJsonNoNode) {
                auto val = plain_string(exact.value(), lit_str("exact_match must be a string"));
                if (!val) return core::make_unexpected(val.error());
                if (!safe_literal_value_ok(val.value()))
                    return unsupported(doc_.at(exact.value()).span,
                                       lit_str("query parameter value contains unsupported bytes"));
                matcher.kind = ValueMatchKind::Exact;
                matcher.exact_value = val.value();
            } else if (string_match.value() != kJsonNoNode) {
                auto sm_ok =
                    expect_object(string_match.value(), lit_str("string_match must be an object"));
                if (!sm_ok) return sm_ok;
                const Field allowed_sm[] = {kExact};
                if (auto r = reject_unknown(string_match.value(), allowed_sm, 1u); !r) return r;
                auto ex = required(
                    string_match.value(), kExact, lit_str("only string_match.exact is supported"));
                if (!ex) return core::make_unexpected(ex.error());
                auto val = plain_string(ex.value(), lit_str("string_match.exact must be a string"));
                if (!val) return core::make_unexpected(val.error());
                if (!safe_literal_value_ok(val.value()))
                    return unsupported(doc_.at(ex.value()).span,
                                       lit_str("query parameter value contains unsupported bytes"));
                matcher.kind = ValueMatchKind::Exact;
                matcher.exact_value = val.value();
            } else if (present.value() != kJsonNoNode) {
                const JsonNode& pnode = doc_.at(present.value());
                if (pnode.kind != JsonKind::Bool)
                    return invalid(pnode.span, lit_str("present_match must be a boolean"));
                matcher.kind = ValueMatchKind::Present;
                matcher.present_expected = pnode.bool_value;
            } else {
                matcher.kind = ValueMatchKind::Present;
                matcher.present_expected = true;
            }

            list[idx] = matcher;
            if (!try_add_to(&idx, 1))
                return invalid(node.span, lit_str("query matcher index overflow"));
        }
        out->query_parameters = list;
        out->query_parameters_len = idx;
        return true;
    }

    FrontendResult<bool> parse_route_match(u32 node, RouteMatch* out) {
        auto ok = expect_object(node, lit_str("route match must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kPrefix, kPath, kHeaders, kQueryParameters};
        if (auto r = reject_unknown(node, allowed, 4u); !r) return r;
        out->span = doc_.at(node).span;

        auto headers = optional(node, kHeaders);
        if (!headers) return core::make_unexpected(headers.error());
        if (headers.value() != kJsonNoNode) {
            if (auto r = parse_header_matchers(headers.value(), out); !r) return r;
        }

        auto query_params = optional(node, kQueryParameters);
        if (!query_params) return core::make_unexpected(query_params.error());
        if (query_params.value() != kJsonNoNode) {
            if (auto r = parse_query_matchers(query_params.value(), out); !r) return r;
        }

        auto prefix = optional(node, kPrefix);
        if (!prefix) return core::make_unexpected(prefix.error());
        auto path = optional(node, kPath);
        if (!path) return core::make_unexpected(path.error());

        if (prefix.value() != kJsonNoNode && path.value() != kJsonNoNode)
            return invalid(doc_.at(path.value()).span,
                           lit_str("route match must set exactly one of prefix or path"));
        if (prefix.value() == kJsonNoNode && path.value() == kJsonNoNode)
            return missing(doc_.at(node).span,
                           lit_str("only prefix or path route matching is supported"));

        if (prefix.value() != kJsonNoNode) {
            auto text = plain_string(prefix.value(), lit_str("prefix must be a string"));
            if (!text) return core::make_unexpected(text.error());
            const Span span = doc_.at(prefix.value()).span;
            if (auto r = validate_route_match_bytes(text.value(), span); !r) return r;
            if (!prefix_shape_ok(text.value()))
                return unsupported(span,
                                   lit_str("only \"/\" or prefixes ending in \"/\" are supported"));
            // See `kMaxDispatchableMatchLen`'s doc comment: the RUT node
            // text this prefix lowers to (trailing slash stripped) must
            // stay short of the runtime's request-path truncation point, or
            // a crafted over-length request could be dispatched as this
            // node's own bare literal while `req.pathOnly` inside the
            // handler still sees it as unequal.
            if (prefix_node_text_len(text.value()) > kMaxDispatchableMatchLen)
                return unsupported(
                    span,
                    lit_str("prefix exceeds the dispatchable node length (62 bytes after the "
                            "trailing slash is stripped); the runtime's request-path buffer "
                            "cannot distinguish a longer request from this node's own literal"));
            out->kind = RouteMatchKind::Prefix;
            out->prefix = text.value();
            out->prefix_span = span;
            return true;
        }

        auto text = plain_string(path.value(), lit_str("path must be a string"));
        if (!text) return core::make_unexpected(text.error());
        const Span span = doc_.at(path.value()).span;
        if (auto r = validate_route_match_bytes(text.value(), span); !r) return r;
        if (!path_shape_ok(text.value()))
            return unsupported(span, lit_str("path must start with \"/\""));
        // See `kMaxDispatchableMatchLen`'s doc comment: an exact path this
        // long risks the same dispatch/`req.pathOnly` disagreement a
        // same-length prefix node does.
        if (text.value().len > kMaxDispatchableMatchLen)
            return unsupported(
                span,
                lit_str("path exceeds the dispatchable node length (62 bytes); the runtime's "
                        "request-path buffer cannot distinguish a longer request from this "
                        "literal"));
        out->kind = RouteMatchKind::Path;
        out->path = text.value();
        out->path_span = span;
        return true;
    }

    FrontendResult<bool> validate_route_match_bytes(Str text, Span span) {
        if (text.len.value() > kMaxRouteMatchLen)
            return unsupported(span, lit_str("route match value exceeds 64 bytes"));
        if (text.len == 0) return true;
        for (const char *p = text.ptr, *end = p + text.len.value(); p != end; ++p) {
            if (!route_match_byte_ok(*p))
                return unsupported(
                    span,
                    lit_str("route match value must be printable ASCII excluding ?, #, and %"));
        }
        return true;
    }

    FrontendResult<bool> parse_forward_action(u32 node, RouteAction* out) {
        auto ok = expect_object(node, lit_str("route action must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {
            kCluster, kWeightedClusters, kTimeout, kPrefixRewrite, kHostRewriteLiteral};
        if (auto r = reject_unknown(node, allowed, 5u); !r) return r;
        out->kind = RouteActionKind::Forward;
        out->span = doc_.at(node).span;

        auto cluster = optional(node, kCluster);
        if (!cluster) return core::make_unexpected(cluster.error());
        auto weighted = optional(node, kWeightedClusters);
        if (!weighted) return core::make_unexpected(weighted.error());
        if (cluster.value() != kJsonNoNode && weighted.value() != kJsonNoNode)
            return invalid(doc_.at(weighted.value()).span,
                           lit_str("route action must set either cluster or weighted_clusters, "
                                   "not both"));
        if (cluster.value() == kJsonNoNode && weighted.value() == kJsonNoNode)
            return missing(doc_.at(node).span, lit_str("route action cluster is required"));

        if (cluster.value() != kJsonNoNode) {
            auto cluster_text = name_string(
                cluster.value(), false, lit_str("route cluster must be a non-empty string"));
            if (!cluster_text) return core::make_unexpected(cluster_text.error());
            out->cluster = cluster_text.value();
            out->cluster_span = doc_.at(cluster.value()).span;
        } else {
            auto w_ok =
                expect_object(weighted.value(), lit_str("weighted_clusters must be an object"));
            if (!w_ok) return w_ok;
            const Field allowed_w[] = {kClusters, kTotalWeight};
            if (auto r = reject_unknown(weighted.value(), allowed_w, 2u); !r) return r;
            out->weighted_clusters_span = doc_.at(weighted.value()).span;

            auto w_clusters = required(
                weighted.value(), kClusters, lit_str("weighted_clusters.clusters is required"));
            if (!w_clusters) return core::make_unexpected(w_clusters.error());
            auto arr_ok = expect_array(w_clusters.value(),
                                       lit_str("weighted_clusters.clusters must be an "
                                               "array"));
            if (!arr_ok) return core::make_unexpected(arr_ok.error());
            const JsonNode& arr = doc_.at(w_clusters.value());
            if (arr.child_count == 0u)
                return missing(arr.span, lit_str("weighted_clusters.clusters must not be empty"));
            if (arr.child_count > kMaxEnvoyWeightedClusters)
                return unsupported(
                    arr.span, lit_str("more than 16 weighted clusters per route are unsupported"));

            WeightedClusterEntry* entries =
                doc_.aux_alloc<WeightedClusterEntry>(range_int{arr.child_count}.value());
            if (entries == nullptr)
                return frontend_error(FrontendError::OutOfMemory,
                                      arr.span,
                                      lit_str("weighted cluster pool exhausted"));
            i64 idx = 0;
            i64 weight_sum = 0;
            for (auto child = range_int{arr.first_child}; child != kJsonNoNode;
                 child = range_int{doc_.at(child.to<unsigned>()).next_sibling}) {
                const auto entry_node = child.to<unsigned>();
                auto e_ok =
                    expect_object(entry_node, lit_str("weighted cluster entry must be an object"));
                if (!e_ok) return e_ok;
                const Field allowed_e[] = {kName, kWeight};
                if (auto r = reject_unknown(entry_node, allowed_e, 2u); !r) return r;

                auto cname =
                    required(entry_node, kName, lit_str("weighted cluster entry name is required"));
                if (!cname) return core::make_unexpected(cname.error());
                auto cname_text =
                    name_string(cname.value(),
                                false,
                                lit_str("weighted cluster name must be a non-empty string"));
                if (!cname_text) return core::make_unexpected(cname_text.error());

                auto weight_node = required(
                    entry_node, kWeight, lit_str("weighted cluster entry weight is required"));
                if (!weight_node) return core::make_unexpected(weight_node.error());
                decltype(doc_.root) weight_val = 0;
                if (!json_u32(doc_.at(weight_node.value()), &weight_val) || weight_val > 65535u)
                    return invalid(doc_.at(weight_node.value()).span,
                                   lit_str("weighted cluster weight must be in 0..65535"));

                u16 weight_u16 = 0;
                if (!range_int{weight_val}.to(&weight_u16))
                    return invalid(doc_.at(weight_node.value()).span,
                                   lit_str("weighted cluster weight must be in 0..65535"));
                entries[idx].name = cname_text.value();
                entries[idx].name_span = doc_.at(cname.value()).span;
                entries[idx].weight = weight_u16;
                entries[idx].span = doc_.at(entry_node).span;
                if (!try_add_to(&weight_sum, range_int{weight_val}.value()))
                    return invalid(arr.span, lit_str("weighted cluster total weight overflow"));
                if (!try_add_to(&idx, 1))
                    return invalid(arr.span, lit_str("weighted cluster index overflow"));
            }
            if (weight_sum == 0)
                return invalid(arr.span,
                               lit_str("weighted_clusters must have at least one positive weight"));

            auto total_weight = optional(weighted.value(), kTotalWeight);
            if (!total_weight) return core::make_unexpected(total_weight.error());
            if (total_weight.value() != kJsonNoNode) {
                decltype(doc_.root) tw = 0;
                if (!json_u32(doc_.at(total_weight.value()), &tw) || tw == 0u)
                    return invalid(doc_.at(total_weight.value()).span,
                                   lit_str("total_weight must be a positive integer"));
            }
            out->weighted_clusters = entries;
            out->weighted_clusters_len = idx;
        }

        auto prefix_rewrite = optional(node, kPrefixRewrite);
        if (!prefix_rewrite) return core::make_unexpected(prefix_rewrite.error());
        if (prefix_rewrite.value() != kJsonNoNode) {
            auto text =
                plain_string(prefix_rewrite.value(), lit_str("prefix_rewrite must be a string"));
            if (!text) return core::make_unexpected(text.error());
            const Span span = doc_.at(prefix_rewrite.value()).span;
            if (text.value().len == 0u || text.value().ptr[0] != '/')
                return unsupported(span, lit_str("prefix_rewrite must start with \"/\""));
            if (text.value().len > kMaxEnvoyRewriteLen)
                return unsupported(span, lit_str("prefix_rewrite exceeds 128 bytes"));
            for (const char *p = text.value().ptr, *e = p + text.value().len.value(); p != e; ++p) {
                if (!route_match_byte_ok(*p))
                    return unsupported(
                        span,
                        lit_str("prefix_rewrite must be printable ASCII excluding ?, #, and %"));
            }
            out->prefix_rewrite = text.value();
            out->prefix_rewrite_span = span;
        }

        auto host_rewrite = optional(node, kHostRewriteLiteral);
        if (!host_rewrite) return core::make_unexpected(host_rewrite.error());
        if (host_rewrite.value() != kJsonNoNode) {
            auto text = plain_string(host_rewrite.value(),
                                     lit_str("host_rewrite_literal must be a string"));
            if (!text) return core::make_unexpected(text.error());
            const Span span = doc_.at(host_rewrite.value()).span;
            if (text.value().len == 0u || text.value().len > kMaxEnvoyHostLen)
                return invalid(span,
                               lit_str("host_rewrite_literal must be a non-empty string up to 253 "
                                       "bytes"));
            for (const char *p = text.value().ptr, *e = p + text.value().len.value(); p != e; ++p) {
                const auto b = byte_value(*p);
                if (b < 0x21u || b > 0x7eu || *p == '"' || *p == '\\')
                    return unsupported(span,
                                       lit_str("host_rewrite_literal contains unsupported bytes"));
            }
            out->host_rewrite_literal = text.value();
            out->host_rewrite_literal_span = span;
        }

        auto timeout = optional(node, kTimeout);
        if (!timeout) return core::make_unexpected(timeout.error());
        if (timeout.value() != kJsonNoNode) {
            if (auto r = parse_duration(timeout.value(), &out->timeout, /*allow_zero=*/true); !r)
                return r;
            out->timeout_present = true;
        }
        return true;
    }

    FrontendResult<bool> parse_direct_response_action(u32 node, RouteAction* out) {
        auto ok = expect_object(node, lit_str("direct_response must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kStatus, kBody};
        if (auto r = reject_unknown(node, allowed, 2u); !r) return r;
        out->kind = RouteActionKind::DirectResponse;
        out->span = doc_.at(node).span;
        out->direct_response.span = doc_.at(node).span;

        auto status = required(node, kStatus, lit_str("direct_response status is required"));
        if (!status) return core::make_unexpected(status.error());
        u32 status_value = 0;
        if (!json_u32(doc_.at(status.value()), &status_value))
            return invalid(doc_.at(status.value()).span,
                           lit_str("direct_response status must be a non-negative integer"));
        // Envoy v3 at the v1.39.1 tag: `DirectResponseAction.status`
        // (api/envoy/config/route/v3/route_components.proto:1968-1969)
        // carries `(validate.rules).uint32 = {lt: 600 gte: 200}`, so the
        // valid range is 200..599, not 100..599 (Codex round-12 review).
        if (status_value < 200u || status_value > 599u)
            return invalid(doc_.at(status.value()).span,
                           lit_str("direct_response status must be in 200..599"));
        out->direct_response.status = static_cast<u16>(status_value);

        auto body = optional(node, kBody);
        if (!body) return core::make_unexpected(body.error());
        if (body.value() != kJsonNoNode) {
            ok = expect_object(body.value(), lit_str("direct_response body must be an object"));
            if (!ok) return ok;
            const Field allowed_body[] = {kInlineString};
            if (auto r = reject_unknown(body.value(), allowed_body, 1u); !r) return r;
            auto inline_string =
                required(body.value(), kInlineString, lit_str("body inline_string is required"));
            if (!inline_string) return core::make_unexpected(inline_string.error());
            auto text =
                plain_string(inline_string.value(), lit_str("inline_string must be a string"));
            if (!text) return core::make_unexpected(text.error());
            if (text.value().len > 4096u)
                return unsupported(doc_.at(inline_string.value()).span,
                                   lit_str("inline_string exceeds 4096 bytes"));
            out->direct_response.has_body = true;
            out->direct_response.inline_string = text.value();
        }
        return true;
    }

    FrontendResult<bool> parse_redirect_action(u32 node, RouteAction* out) {
        auto ok = expect_object(node, lit_str("redirect must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kPathRedirect,
                                 kHostRedirect,
                                 kPrefixRewrite,
                                 kHttpsRedirect,
                                 kStripQuery,
                                 kResponseCode};
        if (auto r = reject_unknown(node, allowed, 6u); !r) return r;
        out->kind = RouteActionKind::Redirect;
        out->span = doc_.at(node).span;
        out->redirect.span = doc_.at(node).span;

        auto path_redirect = optional(node, kPathRedirect);
        if (!path_redirect) return core::make_unexpected(path_redirect.error());
        auto prefix_rewrite = optional(node, kPrefixRewrite);
        if (!prefix_rewrite) return core::make_unexpected(prefix_rewrite.error());
        if (path_redirect.value() != kJsonNoNode && prefix_rewrite.value() != kJsonNoNode)
            return invalid(doc_.at(prefix_rewrite.value()).span,
                           lit_str("redirect cannot set both path_redirect and prefix_rewrite"));

        if (path_redirect.value() != kJsonNoNode) {
            auto text =
                plain_string(path_redirect.value(), lit_str("path_redirect must be a string"));
            if (!text) return core::make_unexpected(text.error());
            out->redirect.path_redirect = text.value();
        }

        if (prefix_rewrite.value() != kJsonNoNode) {
            auto text =
                plain_string(prefix_rewrite.value(), lit_str("prefix_rewrite must be a string"));
            if (!text) return core::make_unexpected(text.error());
            if (text.value().len > kMaxEnvoyRewriteLen)
                return unsupported(doc_.at(prefix_rewrite.value()).span,
                                   lit_str("prefix_rewrite exceeds 128 bytes"));
            out->redirect.prefix_rewrite = text.value();
        }

        auto host_redirect = optional(node, kHostRedirect);
        if (!host_redirect) return core::make_unexpected(host_redirect.error());
        if (host_redirect.value() != kJsonNoNode) {
            auto text =
                plain_string(host_redirect.value(), lit_str("host_redirect must be a string"));
            if (!text) return core::make_unexpected(text.error());
            out->redirect.host_redirect = text.value();
        }

        auto https_redirect = optional(node, kHttpsRedirect);
        if (!https_redirect) return core::make_unexpected(https_redirect.error());
        if (https_redirect.value() != kJsonNoNode) {
            const JsonNode& hnode = doc_.at(https_redirect.value());
            if (hnode.kind != JsonKind::Bool)
                return invalid(hnode.span, lit_str("https_redirect must be a boolean"));
            out->redirect.https_redirect = hnode.bool_value;
        }

        auto strip_query = optional(node, kStripQuery);
        if (!strip_query) return core::make_unexpected(strip_query.error());
        if (strip_query.value() != kJsonNoNode) {
            const JsonNode& snode = doc_.at(strip_query.value());
            if (snode.kind != JsonKind::Bool)
                return invalid(snode.span, lit_str("strip_query must be a boolean"));
            out->redirect.strip_query = snode.bool_value;
        }

        // `response_code` is optional: proto3 JSON omits a field left at its
        // enum's zero value, and `RedirectResponseCode`'s zero value is
        // `MOVED_PERMANENTLY` (301) (envoy.config.route.v3.RedirectAction).
        // An omitted field is therefore a valid, fully-specified redirect,
        // not a missing one.
        auto response_code = optional(node, kResponseCode);
        if (!response_code) return core::make_unexpected(response_code.error());
        u16 mapped = 301u;
        if (response_code.value() != kJsonNoNode) {
            auto code_text =
                plain_string(response_code.value(), lit_str("response_code must be a string"));
            if (!code_text) return core::make_unexpected(code_text.error());
            if (code_text.value().eq(lit_str("MOVED_PERMANENTLY"))) {
                mapped = 301u;
            } else if (code_text.value().eq(lit_str("FOUND"))) {
                mapped = 302u;
            } else if (code_text.value().eq(lit_str("SEE_OTHER"))) {
                mapped = 303u;
            } else if (code_text.value().eq(lit_str("TEMPORARY_REDIRECT"))) {
                mapped = 307u;
            } else if (code_text.value().eq(lit_str("PERMANENT_REDIRECT"))) {
                mapped = 308u;
            } else {
                return unsupported(doc_.at(response_code.value()).span,
                                   lit_str("response_code must be one of MOVED_PERMANENTLY, FOUND, "
                                           "SEE_OTHER, TEMPORARY_REDIRECT, PERMANENT_REDIRECT"));
            }
        }
        out->redirect.response_code = mapped;
        return true;
    }

    FrontendResult<bool> parse_cluster(u32 node, Cluster* out) {
        auto ok = expect_object(node, lit_str("cluster must be an object"));
        if (!ok) return ok;
        const Field allowed[] = {kName, kType, kConnectTimeout, kLoadAssignment, kLbPolicy};
        if (auto r = reject_unknown(node, allowed, 5u); !r) return r;
        if (auto r = default_enum(node,
                                  kLbPolicy,
                                  lit_str("ROUND_ROBIN"),
                                  lit_str("lb_policy must be ROUND_ROBIN or integer 0"));
            !r)
            return r;
        out->span = doc_.at(node).span;

        auto name = required(node, kName, lit_str("cluster name is required"));
        if (!name) return core::make_unexpected(name.error());
        auto text =
            name_string(name.value(), false, lit_str("cluster name must be a non-empty string"));
        if (!text) return core::make_unexpected(text.error());
        out->name = text.value();
        out->name_span = doc_.at(name.value()).span;

        auto type = optional(node, kType);
        if (!type) return core::make_unexpected(type.error());
        if (type.value() != kJsonNoNode) {
            auto type_text = plain_string(type.value(), lit_str("cluster type must be a string"));
            if (!type_text) return core::make_unexpected(type_text.error());
            if (!type_text.value().eq(lit_str("STATIC")))
                return unsupported(doc_.at(type.value()).span,
                                   lit_str("only STATIC clusters are supported"));
            out->type_present = true;
            out->type_span = doc_.at(type.value()).span;
        }

        auto timeout =
            required(node, kConnectTimeout, lit_str("cluster connect_timeout is required"));
        if (!timeout) return core::make_unexpected(timeout.error());
        if (auto r = parse_duration(timeout.value(), &out->connect_timeout, /*allow_zero=*/false);
            !r)
            return r;

        auto assignment =
            required(node, kLoadAssignment, lit_str("cluster load_assignment is required"));
        if (!assignment) return core::make_unexpected(assignment.error());
        ok = expect_object(assignment.value(), lit_str("load_assignment must be an object"));
        if (!ok) return ok;
        const Field allowed_assignment[] = {kClusterName, kEndpoints};
        if (auto r = reject_unknown(assignment.value(), allowed_assignment, 2u); !r) return r;

        // ClusterLoadAssignment.cluster_name has `(validate.rules).string =
        // {min_len: 1}` in the v3 API (config/endpoint/v3/endpoint.proto), so
        // an omitted (empty-default) value fails Envoy's own validation; it
        // is required here too, not merely checked when present.
        auto assignment_name = required(
            assignment.value(), kClusterName, lit_str("load_assignment.cluster_name is required"));
        if (!assignment_name) return core::make_unexpected(assignment_name.error());
        auto name_text =
            name_string(assignment_name.value(),
                        false,
                        lit_str("load_assignment.cluster_name must be a non-empty string"));
        if (!name_text) return core::make_unexpected(name_text.error());
        if (!name_text.value().eq(out->name))
            return invalid(doc_.at(assignment_name.value()).span,
                           lit_str("load_assignment.cluster_name must equal the cluster name"));
        out->load_assignment_name_present = true;
        out->load_assignment_name = name_text.value();
        out->load_assignment_name_span = doc_.at(assignment_name.value()).span;

        auto endpoints = required(
            assignment.value(), kEndpoints, lit_str("load_assignment.endpoints is required"));
        if (!endpoints) return core::make_unexpected(endpoints.error());
        auto ep_arr_ok = expect_array(endpoints.value(), lit_str("expected a JSON array"));
        if (!ep_arr_ok) return core::make_unexpected(ep_arr_ok.error());
        const JsonNode& localities = doc_.at(endpoints.value());
        if (localities.child_count == 0u)
            return missing(localities.span, lit_str("at least one endpoint is required"));

        // Collect endpoints across localities up to kMaxEnvoyEndpointsPerCluster.
        Endpoint parsed_endpoints[kMaxEnvoyEndpointsPerCluster]{};
        i64 ep_count = 0;
        for (auto loc_child = range_int{localities.first_child}; loc_child != kJsonNoNode;
             loc_child = range_int{doc_.at(loc_child.to<unsigned>()).next_sibling}) {
            const auto loc_node = loc_child.to<unsigned>();
            ok = expect_object(loc_node, lit_str("locality endpoints must be an object"));
            if (!ok) return ok;
            const Field allowed_locality[] = {kLbEndpoints};
            if (auto r = reject_unknown(loc_node, allowed_locality, 1u); !r) return r;

            auto lb_endpoints =
                required(loc_node, kLbEndpoints, lit_str("lb_endpoints is required"));
            if (!lb_endpoints) return core::make_unexpected(lb_endpoints.error());
            auto lb_arr_ok = expect_array(lb_endpoints.value(), lit_str("expected a JSON array"));
            if (!lb_arr_ok) return core::make_unexpected(lb_arr_ok.error());
            const JsonNode& lb_arr = doc_.at(lb_endpoints.value());
            if (lb_arr.child_count == 0u)
                return missing(lb_arr.span, lit_str("at least one endpoint is required"));

            for (auto lb_child = range_int{lb_arr.first_child}; lb_child != kJsonNoNode;
                 lb_child = range_int{doc_.at(lb_child.to<unsigned>()).next_sibling}) {
                const auto lb_node = lb_child.to<unsigned>();
                if (ep_count >= kMaxEnvoyEndpointsPerCluster)
                    return unsupported(doc_.at(lb_node).span,
                                       lit_str("more than 16 endpoints per cluster are "
                                               "unsupported"));
                ok = expect_object(lb_node, lit_str("lb endpoint must be an object"));
                if (!ok) return ok;
                const Field allowed_lb[] = {kEndpoint, kLoadBalancingWeight};
                if (auto r = reject_unknown(lb_node, allowed_lb, 2u); !r) return r;

                auto endpoint =
                    required(lb_node, kEndpoint, lit_str("lb endpoint endpoint is required"));
                if (!endpoint) return core::make_unexpected(endpoint.error());
                ok = expect_object(endpoint.value(), lit_str("endpoint must be an object"));
                if (!ok) return ok;
                const Field allowed_endpoint[] = {kAddress};
                if (auto r = reject_unknown(endpoint.value(), allowed_endpoint, 1u); !r) return r;

                Endpoint ep{};
                ep.span = doc_.at(endpoint.value()).span;
                auto address =
                    required(endpoint.value(), kAddress, lit_str("endpoint address is required"));
                if (!address) return core::make_unexpected(address.error());
                if (auto r = parse_socket_address(address.value(), &ep.address); !r) return r;

                auto lb_weight = optional(lb_node, kLoadBalancingWeight);
                if (!lb_weight) return core::make_unexpected(lb_weight.error());
                if (lb_weight.value() != kJsonNoNode) {
                    decltype(doc_.root) w = 0;
                    if (!json_u32(doc_.at(lb_weight.value()), &w) || w == 0u || w > 65535u)
                        return invalid(doc_.at(lb_weight.value()).span,
                                       lit_str("load_balancing_weight must be in 1..65535"));
                    u16 w16 = 0;
                    if (!range_int{w}.to(&w16))
                        return invalid(doc_.at(lb_weight.value()).span,
                                       lit_str("load_balancing_weight must be in 1..65535"));
                    ep.weight = w16;
                }

                ::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster> ep_ri;
                if (!ep_ri.try_set(ep_count))
                    return invalid(lb_arr.span, lit_str("endpoint count overflow"));
                parsed_endpoints[ep_ri.index()] = ep;
                if (!try_add_to(&ep_count, 1))
                    return invalid(lb_arr.span, lit_str("endpoint count overflow"));
            }
        }
        if (ep_count == 0)
            return missing(localities.span, lit_str("at least one endpoint is required"));

        Endpoint* stored = doc_.aux_alloc<Endpoint>(ep_count);
        if (stored == nullptr)
            return frontend_error(
                FrontendError::OutOfMemory, localities.span, lit_str("endpoint pool exhausted"));
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> i; i < ep_count; ++i) {
            stored[i.index()] = parsed_endpoints[i.index()];
        }
        out->endpoint = stored[0];
        out->endpoints = stored;
        out->endpoints_len = ep_count;
        return true;
    }

    JsonDocument& doc_;
};

}  // namespace

FrontendResult<Bootstrap> parse_bootstrap_json(Str source, JsonDocument& doc) {
    auto root = parse_json(source, doc);
    if (!root) return core::make_unexpected(root.error());
    doc.reset_aux();
    return Parser(doc).run();
}

}  // namespace rut::envoy
