#include "rut/envoy/converter.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/route_host.h"
#include "safecpp/checked_index_range.h"

// Codex round-6 review (P1): only `LexedTokens::kMaxTokens` is used from this
// header, to size this file's own conservative token-count estimate below
// against the actual budget `rut`'s frontend lexer enforces. This is a
// header-only constant (`static constexpr` inside `LexedTokens`); it adds no
// link-time dependency on `rut_compiler` -- `rut_envoy`/`rut-envoy-convert`
// deliberately link no Rut grammar or lowering library (see the CMake
// comment above the `rut_envoy` target and `src/envoy/main.cc`'s header
// comment), and this include preserves that.
#include "rut/compiler/lexer.h"

namespace rut::envoy {
namespace {

auto invalid(Span span, Str detail) {
    return frontend_error(FrontendError::UnexpectedToken, span, detail);
}

auto unsupported(Span span, Str detail) {
    return frontend_error(FrontendError::UnsupportedSyntax, span, detail);
}

auto out_of_memory(Span span, Str detail) {
    return frontend_error(FrontendError::OutOfMemory, span, detail);
}

auto too_many_tokens(Span span, Str detail) {
    return frontend_error(FrontendError::TooManyTokens, span, detail);
}

// PR #692 round-4 review: `validate` below must not trust that `model` came
// from `parse_bootstrap_json` — the public explicit-capabilities overload
// accepts a caller-built `Bootstrap`, and `RouterFilter::name`/
// `has_typed_config` are public fields a caller can set to anything (e.g.
// copy a parsed model and retarget the router filter at
// "envoy.filters.http.lua", or clear `has_typed_config`). The parser itself
// re-checks this name against the same literal (src/envoy/parser.cc,
// `parse_router_filter`) before ever producing a model, so this mirrors that
// check rather than duplicating new policy.
constexpr Str kRouterFilterName = lit_str("envoy.filters.http.router");

// PR #692 round-5 review: the same forgery is possible one level up.
// `FilterChain::filter_name` is a public field a caller can retarget at
// another network filter (e.g. "envoy.filters.network.tcp_proxy") while
// leaving the nested `hcm` populated as if it were still behind the HTTP
// connection manager, and `HttpConnectionManager::type_url_span` — the only
// evidence the model records that `parse_hcm`'s `expect_type_url` ever
// checked the typed_config's `@type` against the v3 HttpConnectionManager
// type — defaults to the zero `Span{}` on a hand-built model that never ran
// that check. The parser re-checks the filter name against the same literal
// (src/envoy/parser.cc, `parse_filter_chain`) before ever producing a model,
// so this mirrors that check plus the round-4 router pattern rather than
// duplicating new policy.
constexpr Str kNetworkFilterName = lit_str("envoy.filters.network.http_connection_manager");

// Recorded verbatim from the pinned Envoy oracle transcript
// (tests/fixtures/envoy_oracle_milestone_s.inc, `kEnvoyOracle_connect_failure_downstream`):
// 98 bytes, `content-length: 98`.
static constexpr char kEnvoyConnectFailureBody[] =
    "upstream connect error or disconnect/reset before headers. reset reason: remote connection "
    "failure";

// Minimal bounded text writer, copied from rut::nginx's converter Writer
// (src/nginx/converter.cc) rather than shared, so this frontend does not
// depend on the nginx frontend.
class Writer {
public:
    explicit Writer(RutSource& output) : output_(output) {}

    bool put_lit(const char* text, size_t len) {
        decltype(output_.len) end = 0;
        if (add_overflow(output_.len, len, &end) || end >= RutSource::kCapacity) return false;
        if (len != 0) __builtin_memcpy(output_.data + output_.len, text, len);
        output_.len = end;
        return true;
    }

    bool put_cstr(const char* text) { return put_lit(text, __builtin_strlen(text)); }

    // Writes `text` into a RUT string literal body, escaping `\` and `"`.
    // Defense in depth only: `validate()` below now rejects both bytes in
    // every route match value it lowers through this function (Codex P2 on
    // PR #695 round 4 -- the RUT lexer never decodes a `\`-escape, so
    // inserting one here would change the runtime string's byte content
    // instead of preserving it), so neither branch should be reachable from
    // that call site today. Kept because `put_escaped` is a small, general
    // "make text literal-safe" helper, not one hand-tuned to its current
    // only caller's already-validated input.
    bool put_escaped(Str text) {
        if (text.len == 0) return true;
        for (const char *p = text.ptr, *end = p + text.len.value(); p != end; ++p) {
            const char c = *p;
            if ((c == '"' || c == '\\') && !put_lit("\\", 1)) return false;
            if (!put_lit(&c, 1)) return false;
        }
        return true;
    }

    bool put_u16(u16 value) {
        char digits[5];
        char* const end = digits + sizeof(digits);
        char* cursor = end;
        auto remaining = range_int{value};
        do {
            *--cursor =
                (range_constant<'0'>() + bounded_remainder<10>(remaining.to_u64())).to<char>();
            remaining = remaining.divided_by<10>();
        } while (remaining != 0);
        size_t length = 0;
        return !add_overflow(end - cursor, 0, &length) && put_lit(cursor, length);
    }

    bool put_i64(i64 value) {
        if (value < 0) return false;
        char digits[20];
        char* const end = digits + sizeof(digits);
        char* cursor = end;
        range_int<0, __int128_t{INT64_MAX} + 1> remaining;
        if (!remaining.try_set(value)) return false;
        do {
            *--cursor =
                (range_constant<'0'>() + bounded_remainder<10>(remaining.to_u64())).to<char>();
            remaining = remaining.divided_by<10>();
        } while (remaining != 0);
        size_t length = 0;
        return !add_overflow(end - cursor, 0, &length) && put_lit(cursor, length);
    }

    bool put_hex_u16(u16 value) {
        static constexpr char kHex[] = "0123456789abcdef";
        char digits[4];
        char* const end = digits + sizeof(digits);
        char* cursor = end;
        auto remaining = range_int{value};
        do {
            *--cursor = kHex[bounded_remainder<16>(remaining.to_u64()).index()];
            remaining = remaining.divided_by<16>();
        } while (remaining != 0);
        size_t length = 0;
        return !add_overflow(end - cursor, 0, &length) && put_lit(cursor, length);
    }

    bool put_ipv4_host(u32 address) {
        const u8 octets[] = {
            bounded_remainder<256>(shift_right_bits<24>(address)).to<u8>(),
            bounded_remainder<256>(shift_right_bits<16>(address)).to<u8>(),
            bounded_remainder<256>(shift_right_bits<8>(address)).to<u8>(),
            bounded_remainder<256>(address).to<u8>(),
        };
        for (const u8* octet = octets; octet != octets + sizeof(octets); ++octet) {
            if (octet != octets && !put_lit(".", 1)) return false;
            if (!put_u16(*octet)) return false;
        }
        return true;
    }

    bool put_ipv6_canonical(const u8 bytes[16]) {
        u16 words[8]{};
        for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
            i64 hi_idx = 0;
            i64 lo_idx = 0;
            ::safecpp::range_int<0, 16> hi_ri;
            ::safecpp::range_int<0, 16> lo_ri;
            if (mul_overflow(i.value(), 2, &hi_idx) || add_overflow(hi_idx, 1, &lo_idx) ||
                !hi_ri.try_set(hi_idx) || !lo_ri.try_set(lo_idx))
                return false;
            const i64 hi = range_int{bytes[hi_ri.index()]}.value();
            const i64 lo = range_int{bytes[lo_ri.index()]}.value();
            i64 combined = 0;
            if (mul_overflow(hi, 256, &combined) || !try_add_to(&combined, lo)) return false;
            u16 w16 = 0;
            if (!range_int{combined}.to(&w16)) return false;
            words[i.index()] = w16;
        }
        // RFC 5952: compress the longest run of >= 2 zero 16-bit groups.
        i64 best_start = -1;
        i64 best_len = 0;
        i64 cur_start = -1;
        i64 cur_len = 0;
        for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
            if (words[i.index()] == 0u) {
                if (cur_start < 0) {
                    cur_start = i.value();
                    cur_len = 1;
                } else if (!try_add_to(&cur_len, 1)) {
                    return false;
                }
                if (cur_len > best_len) {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_start = -1;
                cur_len = 0;
            }
        }
        if (best_len < 2) {
            best_start = -1;
            best_len = 0;
        }
        i64 best_end = -1;
        if (best_start >= 0 && add_overflow(best_start, best_len, &best_end)) return false;

        for (::safecpp::range_int<0, 9> i; i < 8;) {
            if (best_start >= 0 && i.value() == best_start) {
                if (!put_lit("::", 2)) return false;
                if (!i.try_set(best_end)) return false;
                continue;
            }
            if (i.value() > 0 && !(best_start >= 0 && i.value() == best_end)) {
                if (!put_lit(":", 1)) return false;
            }
            if (!put_hex_u16(words[i.index()])) return false;
            ++i;
        }
        return true;
    }

    bool put_socket_addr_host_port(const SocketAddress& addr) {
        if (addr.is_ipv6) {
            return put_lit("[", 1) && put_ipv6_canonical(addr.ipv6_bytes) && put_lit("]:", 2) &&
                   put_u16(addr.port);
        }
        return put_ipv4_host(addr.ipv4_host) && put_lit(":", 1) && put_u16(addr.port);
    }

private:
    RutSource& output_;
};

bool is_ipv6_wildcard(const u8 bytes[16]) {
    for (const auto i : ::safecpp::checked_index_range<16>::constant<16>()) {
        if (bytes[i.index()] != 0u) return false;
    }
    return true;
}

bool socket_address_eq(const SocketAddress& a, const SocketAddress& b) {
    if (a.is_ipv6 != b.is_ipv6 || a.port != b.port) return false;
    if (a.is_ipv6) return __builtin_memcmp(a.ipv6_bytes, b.ipv6_bytes, 16) == 0;
    return a.ipv4_host == b.ipv4_host;
}

void cluster_endpoints(const Cluster& cluster, const Endpoint** out_ptr, i64* out_len) {
    if (cluster.endpoints != nullptr && cluster.endpoints_len > 0) {
        *out_ptr = cluster.endpoints;
        *out_len = cluster.endpoints_len;
    } else {
        *out_ptr = &cluster.endpoint;
        *out_len = 1;
    }
}

// The Envoy "no route" 404 (docs/envoy-converter.md, "Routing"): empty body,
// lowercase header names, the date/server/length-only layout. Fixed shape;
// nothing from the model is emitted here beyond what the grammar requires.
bool put_unmatched(Writer& w) {
    return w.put_cstr(
        "unmatched { return local_response({\n"
        "  version: .http11, status: 404, reason: \"Not Found\", server: \"envoy\",\n"
        "  date: .current, connection: .request, connection_header: .closeOnly,\n"
        "  header_names: .lowercase, header_order: .dateServerLength,\n"
        "  head_mode: .suppressBody, body: b\"\"\n"
        "}) }\n");
}

// One `route exact "<node_text>" { return local_response(...) }` — the same
// fixed 404 shape as `put_unmatched`. NOT CURRENTLY CALLED: `build_node_plan`
// (below) used to request this whenever a node's own prefix action never
// matched its literal node path, but its ANY-method strict local-response
// admission cannot serve every method Envoy's real no-route 404 would
// (Codex P1: TRACE/CONNECT close the connection instead), so lowering fails
// closed for that shape instead (see the algorithm doc comment, "Remainder").
// Kept for the day an all-method local_response surface makes it usable
// again.
bool put_route_exact_404(Writer& w, Str node_text) {
    if (!w.put_cstr("route exact \"") || !w.put_escaped(node_text) || !w.put_cstr("\" {\n"))
        return false;
    return w.put_cstr(
        "    return local_response({\n"
        "        version: .http11, status: 404, reason: \"Not Found\", server: \"envoy\",\n"
        "        date: .current, connection: .request, connection_header: .closeOnly,\n"
        "        header_names: .lowercase, header_order: .dateServerLength,\n"
        "        head_mode: .suppressBody, body: b\"\"\n"
        "    })\n"
        "}\n");
}

bool route_uses_envoy_h1_policy(const Route& route, const Bootstrap& model);

bool put_upstream_name(Writer& w, i64 cluster_index, i64 weighted_upstream_id) {
    if (weighted_upstream_id >= 0) {
        return w.put_cstr("envoy_weighted_") && w.put_i64(weighted_upstream_id);
    }
    return w.put_cstr("envoy_cluster_") && w.put_i64(cluster_index);
}

bool put_envoy_response_and_failure_policies(Writer& w, bool include_head_mode) {
    if (!w.put_cstr("        response_policy: {\n"
                    "            version: .http11,\n"
                    "            framing: .contentLength,\n"
                    "            connection: .request,\n"))
        return false;
    if (include_head_mode && !w.put_cstr("            head_mode: .suppressBody,\n")) return false;
    if (!w.put_cstr("            header_order: .upstream,\n"
                    "            header_names: .lowercase,\n"
                    "            connection_header: .closeOnly,\n"
                    "            status_reason: .canonical,\n"
                    "            server: \"envoy\",\n"
                    "            date: .preserveOrCurrent,\n"
                    "            hide_headers: []\n"
                    "        },\n"
                    "        failure_policy: {\n"
                    "            version: .http11,\n"
                    "            status: 503,\n"
                    "            reason: \"Service Unavailable\",\n"
                    "            content_type: \"text/plain\",\n"
                    "            server: \"envoy\",\n"
                    "            date: .current,\n"
                    "            connection: .request,\n"
                    "            connection_header: .closeOnly,\n"
                    "            header_names: .lowercase,\n"
                    "            header_order: .lengthTypeDateServer,\n"))
        return false;
    if (include_head_mode && !w.put_cstr("            head_mode: .suppressBody,\n")) return false;
    return w.put_cstr("            body: b\"") && w.put_cstr(kEnvoyConnectFailureBody) &&
           w.put_cstr("\"\n        }\n    )\n");
}

// The `forward(envoy_cluster_<cluster_index>, ...)` call body shared by every
// node's arms and by PR1's single-route milestone-S golden. Byte-identical to
// PR1's `put_forward_route` kwargs except for the upstream identifier;
// `include_head_mode` is true only for the HEAD variant of a node's body.
bool put_forward_call(Writer& w,
                      i64 cluster_index,
                      i64 weighted_upstream_id,
                      const Route& route,
                      const Bootstrap& model,
                      bool include_head_mode) {
    const RouteAction& action = route.action;
    // prefix_rewrite combines target_transform (mode: .rawPrefix) with the
    // Envoy H1 request/response/failure policies (without head_mode, which
    // analyze.cc forbids alongside target_transform).
    if (action.prefix_rewrite.len > 0u) {
        const Str strip =
            route.match.kind == RouteMatchKind::Prefix ? route.match.prefix : route.match.path;
        if (!w.put_cstr("    return forward(") ||
            !put_upstream_name(w, cluster_index, weighted_upstream_id) ||
            !w.put_cstr(", load_balance: .roundRobin, target_transform: {\n"
                        "        strip_prefix: \"") ||
            !w.put_escaped(strip) || !w.put_cstr("\", replace_prefix: \"") ||
            !w.put_escaped(action.prefix_rewrite) ||
            !w.put_cstr("\", mode: .rawPrefix\n"
                        "        },\n"
                        "        request_policy: {\n"
                        "            version: .http11,\n"
                        "            host: .preserve,\n"
                        "            connection: .omit,\n"
                        "            header_names: .lowercase,\n"
                        "            forwarded_proto: .http,\n"
                        "            strip_headers: [.connection, .keepAlive, .te, .expect, "
                        ".upgrade, .proxyConnection]\n"
                        "        },\n"))
            return false;
        return put_envoy_response_and_failure_policies(w, false);
    }
    // host_rewrite_literal uses set_header: { "Host": "..." } (mutually
    // exclusive with request_policy in Rut's parser) while retaining the Envoy
    // H1 response_policy and 503 failure_policy.
    if (action.host_rewrite_literal.len > 0u) {
        if (!w.put_cstr("    return forward(") ||
            !put_upstream_name(w, cluster_index, weighted_upstream_id) ||
            !w.put_cstr(", load_balance: .roundRobin, set_header: {\n"
                        "        \"Host\": \"") ||
            !w.put_escaped(action.host_rewrite_literal) || !w.put_cstr("\"\n        },\n"))
            return false;
        return put_envoy_response_and_failure_policies(w, false);
    }
    if (!route_uses_envoy_h1_policy(route, model)) {
        return w.put_cstr("    return forward(") &&
               put_upstream_name(w, cluster_index, weighted_upstream_id) &&
               w.put_cstr(", load_balance: .roundRobin)\n");
    }
    if (!w.put_cstr("    return forward(")) return false;
    if (!put_upstream_name(w, cluster_index, weighted_upstream_id)) return false;
    if (!w.put_cstr(", load_balance: .roundRobin, request_policy: {\n"
                    "            version: .http11,\n"
                    "            host: .preserve,\n"
                    "            connection: .omit,\n"
                    "            header_names: .lowercase,\n"
                    "            forwarded_proto: .http,\n"
                    "            strip_headers: [.connection, .keepAlive, .te, .expect, "
                    ".upgrade, .proxyConnection]\n"
                    "        },\n"))
        return false;
    return put_envoy_response_and_failure_policies(w, include_head_mode);
}

bool put_direct_response_call(Writer& w, const DirectResponse& dr) {
    if (!w.put_cstr("    return response(") || !w.put_u16(dr.status) || !w.put_cstr(", body: \""))
        return false;
    if (dr.has_body && dr.inline_string.len > 0u) {
        if (!w.put_escaped(dr.inline_string)) return false;
    }
    return w.put_cstr("\")\n");
}

bool put_redirect_call(Writer& w, const Redirect& redir, Str /*vhost_domain*/) {
    const u16 code = redir.response_code == 0u ? 301u : redir.response_code;
    // Lower static absolute redirects (host_redirect + path_redirect +
    // strip_query: true, validated in validate_vhost_routes) via explicit
    // response(code, headers: { "Location": "..." }, body: ""). Rut's
    // redirect({...}) builtin requires GET + Connection: close and appends the
    // listener port, so it is never emitted here.
    const bool needs_leading_slash =
        redir.path_redirect.len > 0u && redir.path_redirect.ptr[0] != '/';
    return w.put_cstr("    return response(") && w.put_u16(code) &&
           w.put_cstr(", headers: { \"Location\": \"") &&
           w.put_cstr(redir.https_redirect ? "https://" : "http://") &&
           w.put_escaped(redir.host_redirect) && (!needs_leading_slash || w.put_cstr("/")) &&
           w.put_escaped(redir.path_redirect) && w.put_cstr("\" }, body: \"\")\n");
}

bool put_route_action(Writer& w,
                      const Route& route,
                      const Bootstrap& model,
                      i64 cluster_index,
                      i64 weighted_upstream_id,
                      Str vhost_domain,
                      bool include_head_mode) {
    switch (route.action.kind) {
        case RouteActionKind::Forward:
            return put_forward_call(
                w, cluster_index, weighted_upstream_id, route, model, include_head_mode);
        case RouteActionKind::DirectResponse:
            return put_direct_response_call(w, route.action.direct_response);
        case RouteActionKind::Redirect:
            return put_redirect_call(w, route.action.redirect, vhost_domain);
    }
    return false;
}

// ── Increment-4 ordered route-list lowering (envoy-pr-plan.md, PR 8) ───────
//
// Envoy selects the first route (in declared list order) whose match applies;
// Rut's route trie selects the *longest* matching declared prefix. This
// section reconciles the two by building, for every RUT route entry we
// declare ("node"), a linear if/else chain that reproduces Envoy's
// first-match order restricted to the routes that could ever apply to a
// request the trie hands to that node — instead of rejecting any input where
// list order and longest-prefix order could disagree (owner decision D3,
// "lowered correctly by construction").
//
// Nodes. `"/"` (the root) always exists as a node, whether or not Envoy
// explicitly declares a `prefix: "/"` route. For every OTHER declared
// `prefix` route `P` (`P != "/"`), `N(P)` is `P` with its trailing `/`
// removed (e.g. `"/api/"` -> `"/api"`); duplicate `N(P)` values (two routes
// naming the same prefix) collapse to one node. `path` (exact) routes never
// create a node; each is attached to the SINGLE node whose text is the
// longest declared node under which it falls ("owner" below).
//
// "Under": path `p` is under node `N` iff `N == "/"` (root is under
// everything) or `p == N` or `p` starts with `N + "/"`. `M` is a *strict
// ancestor* of `N` iff `M != N` and `N` is under `M`.
//
// Global shadowing (Codex round-9): a candidate node `N(P)` is dropped
// BEFORE it is ever registered as a node -- so no per-node body is planned
// for it at all -- when an EARLIER-declared `prefix` route names a strict
// ancestor of `N(P)`. Envoy's prefix match is a raw byte-prefix test with no
// segment awareness of its own; every accepted prefix's raw text is `"/"` or
// ends in `/` (`prefix_shape_ok`/`validate`), so a shorter accepted prefix is
// a byte-prefix of a longer one exactly when it is also that longer one's
// segment-boundary ancestor, making "strict ancestor" here exactly Envoy's
// byte-prefix relation. Since an earlier route already wins every request
// `N(P)` could ever match, `N(P)`'s entire node (both HEAD and any-method
// bodies, and everything that would have been attached to it as owner) is
// unreachable, not just the one arm the per-node walk below would otherwise
// have flagged. Only nodes declared strictly BEFORE the ancestor keep their
// own bodies (declaration order, not text length, decides precedence); an
// ancestor prefix declared AFTER `N(P)`'s own prefix route does not shadow
// it here (it can still affect `N(P)`'s "Remainder" fallback below, when
// `N(P)`'s own literal path has no route of its own). This is a stronger,
// general form of the single `"/"`-before-everything case Codex originally
// reported: any earlier, textually-shorter accepted prefix shadows a later,
// longer one, not just root.
//
// Owner: for an exact route with path `q`, its owner is the node with the
// LONGEST text among all node candidates (every declared node plus the
// always-present root) under which `q` falls. Root is always a candidate, so
// an owner always exists.
//
// Per-node body (`route "N" { ... }` / `route HEAD "N" { ... }`): walk every
// Envoy route in DECLARATION order and classify it against `N`:
//   - exact `path q` owned by `N`, `q != N`               -> conditional arm
//     `if req.pathOnly == "q" { <forward> } else { <continue> }`.
//   - exact `path q` owned by `N`, `q == N` (Envoy declared an exact route
//     for N's own literal text)                            -> conditional
//     arm UNLESS a same-node prefix arm (below) was already placed earlier
//     in the walk, in which case `req.pathOnly == N` is already guaranteed
//     true at this point in the chain (see "Remainder" below) and the arm
//     becomes the chain's unconditional terminator.
//   - prefix route naming exactly `N` ("N's own arm"): for the root, this is
//     UNCONDITIONAL and terminates the chain immediately wherever it
//     appears (Envoy's own `"/"` prefix matches the literal path `"/"` too,
//     so root's body never needs to exclude `p == "/"`). For a non-root
//     node, Envoy's `prefix: "N/"` never matches the literal path `N`
//      itself (`"N"` does not start with `"N/"`), so the FIRST such arm is
//     conditional: `if req.pathOnly != "N" { <forward> } else { <continue> }`.
//     A second (duplicate) declaration of N's own prefix is dead — Envoy
//     already resolved every request that could reach it via the first one
//     — and is dropped.
//   - prefix route naming a STRICT ANCESTOR of `N`: UNCONDITIONAL — every
//     request the trie ever hands to `N`'s handler already satisfies this
//     ancestor's prefix, so it terminates the chain wherever it appears,
//     dropping every route declared after it in Envoy's order (this is the
//     "shadowing" case; see golden (e), where a `prefix` arm declared before
//     an exact route for one of its own descendants makes that exact route
//     permanently dead and it is omitted from the emitted RUT entirely,
//     rather than nested unreachably inside the chain).
//   - anything else (a prefix naming a strict DESCENDANT of `N`, or an exact
//     route owned by a different node) is irrelevant to `N` and skipped.
// The chain always ends at the first UNCONDITIONAL arm it places (ancestor,
// root's own arm, or a same-node exact `q == N` arm reached after `N`'s own
// prefix arm already fired conditionally) — dropping everything Envoy would
// never reach past that point for a request under `N`.
//
// Remainder ("only p == N can remain"). A non-root node N always owns at
// least one prefix arm naming itself (that is what makes it a node), so the
// walk above always terminates UNLESS the chain never finds an unconditional
// arm at all. That can only happen when N's own prefix arm ends up as the
// LAST arm the walk keeps (everything declared after it is either dead, per
// the dead-arm rules above, or would have already resolved the chain). At
// that point the only request value that has not been accounted for is the
// literal path `p == N` itself: N's own prefix action never matches it
// (established above), no ancestor arm exists anywhere in the route list
// (else it would have terminated the chain earlier). Two cases:
//   - An exact route for `q == N` WAS declared before N's own prefix route:
//     the walk already placed a conditional `req.pathOnly == "N"` arm for it
//     earlier in the chain (the `saw_own_exact` bullet above), so dropping
//     the final arm's condition is correct and no further action is needed —
//     `p == N` already forwards through that earlier arm.
//   - No exact route for `q == N` was ever declared: `req.pathOnly == "N"`
//     therefore has no Envoy route at all — a genuine 404 — but there is no
//     RUT form for "respond 404" nested inside an `if` branch
//     (`local_response(...)` parses only as the sole statement of a
//     top-level `unmatched` / `pre_route` / `route exact "..."` item — see
//     VERIFY below), and `route exact "N"` cannot stand in for it either: its
//     strict local-response admission (`callbacks_impl.h`,
//     `exact_strict_local_response_common_request_shape_is_admitted` plus the
//     per-method "fresh method" checks) serves only GET/HEAD/POST/OPTIONS/
//     PUT/DELETE/PATCH, so an ANY-method `route exact "N"` 404 would silently
//     close the connection instead of responding for TRACE/CONNECT, which
//     Envoy's real no-route 404 still answers (Codex P1). So lowering fails
//     closed here instead of emitting that fallback: `BLOCKED_BY_RUT: a
//     no-route 404 for this node's own literal path has no RUT form that
//     serves every method Envoy would 404`.
//
// Root has no such escape hatch either (there is no "ancestor of the root"
// to delegate to, and it has no earlier-exact-arm case: `"/"` can never be
// under a longer node). If root's own body ends up with exact arms but no
// unconditional terminator (Envoy never declares a `prefix: "/"` route, so
// nothing ever resolves the fallthrough), lowering fails closed the same
// way: `BLOCKED_BY_RUT: a no-route 404 inside a route branch has no RUT
// form`. If root has NO arms at all in that situation, `route "/"` is
// omitted entirely — any request that would reach it falls through Rut's
// trie to the `unmatched` policy declared above, which correctly answers
// every method (its per-method policy table falls back to the ANY slot;
// unlike `route exact`, `handle_configured_unmatched_response` admits every
// route-method slot including TRACE), so it is exactly Envoy's real
// no-matching-route 404.
//
// VERIFY outcomes this algorithm depends on (src/compiler/parser.cc,
// include/rut/runtime/route_trie.h, include/rut/runtime/callbacks_impl.h):
//   - `else if` is NOT supported; every `else` must be followed immediately
//     by `{` (parse_stmt's `If` handling always calls `expect(LBrace)` right
//     after `expect(KwElse)`). Nested arms are therefore always written as
//     `else { if ... }`, never `else if ...`.
//   - `req.pathOnly == "..."` / `!= "..."` both parse and analyze (Eq is
//     type-generic over same-typed operands including Str;
//     `!=` desugars to `(a == b) == false` at parse time) and `req.pathOnly`
//     is the RAW request path with only `?`/`#` stripped (never slash- or
//     percent-normalized) — see "Not implemented" below.
//   - `return local_response(...)` is accepted ONLY inside `unmatched`,
//     `pre_route`, and `route exact "..."` items (all three route through
//     `parse_strict_local_response_block`, which hard-requires the callee
//     name `local_response`); it is not reachable from `parse_stmt`'s
//     general `if`/`else` bodies used inside an ordinary `route`, so a
//     no-route 404 can never be nested inside a route's `if` branch.
//   - Exact routes are matched before the prefix trie: in
//     `callbacks_impl.h`'s request path, `exact_view.match_exact_strict_local_response`
//     (and its slash-normalized variant) runs and, on a hit, serves the
//     configured local response and returns BEFORE `config->match_canonical`
//     (the trie lookup) is ever called. `route exact "N"` therefore always
//     wins over `route "N"` for the literal path `N`.
// Not implemented (documented, not fixed here): the prefix trie normalizes
// empty path segments (`route_trie.h`: "/api/" and "/api//v1" collapse the
// same as "/api" and "/api/v1"), so which declared NODE a request reaches is
// segment-normalized, while `req.pathOnly`'s own byte comparisons inside a
// node's body are not. Envoy's literal string-prefix matching does neither
// by default (`merge_slashes` and percent-decoding are separate, unmodeled
// knobs). This does not affect the golden/equivalence tests below (all
// probe paths are already normalized), but it is a real divergence for
// requests containing redundant slashes or percent-encoded segments; see the
// compatibility matrix.
//
// A DIFFERENT, separately-confirmed divergence (Codex P1 on PR #695 round 4)
// lives one layer BELOW the trie entirely and is NOT fixable from this file:
// `include/rut/runtime/compile_to_config.h`'s `configure_route_dispatch`
// chooses between two dispatch engines for the WHOLE compiled module --
// `RouteTrie` (segment-aware, as this algorithm assumes throughout) or `ART`
// (`src/runtime/route_art.cc`: pure byte-prefix descent, no segment-boundary
// check at all) -- based on `needs_segment_aware`
// (`src/runtime/route_select.cc`), a pairwise scan over the DECLARED route
// paths only. That scan's root exemption ("root canonicalizes to the empty
// string, so pairing it with any other route is never boundary-sensitive")
// is unsound whenever the OTHER route in the pair has no byte-diverging
// declared sibling of its OWN: confirmed by direct reproduction --
// `RouteConfig` with exactly the routes `"/"` and `"/api"` (precisely PR8's
// `golden_routes_a_prefix_then_root` shape) makes `needs_segment_aware`
// return false, so `configure_route_dispatch` selects ART, under which a
// request for `/apifoo` incorrectly matches `/api`'s handler instead of
// falling back to `/`'s (SegmentTrie, forced on the same two routes,
// correctly falls back to `/`). This reproduces from a plain hand-written
// `.rut` file with nothing Envoy-specific about it, so it is a
// `route_select.cc`/`route_art.cc` bug, not a `build_node_plan` one -- this
// algorithm's own if/else arm logic is exactly right FOR WHICHEVER node the
// active dispatch engine hands it (proven by `rut_dispatch` in
// tests/test_envoy_convert.cc, which re-parses the real emitted RUT text and
// re-runs a segment-aware node selection over it) -- and the converter has
// no hook into the RUT compiler's later dispatch-engine choice for the
// module it emits. See docs/envoy-compatibility.md for the tracked row; the
// fix belongs in a runtime PR that can rebuild and test `route_select.cc`
// and `route_art.cc` (out of this PR's build scope).

struct WeightedEndpointEntry {
    SocketAddress address{};
    u16 weight = 0;
};

struct WeightedUpstreamEntry {
    FixedVec<WeightedEndpointEntry, kMaxEnvoyEndpointsPerCluster> endpoints{};
};

struct WeightedUpstreamTable {
    FixedVec<WeightedUpstreamEntry, kMaxEnvoyRoutes> entries{};
};

struct VhostView {
    Str name{};
    Span name_span{};
    const Str* domains = nullptr;
    i64 domains_len = 0;
    Span domains_span{};
    const Route* routes = nullptr;
    i64 routes_len = 0;
    Span span{};
};

void vhost_domains(const VhostView& vhost, const Str** out_domains, i64* out_len) {
    static constexpr Str kWildcard = lit_str("*");
    if (vhost.domains == nullptr && vhost.domains_len == 0) {
        *out_domains = &kWildcard;
        *out_len = 1;
    } else {
        *out_domains = vhost.domains;
        *out_len = vhost.domains_len;
    }
}

char ascii_lower(char c) {
    if (c < 'A' || c > 'Z') return c;
    i64 v = 0;
    char out = c;
    if (add_overflow(range_int{byte_value(c)}.value(), 32, &v) || !range_int{v}.to(&out)) return c;
    return out;
}

bool ascii_ieq(Str a, Str b) {
    if (a.len.value() != b.len.value()) return false;
    for (::safecpp::range_int<0, kMaxEnvoyNameLen + 1> i; i < a.len.value(); ++i) {
        if (ascii_lower(a.ptr[i.index()]) != ascii_lower(b.ptr[i.index()])) return false;
    }
    return true;
}

bool ascii_istarts_with(Str text, Str prefix) {
    if (text.len.value() < prefix.len.value()) return false;
    for (::safecpp::range_int<0, kMaxEnvoyNameLen + 1> i; i < prefix.len.value(); ++i) {
        if (ascii_lower(text.ptr[i.index()]) != ascii_lower(prefix.ptr[i.index()])) return false;
    }
    return true;
}

bool safe_rut_literal_ok(Str text) {
    if (text.len == 0u) return true;
    if (text.ptr == nullptr) return false;
    for (const char *p = text.ptr, *end = p + text.len.value(); p != end; ++p) {
        const auto b = byte_value(*p);
        if (b < 0x20u || b > 0x7eu || *p == '\'' || *p == '"' || *p == '\\') return false;
    }
    return true;
}

bool is_hcm_mutated_header(Str name) {
    if (name.len.value() > kMaxEnvoyNameLen) return true;
    if (ascii_istarts_with(name, lit_str("x-envoy-"))) return true;
    static constexpr Str kMutated[] = {lit_str("x-forwarded-proto"),
                                       lit_str("x-forwarded-for"),
                                       lit_str("x-request-id"),
                                       lit_str("connection"),
                                       lit_str("keep-alive"),
                                       lit_str("proxy-connection"),
                                       lit_str("transfer-encoding"),
                                       lit_str("upgrade"),
                                       lit_str("te"),
                                       lit_str("host"),
                                       lit_str(":authority"),
                                       lit_str(":scheme"),
                                       lit_str(":method"),
                                       lit_str(":path")};
    for (const Str& h : kMutated) {
        if (ascii_ieq(name, h)) return true;
    }
    return false;
}

bool route_has_extra_matchers(const RouteMatch& match) {
    return match.headers_len > 0 || match.query_parameters_len > 0;
}

bool route_uses_envoy_h1_policy(const Route& route, const Bootstrap& /*model*/) {
    return route.action.kind == RouteActionKind::Forward && route.action.prefix_rewrite.len == 0u &&
           route.action.host_rewrite_literal.len == 0u;
}

// One arm of a node's if/else chain. All but the last arm in a chain are
// conditional (`is_terminal == false`); the last is the chain's unconditional
// terminator (`is_terminal == true`).
struct RouteArm {
    bool is_terminal = false;
    // Whether the arm tests `req.pathOnly` (false when a root/ancestor prefix
    // arm is conditional only due to header/query matchers).
    bool has_path_cond = false;
    // Only meaningful when `has_path_cond`: true for an exact-path arm
    // (`req.pathOnly == "compare_text"`), false for a node's-own-prefix arm
    // (`req.pathOnly != "compare_text"`).
    bool exact_match = false;
    Str compare_text{};
    u32 cluster_index = 0;
    i64 weighted_upstream_id = -1;
    const Route* route = nullptr;
};

using RouteArms = FixedVec<RouteArm, kMaxEnvoyRoutes>;

Str strip_trailing_slash(Str prefix) {
    // Classify by LENGTH, not content: `prefix_shape_ok` in src/envoy/parser.cc
    // guarantees a length-1 prefix is always exactly "/" (the only other
    // accepted shape starts AND ends with '/', so it is at least 2 bytes).
    // Checking length instead of comparing bytes keeps this decision (and
    // the literal "/" this returns for the root case) immune to a caller
    // mutating the JSON source buffer after parsing but before lowering
    // (api_all_capabilities_matches_golden's mutation check) — `len` is a
    // plain integer captured at parse time, not re-read from the buffer.
    // Non-root node text is genuinely borrowed from the source (PR8 lowers
    // real path/prefix bytes), so no such guarantee applies there.
    if (prefix.len.value() == 1u) return lit_str("/");
    return prefix.slice(0, (prefix.len - ::rut::range_constant<1>()).value());
}

// Is `p` located under node `N` (`N == p`, or `N` is a segment-boundary
// prefix of `p`)? Root (`N == "/"`) is under everything.
bool is_under(Str node, Str p) {
    if (node.eq(lit_str("/"))) return true;
    if (node.eq(p)) return true;
    if (p.len.value() <= node.len.value()) return false;
    if (node.len != 0 && __builtin_memcmp(p.ptr, node.ptr, node.len.to_u64()) != 0) return false;
    return p.ptr[node.len.value()] == '/';
}

bool is_strict_ancestor(Str maybe_ancestor, Str node) {
    return !maybe_ancestor.eq(node) && is_under(maybe_ancestor, node);
}

// The node whose text is the longest match under which `q` falls. Root is
// always a candidate, so this always returns a value.
Str owner_node(Str q, const FixedVec<Str, kMaxEnvoyRoutes + 1>& candidates) {
    Str best = lit_str("/");
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < candidates.len; ++i) {
        if (candidates[i.index()].len.value() > best.len.value() &&
            is_under(candidates[i.index()], q))
            best = candidates[i.index()];
    }
    return best;
}

u32 cluster_index_of(const Bootstrap& model, Str name) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < model.clusters.len; ++i) {
        if (model.clusters[i.index()].name.eq(name)) return i.to<unsigned>();
    }
    return model.clusters.len;  // unreachable post-validation: every forward
                                // route's cluster is checked in `validate`.
}

// True when `arms` already holds a conditional exact arm (`is_terminal ==
// false`, `has_path_cond == true`, `exact_match == true`, no extra matchers)
// whose compare text equals `text`.
bool has_exact_arm(const RouteArms& arms, Str text) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < arms.len; ++i) {
        const RouteArm& a = arms[i.index()];
        if (!a.is_terminal && a.has_path_cond && a.exact_match && a.compare_text.eq(text) &&
            (a.route == nullptr || !route_has_extra_matchers(a.route->match))) {
            return true;
        }
    }
    return false;
}

bool gcd_positive_i64(i64 a, i64 b, i64* out) {
    if (a <= 0 || b <= 0) return false;
    while (b != 0) {
        i64 rem = 0;
        if (!try_signed_remainder(a, b, &rem)) return false;
        a = b;
        b = rem;
    }
    *out = a;
    return true;
}

bool lcm_positive_i64(i64 a, i64 b, i64* out) {
    i64 g = 0;
    if (!gcd_positive_i64(a, b, &g)) return false;
    i64 q = 0;
    if (!try_signed_divide(a, g, &q)) return false;
    i64 prod = 0;
    if (mul_overflow(q, b, &prod) || prod <= 0) return false;
    *out = prod;
    return true;
}

FrontendResult<i64> register_weighted_upstream(const RouteAction& action,
                                               const Bootstrap& model,
                                               WeightedUpstreamTable* table) {
    // Pass 1: compute total endpoint weight E_i for each participating cluster
    // and L = lcm(E_1, ..., E_k) so flattening endpoints preserves exact
    // cluster-level traffic shares regardless of differing endpoint counts or
    // per-endpoint weights.
    i64 cluster_ep_weight_sums[kMaxEnvoyWeightedClusters]{};
    i64 lcm_ep_sums = 1;
    for (::safecpp::range_int<0, kMaxEnvoyWeightedClusters + 1> wi;
         wi < action.weighted_clusters_len;
         ++wi) {
        const WeightedClusterEntry& wc = action.weighted_clusters[wi.index()];
        if (wc.weight == 0u) continue;
        const i64 cidx = cluster_index_of(model, wc.name);
        if (cidx >= model.clusters.len)
            return invalid(wc.name_span,
                           lit_str("weighted cluster does not name a declared cluster"));
        const Cluster& cluster = model.clusters[cidx];
        const Endpoint* eps = nullptr;
        i64 ep_len = 0;
        cluster_endpoints(cluster, &eps, &ep_len);
        i64 ep_sum = 0;
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei; ei < ep_len; ++ei) {
            const i64 ew =
                eps[ei.index()].weight == 0u ? 1 : range_int{eps[ei.index()].weight}.value();
            if (!try_add_to(&ep_sum, ew))
                return unsupported(action.weighted_clusters_span,
                                   lit_str("weighted_clusters endpoint weight sum overflow"));
        }
        if (ep_sum <= 0)
            return invalid(action.weighted_clusters_span,
                           lit_str("weighted_clusters cluster has no positive-weight endpoints"));
        cluster_ep_weight_sums[wi.index()] = ep_sum;
        if (!lcm_positive_i64(lcm_ep_sums, ep_sum, &lcm_ep_sums))
            return unsupported(action.weighted_clusters_span,
                               lit_str("weighted_clusters weight scaling overflow"));
    }

    // Pass 2: compute unreduced scaled endpoint weights
    //   raw_w = wc_i.weight * ep.weight * (L / E_i)
    // and track their overall GCD so final weights are minimal.
    SocketAddress addrs[kMaxEnvoyEndpointsPerCluster]{};
    i64 raw_weights[kMaxEnvoyEndpointsPerCluster]{};
    i64 total_eps = 0;
    i64 overall_gcd = 0;
    for (::safecpp::range_int<0, kMaxEnvoyWeightedClusters + 1> wi;
         wi < action.weighted_clusters_len;
         ++wi) {
        const WeightedClusterEntry& wc = action.weighted_clusters[wi.index()];
        if (wc.weight == 0u) continue;
        const i64 cidx = cluster_index_of(model, wc.name);
        const Cluster& cluster = model.clusters[cidx];
        const Endpoint* eps = nullptr;
        i64 ep_len = 0;
        cluster_endpoints(cluster, &eps, &ep_len);
        i64 scale = 0;
        if (!try_signed_divide(lcm_ep_sums, cluster_ep_weight_sums[wi.index()], &scale))
            return unsupported(action.weighted_clusters_span,
                               lit_str("weighted_clusters weight scaling overflow"));
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei; ei < ep_len; ++ei) {
            const Endpoint& ep = eps[ei.index()];
            for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> existing;
                 existing < total_eps;
                 ++existing) {
                if (socket_address_eq(addrs[existing.index()], ep.address))
                    return unsupported(
                        action.weighted_clusters_span,
                        lit_str("weighted_clusters sharing an identical endpoint address are "
                                "unsupported"));
            }
            if (total_eps >= kMaxEnvoyEndpointsPerCluster)
                return unsupported(
                    action.weighted_clusters_span,
                    lit_str("weighted_clusters total endpoint count exceeds 16 backends"));
            const i64 ew = ep.weight == 0u ? 1 : range_int{ep.weight}.value();
            i64 scaled = 0;
            if (mul_overflow(range_int{wc.weight}.value(), ew, &scaled) ||
                mul_overflow(scaled, scale, &scaled) || scaled <= 0)
                return unsupported(action.weighted_clusters_span,
                                   lit_str("weighted_clusters effective weight overflow"));
            ::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster> te_ri;
            if (!te_ri.try_set(total_eps))
                return unsupported(
                    action.weighted_clusters_span,
                    lit_str("weighted_clusters total endpoint count exceeds 16 backends"));
            addrs[te_ri.index()] = ep.address;
            raw_weights[te_ri.index()] = scaled;
            if (overall_gcd == 0) {
                overall_gcd = scaled;
            } else if (!gcd_positive_i64(overall_gcd, scaled, &overall_gcd)) {
                return unsupported(action.weighted_clusters_span,
                                   lit_str("weighted_clusters weight reduction overflow"));
            }
            if (!try_add_to(&total_eps, 1))
                return unsupported(action.weighted_clusters_span,
                                   lit_str("weighted_clusters endpoint count overflow"));
        }
    }
    if (total_eps == 0 || overall_gcd <= 0)
        return invalid(
            action.weighted_clusters_span,
            lit_str("weighted_clusters must have at least one positive-weight endpoint"));

    WeightedUpstreamEntry entry{};
    for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> i; i < total_eps; ++i) {
        i64 reduced = 0;
        if (!try_signed_divide(raw_weights[i.index()], overall_gcd, &reduced) || reduced <= 0 ||
            reduced > 65535)
            return unsupported(
                action.weighted_clusters_span,
                lit_str("weighted_clusters reduced endpoint weight exceeds Rut's 65535 limit"));
        u16 rw16 = 0;
        if (!range_int{reduced}.to(&rw16))
            return unsupported(
                action.weighted_clusters_span,
                lit_str("weighted_clusters reduced endpoint weight exceeds Rut's 65535 limit"));
        WeightedEndpointEntry we{};
        we.address = addrs[i.index()];
        we.weight = rw16;
        entry.endpoints.push(we);
    }
    const i64 id = range_int{table->entries.len}.value();
    if (!table->entries.push(entry))
        return out_of_memory(action.weighted_clusters_span,
                             lit_str("too many weighted_clusters routes to lower"));
    return id;
}

struct NodePlanResult {
    RouteArms arms{};
    bool needs_exact_fallback = false;
    bool omit = false;
};

FrontendResult<NodePlanResult> build_node_plan(
    Str node_text,
    bool is_root,
    const VhostView& virtual_host,
    const FixedVec<Str, kMaxEnvoyRoutes + 1>& node_candidates,
    const Bootstrap& model,
    const FixedVec<const Route*, kMaxEnvoyRoutes>* weighted_routes) {
    NodePlanResult result{};
    bool saw_own_prefix = false;
    bool saw_own_exact = false;
    Span last_span{};

    constexpr i64 kMaxRutRouteGuards = 8;  // HirRoute::kMaxGuards
    auto finalize_result = [&](Span span) -> FrontendResult<NodePlanResult> {
        if (result.arms.len > kMaxRutRouteGuards + 1)
            return unsupported(
                span,
                lit_str("BLOCKED_BY_RUT: route node requires more than 8 guards, exceeding "
                        "Rut's HirRoute::kMaxGuards limit"));
        return result;
    };

    for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> route_index;
         route_index < virtual_host.routes_len;
         ++route_index) {
        const Route& route = virtual_host.routes[route_index.index()];
        const RouteMatch& match = route.match;
        const bool extra_matchers = route_has_extra_matchers(match);
        i64 cluster_index = 0;
        i64 weighted_id = -1;
        if (route.action.kind == RouteActionKind::Forward) {
            if (route.action.weighted_clusters_len > 0) {
                for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> wi;
                     weighted_routes != nullptr && wi < weighted_routes->len;
                     ++wi) {
                    if ((*weighted_routes)[wi.index()] == &route) {
                        weighted_id = wi.value();
                        break;
                    }
                }
                if (weighted_id < 0)
                    return invalid(route.action.weighted_clusters_span,
                                   lit_str("weighted_clusters route was not registered"));
            } else {
                cluster_index = cluster_index_of(model, route.action.cluster);
            }
        }

        if (match.kind == RouteMatchKind::Path) {
            const Str q = match.path;
            if (!owner_node(q, node_candidates).eq(node_text)) continue;
            if (q.eq(node_text)) {
                RouteArm arm{};
                arm.cluster_index = cluster_index;
                arm.weighted_upstream_id = weighted_id;
                arm.route = &route;
                if (!saw_own_prefix) {
                    if (!extra_matchers && has_exact_arm(result.arms, q)) continue;
                    arm.has_path_cond = true;
                    arm.exact_match = true;
                    arm.compare_text = q;
                    if (!result.arms.push(arm))
                        return out_of_memory(route.span, lit_str("too many routes to lower"));
                    if (!extra_matchers) saw_own_exact = true;
                    last_span = route.span;
                    continue;
                }
                if (!extra_matchers && has_exact_arm(result.arms, q)) continue;
                if (extra_matchers) {
                    arm.has_path_cond = true;
                    arm.exact_match = true;
                    arm.compare_text = q;
                    if (!result.arms.push(arm))
                        return out_of_memory(route.span, lit_str("too many routes to lower"));
                    last_span = route.span;
                    continue;
                }
                arm.is_terminal = true;
                if (!result.arms.push(arm))
                    return out_of_memory(route.span, lit_str("too many routes to lower"));
                return finalize_result(route.span);  // resolved
            }
            if (saw_own_prefix) continue;  // dead: path == node_text already excluded
            if (!extra_matchers && has_exact_arm(result.arms, q)) continue;
            RouteArm arm{};
            arm.has_path_cond = true;
            arm.exact_match = true;
            arm.compare_text = q;
            arm.cluster_index = cluster_index;
            arm.weighted_upstream_id = weighted_id;
            arm.route = &route;
            if (!result.arms.push(arm))
                return out_of_memory(route.span, lit_str("too many routes to lower"));
            last_span = route.span;
            continue;
        }

        // Prefix route.
        const Str prefix_node = strip_trailing_slash(match.prefix);
        if (prefix_node.eq(node_text)) {
            if (is_root) {
                RouteArm arm{};
                arm.cluster_index = cluster_index;
                arm.weighted_upstream_id = weighted_id;
                arm.route = &route;
                if (extra_matchers) {
                    arm.is_terminal = false;
                    arm.has_path_cond = false;
                    if (!result.arms.push(arm))
                        return out_of_memory(route.span, lit_str("too many routes to lower"));
                    last_span = route.span;
                    continue;
                }
                arm.is_terminal = true;
                if (!result.arms.push(arm))
                    return out_of_memory(route.span, lit_str("too many routes to lower"));
                return finalize_result(route.span);  // resolved: root's own prefix always matches
            }
            if (saw_own_prefix) continue;  // duplicate declaration: dead
            RouteArm arm{};
            arm.has_path_cond = true;
            arm.exact_match = false;
            arm.compare_text = node_text;
            arm.cluster_index = cluster_index;
            arm.weighted_upstream_id = weighted_id;
            arm.route = &route;
            if (!result.arms.push(arm))
                return out_of_memory(route.span, lit_str("too many routes to lower"));
            if (!extra_matchers) saw_own_prefix = true;
            last_span = route.span;
            continue;
        }
        if (is_strict_ancestor(prefix_node, node_text)) {
            RouteArm arm{};
            arm.cluster_index = cluster_index;
            arm.weighted_upstream_id = weighted_id;
            arm.route = &route;
            if (extra_matchers) {
                arm.is_terminal = false;
                arm.has_path_cond = false;
                if (!result.arms.push(arm))
                    return out_of_memory(route.span, lit_str("too many routes to lower"));
                last_span = route.span;
                continue;
            }
            arm.is_terminal = true;
            if (!result.arms.push(arm))
                return out_of_memory(route.span, lit_str("too many routes to lower"));
            return finalize_result(route.span);  // resolved: an ancestor prefix always matches
        }
    }

    // The walk finished without an unconditional arm.
    if (is_root) {
        if (result.arms.len == 0u) {
            result.omit = true;
            return result;
        }
        return unsupported(
            last_span,
            lit_str("BLOCKED_BY_RUT: a no-route 404 inside a route branch has no RUT form"));
    }
    const auto arms = range_int{result.arms.len};
    if (arms == 0) return unsupported(last_span, lit_str("missing terminal route arm"));
    const auto tail = arms.max(range_constant<1>()) - range_constant<1>();
    const RouteArm& tail_arm = result.arms[tail.index()];
    // Prove descendant coverage before making the trailing arm unconditional:
    // an unconditional own-prefix arm must have been placed AND must be the
    // trailing arm (not an exact-path or header/query-guarded arm), AND an
    // earlier unconditional exact arm must already cover the bare literal N.
    if (!saw_own_prefix || tail_arm.exact_match || !tail_arm.has_path_cond ||
        (tail_arm.route != nullptr && route_has_extra_matchers(tail_arm.route->match))) {
        return unsupported(
            last_span,
            lit_str("BLOCKED_BY_RUT: a no-route 404 inside a route branch has no RUT form; "
                    "add an unconditional fallback route"));
    }
    result.arms[tail.index()].is_terminal = true;
    if (saw_own_exact) return finalize_result(last_span);
    return unsupported(
        last_span,
        lit_str("BLOCKED_BY_RUT: a no-route 404 for this node's own literal path has no RUT form "
                "that serves every method Envoy would 404 (route exact excludes TRACE/CONNECT)"));
}

bool put_arm_condition(Writer& w, const RouteArm& arm) {
    bool wrote_any = false;
    if (arm.has_path_cond) {
        if (!w.put_cstr("req.pathOnly ") || !w.put_cstr(arm.exact_match ? "== \"" : "!= \"") ||
            !w.put_escaped(arm.compare_text) || !w.put_cstr("\""))
            return false;
        wrote_any = true;
    }
    if (arm.route != nullptr) {
        const RouteMatch& match = arm.route->match;
        for (::safecpp::range_int<0, kMaxEnvoyHeaderMatchers + 1> i; i < match.headers_len; ++i) {
            const HeaderMatcher& hm = match.headers[i.index()];
            if (wrote_any && !w.put_cstr(" && ")) return false;
            if (hm.kind == ValueMatchKind::Present) {
                const bool expect_present = hm.present_expected != hm.invert_match;
                if (!w.put_cstr("req.header(\"") || !w.put_escaped(hm.name) ||
                    !w.put_cstr(expect_present ? "\") != nil" : "\") == nil"))
                    return false;
            } else if (hm.invert_match) {
                // Inverted exact header match: absent OR value != exact_value.
                if (!w.put_cstr("(req.header(\"") || !w.put_escaped(hm.name) ||
                    !w.put_cstr("\") == nil || req.header(\"") || !w.put_escaped(hm.name) ||
                    !w.put_cstr("\").or(\"\") != \"") || !w.put_escaped(hm.exact_value) ||
                    !w.put_cstr("\")"))
                    return false;
            } else {
                // Exact header match: present AND value == exact_value (absent never matches "").
                if (!w.put_cstr("(req.header(\"") || !w.put_escaped(hm.name) ||
                    !w.put_cstr("\") != nil && req.header(\"") || !w.put_escaped(hm.name) ||
                    !w.put_cstr("\").or(\"\") == \"") || !w.put_escaped(hm.exact_value) ||
                    !w.put_cstr("\")"))
                    return false;
            }
            wrote_any = true;
        }
        for (::safecpp::range_int<0, kMaxEnvoyQueryMatchers + 1> i; i < match.query_parameters_len;
             ++i) {
            const QueryParamMatcher& qm = match.query_parameters[i.index()];
            if (wrote_any && !w.put_cstr(" && ")) return false;
            if (qm.kind == ValueMatchKind::Present) {
                if (!w.put_cstr("req.query(\"") || !w.put_escaped(qm.name) ||
                    !w.put_cstr(qm.present_expected ? "\") != nil" : "\") == nil"))
                    return false;
            } else {
                // Exact query match: present AND value == exact_value (absent never matches "").
                if (!w.put_cstr("(req.query(\"") || !w.put_escaped(qm.name) ||
                    !w.put_cstr("\") != nil && req.query(\"") || !w.put_escaped(qm.name) ||
                    !w.put_cstr("\").or(\"\") == \"") || !w.put_escaped(qm.exact_value) ||
                    !w.put_cstr("\")"))
                    return false;
            }
            wrote_any = true;
        }
    }
    return wrote_any;
}

bool put_route_arms(Writer& w,
                    const RouteArms& arms,
                    const Bootstrap& model,
                    i64 index,
                    Str vhost_domain,
                    bool include_head_mode) {
    if (index < 0 || index >= arms.len) return false;
    // For 3+ arms on a single node, emit flat `guard !(cond) else { action }`
    // statements followed by the terminal arm so nesting depth stays 1 (Rut's
    // `analyze_control_stmt` bounds nested if/else depth to 2). Keep the
    // classic `if ... { ... } else { ... }` form for <= 2 arms so all
    // existing goldens stay byte-identical.
    if (index == 0 && arms.len > 2u) {
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> i; i < arms.len; ++i) {
            const RouteArm& arm = arms[i.index()];
            if (arm.route == nullptr) return false;
            if (arm.is_terminal) {
                return put_route_action(w,
                                        *arm.route,
                                        model,
                                        arm.cluster_index,
                                        arm.weighted_upstream_id,
                                        vhost_domain,
                                        include_head_mode);
            }
            if (!w.put_cstr("    guard !(") || !put_arm_condition(w, arm) ||
                !w.put_cstr(") else {\n"))
                return false;
            if (!put_route_action(w,
                                  *arm.route,
                                  model,
                                  arm.cluster_index,
                                  arm.weighted_upstream_id,
                                  vhost_domain,
                                  include_head_mode))
                return false;
            if (!w.put_cstr("    }\n")) return false;
        }
        return false;
    }
    const RouteArm& arm = arms[index];
    if (arm.route == nullptr) return false;
    if (arm.is_terminal) {
        return put_route_action(w,
                                *arm.route,
                                model,
                                arm.cluster_index,
                                arm.weighted_upstream_id,
                                vhost_domain,
                                include_head_mode);
    }
    if (!w.put_cstr("    if ") || !put_arm_condition(w, arm) || !w.put_cstr(" {\n")) return false;
    if (!put_route_action(w,
                          *arm.route,
                          model,
                          arm.cluster_index,
                          arm.weighted_upstream_id,
                          vhost_domain,
                          include_head_mode))
        return false;
    if (!w.put_cstr("    } else {\n")) return false;
    if (!try_add_to(&index, 1) ||
        !put_route_arms(w, arms, model, index, vhost_domain, include_head_mode))
        return false;
    return w.put_cstr("    }\n");
}

bool node_needs_head_variant(const RouteArms& arms, const Bootstrap& model) {
    for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> i; i < arms.len; ++i) {
        if (arms[i.index()].route != nullptr &&
            route_uses_envoy_h1_policy(*arms[i.index()].route, model))
            return true;
    }
    return false;
}

bool put_route_node(Writer& w,
                    Str node_text,
                    const RouteArms& arms,
                    const Bootstrap& model,
                    Str host_domain,
                    const char* method,
                    size_t method_len) {
    const bool include_head_mode = method_len != 0u;
    if (host_domain.len > 0u && !host_domain.eq(lit_str("*"))) {
        if (!w.put_cstr("@host(\"") || !w.put_escaped(host_domain) || !w.put_cstr("\")\n"))
            return false;
    }
    if (!w.put_cstr("route ")) return false;
    if (method_len != 0u && (!w.put_lit(method, method_len) || !w.put_cstr(" "))) return false;
    if (!w.put_cstr("\"") || !w.put_escaped(node_text) || !w.put_cstr("\" {\n")) return false;
    if (!put_route_arms(w, arms, model, 0, host_domain, include_head_mode)) return false;
    return w.put_cstr("}\n");
}

struct VhostNodeList {
    FixedVec<Str, kMaxEnvoyRoutes + 1> node_candidates{};
    FixedVec<Str, kMaxEnvoyRoutes + 1> emit_nodes{};
};

FrontendResult<VhostNodeList> collect_vhost_nodes(const VhostView& virtual_host, Span model_span) {
    VhostNodeList nodes{};
    nodes.node_candidates.push(lit_str("/"));
    FixedVec<Str, kMaxEnvoyRoutes> declared_nodes{};
    FixedVec<Str, kMaxEnvoyRoutes> unconditional_prefix_nodes{};
    bool root_declared = false;

    for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> route_index;
         route_index < virtual_host.routes_len;
         ++route_index) {
        const Route& route = virtual_host.routes[route_index.index()];
        if (route.match.kind != RouteMatchKind::Prefix) continue;
        const Str node_text = strip_trailing_slash(route.match.prefix);
        bool seen = false;
        for (const Str& existing : declared_nodes) {
            if (existing.eq(node_text)) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        bool shadowed = false;
        for (const Str& existing : unconditional_prefix_nodes) {
            if (is_strict_ancestor(existing, node_text)) {
                shadowed = true;
                break;
            }
        }
        if (shadowed) continue;
        if (!declared_nodes.push(node_text))
            return out_of_memory(route.span, lit_str("too many routes to lower"));
        if (!route_has_extra_matchers(route.match)) {
            if (!unconditional_prefix_nodes.push(node_text))
                return out_of_memory(route.span, lit_str("too many routes to lower"));
        }
        if (node_text.eq(lit_str("/"))) {
            root_declared = true;
        } else if (!nodes.node_candidates.push(node_text)) {
            return out_of_memory(route.span, lit_str("too many routes to lower"));
        }
    }

    for (const Str& node_text : declared_nodes) {
        if (!nodes.emit_nodes.push(node_text))
            return out_of_memory(model_span, lit_str("too many routes to lower"));
    }
    if (!root_declared) {
        if (!nodes.emit_nodes.push(lit_str("/")))
            return out_of_memory(model_span, lit_str("too many routes to lower"));
    }
    return nodes;
}

// Capability validation (docs/envoy-converter.md; PR1 plan, "Capability
// validation", generalized to an ordered route list in PR8). Defensive model
// checks come first because a hand-built `Bootstrap` (as opposed to one
// produced by `parse_bootstrap_json`) must still fail closed rather than
// emit an upstream with no address or a route to an undeclared cluster.
// `direct_response` / `redirect` and raw prefixes remain rejected (PR
// 9/10 lower them); every remaining route must be `route.cluster`-only, with
// `timeout: "0s"`. The six BLOCKED_BY_RUT checks then run in a fixed order;
// the first failure wins.
FrontendResult<bool> validate(const Bootstrap& model, const RutCapabilities& caps) {
    const HttpConnectionManager& hcm = model.listener.filter_chain.hcm;
    const RouterFilter& router = hcm.router;
    const VirtualHost& virtual_host = hcm.route_config.virtual_host;
    if (model.listener.address.port == 0u)
        return invalid(model.listener.address.span, lit_str("listener port must be non-zero"));
    if (model.listener.address.is_ipv6)
        return unsupported(
            model.listener.address.address_span,
            lit_str("BLOCKED_BY_RUT: IPv6 listener addresses are not yet supported by Rut listen "
                    "declarations"));
    // Codex round-10 review: `FixedVec::len` (include/rut/common/types.h) is
    // a public field with no accompanying bound check, and the
    // fixed-capacity `data` array beneath it is only ever `Cap` (here
    // `kMaxEnvoyClusters`/`kMaxEnvoyRoutes`) elements wide. `parse_clusters`/
    // `parse_routes` (src/envoy/parser.cc) never produce a `len` past their
    // respective caps, but the public hand-built-model overload can set
    // `model.clusters.len` or `virtual_host.routes.len` to anything: the
    // cluster loop immediately below indexes `model.clusters[i]` for every
    // `i` up to `model.clusters.len`, so an oversized forged count runs that
    // loop past the end of `data` -- undefined behavior, reproducible as an
    // ASan stack-buffer-overflow -- before the `len > 1u` "not lowered yet"
    // rejection further down ever gets a chance to run. Reject both
    // out-of-bounds counts here, before any loop over either vector.
    if (model.clusters.len > kMaxEnvoyClusters)
        return invalid(model.span, lit_str("cluster count exceeds the bounded capacity"));
    if (virtual_host.routes.len > kMaxEnvoyRoutes)
        return invalid(virtual_host.span, lit_str("route count exceeds the bounded capacity"));
    // PR #692 round-15 review: `listener.name` and `hcm.route_config.name`
    // are optional (`name_string(..., allow_empty=true)`,
    // src/envoy/parser.cc:350-352 and :538-540) but the parser still bounds
    // either by `kMaxEnvoyNameLen` when present. Nothing here re-enforced
    // that bound, so a caller of the public `lower_to_rut(model,
    // capabilities)` overload could set either to a non-empty string over
    // the limit and still lower successfully, accepting a model
    // `parse_bootstrap_json` would reject.
    if (model.listener.name.len > kMaxEnvoyNameLen)
        return unsupported(model.listener.name_span, lit_str("name exceeds the bounded length"));
    if (hcm.route_config.name.len > kMaxEnvoyNameLen)
        return unsupported(hcm.route_config.name_span, lit_str("name exceeds the bounded length"));
    // `model.clusters` may legitimately be empty for a local-only route
    // table (every route `direct_response`/`redirect`; see the
    // `direct_response`/`redirect` checks in the per-route loop below and
    // docs/envoy-compatibility.md, "Allow local-only route tables to omit
    // clusters"), so cluster-count is not checked unconditionally here. A
    // `Forward` route with no declared clusters still fails closed below:
    // the per-route "declared" search over an empty `model.clusters` never
    // finds a match, so it falls through to "route cluster does not name a
    // declared cluster".
    //
    // PR #692 round-9/round-8 review, ported to the route-list model:
    // `name.empty()` guards the `Str::eq` empty-vs-empty forgery the
    // per-route `action.cluster` check below relies on being impossible (a
    // caller of the public `lower_to_rut(model, capabilities)` overload who
    // clears a declared cluster's `name` on a parsed copy, or hand-builds a
    // `Bootstrap` that never sets it, would otherwise let an also-cleared
    // `action.cluster` pass an equality check it should fail; the parser
    // requires both non-empty, `min_len: 1` on both the v3 `Cluster.name`
    // and the route action's `cluster`). `load_assignment_name_present` is
    // the model's only record that `parse_bootstrap_json` ever saw and
    // validated that cluster's `load_assignment.cluster_name` (required,
    // non-empty, and equal to `name` per Envoy's v3
    // `ClusterLoadAssignment.cluster_name` `min_len: 1`). Checked for every
    // declared cluster now that route lists may name more than one.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < model.clusters.len; ++i) {
        const Cluster& cluster = model.clusters[i.index()];
        if (cluster.endpoint.address.port == 0u)
            return invalid(cluster.endpoint.address.span,
                           lit_str("endpoint port must be non-zero"));
        if (cluster.endpoint.address.is_ipv6)
            return unsupported(
                cluster.endpoint.address.address_span,
                lit_str("BLOCKED_BY_RUT: IPv6 upstream endpoints are not yet supported by Rut "
                        "static upstream declarations"));
        if (cluster.endpoints_len < 0 || cluster.endpoints_len > kMaxEnvoyEndpointsPerCluster)
            return invalid(cluster.span, lit_str("endpoint count exceeds the bounded capacity"));
        if (cluster.endpoints_len > 0 && cluster.endpoints == nullptr)
            return invalid(cluster.span, lit_str("cluster endpoints pointer is null"));
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei;
             ei < cluster.endpoints_len;
             ++ei) {
            if (cluster.endpoints[ei.index()].address.port == 0u)
                return invalid(cluster.endpoints[ei.index()].address.span,
                               lit_str("endpoint port must be non-zero"));
            if (cluster.endpoints[ei.index()].address.is_ipv6)
                return unsupported(
                    cluster.endpoints[ei.index()].address.address_span,
                    lit_str("BLOCKED_BY_RUT: IPv6 upstream endpoints are not yet supported by Rut "
                            "static upstream declarations"));
            for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ej; ej < ei.value();
                 ++ej) {
                if (socket_address_eq(cluster.endpoints[ej.index()].address,
                                      cluster.endpoints[ei.index()].address))
                    return unsupported(
                        cluster.endpoints[ei.index()].address.span,
                        lit_str("BLOCKED_BY_RUT: duplicate endpoint addresses in a cluster "
                                "produce duplicate backend keys in Rut upstream declarations"));
            }
        }
        // `parse_cluster` (src/envoy/parser.cc) guarantees every parsed
        // cluster name is backed, non-empty, and at most `kMaxEnvoyNameLen`
        // bytes (`name_string(node, /*allow_empty=*/false, ...)`). A
        // hand-built `Bootstrap` bypasses the parser entirely: a malformed
        // name such as `Str{nullptr, 1}` reaching `Str::eq` below (or the
        // RUT emission further down) would dereference a null pointer
        // instead of producing a diagnostic. Reapply that invariant here,
        // before comparing names, for every cluster.
        if (model.clusters[i.index()].name.len == 0u ||
            model.clusters[i.index()].name.ptr == nullptr)
            return invalid(model.clusters[i.index()].name_span,
                           lit_str("cluster name must be a non-empty string"));
        // PR #692 round-12 review / Codex round-5 review on PR #695
        // (independently the same finding): revalidate the bounded length
        // too, not just non-emptiness/equality. `name_string`
        // (src/envoy/parser.cc:179-185) rejects every name over
        // `kMaxEnvoyNameLen` during parsing, but nothing above re-checks
        // that bound; a caller of the public `lower_to_rut(model,
        // capabilities)` overload who sets a declared cluster's `name` (and
        // the matching `action.cluster`) to the same overlong string still
        // passes the equality check below and would otherwise lower
        // successfully, accepting a model `parse_bootstrap_json` would
        // reject. Checked for every declared cluster now that route lists
        // may name more than one.
        if (model.clusters[i.index()].name.len > kMaxEnvoyNameLen)
            return unsupported(model.clusters[i.index()].name_span,
                               lit_str("name exceeds the bounded length"));
        // PR #692 round-9/round-8 review, ported: `load_assignment_name_present`
        // is the model's only record that `parse_bootstrap_json` ever saw and
        // validated this cluster's `load_assignment.cluster_name` (required,
        // non-empty, and equal to `name` per Envoy's v3
        // `ClusterLoadAssignment.cluster_name` `min_len: 1`). A hand-built
        // `Bootstrap`, or a parsed copy with the bit cleared, still has a
        // matching `action.cluster` / cluster `name` pair and would
        // otherwise lower successfully, emitting a working gateway for a
        // bootstrap Envoy would reject at startup.
        if (!model.clusters[i.index()].load_assignment_name_present)
            return invalid(model.clusters[i.index()].span,
                           lit_str("cluster load_assignment.cluster_name is required"));
        // PR #692 round-12 review, ported: presence of the bit is not proof
        // that the *current* `name`/a route's `action.cluster` still match
        // what `parse_bootstrap_json` validated `load_assignment.cluster_
        // name` against -- a caller of the public `lower_to_rut(model,
        // capabilities)` overload can rename both a route's `action.cluster`
        // and this declared cluster's `name` on a parsed copy (to the same
        // new string, so the equality check below still passes) while
        // leaving `load_assignment_name_present` true and
        // `load_assignment_name` holding the old, now-stale name. Retaining
        // the parsed value (`Cluster::load_assignment_name`,
        // include/rut/envoy/parser.h) lets this revalidate the equality at
        // lowering time instead of trusting historical presence. Checked for
        // every declared cluster now that route lists may name more than
        // one.
        //
        // Codex sweep-7 review: `load_assignment_name` is a borrowed view
        // parsed independently of `name` (src/envoy/parser.cc,
        // `out->load_assignment_name = name_text.value();`), so it needs the
        // same defensive validation `name`/`action.cluster` already get
        // above before `Str::eq` below dereferences it. `Str::eq` only
        // short-circuits on a length mismatch; a hand-built `Bootstrap`
        // passed to the public `lower_to_rut(model, capabilities)` overload
        // that sets `load_assignment_name_present = true` but leaves
        // `load_assignment_name` unbacked at the SAME length as `name`
        // (e.g. `Str{nullptr, model.clusters[i].name.len}`) would otherwise
        // reach `Str::eq`'s byte-by-byte comparison loop and dereference a
        // null pointer instead of producing a diagnostic.
        if (model.clusters[i.index()].load_assignment_name.len == 0u ||
            model.clusters[i.index()].load_assignment_name.ptr == nullptr)
            return invalid(model.clusters[i.index()].load_assignment_name_span,
                           lit_str("load_assignment.cluster_name must be a non-empty string"));
        if (model.clusters[i.index()].load_assignment_name.len > kMaxEnvoyNameLen)
            return unsupported(model.clusters[i.index()].load_assignment_name_span,
                               lit_str("name exceeds the bounded length"));
        if (!model.clusters[i.index()].load_assignment_name.eq(model.clusters[i.index()].name))
            return invalid(model.clusters[i.index()].load_assignment_name_span,
                           lit_str("load_assignment.cluster_name must equal the cluster name"));
        // PR #692 round-10 review, ported: revalidate `connect_timeout` too
        // -- the parser requires it strictly positive (`parse_duration(...,
        // allow_zero=false)`, src/envoy/parser.cc, same "duration must be
        // positive" diagnostic reused here) because Envoy itself rejects a
        // zero `connect_timeout`, but the emitted RUT program never reads
        // this field. A hand-built `Bootstrap` passed to the public
        // `lower_to_rut(model, capabilities)` overload that sets a declared
        // cluster's `connect_timeout.milliseconds` to zero (or a caller who
        // mutates it on a parsed copy) would otherwise still lower
        // successfully, returning a working gateway for a bootstrap Envoy
        // would reject at startup. Checked for every declared cluster now
        // that route lists may name more than one.
        if (model.clusters[i.index()].connect_timeout.milliseconds == 0u)
            return invalid(model.clusters[i.index()].connect_timeout.span,
                           lit_str("duration must be positive"));
        // The JSON parser (`parse_clusters`) already rejects a duplicate
        // cluster name; a hand-built `Bootstrap` bypasses that, and
        // `cluster_index_of` silently resolves every same-named reference to
        // the FIRST match while every cluster is still emitted as its own
        // `upstream envoy_cluster_<i>` — reapply the invariant here.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < i.value(); ++j) {
            if (model.clusters[j.index()].name.eq(model.clusters[i.index()].name))
                return invalid(model.clusters[i.index()].name_span,
                               lit_str("duplicate cluster name"));
        }
    }
    if (virtual_host.routes.len == 0u)
        return invalid(virtual_host.span, lit_str("at least one route is required"));
    // (`virtual_host.routes.len > kMaxEnvoyRoutes` is already rejected at the
    // very top of this function, before the cluster loop above -- see the
    // Codex round-10 comment there. `build_node_plan`'s route loop and
    // `owner_node`'s candidate loop, once `validate` succeeds, rely on that
    // same earlier bound.)

    // Validate every route in a virtual host (shared across vhost 0 and all
    // extra virtual hosts so literal-prefix, dispatch-length, redirect, and
    // action invariants are enforced identically for every virtual host).
    auto validate_vhost_routes = [&](const VhostView& vh) -> FrontendResult<bool> {
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> ri; ri < vh.routes_len; ++ri) {
            const RouteMatch& match = vh.routes[ri.index()].match;
            if (match.kind != RouteMatchKind::Prefix && match.kind != RouteMatchKind::Path)
                return invalid(match.span, lit_str("match kind is not recognized"));
            if (match.kind == RouteMatchKind::Prefix) {
                const Str prefix = match.prefix;
                const bool shape_ok =
                    (prefix.len.value() == 1u && prefix.ptr != nullptr && prefix.ptr[0] == '/') ||
                    (prefix.len.value() >= 2u && prefix.ptr != nullptr && prefix.ptr[0] == '/' &&
                     prefix.ptr[(prefix.len - ::rut::range_constant<1>())
                                    .max(::rut::range_constant<0>())
                                    .index()] == '/');
                if (!shape_ok)
                    return invalid(
                        match.span,
                        lit_str("route match prefix must be \"/\" or start and end with \"/\""));
            } else {
                const Str path = match.path;
                if (path.len == 0u || path.ptr == nullptr || path.ptr[0] != '/')
                    return invalid(match.span, lit_str("route match path must start with \"/\""));
            }
            const Str text = match.kind == RouteMatchKind::Prefix ? match.prefix : match.path;
            if (text.len > kMaxRouteMatchLen)
                return unsupported(match.span, lit_str("route match value exceeds 64 bytes"));
            const char* const end = text.ptr + text.len.value();
            for (const char* p = text.ptr; p != end; ++p) {
                const auto b = byte_value(*p);
                const bool byte_ok = b >= 0x21u && b <= 0x7eu && *p != '?' && *p != '#' &&
                                     *p != '%' && *p != '"' && *p != '\\';
                if (!byte_ok)
                    return unsupported(
                        match.span,
                        lit_str("route match value must be printable ASCII excluding "
                                "?, #, %, \", and \\"));
            }
            if (dispatchable_match_len(match) > kMaxDispatchableMatchLen)
                return unsupported(
                    match.span,
                    match.kind == RouteMatchKind::Prefix
                        ? lit_str("prefix exceeds the dispatchable node length (62 bytes after "
                                  "the trailing slash is stripped); the runtime's request-path "
                                  "buffer cannot distinguish a longer request from this node's "
                                  "own literal")
                        : lit_str("path exceeds the dispatchable node length (62 bytes); the "
                                  "runtime's request-path buffer cannot distinguish a longer "
                                  "request from this literal"));
            if (match.kind == RouteMatchKind::Prefix) {
                for (const char* p = text.ptr; p != end && p + 1 != end; ++p) {
                    if (*p == '/' && p[1] == ':')
                        return unsupported(
                            match.span,
                            lit_str("route match segments beginning with \":\" would become a "
                                    "RUT route parameter, not a literal match; not lowered"));
                }
                for (const char* p = text.ptr; p != end && p + 1 != end; ++p) {
                    if (*p == '/' && p[1] == '/')
                        return unsupported(
                            match.span,
                            lit_str("route match prefix contains \"//\", which Rut's route trie "
                                    "collapses; not lowered"));
                }
            }

            // Validate header and query matcher array metadata (public-API
            // models can populate lengths without backing pointers) and reject
            // exact header matchers because Rut req.header() returns only the
            // first physical occurrence rather than Envoy's comma-joined list.
            if (match.headers_len < 0 || match.headers_len > kMaxEnvoyHeaderMatchers)
                return invalid(match.span, lit_str("route header matcher count is invalid"));
            if (match.headers_len > 0 && match.headers == nullptr)
                return invalid(match.span, lit_str("route headers pointer is null"));
            for (::safecpp::range_int<0, kMaxEnvoyHeaderMatchers + 1> hi; hi < match.headers_len;
                 ++hi) {
                const HeaderMatcher& hm = match.headers[hi.index()];
                if (hm.name.len == 0u || hm.name.ptr == nullptr)
                    return invalid(hm.span, lit_str("header matcher name must be non-empty"));
                if (!safe_rut_literal_ok(hm.name))
                    return unsupported(hm.span,
                                       lit_str("header matcher name contains unsupported bytes"));
                if (is_hcm_mutated_header(hm.name))
                    return unsupported(
                        hm.span,
                        lit_str("BLOCKED_BY_RUT: header matcher targets an HCM-synthesized or "
                                "hop-by-hop/mutated header that Envoy transforms before routing"));
                if (hm.kind == ValueMatchKind::Exact)
                    return unsupported(
                        hm.span,
                        lit_str("BLOCKED_BY_RUT: exact header matching requires comma-joining "
                                "duplicate physical headers, which Rut req.header() does not "
                                "perform; use present_match instead"));
                if (hm.kind != ValueMatchKind::Present)
                    return invalid(hm.span, lit_str("header matcher kind is not recognized"));
                return unsupported(
                    hm.span,
                    lit_str("BLOCKED_BY_RUT: route header matchers require Envoy's "
                            "post-sanitization header view (stripping Connection-nominated "
                            "headers before routing), which Rut req.header() does not perform"));
            }
            if (match.query_parameters_len < 0 ||
                match.query_parameters_len > kMaxEnvoyQueryMatchers)
                return invalid(match.span, lit_str("route query matcher count is invalid"));
            if (match.query_parameters_len > 0 && match.query_parameters == nullptr)
                return invalid(match.span, lit_str("route query_parameters pointer is null"));
            for (::safecpp::range_int<0, kMaxEnvoyQueryMatchers + 1> qi;
                 qi < match.query_parameters_len;
                 ++qi) {
                const QueryParamMatcher& qm = match.query_parameters[qi.index()];
                if (qm.name.len == 0u || qm.name.ptr == nullptr)
                    return invalid(qm.span, lit_str("query matcher name must be non-empty"));
                if (!safe_rut_literal_ok(qm.name))
                    return unsupported(qm.span,
                                       lit_str("query matcher name contains unsupported bytes"));
                if (qm.kind != ValueMatchKind::Exact && qm.kind != ValueMatchKind::Present)
                    return invalid(qm.span, lit_str("query matcher kind is not recognized"));
                if (qm.kind == ValueMatchKind::Exact && !safe_rut_literal_ok(qm.exact_value))
                    return unsupported(qm.span,
                                       lit_str("query matcher value contains unsupported bytes"));
            }

            const RouteAction& action = vh.routes[ri.index()].action;
            if (action.kind == RouteActionKind::DirectResponse) {
                if (action.direct_response.status < 200u || action.direct_response.status > 599u)
                    return invalid(action.direct_response.span,
                                   lit_str("direct_response status must be in 200..599"));
                if (action.direct_response.has_body &&
                    action.direct_response.inline_string.len > 4096u)
                    return unsupported(action.direct_response.span,
                                       lit_str("inline_string exceeds 4096 bytes"));
                return unsupported(
                    action.direct_response.span,
                    lit_str("BLOCKED_BY_RUT: direct_response requires Envoy's dynamic Date and "
                            "Server: envoy response headers, which Rut response(...) does not "
                            "emit"));
            }
            if (action.kind == RouteActionKind::Redirect) {
                const Redirect& redir = action.redirect;
                const u16 code = redir.response_code == 0u ? 301u : redir.response_code;
                if (code != 301u && code != 302u && code != 303u && code != 307u && code != 308u)
                    return invalid(
                        redir.span,
                        lit_str("redirect response_code must be 301, 302, 303, 307, or 308"));
                if (redir.prefix_rewrite.len > 0u)
                    return unsupported(
                        redir.span,
                        lit_str("BLOCKED_BY_RUT: redirect prefix_rewrite requires preserving the "
                                "unmatched request path suffix, which static Rut redirects cannot "
                                "express"));
                if (redir.path_redirect.len == 0u)
                    return unsupported(
                        redir.span,
                        lit_str("BLOCKED_BY_RUT: redirect without path_redirect must preserve the "
                                "original request path, which static Rut redirects cannot "
                                "express"));
                if (redir.host_redirect.len == 0u)
                    return unsupported(
                        redir.span,
                        lit_str("BLOCKED_BY_RUT: redirect without host_redirect requires "
                                "preserving the request Host authority, which static Rut "
                                "responses cannot express without Connection: close"));
                if (!redir.https_redirect)
                    return unsupported(
                        redir.span,
                        lit_str("BLOCKED_BY_RUT: redirect without https_redirect: true preserves "
                                "X-Forwarded-Proto in Envoy rather than hardcoding http://"));
                if (!redir.strip_query)
                    return unsupported(
                        redir.span,
                        lit_str("BLOCKED_BY_RUT: redirect without strip_query: true must preserve "
                                "the request query string, which static Rut responses cannot "
                                "express"));
                return unsupported(
                    redir.span,
                    lit_str("BLOCKED_BY_RUT: redirect requires Envoy's dynamic Date and Server: "
                            "envoy response headers, which Rut response(...) does not emit"));
            }
            if (action.kind != RouteActionKind::Forward)
                return invalid(action.span, lit_str("route action kind is not recognized"));
            if (action.prefix_rewrite.len > 0u)
                return unsupported(
                    action.span,
                    lit_str("BLOCKED_BY_RUT: route prefix_rewrite cannot currently combine "
                            "target_transform with Envoy HEAD body-suppression policy in Rut"));
            if (action.host_rewrite_literal.len > 0u)
                return unsupported(
                    action.span,
                    lit_str("BLOCKED_BY_RUT: route host_rewrite_literal cannot currently combine "
                            "set_header with Envoy request_policy in Rut"));
            if (action.weighted_clusters_len > 0) {
                if (action.weighted_clusters == nullptr ||
                    action.weighted_clusters_len > kMaxEnvoyWeightedClusters)
                    return invalid(action.weighted_clusters_span,
                                   lit_str("invalid weighted_clusters list"));
                for (::safecpp::range_int<0, kMaxEnvoyWeightedClusters + 1> wi;
                     wi < action.weighted_clusters_len;
                     ++wi) {
                    const WeightedClusterEntry& wc = action.weighted_clusters[wi.index()];
                    if (wc.name.len == 0u || wc.name.ptr == nullptr)
                        return invalid(wc.name_span,
                                       lit_str("weighted cluster name must be a non-empty string"));
                    bool declared = false;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < model.clusters.len; ++j) {
                        if (wc.name.eq(model.clusters[j.index()].name)) {
                            declared = true;
                            break;
                        }
                    }
                    if (!declared)
                        return invalid(wc.name_span,
                                       lit_str("weighted cluster does not name a declared "
                                               "cluster"));
                }
                continue;
            }
            if (action.cluster.len == 0u || action.cluster.ptr == nullptr)
                return invalid(action.cluster_span,
                               lit_str("route cluster must be a non-empty string"));
            if (action.cluster.len > kMaxEnvoyNameLen)
                return unsupported(action.cluster_span, lit_str("name exceeds the bounded length"));
            bool declared = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < model.clusters.len; ++j) {
                if (action.cluster.eq(model.clusters[j.index()].name)) {
                    declared = true;
                    break;
                }
            }
            if (!declared)
                return invalid(action.cluster_span,
                               lit_str("route cluster does not name a declared cluster"));
        }
        return true;
    };

    const VhostView primary_vh{virtual_host.name,
                               virtual_host.name_span,
                               virtual_host.domains,
                               virtual_host.domains_len,
                               virtual_host.domains_span,
                               virtual_host.routes.data,
                               virtual_host.routes.len,
                               virtual_host.span};
    if (auto r = validate_vhost_routes(primary_vh); !r) return r;
    // PR #692 round-9 review, ported to the route-list model: validation
    // never checked that parsing established `domains: ["*"]` on the
    // virtual host. A hand-built `Bootstrap`, or a parsed copy with
    // `virtual_host.domains_span` cleared, still lowers even though the
    // generated route has no host dimension and therefore matches every
    // authority, which widens routing beyond what the model claims.
    // `domains_span` is the model's only record that `parse_virtual_host`
    // ever saw and accepted the exact single-element `["*"]` array (the
    // parser rejects every other `domains` value), the same evidence-bit
    // shape as `hcm.type_url_span` and `hcm.generate_request_id_span` below.
    if (virtual_host.domains_span.start == 0u && virtual_host.domains_span.end == 0u)
        return invalid(virtual_host.span, lit_str("virtual host domains must be [\"*\"]"));
    if (virtual_host.domains_len < 0 || virtual_host.domains_len > kMaxEnvoyDomainsPerVhost)
        return invalid(virtual_host.domains_span, lit_str("virtual host domains count is invalid"));
    if (virtual_host.domains_len > 0 && virtual_host.domains == nullptr)
        return invalid(virtual_host.domains_span, lit_str("virtual host domains pointer is null"));
    // Codex round-10 review: `parse_virtual_host`'s `name_string(...,
    // /*allow_empty=*/false, ...)` (src/envoy/parser.cc) guarantees every
    // parsed virtual host name is backed and non-empty. The public
    // hand-built-model overload bypasses that: an empty or unbacked
    // `virtual_host.name` carries no functional risk in THIS emission (the
    // name is never copied into the generated RUT text), but leaving it
    // unchecked would silently accept a bootstrap Envoy itself rejects at
    // startup (`envoy.config.route.v3.VirtualHost.name` has `min_len: 1`),
    // the same class of defensive-parity gap the cluster-name checks above
    // close for `model.clusters[i].name`.
    if (virtual_host.name.len == 0u || virtual_host.name.ptr == nullptr)
        return invalid(virtual_host.name_span,
                       lit_str("virtual host name must be a non-empty string"));
    // PR #692 round-12 review: revalidate the bounded length too, the same
    // gap the `action.cluster`/`cluster.name` length checks above close —
    // `name_string` (src/envoy/parser.cc:179-185) rejects every name over
    // `kMaxEnvoyNameLen` during parsing, but nothing re-checks that bound
    // here, so a hand-built or mutated `Bootstrap` with an overlong
    // `virtual_host.name` would otherwise still lower successfully.
    if (virtual_host.name.len > kMaxEnvoyNameLen)
        return unsupported(virtual_host.name_span, lit_str("name exceeds the bounded length"));
    // PR #692 round-4 review: revalidate the router filter's identity here
    // too, not just `suppress_envoy_headers` on it — a forged `router.name`
    // or a cleared `has_typed_config` would otherwise still lower
    // successfully and silently omit whatever filter the model actually
    // named (e.g. a Lua filter's behavior).
    if (!router.name.eq(kRouterFilterName))
        return invalid(router.name_span,
                       lit_str("router filter name must be envoy.filters.http.router"));
    if (!router.has_typed_config)
        return invalid(router.span, lit_str("router filter typed_config is required"));
    // PR #692 round-5 review: revalidate the network filter's identity too —
    // the same class of gap the router checks above close, one level up.
    // `filter_chain.filter_name` is a public field a caller can retarget at
    // another network filter (e.g. "envoy.filters.network.tcp_proxy") while
    // leaving `hcm` populated, and `hcm.type_url_span` — the model's only
    // record that the typed_config's `@type` was ever checked against the
    // v3 HttpConnectionManager type — stays the zero `Span{}` on a
    // hand-built model that skipped that check. Either forgery must not
    // still lower successfully and silently discard the modeled network
    // filter's behavior.
    if (!model.listener.filter_chain.filter_name.eq(kNetworkFilterName))
        return invalid(
            model.listener.filter_chain.filter_name_span,
            lit_str("network filter name must be envoy.filters.network.http_connection_manager"));
    if (hcm.type_url_span.start == 0u && hcm.type_url_span.end == 0u)
        return invalid(hcm.span, lit_str("network filter typed_config is required"));
    // PR #692 round-9 review: revalidate `codec_type` too, the same class of
    // gap the `type_url_span` check above closes one field over.
    // `codec_type_present` is the model's only record that `parse_hcm` ever
    // saw and accepted an explicit `codec_type: "HTTP1"` (the parser rejects
    // the implicit proto3-default `AUTO`, which admits downstream h2c on
    // this plaintext listener — see `CodecType` in
    // include/rut/envoy/parser.h); a hand-built `Bootstrap` passed to the
    // public `lower_to_rut(model, capabilities)` overload that clears
    // `codec_type_present`, or sets `codec_type` back to `Auto` while
    // leaving the presence bit set, would otherwise still lower
    // successfully, silently admitting the exact divergence this milestone
    // is scoped to exclude (the emitted request policy is pinned to
    // HTTP/1.1).
    if (!hcm.codec_type_present || hcm.codec_type != CodecType::Http1) {
        const Span span = hcm.codec_type_present ? hcm.codec_type_span : hcm.span;
        return invalid(span, lit_str("codec_type must be explicit HTTP1"));
    }
    // PR #692 round-6 review: revalidate `generate_request_id`'s evidence
    // too, the same class of gap the `type_url_span` check above closes one
    // field over. `HttpConnectionManager::generate_request_id_span` is the
    // model's only record that `parse_hcm` ever saw and accepted
    // `generate_request_id: false` (it stays the zero `Span{}` on a
    // hand-built model that never set the field, or that a caller cleared
    // after parsing); an omitted `generate_request_id` defaults to `true` in
    // real Envoy, which adds a random `x-request-id` to every upstream
    // request that this emitted RUT program never generates. Without this
    // check, a forged or incomplete model still lowers successfully and
    // silently admits that divergence.
    if (hcm.generate_request_id_span.start == 0u && hcm.generate_request_id_span.end == 0u)
        return invalid(hcm.span,
                       lit_str("generate_request_id: false is required; Rut does not generate "
                               "x-request-id"));
    // Codex round-10 review: `parse_hcm`'s `name_string(..., /*allow_empty=*/
    // false, ...)` (src/envoy/parser.cc) guarantees every parsed
    // `stat_prefix` is backed and non-empty (Envoy's own v3
    // `HttpConnectionManager.stat_prefix` has `min_len: 1`). The public
    // hand-built-model overload bypasses that; `stat_prefix` is never
    // copied into the generated RUT text either, but leaving it unchecked
    // would silently accept a bootstrap Envoy itself rejects at startup,
    // the same defensive-parity gap `virtual_host.name` above closes.
    if (hcm.stat_prefix.len.value() == 0u || hcm.stat_prefix.ptr == nullptr)
        return invalid(hcm.stat_prefix_span, lit_str("stat_prefix must be a non-empty string"));
    // PR #692 round-12 review: revalidate the bounded length too, the same
    // gap the `action.cluster`/`cluster.name`/`virtual_host.name` length
    // checks close elsewhere in this function — `name_string`
    // (src/envoy/parser.cc:179-185) rejects every name over
    // `kMaxEnvoyNameLen` during parsing, but nothing re-checks that bound
    // here, so a hand-built or mutated `Bootstrap` with an overlong
    // `stat_prefix` would otherwise still lower successfully.
    if (hcm.stat_prefix.len.value() > kMaxEnvoyNameLen)
        return unsupported(hcm.stat_prefix_span, lit_str("name exceeds the bounded length"));

    // PR #692 round-9 review: require the presence bit too, not just the
    // value — a hand-built model with `suppress_envoy_headers = true` but
    // `suppress_envoy_headers_present = false` used to lower successfully,
    // even though an omitted field defaults to `false` in real Envoy (which
    // then adds the headers this emitted policy assumes are suppressed).
    if (!router.suppress_envoy_headers_present || !router.suppress_envoy_headers) {
        const Span span = router.suppress_envoy_headers_present ? router.suppress_envoy_headers_span
                                                                : router.span;
        return unsupported(
            span,
            lit_str("BLOCKED_BY_RUT: x-envoy-upstream-service-time has no RUT equivalent; set "
                    "suppress_envoy_headers: true on the router filter"));
    }

    // Validate extra virtual hosts (vhosts 1..kMaxEnvoyVirtualHosts-1).
    const RouteConfiguration& rc = hcm.route_config;
    if (rc.extra_virtual_hosts_len < 0 || rc.extra_virtual_hosts_len > kMaxEnvoyVirtualHosts - 1)
        return invalid(rc.span, lit_str("virtual host count exceeds the bounded capacity"));
    if (rc.extra_virtual_hosts_len > 0 && rc.extra_virtual_hosts == nullptr)
        return invalid(rc.span, lit_str("extra_virtual_hosts pointer is null"));

    // Collect all virtual host views and run the full route-match/action
    // validator on every extra virtual host too.
    FixedVec<VhostView, kMaxEnvoyVirtualHosts> vhosts{};
    vhosts.push(primary_vh);
    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < rc.extra_virtual_hosts_len;
         ++vi) {
        const ExtraVirtualHost& evh = rc.extra_virtual_hosts[vi.index()];
        if (evh.name.len == 0u || evh.name.ptr == nullptr)
            return invalid(evh.name_span, lit_str("virtual host name must be a non-empty string"));
        if (evh.name.len > kMaxEnvoyNameLen)
            return unsupported(evh.name_span, lit_str("name exceeds the bounded length"));
        if (evh.domains_span.start == 0u && evh.domains_span.end == 0u)
            return invalid(evh.span, lit_str("virtual host domains is required"));
        if (evh.domains_len < 0 || evh.domains_len > kMaxEnvoyDomainsPerVhost)
            return invalid(evh.domains_span, lit_str("virtual host domains count is invalid"));
        if (evh.domains_len > 0 && evh.domains == nullptr)
            return invalid(evh.domains_span, lit_str("virtual host domains pointer is null"));
        if (evh.routes_len <= 0 || evh.routes_len > kMaxEnvoyRoutes || evh.routes == nullptr)
            return invalid(evh.span, lit_str("virtual host routes is invalid"));
        const VhostView ev{evh.name,
                           evh.name_span,
                           evh.domains,
                           evh.domains_len,
                           evh.domains_span,
                           evh.routes,
                           evh.routes_len,
                           evh.span};
        if (auto r = validate_vhost_routes(ev); !r) return r;
        vhosts.push(ev);
    }

    // Check duplicate domains across all virtual hosts, bound total emitted
    // non-wildcard @host scopes by RouteConfig::kMaxHostScopes (128), require
    // ignore_port_in_host_matching: true for non-wildcard domains, and reject
    // mixed suffix/prefix wildcards whose precedence differs from Envoy.
    constexpr i64 kMaxRutHostScopes = 128;
    i64 emitted_host_scopes = 0;
    bool has_suffix_wildcard = false;
    bool has_prefix_wildcard = false;
    FixedVec<Str, kMaxEnvoyVirtualHosts * kMaxEnvoyDomainsPerVhost> seen_domains{};
    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < vhosts.len; ++vi) {
        const Str* doms = nullptr;
        i64 dlen = 0;
        vhost_domains(vhosts[vi.index()], &doms, &dlen);
        for (::safecpp::range_int<0, kMaxEnvoyDomainsPerVhost + 1> di; di < dlen; ++di) {
            const Str dom = doms[di.index()];
            for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts * kMaxEnvoyDomainsPerVhost + 1> si;
                 si < seen_domains.len;
                 ++si) {
                if (seen_domains[si.index()].eq(dom))
                    return invalid(vhosts[vi.index()].domains_span,
                                   lit_str("duplicate virtual host domain"));
            }
            if (!seen_domains.push(dom))
                return unsupported(vhosts[vi.index()].domains_span,
                                   lit_str("too many virtual host domains"));
            if (!dom.eq(lit_str("*"))) {
                if (!route_host_pattern_valid(dom))
                    return invalid(vhosts[vi.index()].domains_span,
                                   lit_str("virtual host domain is not a valid Rut @host pattern"));
                if (dom.len > 0u && dom.ptr[0] == '[')
                    return unsupported(
                        vhosts[vi.index()].domains_span,
                        lit_str("BLOCKED_BY_RUT: bracketed IPv6 virtual host domains are "
                                "canonicalized by Rut @host whereas Envoy performs textual "
                                "lookup"));
                if (!rc.ignore_port_in_host_matching)
                    return unsupported(
                        vhosts[vi.index()].domains_span,
                        lit_str("BLOCKED_BY_RUT: Rut @host ignores authority ports; set "
                                "route_config.ignore_port_in_host_matching: true to opt into "
                                "port-insensitive host matching"));
                if (!hcm.strip_trailing_host_dot)
                    return unsupported(
                        vhosts[vi.index()].domains_span,
                        lit_str("BLOCKED_BY_RUT: Rut @host strips trailing dots from Host "
                                "headers; set http_connection_manager.strip_trailing_host_dot: "
                                "true to opt into trailing-dot-insensitive host matching"));
                if (dom.len >= 2u && dom.ptr[0] == '*' && dom.ptr[1] == '.')
                    has_suffix_wildcard = true;
                if (dom.len >= 2u &&
                    dom.ptr[(dom.len - ::rut::range_constant<1>())
                                .max(::rut::range_constant<0>())
                                .index()] == '*' &&
                    dom.ptr[(dom.len - ::rut::range_constant<2>())
                                .max(::rut::range_constant<0>())
                                .index()] == '.')
                    has_prefix_wildcard = true;
                if (has_suffix_wildcard && has_prefix_wildcard)
                    return unsupported(
                        vhosts[vi.index()].domains_span,
                        lit_str("BLOCKED_BY_RUT: mixing suffix wildcards (*.x) and prefix "
                                "wildcards (x.*) across virtual hosts has different precedence in "
                                "Envoy vs Rut"));
                if (!try_add_to(&emitted_host_scopes, 1) || emitted_host_scopes > kMaxRutHostScopes)
                    return unsupported(
                        vhosts[vi.index()].domains_span,
                        lit_str("BLOCKED_BY_RUT: more than 128 distinct non-wildcard @host scopes "
                                "exceed Rut's RouteConfig::kMaxHostScopes limit"));
            }
        }
    }

    // Bound combined emitted upstreams (clusters + synthesized weighted
    // upstreams) by HirModule::kMaxUpstreams (128).
    constexpr i64 kMaxRutUpstreams = 128;
    i64 weighted_route_count = 0;
    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < vhosts.len; ++vi) {
        const VhostView& vh = vhosts[vi.index()];
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> ri; ri < vh.routes_len; ++ri) {
            const Route& r = vh.routes[ri.index()];
            if (r.action.kind == RouteActionKind::Forward && r.action.weighted_clusters_len > 0) {
                if (!try_add_to(&weighted_route_count, 1))
                    return unsupported(r.action.weighted_clusters_span,
                                       lit_str("weighted route count overflow"));
            }
        }
    }
    i64 total_upstreams = 0;
    if (add_overflow(
            range_int{model.clusters.len}.value(), weighted_route_count, &total_upstreams) ||
        total_upstreams > kMaxRutUpstreams) {
        return unsupported(
            model.span,
            lit_str("BLOCKED_BY_RUT: total emitted upstreams (clusters + weighted_clusters "
                    "routes) exceed Rut's HirModule::kMaxUpstreams limit (128)"));
    }

    bool has_envoy_h1_forward = false;
    Span first_forward_span = virtual_host.routes[0].action.cluster_span;
    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < vhosts.len; ++vi) {
        const VhostView& vh = vhosts[vi.index()];
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> ri; ri < vh.routes_len; ++ri) {
            const Route& route = vh.routes[ri.index()];
            const RouteAction& action = route.action;
            if (action.kind != RouteActionKind::Forward) continue;
            if (hcm.strip_trailing_host_dot)
                return unsupported(
                    hcm.strip_trailing_host_dot_span,
                    lit_str("BLOCKED_BY_RUT: http_connection_manager.strip_trailing_host_dot: "
                            "true strips trailing dots before forwarding in Envoy, whereas Rut "
                            "request_policy host: .preserve forwards the original Host header"));
            if (route_uses_envoy_h1_policy(route, model)) {
                if (!has_envoy_h1_forward) first_forward_span = action.cluster_span;
                has_envoy_h1_forward = true;
            }
            if (!action.timeout_present)
                return unsupported(
                    action.span,
                    lit_str("BLOCKED_BY_RUT: Envoy's default 15s route timeout has no RUT "
                            "equivalent here; set route timeout \"0s\""));
            if (action.timeout.milliseconds != 0u)
                return unsupported(
                    action.timeout.span,
                    lit_str("BLOCKED_BY_RUT: a non-zero route timeout has no RUT equivalent here; "
                            "set route timeout \"0s\""));
        }
    }

    if (has_envoy_h1_forward && !caps.request_envoy_h1)
        return unsupported(
            first_forward_span,
            lit_str("BLOCKED_BY_RUT: Envoy preserves Host and lowercases upstream request header "
                    "names; RUT request_policy lacks host: .preserve"));
    if (has_envoy_h1_forward && !caps.response_envoy_h1)
        return unsupported(
            hcm.span,
            lit_str("BLOCKED_BY_RUT: Envoy lowercases response header names and preserves the "
                    "upstream date; RUT response_policy lacks header_order: .upstream"));
    if (!caps.local_reply_envoy_h1)
        return unsupported(
            hcm.route_config.span,
            lit_str("BLOCKED_BY_RUT: Envoy local replies (404 no route, 503 connect failure) need "
                    "the lowercase local_response/failure_policy layout"));
    return true;
}

// Codex round-6 review (P1): `RutSource::kCapacity` (128 KiB, see
// include/rut/envoy/converter.h) bounds the emitted program's BYTE count,
// but `rut`'s own frontend lexer separately bounds every program's TOKEN
// count at `LexedTokens::kMaxTokens` (include/rut/compiler/lexer.h) -- a
// bound this converter never checked at the time. A two-route bootstrap
// (`prefix: "/api/"` then the catch-all `"/"`) lowers to a byte-valid,
// under-capacity program (8804 bytes, well under `kCapacity`) that
// nonetheless failed `rut`'s own `lex()` with `TooManyTokens` at byte 8400
// back when `kMaxTokens` was 932, so `lower_to_rut` used to report success
// for a configuration `rut` couldn't even parse. #697 later raised
// `kMaxTokens` to 4096, under which that exact scenario lexes successfully
// (963 tokens; `golden_routes_a_prefix_then_root`,
// `tests/test_envoy_convert.cc`). #979 raised `kMaxTokens` again to 6144;
// the worst-case 8-route nested-prefix output now lexes successfully at 5542
// tokens (`capacity_covers_worst_case_node_arm_duplication`,
// `tests/test_envoy_convert.cc`). The fail-closed check below still
// guards generated source if converter output grows beyond the lexer limit
// (see
// `RutSource::kWorstCaseOrderedRouteListBytes`,
// include/rut/envoy/converter.h, and
// `capacity_covers_worst_case_node_arm_duplication`,
// tests/test_envoy_convert.cc).
//
// This estimate is intentionally conservative (never an UNDER-count) rather
// than exact, so `lower_to_rut` stays free of any dependency on `rut`'s own
// lexer/parser (`rut_envoy`/`rut-envoy-convert` deliberately link neither;
// see the CMake comment above the `rut_envoy` target). It mirrors the real
// lexer's rules closely enough to match it exactly for every token shape
// this converter ever emits (whitespace, `"`-quoted strings with `\`-escapes,
// identifier/keyword runs, digit runs), with one deliberate simplification:
// every other byte (each punctuation character, including both halves of a
// two-byte operator like `==`/`!=`) counts as its own token, so a two-byte
// operator here counts as 2 tokens where the real lexer's `EqEq`/`BangEq`
// counts 1 -- an over-count, never an under-count. Verified against the real
// lexer (tests/test_envoy_convert.cc's `token_budget_*` cases, which link
// `rut_compiler` test-only): this over-counts the routes (a)/(b)/(c) goldens
// by 0-2 tokens each, comfortably within their headroom under
// `LexedTokens::kMaxTokens`.
i64 estimate_conservative_token_count(Str text) {
    auto is_ident_start = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    };
    auto is_ident_continue = [&](char c) { return is_ident_start(c) || (c >= '0' && c <= '9'); };
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };

    // Every program also pays for the trailing EOF token.
    i64 count = 1;
    if (text.len == 0) return count;
    const char* const end = text.ptr + text.len.value();
    for (const char* p = text.ptr; p != end;) {
        const char c = *p++;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;

        // Comment text contributes no tokens.
        if (c == '/' && p != end && *p == '/') {
            ++p;
            while (p != end && *p != '\n') ++p;
            continue;
        }
        if (count == range_constant<UINT32_MAX>().value()) return count;
        if (!try_add_to(&count, 1)) RUT_TRAP("token estimate exceeds its storage");
        if (c == '"') {
            while (p != end && *p != '"') {
                const bool escaped = *p++ == '\\';
                if (escaped && p != end) ++p;
            }
            if (p != end) ++p;
        } else if (is_ident_start(c)) {
            while (p != end && is_ident_continue(*p)) ++p;
        } else if (is_digit(c)) {
            while (p != end && is_digit(*p)) ++p;
        }
    }
    return count;
}

// Shared by `lower_to_rut` and the test-only
// `lower_to_rut_ignoring_token_budget_for_test`: validates `model`, builds
// the ordered-route-list plan, and emits it. Callers are responsible for the
// lexer token-budget gate (`lower_to_rut` applies it; the test-only entry
// point deliberately does not, so tests can measure `RutSource::kCapacity`
// headroom independently of the separate, unrelated token budget -- see
// `RutSource::kWorstCaseOrderedRouteListBytes`'s doc comment).
FrontendResult<RutSource> emit_rut_source(const Bootstrap& model,
                                          const RutCapabilities& capabilities) {
    auto validated = validate(model, capabilities);
    if (!validated) return core::make_unexpected(validated.error());

    const RouteConfiguration& rc = model.listener.filter_chain.hcm.route_config;
    FixedVec<VhostView, kMaxEnvoyVirtualHosts> vhosts{};
    vhosts.push(VhostView{rc.virtual_host.name,
                          rc.virtual_host.name_span,
                          rc.virtual_host.domains,
                          rc.virtual_host.domains_len,
                          rc.virtual_host.domains_span,
                          rc.virtual_host.routes.data,
                          rc.virtual_host.routes.len,
                          rc.virtual_host.span});
    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < rc.extra_virtual_hosts_len;
         ++vi) {
        const ExtraVirtualHost& evh = rc.extra_virtual_hosts[vi.index()];
        vhosts.push(VhostView{evh.name,
                              evh.name_span,
                              evh.domains,
                              evh.domains_len,
                              evh.domains_span,
                              evh.routes,
                              evh.routes_len,
                              evh.span});
    }

    // Pre-register all weighted_clusters upstreams (and deduplicate by Route*)
    // so we can emit `upstream envoy_weighted_*` before any `route` blocks
    // without holding all per-node arm chains in stack memory at once.
    WeightedUpstreamTable weighted_table{};
    FixedVec<const Route*, kMaxEnvoyRoutes> weighted_routes{};
    auto find_or_register_weighted = [&](const Route& route) -> FrontendResult<i64> {
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> wi; wi < weighted_routes.len; ++wi) {
            if (weighted_routes[wi.index()] == &route) return wi.value();
        }
        auto id = register_weighted_upstream(route.action, model, &weighted_table);
        if (!id) return id;
        if (!weighted_routes.push(&route))
            return out_of_memory(route.action.weighted_clusters_span,
                                 lit_str("too many weighted_clusters routes to lower"));
        return id;
    };

    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < vhosts.len; ++vi) {
        const VhostView& vh = vhosts[vi.index()];
        for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> ri; ri < vh.routes_len; ++ri) {
            const Route& r = vh.routes[ri.index()];
            if (r.action.kind == RouteActionKind::Forward && r.action.weighted_clusters_len > 0) {
                auto id = find_or_register_weighted(r);
                if (!id) return core::make_unexpected(id.error());
            }
        }
    }

    RutSource output{};
    Writer writer(output);
    auto fail_overflow = [&]() -> FrontendResult<RutSource> {
        return out_of_memory(model.span, lit_str("generated RUT source is too large"));
    };

    const SocketAddress& listen = model.listener.address;

    if (!writer.put_cstr("listen ")) return fail_overflow();
    if (listen.is_ipv6) {
        if (is_ipv6_wildcard(listen.ipv6_bytes)) {
            if (!writer.put_cstr(":")) return fail_overflow();
        } else if (!writer.put_cstr("[") || !writer.put_ipv6_canonical(listen.ipv6_bytes) ||
                   !writer.put_cstr("]:")) {
            return fail_overflow();
        }
    } else if (listen.ipv4_host == 0u) {
        if (!writer.put_cstr(":")) return fail_overflow();
    } else if (!writer.put_ipv4_host(listen.ipv4_host) || !writer.put_cstr(":")) {
        return fail_overflow();
    }
    if (!writer.put_u16(listen.port) || !writer.put_cstr("\n")) return fail_overflow();

    if (model.clusters.len > kMaxEnvoyClusters) return fail_overflow();
    for (::safecpp::range_int<0, __int128_t{kMaxEnvoyClusters} + 1> i; i < model.clusters.len;
         ++i) {
        const Cluster& cluster = model.clusters[i.index()];
        const Endpoint* eps = nullptr;
        i64 ep_len = 0;
        cluster_endpoints(cluster, &eps, &ep_len);
        bool has_weights = false;
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei; ei < ep_len; ++ei) {
            if (eps[ei.index()].weight != 0u) has_weights = true;
        }
        if (ep_len == 1 && !has_weights) {
            if (!writer.put_cstr("upstream envoy_cluster_") || !writer.put_u16(i.to<u16>()) ||
                !writer.put_cstr(" at \"") || !writer.put_socket_addr_host_port(eps[0].address) ||
                !writer.put_cstr("\"\n"))
                return fail_overflow();
        } else {
            if (!writer.put_cstr("upstream envoy_cluster_") || !writer.put_u16(i.to<u16>()) ||
                !writer.put_cstr(" {\n    backends: ["))
                return fail_overflow();
            for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei; ei < ep_len; ++ei) {
                if (ei.value() > 0 && !writer.put_cstr(", ")) return fail_overflow();
                if (!writer.put_cstr("\"") ||
                    !writer.put_socket_addr_host_port(eps[ei.index()].address) ||
                    !writer.put_cstr("\""))
                    return fail_overflow();
                if (has_weights) {
                    const u16 w = eps[ei.index()].weight == 0u ? 1u : eps[ei.index()].weight;
                    if (!writer.put_cstr(": ") || !writer.put_u16(w)) return fail_overflow();
                }
            }
            if (!writer.put_cstr("]\n    connect_attempts: 1\n}\n")) return fail_overflow();
        }
    }

    for (::safecpp::range_int<0, kMaxEnvoyRoutes + 1> wi; wi < weighted_table.entries.len; ++wi) {
        const WeightedUpstreamEntry& we = weighted_table.entries[wi.index()];
        if (!writer.put_cstr("upstream envoy_weighted_") || !writer.put_i64(wi.value()) ||
            !writer.put_cstr(" {\n    backends: ["))
            return fail_overflow();
        for (::safecpp::range_int<0, kMaxEnvoyEndpointsPerCluster + 1> ei; ei < we.endpoints.len;
             ++ei) {
            if (ei.value() > 0 && !writer.put_cstr(", ")) return fail_overflow();
            if (!writer.put_cstr("\"") ||
                !writer.put_socket_addr_host_port(we.endpoints[ei.index()].address) ||
                !writer.put_cstr("\": ") || !writer.put_u16(we.endpoints[ei.index()].weight))
                return fail_overflow();
        }
        if (!writer.put_cstr("]\n    connect_attempts: 1\n}\n")) return fail_overflow();
    }

    const bool has_any_upstream = model.clusters.len > 0u || weighted_table.entries.len > 0u;
    if (has_any_upstream && !put_unmatched(writer)) return fail_overflow();

    const bool has_multiple_vhosts = vhosts.len > 1u;

    constexpr i64 kMaxRutRoutes = 1024;  // HirModule::kMaxRoutes
    i64 emitted_route_count = 0;
    auto count_emitted_route = [&](Span span) -> FrontendResult<bool> {
        if (!try_add_to(&emitted_route_count, 1) || emitted_route_count > kMaxRutRoutes)
            return unsupported(span,
                               lit_str("BLOCKED_BY_RUT: total emitted HTTP routes exceed Rut's "
                                       "HirModule::kMaxRoutes limit (1024)"));
        return true;
    };

    for (::safecpp::range_int<0, kMaxEnvoyVirtualHosts + 1> vi; vi < vhosts.len; ++vi) {
        const VhostView& vh = vhosts[vi.index()];
        auto nodes_res = collect_vhost_nodes(vh, model.span);
        if (!nodes_res) return core::make_unexpected(nodes_res.error());
        const VhostNodeList& nodes = nodes_res.value();

        const Str* doms = nullptr;
        i64 dlen = 0;
        vhost_domains(vh, &doms, &dlen);
        for (::safecpp::range_int<0, kMaxEnvoyDomainsPerVhost + 1> di; di < dlen; ++di) {
            const Str domain = doms[di.index()];
            const bool is_wildcard = domain.eq(lit_str("*"));
            bool emitted_root = false;
            for (::safecpp::range_int<0, kMaxEnvoyRoutes + 2> ni; ni < nodes.emit_nodes.len; ++ni) {
                const Str node_text = nodes.emit_nodes[ni.index()];
                const bool is_root = node_text.eq(lit_str("/"));
                auto planned = build_node_plan(
                    node_text, is_root, vh, nodes.node_candidates, model, &weighted_routes);
                if (!planned) return core::make_unexpected(planned.error());
                if (planned.value().omit) continue;
                if (is_root) emitted_root = true;
                const RouteArms& arms = planned.value().arms;
                if (planned.value().needs_exact_fallback) {
                    if (auto rc_ok = count_emitted_route(vh.span); !rc_ok)
                        return core::make_unexpected(rc_ok.error());
                    if (!put_route_exact_404(writer, node_text)) return fail_overflow();
                }
                if (node_needs_head_variant(arms, model)) {
                    if (auto rc_ok = count_emitted_route(vh.span); !rc_ok)
                        return core::make_unexpected(rc_ok.error());
                    if (!put_route_node(writer, node_text, arms, model, domain, "HEAD", 4u))
                        return fail_overflow();
                }
                if (auto rc_ok = count_emitted_route(vh.span); !rc_ok)
                    return core::make_unexpected(rc_ok.error());
                if (!put_route_node(writer, node_text, arms, model, domain, "", 0u))
                    return fail_overflow();
            }
            // Prevent path misses on a non-wildcard virtual host from falling
            // through to another overlapping virtual host (e.g. `*.example.com`
            // or `*`) in RouteConfig::match_canonical.
            if (!is_wildcard && has_multiple_vhosts && !emitted_root) {
                return unsupported(
                    vh.span,
                    lit_str("BLOCKED_BY_RUT: non-wildcard virtual host without a root \"/\" "
                            "catch-all coexisting with another virtual host requires an Envoy "
                            "404 miss barrier with Date/Server headers"));
            }
        }
    }

    if (!has_any_upstream && !put_unmatched(writer)) return fail_overflow();

    return output;
}

}  // namespace

FrontendResult<RutSource> lower_to_rut(const Bootstrap& model,
                                       const RutCapabilities& capabilities) {
    auto emitted = emit_rut_source(model, capabilities);
    if (!emitted) return emitted;

    // Codex round-6 review (P1): a byte-valid, under-`kCapacity` program can
    // still exceed `rut`'s own frontend lexer token budget (see
    // `estimate_conservative_token_count`'s doc comment above); fail closed
    // here instead of reporting success for a program `rut` cannot load.
    const auto estimated_tokens = estimate_conservative_token_count(emitted.value().view());
    if (estimated_tokens > LexedTokens::kMaxTokens)
        return too_many_tokens(
            model.span,
            lit_str("generated RUT source exceeds the compiler frontend's lexer token budget "
                    "(LexedTokens::kMaxTokens); reduce the number of routes or clusters"));

    return emitted;
}

FrontendResult<RutSource> lower_to_rut(const Bootstrap& model) {
    return lower_to_rut(model, kShippedRutCapabilities);
}

FrontendResult<RutSource> lower_to_rut_ignoring_token_budget_for_test(
    const Bootstrap& model, const RutCapabilities& capabilities) {
    return emit_rut_source(model, capabilities);
}

bool needs_h2c_preface_warning(const Bootstrap& model) {
    return model.listener.filter_chain.hcm.codec_type == CodecType::Http1;
}

namespace {

void add_report_item(
    CompatibilityReport* report, CompatibilityStatus status, Str feature, Str detail, Span span) {
    if (status == CompatibilityStatus::Supported) {
        if (!try_add_to(&report->supported_count, 1)) {
        }
    } else if (status == CompatibilityStatus::Warning) {
        if (!try_add_to(&report->warning_count, 1)) {
        }
    } else {
        if (!try_add_to(&report->unsupported_count, 1)) {
        }
    }
    if (!report->items.full()) {
        report->items.push(CompatibilityItem{status, feature, detail, span});
    }
}

auto member_either(const JsonDocument& doc, decltype(kJsonNoNode) obj, Str snake, Str camel) {
    const auto s = doc.member(obj, snake);
    if (s != kJsonNoNode) return s;
    return camel.len == 0u ? kJsonNoNode : doc.member(obj, camel);
}

bool str_has_colon(Str s) {
    if (s.ptr == nullptr || s.len == 0u) return false;
    for (const char *p = s.ptr, *e = p + s.len.value(); p != e; ++p) {
        if (*p == ':') return true;
    }
    return false;
}

}  // namespace

FrontendResult<CompatibilityReport> analyze_compatibility_report(Str source, JsonDocument& doc) {
    auto root_res = parse_json(source, doc);
    if (!root_res) return core::make_unexpected(root_res.error());

    CompatibilityReport report{};
    const auto root = doc.root;
    if (root == kJsonNoNode || doc.at(root).kind != JsonKind::Object) {
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("bootstrap"),
                        lit_str("bootstrap must be a JSON object"),
                        root == kJsonNoNode ? Span{} : doc.at(root).span);
        return report;
    }

    // Check top-level fields.
    for (auto child = range_int{doc.at(root).first_child}; child != kJsonNoNode;
         child = range_int{doc.at(child.to<unsigned>()).next_sibling}) {
        const JsonNode& m = doc.at(child.to<unsigned>());
        if (!m.key.eq(lit_str("static_resources")) && !m.key.eq(lit_str("staticResources"))) {
            add_report_item(&report,
                            CompatibilityStatus::Unsupported,
                            m.key,
                            lit_str("unsupported top-level bootstrap field"),
                            m.key_span);
        }
    }

    const auto sr =
        member_either(doc, root, lit_str("static_resources"), lit_str("staticResources"));
    if (sr == kJsonNoNode || doc.at(sr).kind != JsonKind::Object) {
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("static_resources"),
                        lit_str("static_resources object is required"),
                        doc.at(root).span);
        return report;
    }

    // Inspect listeners.
    const auto listeners = doc.member(sr, lit_str("listeners"));
    if (listeners != kJsonNoNode && doc.at(listeners).kind == JsonKind::Array) {
        report.listener_count = range_int{doc.at(listeners).child_count}.value();
        if (report.listener_count == 1) {
            add_report_item(&report,
                            CompatibilityStatus::Supported,
                            lit_str("listener"),
                            lit_str("single HTTP listener"),
                            doc.at(listeners).span);
        } else if (report.listener_count > 1) {
            add_report_item(&report,
                            CompatibilityStatus::Unsupported,
                            lit_str("listeners"),
                            lit_str("multiple listeners are unsupported"),
                            doc.at(listeners).span);
        }
        const auto l0 = doc.at(listeners).first_child;
        if (l0 != kJsonNoNode && doc.at(l0).kind == JsonKind::Object) {
            const auto laddr = doc.member(l0, lit_str("address"));
            if (laddr != kJsonNoNode && doc.at(laddr).kind == JsonKind::Object) {
                const auto lsa =
                    member_either(doc, laddr, lit_str("socket_address"), lit_str("socketAddress"));
                if (lsa != kJsonNoNode && doc.at(lsa).kind == JsonKind::Object) {
                    const auto lip = doc.member(lsa, lit_str("address"));
                    if (lip != kJsonNoNode && doc.at(lip).is_plain() &&
                        str_has_colon(doc.at(lip).raw)) {
                        add_report_item(&report,
                                        CompatibilityStatus::Unsupported,
                                        lit_str("ipv6_listener"),
                                        lit_str("IPv6 listener addresses are not yet supported by "
                                                "Rut listen declarations"),
                                        doc.at(lip).span);
                    }
                }
            }
            const auto fcs =
                member_either(doc, l0, lit_str("filter_chains"), lit_str("filterChains"));
            if (fcs != kJsonNoNode && doc.at(fcs).kind == JsonKind::Array &&
                doc.at(fcs).first_child != kJsonNoNode) {
                const auto fc0 = doc.at(fcs).first_child;
                const auto filters = doc.member(fc0, lit_str("filters"));
                if (filters != kJsonNoNode && doc.at(filters).kind == JsonKind::Array &&
                    doc.at(filters).first_child != kJsonNoNode) {
                    const auto f0 = doc.at(filters).first_child;
                    const auto tc =
                        member_either(doc, f0, lit_str("typed_config"), lit_str("typedConfig"));
                    if (tc != kJsonNoNode && doc.at(tc).kind == JsonKind::Object) {
                        const auto codec =
                            member_either(doc, tc, lit_str("codec_type"), lit_str("codecType"));
                        if (codec != kJsonNoNode && doc.at(codec).is_plain() &&
                            doc.at(codec).raw.eq(lit_str("HTTP1"))) {
                            add_report_item(
                                &report,
                                CompatibilityStatus::Warning,
                                lit_str("codec_type"),
                                lit_str("HTTP1 accepted; generated listen still recognizes h2c "
                                        "preface"),
                                doc.at(codec).span);
                        }
                        const auto hf =
                            member_either(doc, tc, lit_str("http_filters"), lit_str("httpFilters"));
                        if (hf != kJsonNoNode && doc.at(hf).kind == JsonKind::Array &&
                            doc.at(hf).child_count > 1u) {
                            add_report_item(&report,
                                            CompatibilityStatus::Unsupported,
                                            lit_str("http_filters"),
                                            lit_str("HTTP filters other than router are "
                                                    "unsupported"),
                                            doc.at(hf).span);
                        }
                        const auto rc =
                            member_either(doc, tc, lit_str("route_config"), lit_str("routeConfig"));
                        if (rc != kJsonNoNode && doc.at(rc).kind == JsonKind::Object) {
                            const auto vhs = member_either(
                                doc, rc, lit_str("virtual_hosts"), lit_str("virtualHosts"));
                            if (vhs != kJsonNoNode && doc.at(vhs).kind == JsonKind::Array) {
                                report.virtual_host_count =
                                    range_int{doc.at(vhs).child_count}.value();
                                if (report.virtual_host_count > 1) {
                                    add_report_item(&report,
                                                    CompatibilityStatus::Supported,
                                                    lit_str("virtual_hosts"),
                                                    lit_str("multi-vhost @host routing"),
                                                    doc.at(vhs).span);
                                }
                                for (auto vhc = range_int{doc.at(vhs).first_child};
                                     vhc != kJsonNoNode;
                                     vhc = range_int{doc.at(vhc.to<unsigned>()).next_sibling}) {
                                    const auto vh = vhc.to<unsigned>();
                                    const auto routes = doc.member(vh, lit_str("routes"));
                                    if (routes == kJsonNoNode ||
                                        doc.at(routes).kind != JsonKind::Array)
                                        continue;
                                    for (auto rchild = range_int{doc.at(routes).first_child};
                                         rchild != kJsonNoNode;
                                         rchild = range_int{
                                             doc.at(rchild.to<unsigned>()).next_sibling}) {
                                        const auto rnode = rchild.to<unsigned>();
                                        if (!try_add_to(&report.route_count, 1)) {
                                        }
                                        const auto match = doc.member(rnode, lit_str("match"));
                                        if (match != kJsonNoNode &&
                                            doc.at(match).kind == JsonKind::Object) {
                                            const auto hdrs = doc.member(match, lit_str("headers"));
                                            if (hdrs != kJsonNoNode &&
                                                doc.at(hdrs).kind == JsonKind::Array &&
                                                doc.at(hdrs).child_count > 0u) {
                                                if (!try_add_to(&report.header_matcher_count,
                                                                range_int{doc.at(hdrs).child_count}
                                                                    .value())) {
                                                }
                                            }
                                            const auto qps =
                                                member_either(doc,
                                                              match,
                                                              lit_str("query_parameters"),
                                                              lit_str("queryParameters"));
                                            if (qps != kJsonNoNode &&
                                                doc.at(qps).kind == JsonKind::Array &&
                                                doc.at(qps).child_count > 0u) {
                                                if (!try_add_to(&report.query_matcher_count,
                                                                range_int{doc.at(qps).child_count}
                                                                    .value())) {
                                                }
                                            }
                                        }
                                        const auto dr = member_either(doc,
                                                                      rnode,
                                                                      lit_str("direct_response"),
                                                                      lit_str("directResponse"));
                                        if (dr != kJsonNoNode) {
                                            if (!try_add_to(&report.direct_response_count, 1)) {
                                            }
                                        }
                                        const auto red = doc.member(rnode, lit_str("redirect"));
                                        if (red != kJsonNoNode) {
                                            if (!try_add_to(&report.redirect_count, 1)) {
                                            }
                                        }
                                        const auto ra = doc.member(rnode, lit_str("route"));
                                        if (ra != kJsonNoNode &&
                                            doc.at(ra).kind == JsonKind::Object) {
                                            if (member_either(doc,
                                                              ra,
                                                              lit_str("weighted_clusters"),
                                                              lit_str("weightedClusters")) !=
                                                kJsonNoNode) {
                                                if (!try_add_to(&report.weighted_route_count, 1)) {
                                                }
                                            }
                                            if (member_either(doc,
                                                              ra,
                                                              lit_str("prefix_rewrite"),
                                                              lit_str("prefixRewrite")) !=
                                                    kJsonNoNode ||
                                                member_either(doc,
                                                              ra,
                                                              lit_str("host_rewrite_literal"),
                                                              lit_str("hostRewriteLiteral")) !=
                                                    kJsonNoNode) {
                                                if (!try_add_to(&report.rewrite_route_count, 1)) {
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Inspect clusters.
    const auto clusters = doc.member(sr, lit_str("clusters"));
    if (clusters != kJsonNoNode && doc.at(clusters).kind == JsonKind::Array) {
        report.cluster_count = range_int{doc.at(clusters).child_count}.value();
        for (auto cc = range_int{doc.at(clusters).first_child}; cc != kJsonNoNode;
             cc = range_int{doc.at(cc.to<unsigned>()).next_sibling}) {
            const auto cnode = cc.to<unsigned>();
            const auto ct =
                member_either(doc, cnode, lit_str("connect_timeout"), lit_str("connectTimeout"));
            if (ct != kJsonNoNode) {
                add_report_item(&report,
                                CompatibilityStatus::Warning,
                                lit_str("connect_timeout"),
                                lit_str("accepted but not enforced at runtime"),
                                doc.at(ct).span);
            }
            const auto la =
                member_either(doc, cnode, lit_str("load_assignment"), lit_str("loadAssignment"));
            if (la != kJsonNoNode && doc.at(la).kind == JsonKind::Object) {
                const auto eps = doc.member(la, lit_str("endpoints"));
                if (eps != kJsonNoNode && doc.at(eps).kind == JsonKind::Array) {
                    for (auto lc = range_int{doc.at(eps).first_child}; lc != kJsonNoNode;
                         lc = range_int{doc.at(lc.to<unsigned>()).next_sibling}) {
                        const auto lbeps = member_either(doc,
                                                         lc.to<unsigned>(),
                                                         lit_str("lb_endpoints"),
                                                         lit_str("lbEndpoints"));
                        if (lbeps == kJsonNoNode || doc.at(lbeps).kind != JsonKind::Array) continue;
                        for (auto ec = range_int{doc.at(lbeps).first_child}; ec != kJsonNoNode;
                             ec = range_int{doc.at(ec.to<unsigned>()).next_sibling}) {
                            if (!try_add_to(&report.endpoint_count, 1)) {
                            }
                            const auto ep = doc.member(ec.to<unsigned>(), lit_str("endpoint"));
                            if (ep == kJsonNoNode) continue;
                            const auto addr = doc.member(ep, lit_str("address"));
                            if (addr == kJsonNoNode) continue;
                            const auto sa = member_either(
                                doc, addr, lit_str("socket_address"), lit_str("socketAddress"));
                            if (sa == kJsonNoNode) continue;
                            const auto ip = doc.member(sa, lit_str("address"));
                            if (ip != kJsonNoNode && doc.at(ip).is_plain() &&
                                str_has_colon(doc.at(ip).raw)) {
                                if (!try_add_to(&report.ipv6_endpoint_count, 1)) {
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (report.direct_response_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("direct_response"),
                        lit_str("direct_response requires Envoy dynamic Date/Server headers"),
                        Span{});
    if (report.redirect_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("redirect"),
                        lit_str("redirect requires Envoy dynamic Date/Server headers"),
                        Span{});
    if (report.weighted_route_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Supported,
                        lit_str("weighted_clusters"),
                        lit_str("lowered to weighted upstream backends"),
                        Span{});
    if (report.rewrite_route_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("route_rewrites"),
                        lit_str("route prefix_rewrite and host_rewrite_literal cannot yet "
                                "preserve full Envoy request/HEAD policies in Rut"),
                        Span{});
    if (report.header_matcher_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("header_matchers"),
                        lit_str("route header matchers require Envoy post-sanitization header "
                                "view"),
                        Span{});
    if (report.query_matcher_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Supported,
                        lit_str("query_matchers"),
                        lit_str("lowered to req.query() guards"),
                        Span{});
    if (report.ipv6_endpoint_count > 0)
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("ipv6_endpoints"),
                        lit_str("IPv6 upstream endpoints are not yet supported by Rut static "
                                "upstream declarations"),
                        Span{});

    // Authoritative check: run the full parser + lowering pipeline so
    // `convertible == true` strictly guarantees `lower_to_rut` succeeds.
    auto parsed = parse_bootstrap_json(source, doc);
    if (!parsed) {
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("parse"),
                        parsed.error().detail,
                        parsed.error().span);
        report.convertible = false;
        return report;
    }
    auto lowered = lower_to_rut(parsed.value());
    if (!lowered) {
        add_report_item(&report,
                        CompatibilityStatus::Unsupported,
                        lit_str("lowering"),
                        lowered.error().detail,
                        lowered.error().span);
        report.convertible = false;
        return report;
    }

    report.convertible = (report.unsupported_count == 0);
    return report;
}

bool format_compatibility_report(const CompatibilityReport& report, RutSource* out) {
    if (out == nullptr) return false;
    *out = RutSource{};
    Writer w(*out);

    auto put_kv_i64 = [&](const char* key, i64 val, bool comma) -> bool {
        return w.put_cstr("    \"") && w.put_cstr(key) && w.put_cstr("\": ") && w.put_i64(val) &&
               w.put_cstr(comma ? ",\n" : "\n");
    };

    if (!w.put_cstr("{\n  \"convertible\": ") ||
        !w.put_cstr(report.convertible ? "true" : "false") ||
        !w.put_cstr(",\n  \"summary\": {\n") ||
        !put_kv_i64("listeners", report.listener_count, true) ||
        !put_kv_i64("virtual_hosts", report.virtual_host_count, true) ||
        !put_kv_i64("routes", report.route_count, true) ||
        !put_kv_i64("clusters", report.cluster_count, true) ||
        !put_kv_i64("endpoints", report.endpoint_count, true) ||
        !put_kv_i64("ipv6_endpoints", report.ipv6_endpoint_count, true) ||
        !put_kv_i64("direct_responses", report.direct_response_count, true) ||
        !put_kv_i64("redirects", report.redirect_count, true) ||
        !put_kv_i64("weighted_routes", report.weighted_route_count, true) ||
        !put_kv_i64("rewrite_routes", report.rewrite_route_count, true) ||
        !put_kv_i64("header_matchers", report.header_matcher_count, true) ||
        !put_kv_i64("query_matchers", report.query_matcher_count, true) ||
        !put_kv_i64("supported", report.supported_count, true) ||
        !put_kv_i64("warnings", report.warning_count, true) ||
        !put_kv_i64("unsupported", report.unsupported_count, false) ||
        !w.put_cstr("  },\n  \"items\": [\n"))
        return false;

    for (::safecpp::range_int<0, kMaxCompatibilityItems + 1> i; i < report.items.len; ++i) {
        const CompatibilityItem& item = report.items[i.index()];
        const char* status_str = item.status == CompatibilityStatus::Supported ? "supported"
                                 : item.status == CompatibilityStatus::Warning ? "warning"
                                                                               : "unsupported";
        if (!w.put_cstr("    {\"status\": \"") || !w.put_cstr(status_str) ||
            !w.put_cstr("\", \"feature\": \"") || !w.put_escaped(item.feature) ||
            !w.put_cstr("\", \"detail\": \"") || !w.put_escaped(item.detail) ||
            !w.put_cstr("\", \"line\": ") || !w.put_i64(range_int{item.span.line}.value()) ||
            !w.put_cstr(", \"col\": ") || !w.put_i64(range_int{item.span.col}.value()) ||
            !w.put_cstr(i.value() + 1 < report.items.len ? "},\n" : "}\n"))
            return false;
    }
    return w.put_cstr("  ]\n}\n");
}

}  // namespace rut::envoy
