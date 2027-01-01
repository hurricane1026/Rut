#pragma once

#include "rut/common/byte_span.h"
#include "rut/common/range_int.h"
#include "rut/native_build_id.h"
#include "rut/native_program.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"

namespace rut::native {
// Private, same-build ABI. Artifacts contain executable code and are trusted
// like the source compiler; they are not a portable configuration format.
constexpr u64 kMagic = 0x5255544e41544956ull;
// Version 24 records passive-health metadata; version 25 adds active probe type
// and deadline metadata to that combined native artifact layout.
// Version 26 adds the pre-send connection attempt budget; version 27 adds route
// request-body admission metadata; version 28 combines both independent
// layouts. Version 29 records upstream connect timeouts.
// Version 30 records upstream response-header timeouts.
// Version 31 records the active probe Host authority.
// Version 32 records active probe status sets.
// Version 33 records active probe initial-readiness gating.
// Version 34 records the unhealthy probe cadence.
// Version 35 records static upstream failover targets.
// Version 36 records the active probe concurrency limit.
// Version 37 records the response body idle timeout.
// Version 38 records the upstream write timeout.
// Version 39 records unresolved upstream DNS metadata.
// Version 40 records active unhealthy status sets.
// Version 42 records active probe headers.
// Version 43 changes the native notification helper to accept a shard index.
// Version 44 records the active probe TLS identity.
// Version 45 records one-shot timers and supports persistent scalar locals across waits.
// Version 46 permits timer callbacks without an automatic schedule.
// Version 47 combines timer support with signed 64-bit rate-limit policy fields and IDs.
// Version 48 records the JWE worker-key capability.
// Version 49 records the fixed POST-to-PUT forwarding flag.
// Version 50 expands static upstreams to 16 backends and maps backend selection separately.
// Version 51 expands RouteConfig::kMaxUpstreams and RouteConfig::kMaxHostScopes to 128.
// Version 52 decouples RouteTrie TrieNode from kMaxRoutes and raises RouteConfig::kMaxRoutes to
// 1024.
using ArtifactVersion = u32;  // RUT_32BIT: ABI version 52 stores this field in four bytes.
constexpr ArtifactVersion kVersion = 52;
struct StreamHeader {
    u64 magic;
    u32 version;
    char build_id[sizeof(kBuildId)];
    u64 artifact_size;
};
using ArtifactMetadataSize = u32;  // RUT_32BIT: ABI version 47 stores this field in four bytes.
using ArtifactRouteCount = u32;    // RUT_32BIT: ABI version 47 stores this field in four bytes.
struct Header {
    u64 magic;
    u32 version;
    u32 config_size;
    u64 size;
    ArtifactMetadataSize metadata_size;
    ArtifactRouteCount route_count;
    u32 relocation_count;
    u32 symbol_count;
    u32 regex_count;
    u32 ebpf_plan_size;
    RouteConfig::DispatchKind dispatch;
    bool has_listener;
    ListenerSpec listener;
    AccessLogSinkSpec access_log;
};
static_assert(sizeof(ArtifactMetadataSize) == 4 && __builtin_offsetof(Header, metadata_size) == 24);
static_assert(__builtin_offsetof(Header, route_count) == 28);
static_assert(sizeof(RouteConfig) <= UINT32_MAX - 7);  // Leave room for eight-byte padding.
using ArtifactConfigOffset = u32;  // RUT_32BIT: ABI version 47 RouteConfig offsets.
static_assert(sizeof(ArtifactConfigOffset) == 4);
struct Relocation {
    ArtifactConfigOffset field;  // byte offset in RouteConfig
    ArtifactConfigOffset config_offset;
    u64 blob_offset;  // zero selects config_offset
};
struct alignas(8) Symbol {
    ArtifactConfigOffset field;
    char name[256];
};
struct Regex {
    char symbol[96];
    u64 database_offset;
    u32 database_size;
};
inline u32 metadata_offset(const RouteConfig& c) {
    constexpr auto limit = range_constant<sizeof(RouteConfig)>().to<ArtifactMetadataSize>();
    constexpr auto extent = range_constant<sizeof(c.upstreams)>().to<ArtifactMetadataSize>();
    ArtifactMetadataSize offset = 0;
    if (!byte_span_offset_within(&c, limit, &c.upstreams, extent, &offset)) return 0;
    return offset;
}
inline u32 metadata_size(const RouteConfig& c) {
    constexpr auto limit = range_constant<sizeof(RouteConfig)>().to<ArtifactMetadataSize>();
    constexpr auto last_member_size = range_constant<sizeof(c.es256_configuration_bytes_used)>();
    ArtifactMetadataSize start = 0;
    ArtifactMetadataSize last = 0;
    if (!byte_span_offset_within(&c,
                                 limit,
                                 &c.upstreams,
                                 range_constant<sizeof(c.upstreams)>().to<ArtifactMetadataSize>(),
                                 &start) ||
        !byte_span_offset_within(&c,
                                 limit,
                                 &c.es256_configuration_bytes_used,
                                 last_member_size.to<ArtifactMetadataSize>(),
                                 &last))
        return 0;
    const auto finish = range_int{last} + last_member_size;
    range_int<0, sizeof(RouteConfig) + 1> size;
    if (!size.try_set((finish - range_int{start}).value())) return 0;
    return size.to<ArtifactMetadataSize>();
}

// Enumerate every Str object in the serialized regions, including inactive
// fixed-capacity slots. The visitor may inspect addresses but must not read a
// slot: native loading uses this on an already-valid destination before copy.
template <typename F>
[[nodiscard]] bool visit_all_route_string_slots(RouteEntry& route, F f) {
    auto rewrite = [&](WsTextRewrite& r) { return f(r.prefix) && f(r.suffix) && f(r.source_path); };
    if (!f(route.ws_subprotocol) || !f(route.ws_close_reason)) return false;
    for (auto& policy : route.ws_close_policies)
        if (!f(policy.reason)) return false;
    for (auto& recipe : route.ws_forward_texts)
        if (!rewrite(recipe)) return false;
    return rewrite(route.ws_forward_text);
}

template <typename F>
[[nodiscard]] bool visit_all_metadata_string_slots(RouteConfig& c, F f) {
    for (auto& policy : c.response_policies) {
        if (!f(policy.server)) return false;
        for (auto& name : policy.hide_headers)
            if (!f(name)) return false;
    }
    for (auto& p : c.failure_policies)
        if (!f(p.reason) || !f(p.content_type) || !f(p.server) || !f(p.body)) return false;
    for (auto& p : c.target_transforms)
        if (!f(p.strip_prefix) || !f(p.replace_prefix)) return false;
    for (auto& p : c.redirect_policies)
        if (!f(p.reason) || !f(p.server) || !f(p.content_type) || !f(p.static_authority) ||
            !f(p.target_path) || !f(p.body))
            return false;
    for (auto& p : c.strict_local_response_policies)
        if (!f(p.reason) || !f(p.content_type) || !f(p.server) || !f(p.body)) return false;
    for (auto& configuration : c.rs256_configurations)
        if (!f(configuration)) return false;
    for (auto& configuration : c.es256_configurations)
        if (!f(configuration)) return false;
    return true;
}
// Inspect serialized lengths before copying bytes into live Str objects.
// The visitor supplies addresses of valid destination slots without reading them.
template <typename F>
[[nodiscard]] bool validate_raw_string_slots(const void* destination,
                                             u64 size,
                                             const u8* source,
                                             F visit) {
    if (!source) return false;
    return visit([&](Str& slot) {
        u64 offset = 0;
        if (!byte_span_offset_within(destination, size, &slot, u64{sizeof(RawStr)}, &offset))
            return false;
        RawStr raw{};
        __builtin_memcpy(&raw, source + offset, sizeof(raw));
        return raw.len >= 0;
    });
}

// Explicitly enumerate every configuration byte view. Dispatch views are rebuilt
// from owned routes; function pointers use a separate symbol table.
template <typename F>
bool visit_views(RouteConfig& c, F f) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.response_body_count; ++i)
        if (!f(c.response_bodies[i.index()].data, c.response_bodies[i.index()].len)) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.header_pool_used; ++i) {
        if (!f(c.header_keys[i.index()].data, c.header_keys[i.index()].len) ||
            !f(c.header_values[i.index()].data, c.header_values[i.index()].len))
            return false;
    }
    auto str = [&](Str& s) { return f(s.ptr, s.len.value()); };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.route_count; ++i) {
        auto rewrite = [&](WsTextRewrite& r) {
            if (r.source == WsTextSource::Dynamic)
                return !r.prefix.ptr && !r.prefix.len.value() && !r.suffix.ptr &&
                       !r.suffix.len.value() && !r.source_path.ptr && !r.source_path.len.value();
            if (r.source > WsTextSource::MessageBytes ||
                (r.source == WsTextSource::MessageBytes &&
                 (r.prefix.len.value() || r.suffix.len.value())) ||
                !str(r.prefix) || !str(r.suffix))
                return false;
            if (r.source == WsTextSource::JsonString || r.source == WsTextSource::JsonNumberText ||
                r.source == WsTextSource::JsonStringify)
                return r.source_path.len.value() <= json::kMaxBytes && str(r.source_path);
            return r.source_path.ptr == nullptr && r.source_path.len.value() == 0;
        };
        if (!rewrite(c.routes[i.index()].ws_forward_text) ||
            !str(c.routes[i.index()].ws_close_reason) || !str(c.routes[i.index()].ws_subprotocol))
            return false;
        if (c.routes[i.index()].ws_forward_text_count > kWsMaxForwardTexts) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
             j < c.routes[i.index()].ws_forward_text_count;
             ++j)
            if (!rewrite(c.routes[i.index()].ws_forward_texts[j.index()])) return false;
        if (c.routes[i.index()].ws_close_policy_count > kWsMaxClosePolicies) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
             j < c.routes[i.index()].ws_close_policy_count;
             ++j)
            if (!str(c.routes[i.index()].ws_close_policies[j.index()].reason)) return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.response_policy_count; ++i) {
        auto& p = c.response_policies[i.index()];
        if (!str(p.server)) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < p.hide_header_count; ++j)
            if (!str(p.hide_headers[j.index()])) return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.failure_policy_count; ++i) {
        auto& p = c.failure_policies[i.index()];
        if (!str(p.reason) || !str(p.content_type) || !str(p.server) || !str(p.body)) return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.target_transform_count; ++i) {
        auto& p = c.target_transforms[i.index()];
        if (!str(p.strip_prefix) || !str(p.replace_prefix)) return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.redirect_policy_count; ++i) {
        auto& p = c.redirect_policies[i.index()];
        if (!str(p.reason) || !str(p.server) || !str(p.content_type) || !str(p.static_authority) ||
            !str(p.target_path) || !str(p.body))
            return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.strict_local_response_policy_count;
         ++i) {
        auto& p = c.strict_local_response_policies[i.index()];
        if (!str(p.reason) || !str(p.content_type) || !str(p.server) || !str(p.body)) return false;
    }
    if (c.rs256_configuration_count > Rs256Policies::kMaxPolicies) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.rs256_configuration_count; ++i)
        if (!str(c.rs256_configurations[i.index()])) return false;
    if (c.es256_configuration_count > Es256Policies::kMaxPolicies) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.es256_configuration_count; ++i)
        if (!str(c.es256_configurations[i.index()])) return false;
    return true;
}
}  // namespace rut::native
