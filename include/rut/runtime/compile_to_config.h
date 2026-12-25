#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/range_int.h"
#include "rut/compiler/jwe_profile.h"
#include "rut/compiler/password_profile.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_sign_config.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/timer_wheel.h"
#include "safecpp/checked_index_range.h"

// Bridge header: copy the RIR module's declarative content (upstreams
// with addresses, response bodies, response header sets) into a
// RouteConfig so the runtime can serve the compiled handlers.
//
// This helper intentionally does NOT register route entries — those
// require the JitEngine to have compiled and looked up each handler
// function, which is orthogonal to the declarative content here.
// Callers typically:
//   1. jit::codegen(rir.module) → LLVM IR module
//   2. engine.compile(...)
//   3. populate_route_config(cfg, rir.module) for upstreams / bodies /
//      header sets
//   4. register_jit_routes(cfg, rir.module, engine) to select the
//      correct dispatcher and add every route handler
//   5. At the RouteConfig ACTIVATION boundary (not merely after compiling):
//      cache_registry_publish_config(cfg). The cache helpers read the
//      process-global registry, so preparing a replacement config must not
//      publish early and perturb the still-live program. The production
//      loader exposes activate_rut_program() for this step.
//
// Two supported preconditions on `cfg`:
//
//   1. FULLY EMPTY (no routes / upstreams / bodies / header sets).
//      Helper populates every upstream from the module. Requires every
//      DSL upstream to have an address (`upstream X at "..."` or
//      `upstream X { host, port }`). Name-only upstreams cause a
//      fail-fast return because the helper has no address to bind.
//
//   2. PRE-BOUND UPSTREAMS (cfg.upstream_count == mod.upstream_count,
//      bodies / header sets / routes still empty). Helper skips the
//      upstream loop and only populates bodies + header sets. The
//      caller is responsible for having added upstreams in DSL
//      declaration order — the helper verifies each cfg.upstreams[i]
//      name matches mod.upstreams[i] under ASCII case-sensitive
//      compare, so mis-ordered or mis-named entries are caught before
//      the compile-time `upstream_index` resolves to the wrong
//      backend. This is the workflow to use when some or all
//      upstreams are name-only in the DSL and bound at runtime (from
//      a config file, env var, CLI flag, service discovery, etc.).
//
// Any other shape — partial routes / bodies / header sets already in
// cfg, or upstream_count mismatching mod.upstream_count — is rejected.
//
// Returns true on full success. On any partial failure (capacity
// exceeded, validation rejected) the function stops and returns false;
// `cfg` may have been partially populated, so callers should discard
// it rather than try to reuse it.

#include "rut/compiler/hir.h"  // HirModule::kMaxTimers (frontend timer cap)
#include "rut/compiler/rir.h"
#include "rut/compiler/verifier.h"
#include "rut/jit/codegen.h"
#include "rut/jit/jit_engine.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/cidr_set.h"
#include "rut/runtime/gauge_table.h"
#include "rut/runtime/hash_table.h"
#include "rut/runtime/route_table.h"

namespace rut {

// Redirect IDs are embedded in RIR terminators, so validating only the
// metadata table is insufficient: a forged instruction could otherwise reach
// codegen or route registration with an out-of-range reference.  Keep this
// narrow publication-boundary check shared by the loader and the config
// population helper.
inline bool redirect_references_valid(const rir::Module& mod) {
    if (!redirect_policy_table_valid(mod.redirect_policies, mod.redirect_policy_count))
        return false;
    if (mod.func_count != 0 && mod.functions == nullptr) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < mod.func_count; ++fi) {
        const auto& fn = mod.functions[fi.index()];
        if (fn.block_count != 0 && fn.blocks == nullptr) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fn.block_count; ++bi) {
            const auto& block = fn.blocks[bi.index()];
            if (block.inst_count != 0 && block.insts == nullptr) return false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ii < block.inst_count; ++ii) {
                const auto& inst = block.insts[ii.index()];
                if (inst.op != rir::Opcode::RetRedirect) continue;
                const i64 id = inst.imm.i32_val;
                if (inst.operand_count != 0 || id <= 0 ||
                    id > range_int{mod.redirect_policy_count}.value() ||
                    !redirect_policy_spec_valid(mod.redirect_policies[::rut::one_based_index(id)]))
                    return false;
            }
        }
    }
    return true;
}

static_assert(HirModule::kMaxRoutes == range_constant<RouteConfig::kMaxRoutes>().value(),
              "frontend and runtime HTTP route limits must match");
// The frontend (analyze.cc) caps declared timers at HirModule::kMaxTimers so a
// surplus is a deterministic DSL error; that cap must fit the runtime table, or
// RouteConfig::add_timer would still reject the overflow at load time.
static_assert(HirModule::kMaxTimers <= RouteConfig::kMaxTimers,
              "frontend timer cap must not exceed the runtime timer table");
// Same containment rule for Cache instance declarations.
static_assert(HirModule::kMaxCaches <= RouteConfig::kMaxCacheInstances,
              "frontend cache cap must not exceed the runtime cache table");
static_assert(HirModule::kMaxHashes <= RouteConfig::kMaxHashInstances,
              "frontend hash cap must not exceed the runtime hash table");
static_assert(HirModule::kMaxGauges <= RouteConfig::kMaxGaugeInstances,
              "frontend gauge cap must not exceed the runtime gauge table");
static_assert(HirModule::kMaxSets <= RouteConfig::kMaxSetInstances,
              "frontend set cap must not exceed the runtime set table");

inline bool rir_function_needs_req_body(const rir::Function& fn) {
    if (fn.blocks == nullptr) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fn.block_count; ++bi) {
        const auto& block = fn.blocks[bi.index()];
        if (block.insts == nullptr) continue;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ii < block.inst_count; ++ii) {
            if (block.insts[ii.index()].op == rir::Opcode::ReqBody) return true;
        }
    }
    return false;
}

inline bool rir_function_buffers_h2_forward_body(const rir::Function& fn, const rir::Module& mod) {
    if (fn.blocks == nullptr) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fn.block_count; ++bi) {
        const auto& block = fn.blocks[bi.index()];
        if (block.insts == nullptr) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ii < block.inst_count; ++ii) {
            const auto& inst = block.insts[ii.index()];
            if ((inst.op == rir::Opcode::ReqSetPath || inst.op == rir::Opcode::ReqSetBody) &&
                inst.imm.i32_val == 1)
                return true;
            if (inst.op == rir::Opcode::ReqSetBody) return true;
            if (inst.op == rir::Opcode::ReqSetTargetTransform && inst.imm.i32_val > 0) {
                range_int<1, __int128_t{INT32_MAX} + 1> transform_id;
                if (!transform_id.try_set(inst.imm.i32_val)) return false;
                if (transform_id <= mod.target_transform_count) {
                    range_int<0, kMaxForwardTargetTransforms> transform_slot;
                    if (!transform_slot.try_set((transform_id - range_constant<1>()).value()))
                        return false;
                    if (transform_slot.at(mod.target_transforms).mode !=
                        ForwardTargetTransformMode::CleanPrefix)
                        return true;
                }
            }
        }
    }
    return false;
}

inline bool configure_route_dispatch(RouteConfig& cfg, const rir::Module& mod) {
    if (cfg.route_count != 0) return false;
    cfg.http_cache_identity = http_cache_config_identity();
    cfg.http_cache_route_count = 0;
    if (mod.func_count > 0 && mod.functions == nullptr) return false;

    // Count only HTTP routes — timer functions are fired on a schedule, not matched
    // against request paths. Including them would (a) overflow the kMaxRoutes-sized
    // paths[] when func_count exceeds kMaxRoutes (routes + timers can reach
    // kMaxRoutes + kMaxTimers), and (b) let a timer name influence trie selection.
    Str paths[RouteConfig::kMaxRoutes];
    range_int<0, RouteConfig::kMaxRoutes + 1> route_count;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.func_count; ++i) {
        if (mod.functions[i.index()].is_timer) continue;
        range_int<0, RouteConfig::kMaxRoutes> index;
        if (!index.try_set(route_count.value())) return false;
        auto& path = index.at(paths);
        path = mod.functions[i.index()].route_pattern;
        if (path.len.value() > 0 && path.ptr == nullptr) return false;
        route_count = index + range_constant<1>();
    }

    if (needs_segment_aware(paths, route_count.value())) return cfg.use_segment_trie();
    return cfg.use_art();
}

inline bool module_has_strict_local_response_metadata(const rir::Module& mod) {
    bool present = mod.strict_local_response_policy_count != 0 ||
                   exact_strict_local_response_inventory_present(
                       mod.exact_strict_local_response_bindings,
                       mod.exact_strict_local_response_binding_count);
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
         slot < kStrictLocalResponseMethodSlots;
         ++slot) {
        present |= mod.pre_route_policy_ids[slot.index()] != 0;
        present |= mod.unmatched_policy_ids[slot.index()] != 0;
    }
    return present;
}

// Activation must not silently drop verified source metadata when a caller
// bypasses populate_route_config. Rebuild the source table through the same
// owning/deduplicating transaction used by population, then compare its
// complete remapped representation with the destination. The caller must
// verify mod before entering this function: public counts are scanned here.
namespace detail {

inline bool strict_local_response_activation_matches_expected(const RouteConfig& cfg,
                                                              const RouteConfig& expected) {
    if (!cfg.strict_local_response_table_is_valid()) return false;
    if (cfg.strict_local_response_policy_count != expected.strict_local_response_policy_count ||
        cfg.exact_strict_local_response_binding_count !=
            expected.exact_strict_local_response_binding_count)
        return false;
    // Policy IDs are representation-local. Compare policy semantics and then
    // resolve every selector through its table's owned ID, so an independently
    // built but correctly remapped destination is accepted.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> wanted;
         wanted < expected.strict_local_response_policy_count;
         ++wanted) {
        bool found = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> actual;
             actual < cfg.strict_local_response_policy_count;
             ++actual)
            found |= strict_local_response_policy_spec_equal(
                cfg.strict_local_response_policies[actual.index()],
                expected.strict_local_response_policies[wanted.index()]);
        if (!found) return false;
    }
    auto mapped_policy_equal = [&](u16 actual_id, u16 wanted_id) {
        if (actual_id == 0 || wanted_id == 0) return actual_id == wanted_id;
        return strict_local_response_policy_spec_equal(
            cfg.strict_local_response_policies[::rut::one_based_index(actual_id)],
            expected.strict_local_response_policies[::rut::one_based_index(wanted_id)]);
    };
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
         slot < kStrictLocalResponseMethodSlots;
         ++slot) {
        if (!mapped_policy_equal(cfg.pre_route_policy_ids[slot.index()],
                                 expected.pre_route_policy_ids[slot.index()]) ||
            !mapped_policy_equal(cfg.unmatched_policy_ids[slot.index()],
                                 expected.unmatched_policy_ids[slot.index()]))
            return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < expected.exact_strict_local_response_binding_count;
         ++i) {
        const auto& wanted = expected.exact_strict_local_response_bindings[i.index()];
        bool found = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
             j < cfg.exact_strict_local_response_binding_count;
             ++j) {
            const auto& actual = cfg.exact_strict_local_response_bindings[j.index()];
            if (actual.path_len == wanted.path_len && actual.method == wanted.method &&
                actual.path_view == wanted.path_view &&
                __builtin_memcmp(actual.path, wanted.path, actual.path_len) == 0 &&
                mapped_policy_equal(actual.policy_id, wanted.policy_id)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

}  // namespace detail

inline bool strict_local_response_activation_matches(const RouteConfig& cfg,
                                                     const rir::Module& mod) {
    auto expected = make_mapped<RouteConfig>();
    if (!expected) return false;
    if (module_has_strict_local_response_metadata(mod) &&
        !expected->install_strict_local_response_table_with_pre_route(
            mod.strict_local_response_policies,
            mod.strict_local_response_policy_count,
            mod.pre_route_policy_ids,
            mod.unmatched_policy_ids,
            mod.exact_strict_local_response_bindings,
            mod.exact_strict_local_response_binding_count))
        return false;
    return detail::strict_local_response_activation_matches_expected(cfg, *expected);
}

inline bool strict_local_response_activation_matches_for_internal_propagation(
    const RouteConfig& cfg, const rir::Module& mod) {
    auto expected = make_mapped<RouteConfig>();
    if (!expected) return false;
    if (module_has_strict_local_response_metadata(mod) &&
        !expected->install_strict_local_response_table_with_pre_route_for_internal_propagation(
            mod.strict_local_response_policies,
            mod.strict_local_response_policy_count,
            mod.pre_route_policy_ids,
            mod.unmatched_policy_ids,
            mod.exact_strict_local_response_bindings,
            mod.exact_strict_local_response_binding_count))
        return false;
    return detail::strict_local_response_activation_matches_expected(cfg, *expected);
}

namespace detail {

template <size_t Capacity>
void copy_config_text(char (&destination)[Capacity],
                      const char* source,
                      range_int<0, __int128_t{Capacity}> end) {
    checked_index_range<Capacity - 1> slots;
    if (!decltype(slots)::try_make(end.value(), &slots))
        RUT_TRAP("Config text copy length invariant violated");
    for (const auto slot : slots) slot.at(destination) = source[slot.index()];
    end.at(destination) = '\0';
}

inline bool register_verified_jit_routes(RouteConfig& cfg,
                                         const rir::Module& mod,
                                         jit::JitEngine& engine) {
    // Guard on BOTH tables: a timer-only module never bumps route_count, so a
    // route_count-only precondition would let a second call re-append the same
    // timers (firing them twice per interval).
    if (cfg.route_count != 0 || cfg.timer_count != 0 ||
        mod.func_count > RouteConfig::kMaxRoutes + RouteConfig::kMaxTimers)
        return false;
    if (cfg.policy_bundle_count != mod.policy_bundle_count) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.policy_bundle_count; ++i) {
        const auto& expected = mod.policy_bundles[i.index()];
        const auto& actual = cfg.policy_bundles[i.index()];
        u16 bundle_id = 0;
        if (!(range_int{i.to<unsigned>()} + range_constant<1>()).to(&bundle_id) ||
            !cfg.policy_bundle_id_is_valid(bundle_id) ||
            expected.response_policy_id != actual.response_policy_id ||
            expected.failure_policy_id != actual.failure_policy_id ||
            expected.timeout_failure_policy_id != actual.timeout_failure_policy_id ||
            expected.response_read_timeout_seconds != actual.response_read_timeout_seconds ||
            expected.response_buffering != actual.response_buffering)
            return false;
    }

    jit::HandlerFn handlers[RouteConfig::kMaxRoutes + RouteConfig::kMaxTimers]{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.func_count; ++i) {
        const auto& fn = mod.functions[i.index()];
        if (fn.route_pattern.len.value() >= range_constant<RouteEntry::kMaxPathLen>().value())
            return false;
        if (fn.route_pattern.len.value() > 0 && fn.route_pattern.ptr == nullptr) return false;
        if (fn.name.len.value() > 0 && fn.name.ptr == nullptr) return false;

        char symbol[256];
        jit::format_handler_symbol(fn.name, symbol, sizeof(symbol));
        auto* addr = engine.lookup(symbol);
        if (!addr) return false;
        handlers[i.index()] = reinterpret_cast<jit::HandlerFn>(addr);
    }

    auto replay = [&](RouteConfig& target) {
        if (!configure_route_dispatch(target, mod)) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.func_count; ++i) {
            const auto& fn = mod.functions[i.index()];
            const auto handler = handlers[i.index()];

            // A timer compiles like a route but is fired on schedule, not matched
            // against requests: register it into the timer table (route_pattern holds
            // the timer name) and skip route registration.
            if (fn.is_timer) {
                if (!target.add_timer(fn.route_pattern.ptr,
                                      fn.route_pattern.len.value(),
                                      fn.timer_interval_ms,
                                      handler,
                                      fn.timer_shard,
                                      fn.timer_one_shot))
                    return false;
                continue;
            }

            char path[RouteEntry::kMaxPathLen];
            range_int<0, sizeof(path)> path_end;
            if (!path_end.try_set(fn.route_pattern.len.value())) return false;
            copy_config_text(path, fn.route_pattern.ptr, path_end);

            if (!target.add_verified_jit_handler(path,
                                                 fn.http_method,
                                                 handler,
                                                 rir_function_needs_req_body(fn),
                                                 fn.forward_preflight_mode,
                                                 fn.preflight_forward_policy_bundle_id,
                                                 fn.route_host))
                return false;
            range_int<1, __int128_t{RouteConfig::kMaxRoutes} + 1> route_count;
            if (!route_count.try_set(target.route_count)) return false;
            const auto route_slot = route_count - range_constant<1>();
            auto& route = route_slot.at(target.routes);
            const auto route_index = route_slot.to<decltype(target.route_count)>();
            route.forward_post_to_put = fn.forward_post_to_put;
            route.h2_buffer_forward_body = rir_function_buffers_h2_forward_body(fn, mod);
            route.needs_jwe = rir::function_uses_jwe(fn) ? 1 : 0;
            route.needs_password_gateway =
                (rir::function_uses_password(fn) || rir::function_uses_http_call(fn) ||
                 rir::function_uses_http_race(fn))
                    ? 1
                    : 0;
            // @rateLimit decorators → stacked token-bucket rules, each with its own
            // metering key (the route just added is at index route_count - 1).
            if (fn.rate_limit.count > 0) {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ri; ri < fn.rate_limit.count; ++ri) {
                    const RateLimitRule& rule = fn.rate_limit.rules[ri.index()];
                    if (!target.add_route_rate_limit_rule(
                            route_index, rule.max, rule.window_sec, rule.scope, rule.burst))
                        return false;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ki; ki < rule.key.count; ++ki) {
                        const RateLimitKeyComponent& kc = rule.key.comps[ki.index()];
                        if (!target.add_route_rate_limit_key(
                                route_index, kc.kind, kc.name, range_int{kc.name_len}.to<i64>()))
                            return false;
                    }
                }
            }
            route.request_body_limit = fn.request_body_limit;
            if (!target.set_route_http_cache(route_index, fn.http_cache_ttl)) return false;
            if (!target.set_route_compress(route_index, fn.compress)) return false;
            if (fn.throttle_down_bps > 0 &&
                !target.set_route_throttle(route_index, fn.throttle_down_bps))
                return false;
            if (!forward_post_to_put_route_valid(route)) return false;
        }
        return true;
    };

    auto probe = make_mapped<RouteConfig>();
    if (!probe) return false;
    // The replay transaction validates typed route metadata against owned
    // policy tables too. Rebuild only those tables through their public owning
    // APIs: RouteConfig is intentionally non-copyable because its dispatch
    // structures contain views into routes[].
    bool probe_policies_valid = true;
    const auto expect_id = [](auto index, u16 actual) {
        u16 expected = 0;
        return (range_int{index} + range_constant<1>()).to(&expected) && actual == expected;
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         probe_policies_valid && i < cfg.response_policy_count;
         ++i)
        probe_policies_valid = expect_id(
            i.to<unsigned>(), probe->add_response_policy(cfg.response_policies[i.index()]));
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         probe_policies_valid && i < cfg.failure_policy_count;
         ++i)
        probe_policies_valid =
            expect_id(i.to<unsigned>(), probe->add_failure_policy(cfg.failure_policies[i.index()]));
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         probe_policies_valid && i < cfg.policy_bundle_count;
         ++i) {
        const auto& bundle = cfg.policy_bundles[i.index()];
        probe_policies_valid =
            expect_id(i.to<unsigned>(),
                      probe->add_policy_bundle(bundle.response_policy_id,
                                               bundle.failure_policy_id,
                                               bundle.timeout_failure_policy_id,
                                               bundle.response_read_timeout_seconds,
                                               bundle.response_buffering));
    }
    if (!probe_policies_valid) return false;
    const bool staged = replay(*probe);
    probe.reset();
    if (!staged) return false;
    return replay(cfg);
}

}  // namespace detail

inline bool register_jit_routes(RouteConfig& cfg, const rir::Module& mod, jit::JitEngine& engine) {
    if (!rir::verify_module(mod).ok || !strict_local_response_activation_matches(cfg, mod))
        return false;
    return detail::register_verified_jit_routes(cfg, mod, engine);
}

inline bool register_jit_routes_for_internal_propagation(RouteConfig& cfg,
                                                         const rir::Module& mod,
                                                         jit::JitEngine& engine) {
    if (!rir::verify_module_for_internal_propagation(mod).ok ||
        !strict_local_response_activation_matches_for_internal_propagation(cfg, mod))
        return false;
    return detail::register_verified_jit_routes(cfg, mod, engine);
}

// Step 5 of the documented flow (file docstring): publish the config's Cache
// instance descriptors to the process-global registry the cache helpers
// read. Call at the RouteConfig activation boundary, after every fallible
// registration step succeeded — never while merely preparing a replacement.
inline void cache_registry_publish_config(const RouteConfig& cfg, const void* owner = nullptr) {
    i64 caps[RouteConfig::kMaxCacheInstances] = {};
    u64 idents[RouteConfig::kMaxCacheInstances] = {};
    const i64 n = cfg.cache_instance_count < RouteConfig::kMaxCacheInstances
                      ? cfg.cache_instance_count
                      : RouteConfig::kMaxCacheInstances;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        caps[i.index()] = cfg.cache_instances[i.index()].capacity;
        idents[i.index()] = cache_instance_identity(cfg.cache_instances[i.index()].name,
                                                    cfg.cache_instances[i.index()].name_len);
    }
    cache_registry_publish(caps, idents, n, owner);
}

inline void hash_registry_publish_config(const RouteConfig& cfg, const void* owner = nullptr) {
    using HashCount = range_int<0, RouteConfig::kMaxHashInstances + 1>;
    using HashSlot = range_int<0, RouteConfig::kMaxHashInstances>;
    i64 caps[RouteConfig::kMaxHashInstances] = {};
    u64 idents[RouteConfig::kMaxHashInstances] = {};
    HashKeyKind kinds[RouteConfig::kMaxHashInstances] = {};
    i64 max_kbs[RouteConfig::kMaxHashInstances] = {};
    if (cfg.hash_instance_count < 0) return;
    HashCount bounded_n;
    if (!bounded_n.try_set(cfg.hash_instance_count))
        bounded_n = range_constant<RouteConfig::kMaxHashInstances>();
    for (HashCount i; i < bounded_n.value(); ++i) {
        HashSlot slot;
        if (!slot.try_set(i.value())) break;
        const auto& inst = slot.at(cfg.hash_instances);
        slot.at(caps) = inst.capacity;
        const HashKeyKind kind = hash_key_kind_from_u8(inst.key_kind);
        slot.at(kinds) = kind;
        slot.at(idents) = hash_instance_identity(inst.name, inst.name_len, kind);
        slot.at(max_kbs) = inst.max_key_bytes;
    }
    hash_registry_publish(caps, idents, kinds, max_kbs, bounded_n.value(), owner);
}

inline void gauge_registry_publish_config(const RouteConfig& cfg, const void* owner = nullptr) {
    using GaugeCount = range_int<0, RouteConfig::kMaxGaugeInstances + 1>;
    using GaugeSlot = range_int<0, RouteConfig::kMaxGaugeInstances>;
    i64 caps[RouteConfig::kMaxGaugeInstances] = {};
    u64 idents[RouteConfig::kMaxGaugeInstances] = {};
    GaugeCount bounded_n;
    if (!bounded_n.try_set(cfg.gauge_instance_count))
        bounded_n = range_constant<RouteConfig::kMaxGaugeInstances>();
    for (GaugeCount i; i < bounded_n.value(); ++i) {
        GaugeSlot slot;
        if (!slot.try_set(i.value())) break;
        const auto& inst = slot.at(cfg.gauge_instances);
        slot.at(caps) = inst.capacity;
        slot.at(idents) = gauge_instance_identity(inst.name, inst.name_len);
    }
    gauge_registry_publish(caps, idents, bounded_n.value(), owner);
}

inline void cidr_set_registry_publish_config(const RouteConfig& cfg, const void* owner = nullptr) {
    i64 caps[RouteConfig::kMaxSetInstances] = {};
    u64 idents[RouteConfig::kMaxSetInstances] = {};
    CidrSetKind kinds[RouteConfig::kMaxSetInstances] = {};
    const i64 raw_count = range_int{cfg.set_instance_count}.value();
    const i64 raw_n =
        raw_count < RouteConfig::kMaxSetInstances ? raw_count : RouteConfig::kMaxSetInstances;
    range_int<0, RouteConfig::kMaxSetInstances + 1> n;
    if (!n.try_set(raw_n)) return;
    for (range_int<0, RouteConfig::kMaxSetInstances + 1> i; i < n.value(); ++i) {
        range_int<0, RouteConfig::kMaxSetInstances> slot;
        if (!slot.try_set(i.value())) break;
        const auto& entry = slot.at(cfg.set_instances);
        slot.at(caps) = entry.capacity;
        slot.at(idents) = cidr_set_instance_identity(entry.name, entry.name_len);
        slot.at(kinds) = cidr_set_kind_from_u8(entry.kind);
    }
    cidr_set_registry_publish(caps, idents, kinds, n.value(), owner);
}

namespace detail {

inline bool populate_verified_route_config(RouteConfig& cfg,
                                           const rir::Module& mod,
                                           bool retain_response_body_views = false,
                                           bool allow_unresolved_dns = false) {
    // Bodies / header sets / routes must always start empty — there's
    // no "merge" semantics for those tables, and a non-zero count
    // would break the compile-time body_idx / headers_idx invariants.
    if (cfg.route_count != 0 || cfg.response_body_count != 0 ||
        cfg.response_header_set_count != 0 || cfg.response_policy_count != 0 ||
        cfg.failure_policy_count != 0 || cfg.policy_bundle_count != 0 ||
        cfg.target_transform_count != 0 || cfg.target_transform_bytes_used != 0 ||
        cfg.redirect_policy_count != 0 || cfg.redirect_policy_bytes_used != 0 ||
        cfg.strict_local_response_policy_count != 0 || cfg.strict_local_response_bytes_used != 0 ||
        cfg.has_strict_local_response_table_inventory()) {
        return false;
    }

    if (!redirect_references_valid(mod)) return false;

    // Upstreams admit one of two shapes (see file docstring):
    //   - Fully empty: helper adds every upstream itself.
    //   - Pre-bound: caller already populated exactly mod.upstream_count
    //     upstream slots in DSL declaration order. Helper verifies
    //     names match and skips the add loop.
    const bool upstreams_pre_bound = cfg.upstream_count == mod.upstream_count;
    const bool upstreams_empty = cfg.upstream_count == 0;
    if (!upstreams_empty &&
        (!upstreams_pre_bound || cfg.backend_selection.constructed() != kMaxShards))
        return false;

    // Defensive bounds-checks against malformed modules (e.g. a
    // hand-built rir::Module with inconsistent counts). Refuse before
    // we dereference anything out of range.
    if (mod.upstream_count > rir::Module::kMaxUpstreams) return false;
    if (mod.response_body_count > rir::Module::kMaxResponseBodies) return false;
    if (mod.header_set_count > rir::Module::kMaxHeaderSets) return false;
    range_int<0, __int128_t{rir::Module::kMaxHeaderPoolEntries} + 1> header_pool_end;
    if (!header_pool_end.try_set(mod.header_pool_used)) return false;
    if (mod.response_policy_count > kMaxResponsePolicies) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.response_policy_count; ++i) {
        if (!response_policy_spec_valid(mod.response_policies[i.index()])) return false;
    }
    if (mod.failure_policy_count > kMaxForwardFailurePolicies ||
        mod.policy_bundle_count > RouteConfig::kMaxForwardPolicyBundles ||
        mod.target_transform_count > kMaxForwardTargetTransforms ||
        mod.redirect_policy_count > kMaxRedirectPolicies)
        return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.failure_policy_count; ++i) {
        if (!forward_failure_policy_table_spec_valid(mod.failure_policies[i.index()])) return false;
    }
    // A failure policy can stand alone. A duration also makes a bundle
    // meaningful without either response policy; an all-zero bundle is invalid.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.policy_bundle_count; ++i) {
        const auto& bundle = mod.policy_bundles[i.index()];
        if ((bundle.failure_policy_id != 0 &&
             (bundle.failure_policy_id > mod.failure_policy_count ||
              !forward_failure_policy_spec_valid(
                  mod.failure_policies[::rut::one_based_index(bundle.failure_policy_id)]))) ||
            (bundle.response_policy_id != 0 &&
             (bundle.response_policy_id > mod.response_policy_count ||
              !response_policy_spec_valid(
                  mod.response_policies[::rut::one_based_index(bundle.response_policy_id)]))) ||
            (bundle.response_read_timeout_seconds != 0 &&
             !response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds)) ||
            !forward_response_buffering_mode_valid(bundle.response_buffering) ||
            (bundle.response_read_timeout_seconds == 0 && bundle.failure_policy_id == 0) ||
            // `header_order: .upstream` is ordinary-forward-only (see
            // analyze.cc): it never carries response read timing, response
            // buffering, or a timeout failure policy bundle. Defensive
            // rejection here in case a hand-built module skipped analyze.
            (bundle.response_policy_id != 0 &&
             bundle.response_policy_id <= mod.response_policy_count &&
             mod.response_policies[::rut::one_based_index(bundle.response_policy_id)]
                     .header_order == ResponsePolicyHeaderOrder::Upstream &&
             (bundle.response_read_timeout_seconds != 0 ||
              bundle.response_buffering != ForwardResponseBufferingMode::None ||
              bundle.timeout_failure_policy_id != 0)) ||
            // Envoy H1 status 503 / header_order: .lengthTypeDateServer is
            // ordinary connect-failure-only (see analyze.cc): the runtime's
            // response-read-deadline preflight hard-requires the default
            // failure policy's status to be 502 and closes the downstream
            // connection on mismatch, so a bundle pairing this layout with a
            // response read timeout would drop every matching request.
            // Defensive rejection here in case a hand-built module skipped
            // analyze.
            (bundle.failure_policy_id != 0 &&
             bundle.failure_policy_id <= mod.failure_policy_count &&
             mod.failure_policies[::rut::one_based_index(bundle.failure_policy_id)].header_order ==
                 FailurePolicyHeaderOrder::LengthTypeDateServer &&
             bundle.response_read_timeout_seconds != 0))
            return false;
        if (bundle.response_buffering != ForwardResponseBufferingMode::None &&
            (!forward_response_buffering_uses_content_length_machinery(bundle.response_buffering) ||
             !response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds) ||
             bundle.response_policy_id == 0 || bundle.failure_policy_id == 0 ||
             bundle.timeout_failure_policy_id == 0 ||
             bundle.timeout_failure_policy_id > mod.failure_policy_count ||
             !complete_content_length_buffering_policies_valid(
                 mod.response_policies[::rut::one_based_index(bundle.response_policy_id)],
                 mod.failure_policies[::rut::one_based_index(bundle.failure_policy_id)],
                 mod.failure_policies[::rut::one_based_index(bundle.timeout_failure_policy_id)])))
            return false;
        if (bundle.timeout_failure_policy_id != 0) {
            if (bundle.response_policy_id == 0 || bundle.failure_policy_id == 0 ||
                bundle.timeout_failure_policy_id > mod.failure_policy_count ||
                !forward_timeout_failure_policy_spec_valid(
                    mod.failure_policies[::rut::one_based_index(bundle.timeout_failure_policy_id)]))
                return false;
            const bool response_suppress =
                mod.response_policies[::rut::one_based_index(bundle.response_policy_id)]
                    .head_mode == ResponsePolicyHeadMode::SuppressBody;
            const bool failure_suppress =
                mod.failure_policies[::rut::one_based_index(bundle.failure_policy_id)].head_mode ==
                FailurePolicyHeadMode::SuppressBody;
            const bool timeout_suppress =
                mod.failure_policies[::rut::one_based_index(bundle.timeout_failure_policy_id)]
                    .head_mode == FailurePolicyHeadMode::SuppressBody;
            if (response_suppress != failure_suppress || failure_suppress != timeout_suppress)
                return false;
        }
    }
    if (!forward_target_transform_table_valid(mod.target_transforms, mod.target_transform_count))
        return false;
    if (!redirect_policy_table_valid(mod.redirect_policies, mod.redirect_policy_count))
        return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.header_set_count; ++i) {
        const auto& ref = mod.header_sets[i.index()];
        if ((range_int{ref.offset} + range_int{ref.count}).value() >
            range_int{mod.header_pool_used}.value())
            return false;
        if (ref.count > RouteConfig::kMaxHeadersPerSet) return false;
    }

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i)
        if (mod.upstreams[i.index()].minimum_healthy_weight_percent > 100 ||
            !mod.upstreams[i.index()].passive_health.valid() ||
            (mod.upstreams[i.index()].passive_health.enabled && mod.upstreams[i.index()].http2) ||
            mod.upstreams[i.index()].connect_attempts == 0 ||
            mod.upstreams[i.index()].connect_attempts > 8 ||
            (mod.upstreams[i.index()].connect_timeout_seconds >= TimerWheel::kSlots ||
             mod.upstreams[i.index()].response_header_timeout_seconds >= TimerWheel::kSlots ||
             mod.upstreams[i.index()].response_body_idle_timeout_seconds >= TimerWheel::kSlots ||
             mod.upstreams[i.index()].write_timeout_seconds >= TimerWheel::kSlots))
            return false;

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i) {
        const auto& up = mod.upstreams[i.index()];
        range_int<0, kMaxStaticBackends> extra_count;
        if (!extra_count.try_set(up.extra_count) ||
            range_int{up.weight_count} > kMaxStaticBackends ||
            (!up.has_address && (up.extra_count || up.weight_count || up.failover_mask)) ||
            (up.weight_count &&
             range_int{up.weight_count} != (extra_count + range_constant<1>()).value()))
            return false;
        rut::BackendCount backend_count;
        if (!backend_count.try_set(up.has_address ? (extra_count + range_constant<1>()).value()
                                                  : 0) ||
            range_int{up.failover_mask & backend_low_mask(backend_count)}.value() !=
                range_int{up.failover_mask}.value())
            return false;
        if (up.dns_host.len.value() != 0) {
            if (!allow_unresolved_dns || !upstreams_empty || !up.dns_host.ptr ||
                up.dns_host.len.value() >= 254 || !up.has_address || up.port == 0 ||
                up.extra_count != 0 || up.weight_count != 0 || up.failover_mask != 0)
                return false;
            char name[254]{};
            for (::safecpp::range_int<0> j; j < up.dns_host.len.value(); ++j) {
                if (up.dns_host.ptr[j.index()] == 0) return false;
                name[j.index()] = up.dns_host.ptr[j.index()];
            }
            if (!dns_hostname(name)) return false;
        }
        if (up.failover_mask == 0) continue;
        if (!up.has_address || up.extra_count >= UpstreamTarget::kMaxBackends) return false;
        UpstreamTarget target{};
        if (!target.add_addr(up.ip, up.port)) return false;
        for (::safecpp::range_int<0> j; j < range_int{up.extra_count}.value(); ++j)
            if (!target.add_addr(up.extra_ips[j.index()], up.extra_ports[j.index()])) return false;
        target.failover_mask = up.failover_mask;
        if (up.weight_count != 0 && up.weight_count != target.addr_count) return false;
        if (up.weight_count != 0)
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < target.addr_count; ++j)
                target.weights[j.index()] = up.backend_weights[j.index()];
        if (!target.failover_valid()) return false;
    }

    // Upstreams: the compiler emits `forward(name)` as a 0-based index
    // into the declaration order (0 = first `upstream` decl, 1 = second,
    // …). `RouteConfig::upstreams` is also declaration-order (add_upstream
    // appends). So for the indices to stay aligned we need one cfg slot
    // per DSL upstream, in the same order.
    if (upstreams_empty) {
        // Name-only upstreams have no address to bind, so fail-fast.
        // Callers who have them should either declare addresses in the
        // DSL (`upstream X at "..."` / `{ host, port }`) or use the
        // pre-bound mode: add_upstream manually in DSL order, then
        // call the helper just for bodies / headers.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i) {
            if (!mod.upstreams[i.index()].has_address) return false;
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i) {
            const auto& up = mod.upstreams[i.index()];
            // add_upstream's name parameter is a NUL-terminated C
            // string; rir::Module stores Str (ptr + len) where the
            // bytes may not be NUL-terminated. Copy into a buffer
            // matching UpstreamTarget::kMaxUpstreamNameLen. Truncate
            // over-long names to match set_name's silent-truncate —
            // a hard limit belongs as a frontend diagnostic, not here.
            char name_buf[UpstreamTarget::kMaxUpstreamNameLen];
            if (up.name.len.value() > 0 && up.name.ptr == nullptr) return false;
            const auto name_end = up.name.len.min(range_constant<sizeof(name_buf) - 1>());
            copy_config_text(name_buf, up.name.ptr, name_end);
            auto r = cfg.add_upstream(name_buf, up.ip, up.port);
            if (!r.has_value()) return false;
            if (r.value() != range_int{i.to<unsigned>()}.value()) return false;
            if (up.dns_host.len.value() != 0) {
                auto& target = cfg.upstreams[i.index()];
                range_int<0, sizeof(target.dns_host)> host_end;
                if (!host_end.try_set(up.dns_host.len.value())) return false;
                copy_config_text(target.dns_host, up.dns_host.ptr, host_end);
                if (!dns_hostname(target.dns_host)) return false;
                target.dns_port = up.port;
                target.addr_count = 0;
            }
            // Append any extra load-balancing endpoints (primary was the
            // ip/port above). add_upstream_backend fails only on a full
            // backend list, which the frontend already bounds.
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.extra_count; ++b) {
                if (!cfg.add_upstream_backend(
                        i.to<unsigned>(), up.extra_ips[b.index()], up.extra_ports[b.index()]))
                    return false;
            }
            // Attach active health-check config (data only; the frontend already
            // validated path/interval). Fails only on an over-long path.
            if (!valid_upstream_tls(up.tls) ||
                (up.http2 && up.hc_enabled && up.hc_type != ActiveHealthType::Tcp))
                return false;
            cfg.upstreams[i.index()].tls = up.tls;
            cfg.upstreams[i.index()].http2 = up.http2;
            cfg.upstreams[i.index()].failover_mask = up.failover_mask;
            cfg.upstreams[i.index()].minimum_healthy_weight_percent =
                up.minimum_healthy_weight_percent;
            cfg.upstreams[i.index()].passive_health = up.passive_health;
            cfg.upstreams[i.index()].connect_attempts = up.connect_attempts;
            cfg.upstreams[i.index()].connect_timeout_seconds = up.connect_timeout_seconds;
            cfg.upstreams[i.index()].response_header_timeout_seconds =
                up.response_header_timeout_seconds;
            cfg.upstreams[i.index()].response_body_idle_timeout_seconds =
                up.response_body_idle_timeout_seconds;
            cfg.upstreams[i.index()].write_timeout_seconds = up.write_timeout_seconds;
            if (up.weight_count != 0) {
                if (up.weight_count > UpstreamTarget::kMaxBackends ||
                    up.weight_count != cfg.upstreams[i.index()].addr_count)
                    return false;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.weight_count; ++b) {
                    cfg.upstreams[i.index()].weights[b.index()] = up.backend_weights[b.index()];
                }
            }
            if (up.hc_enabled) {
                u32 physical_path_len = 0;
                if (!up.hc_path.len.to(&physical_path_len)) return false;
                if (!cfg.set_upstream_health_check(i.to<unsigned>(),
                                                   up.hc_path.ptr,
                                                   physical_path_len,
                                                   up.hc_interval_ms,
                                                   up.hc_expected_status,
                                                   up.hc_thresholds,
                                                   up.hc_type,
                                                   up.hc_timeout_ms,
                                                   up.hc_host,
                                                   up.hc_healthy_statuses,
                                                   up.hc_require_initial_success,
                                                   up.hc_unhealthy_interval_ms,
                                                   up.hc_concurrency,
                                                   up.hc_unhealthy_statuses,
                                                   up.hc_headers,
                                                   up.hc_https_sni))
                    return false;
            }
        }
    } else {
        // Pre-bound mode: verify the caller added upstreams in DSL
        // declaration order. A mismatch here would send forward(a) to
        // the backend at slot a's index but with a different name —
        // silent misconfiguration we'd rather catch up front.
        //
        // The match MUST be exact, so reject any module name that
        // wouldn't round-trip through the 31-byte cfg.upstreams name
        // buffer. If we truncated both sides before comparing, two
        // DSL names with identical first 31 bytes but different
        // suffixes would compare equal, and a caller who pre-bound
        // them in the wrong order could slip past the verification.
        // The empty-cfg branch above can tolerate truncation (it's
        // the one doing the bind, and forward() resolves by index,
        // not by name) but this branch can't.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i) {
            const auto& up = mod.upstreams[i.index()];
            if (up.name.len.value() > 0 && up.name.ptr == nullptr) return false;
            if (up.name.len.value() >=
                range_constant<UpstreamTarget::kMaxUpstreamNameLen>().value())
                return false;
            if (range_int{cfg.upstreams[i.index()].name_len}.value() != up.name.len.value())
                return false;
            for (::safecpp::range_int<0> j; j < up.name.len.value(); ++j) {
                if (cfg.upstreams[i.index()].name[j.index()] != up.name.ptr[j.index()])
                    return false;
            }
            if (up.failover_mask != 0) {
                auto target = cfg.upstreams[i.index()];
                range_int<0, UpstreamTarget::kMaxBackends> extras;
                if (!extras.try_set(up.extra_count) ||
                    (extras + range_constant<1>()) != target.addr_count)
                    return false;
                for (range_int<0, UpstreamTarget::kMaxBackends + 1> j; j < target.addr_count; ++j) {
                    range_int<0, UpstreamTarget::kMaxBackends> extra_slot;
                    if (j.value() != 0 && !extra_slot.try_set((j - range_constant<1>()).value()))
                        return false;
                    const auto ip = j.value() == 0 ? up.ip : up.extra_ips[extra_slot.index()];
                    const auto port = j.value() == 0 ? up.port : up.extra_ports[extra_slot.index()];
                    if (target.addrs[j.index()].sin_family != AF_INET ||
                        target.addrs[j.index()].sin_addr.s_addr != htonl(ip) ||
                        target.addrs[j.index()].sin_port != htons(port))
                        return false;
                    if (up.weight_count != 0)
                        target.weights[j.index()] = up.backend_weights[j.index()];
                }
                target.failover_mask = up.failover_mask;
                if (!target.failover_valid()) return false;
            }
        }
        // Attach active health-check config onto the pre-bound upstreams too —
        // the caller bound only addresses, so without this the hc fields stay at
        // their defaults (hc_enabled == false) and no probes ever run. Mirrors the
        // empty-upstreams branch above. Fails only on an over-long path.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.upstream_count; ++i) {
            const auto& up = mod.upstreams[i.index()];
            if (!valid_upstream_tls(up.tls) ||
                (up.http2 && up.hc_enabled && up.hc_type != ActiveHealthType::Tcp))
                return false;
            cfg.upstreams[i.index()].tls = up.tls;
            cfg.upstreams[i.index()].http2 = up.http2;
            cfg.upstreams[i.index()].failover_mask = up.failover_mask;
            cfg.upstreams[i.index()].minimum_healthy_weight_percent =
                up.minimum_healthy_weight_percent;
            cfg.upstreams[i.index()].passive_health = up.passive_health;
            cfg.upstreams[i.index()].connect_attempts = up.connect_attempts;
            cfg.upstreams[i.index()].connect_timeout_seconds = up.connect_timeout_seconds;
            cfg.upstreams[i.index()].response_header_timeout_seconds =
                up.response_header_timeout_seconds;
            cfg.upstreams[i.index()].response_body_idle_timeout_seconds =
                up.response_body_idle_timeout_seconds;
            cfg.upstreams[i.index()].write_timeout_seconds = up.write_timeout_seconds;
            if (up.weight_count != 0) {
                if (up.weight_count > UpstreamTarget::kMaxBackends ||
                    up.weight_count != cfg.upstreams[i.index()].addr_count)
                    return false;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.weight_count; ++b) {
                    cfg.upstreams[i.index()].weights[b.index()] = up.backend_weights[b.index()];
                }
            }
            if (up.hc_enabled) {
                u32 physical_path_len = 0;
                if (!up.hc_path.len.to(&physical_path_len)) return false;
                if (!cfg.set_upstream_health_check(i.to<unsigned>(),
                                                   up.hc_path.ptr,
                                                   physical_path_len,
                                                   up.hc_interval_ms,
                                                   up.hc_expected_status,
                                                   up.hc_thresholds,
                                                   up.hc_type,
                                                   up.hc_timeout_ms,
                                                   up.hc_host,
                                                   up.hc_healthy_statuses,
                                                   up.hc_require_initial_success,
                                                   up.hc_unhealthy_interval_ms,
                                                   up.hc_concurrency,
                                                   up.hc_unhealthy_statuses,
                                                   up.hc_headers,
                                                   up.hc_https_sni))
                    return false;
            }
        }
    }

    // Response bodies (1-based index preserved). Empty bodies don't
    // appear in the module table (lower_rir skips them), so we can
    // feed the bytes straight through.
    for (range_int<0, __int128_t{rir::Module::kMaxResponseBodies} + 1> i;
         i < mod.response_body_count;
         ++i) {
        range_int<0, rir::Module::kMaxResponseBodies> slot;
        if (!slot.try_set(i.value())) return false;
        const auto& body = slot.at(mod.response_bodies);
        u16 idx = retain_response_body_views
                      ? cfg.add_response_body_view(body.ptr, body.len.value())
                      : cfg.add_response_body(body.ptr, body.len.value());
        if (idx == 0) return false;
        // Belt-and-suspenders: the 1-based index must match i+1 so
        // callers that packed body_idx at compile time still resolve
        // correctly. add_response_body assigns sequentially, so this
        // invariant holds iff we start from an empty cfg.
        if ((i + range_constant<1>()) != idx) return false;
    }

    // Response header sets (1-based index preserved). Materialise the
    // (key, value) pointer tables add_response_header_set expects.
    for (range_int<0, __int128_t{rir::Module::kMaxHeaderSets} + 1> i; i < mod.header_set_count;
         ++i) {
        range_int<0, rir::Module::kMaxHeaderSets> header_set_slot;
        if (!header_set_slot.try_set(i.value())) return false;
        const auto& ref = header_set_slot.at(mod.header_sets);
        const char* keys[RouteConfig::kMaxHeadersPerSet];
        u32 key_lens[RouteConfig::kMaxHeadersPerSet];
        const char* vals[RouteConfig::kMaxHeadersPerSet];
        u32 val_lens[RouteConfig::kMaxHeadersPerSet];
        checked_index_range<RouteConfig::kMaxHeadersPerSet> entries;
        if (!decltype(entries)::try_make(ref.count, &entries)) return false;
        const auto start = range_int{ref.offset};
        for (auto slot : entries) {
            range_int<0, rir::Module::kMaxHeaderPoolEntries> pool_slot;
            if (!pool_slot.try_set_at_most(start + slot, header_pool_end - range_constant<1>()))
                return false;
            const auto& k = pool_slot.at(mod.header_keys);
            const auto& v = pool_slot.at(mod.header_values);
            slot.at(keys) = k.ptr;
            if (!k.len.to(&slot.at(key_lens))) return false;
            slot.at(vals) = v.ptr;
            if (!v.len.to(&slot.at(val_lens))) return false;
        }
        u16 idx = cfg.add_response_header_set(keys, key_lens, vals, val_lens, ref.count);
        if (idx == 0) return false;
        if ((i + range_constant<1>()) != idx) return false;
    }

    // Response policies (1-based IDs preserved). RouteConfig copies every
    // string into its own pool before the RIR/compiler arena can be released.
    for (range_int<0, __int128_t{kMaxResponsePolicies} + 1> i; i < mod.response_policy_count; ++i) {
        range_int<0, kMaxResponsePolicies> slot;
        if (!slot.try_set(i.value())) return false;
        u16 idx = cfg.add_response_policy(slot.at(mod.response_policies));
        if (idx == 0 || (i + range_constant<1>()) != idx) return false;
    }
    for (range_int<0, __int128_t{kMaxForwardFailurePolicies} + 1> i; i < mod.failure_policy_count;
         ++i) {
        range_int<0, kMaxForwardFailurePolicies> slot;
        if (!slot.try_set(i.value())) return false;
        u16 idx = cfg.add_failure_policy(slot.at(mod.failure_policies));
        if (idx == 0 || (i + range_constant<1>()) != idx) return false;
    }
    for (range_int<0, __int128_t{RouteConfig::kMaxForwardPolicyBundles} + 1> i;
         i < mod.policy_bundle_count;
         ++i) {
        range_int<0, RouteConfig::kMaxForwardPolicyBundles> slot;
        if (!slot.try_set(i.value())) return false;
        const auto& bundle = slot.at(mod.policy_bundles);
        u16 idx = cfg.add_policy_bundle(bundle.response_policy_id,
                                        bundle.failure_policy_id,
                                        bundle.timeout_failure_policy_id,
                                        bundle.response_read_timeout_seconds,
                                        bundle.response_buffering);
        if (idx == 0 || (i + range_constant<1>()) != idx) return false;
    }
    // Cache instance descriptors — declaration order defines the instance
    // index compiled into CacheGet/CacheSet, so the copy must be exact and
    // the target table empty.
    if (cfg.cache_instance_count != 0) return false;
    if (mod.cache_instance_count > RouteConfig::kMaxCacheInstances) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.cache_instance_count; ++i) {
        const auto& ci = mod.cache_instances[i.index()];
        if (ci.name.len.value() > 0 && ci.name.ptr == nullptr) return false;
        if (!cfg.add_cache_instance(ci.name.ptr, ci.name.len.value(), ci.capacity)) return false;
    }
    if (cfg.hash_instance_count != 0) return false;
    using HashCount = range_int<0, RouteConfig::kMaxHashInstances + 1>;
    using HashSlot = range_int<0, RouteConfig::kMaxHashInstances>;
    HashCount hash_count;
    if (!hash_count.try_set(mod.hash_instance_count)) return false;
    for (HashCount i; i < hash_count.value(); ++i) {
        HashSlot slot;
        if (!slot.try_set(i.value())) return false;
        const auto& hi = slot.at(mod.hash_instances);
        if (hi.name.len.value() > 0 && hi.name.ptr == nullptr) return false;
        if (!cfg.add_hash_instance(
                hi.name.ptr, hi.name.len.value(), hi.key_kind, hi.capacity, hi.max_key_bytes))
            return false;
    }
    if (cfg.gauge_instance_count != 0) return false;
    using GaugeCount = range_int<0, RouteConfig::kMaxGaugeInstances + 1>;
    using GaugeSlot = range_int<0, RouteConfig::kMaxGaugeInstances>;
    GaugeCount gauge_count;
    if (!gauge_count.try_set(mod.gauge_instance_count)) return false;
    for (GaugeCount i; i < gauge_count.value(); ++i) {
        GaugeSlot slot;
        if (!slot.try_set(i.value())) return false;
        const auto& gi = slot.at(mod.gauge_instances);
        if (gi.name.len.value() > 0 && gi.name.ptr == nullptr) return false;
        if (!cfg.add_gauge_instance(gi.name.ptr, gi.name.len.value(), gi.capacity)) return false;
    }
    if (cfg.set_instance_count != 0) return false;
    range_int<0, RouteConfig::kMaxSetInstances + 1> set_count;
    if (!set_count.try_set(mod.set_instance_count)) return false;
    for (range_int<0, RouteConfig::kMaxSetInstances + 1> i; i < set_count.value(); ++i) {
        range_int<0, RouteConfig::kMaxSetInstances> slot;
        if (!slot.try_set(i.value())) return false;
        const auto& si = slot.at(mod.set_instances);
        if (si.name.len.value() > 0 && si.name.ptr == nullptr) return false;
        if (!cfg.add_set_instance(si.name.ptr, si.name.len.value(), si.kind, si.capacity))
            return false;
    }

    // Target-transform metadata is copied last.  Every operation above can
    // still fail; keeping this final means a failed population never leaves
    // partially published transform metadata in the destination config.
    for (range_int<0, __int128_t{kMaxForwardTargetTransforms} + 1> i;
         i < mod.target_transform_count;
         ++i) {
        range_int<0, kMaxForwardTargetTransforms> slot;
        if (!slot.try_set(i.value())) return false;
        u16 idx = cfg.add_target_transform(slot.at(mod.target_transforms));
        if (idx == 0 || (i + range_constant<1>()) != idx) return false;
    }
    if (!cfg.add_redirect_policy_table(mod.redirect_policies, mod.redirect_policy_count))
        return false;
    return true;
}

}  // namespace detail

namespace detail {
inline bool populate_rs256_configurations(RouteConfig& cfg, const rir::Module& mod) {
    bool ok = true;
    // The analyzer materializes every static trust policy as a literal.
    // Verify this again at the RIR boundary (including hand-built modules).
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; ok && fi < mod.func_count; ++fi) {
        const auto& fn = mod.functions[fi.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; ok && bi < fn.block_count; ++bi) {
            const auto& block = fn.blocks[bi.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ok && ii < block.inst_count; ++ii) {
                const auto& inst = block.insts[ii.index()];
                if (inst.op != rir::Opcode::JsonOp) continue;
                const bool reissue =
                    inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::JwtReissueRs256Async);
                if (!reissue &&
                    inst.imm.i32_val != decltype(inst.imm.i32_val)(json::Op::JwtVerifyRs256))
                    continue;
                const i64 index = reissue ? 0 : 1;
                if (inst.operand_count != (reissue ? 3u : 2u) || !fn.values ||
                    inst.operands[index].id >= fn.value_count) {
                    ok = false;
                    break;
                }
                const auto& value = fn.values[inst.operands[index].id];
                if (value.def_block.id >= fn.block_count ||
                    value.def_inst >= fn.blocks[value.def_block.id].inst_count) {
                    ok = false;
                    break;
                }
                const auto& policy = fn.blocks[value.def_block.id].insts[value.def_inst];
                if (policy.op != rir::Opcode::ConstStr) {
                    ok = false;
                    break;
                }
                if (reissue) {
                    JwtSignConfig config;
                    ok = config.parse(policy.imm.str_val, true, true) &&
                         cfg.add_rs256_configuration(config.source_policy());
                } else {
                    Rs256Policy trust;
                    ok = trust.load(policy.imm.str_val) &&
                         cfg.add_rs256_configuration(policy.imm.str_val);
                }
            }
        }
    }
    return ok;
}

inline bool populate_es256_configurations(RouteConfig& cfg, const rir::Module& mod) {
    bool ok = true;
    // The analyzer materializes every static trust policy as a literal.
    // Verify this again at the RIR boundary (including hand-built modules).
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; ok && fi < mod.func_count; ++fi) {
        const auto& fn = mod.functions[fi.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; ok && bi < fn.block_count; ++bi) {
            const auto& block = fn.blocks[bi.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ok && ii < block.inst_count; ++ii) {
                const auto& inst = block.insts[ii.index()];
                if (inst.op != rir::Opcode::JsonOp ||
                    inst.imm.i32_val !=
                        range_int{std::to_underlying(json::Op::JwtVerifyEs256)}.value())
                    continue;
                if (inst.operand_count != 2 || !fn.values ||
                    inst.operands[1].id >= fn.value_count) {
                    ok = false;
                    break;
                }
                const auto& value = fn.values[inst.operands[1].id];
                if (value.def_block.id >= fn.block_count ||
                    value.def_inst >= fn.blocks[value.def_block.id].inst_count) {
                    ok = false;
                    break;
                }
                const auto& policy = fn.blocks[value.def_block.id].insts[value.def_inst];
                Es256Policy trust;
                ok = policy.op == rir::Opcode::ConstStr && trust.load(policy.imm.str_val) &&
                     cfg.add_es256_configuration(policy.imm.str_val);
            }
        }
    }
    return ok;
}
}  // namespace detail

// The default copies response bodies into RouteConfig's 8 KiB owned pool.
// Modules with larger response bodies must use
// populate_route_config_with_retained_body_views() instead. That API stores
// non-owning pointers into `mod`; keep the module and its backing storage alive
// until every reader of cfg has retired (the serving loader's LoadedProgram
// pins it through RouteConfig's RCU lifetime).
inline bool populate_route_config_impl(RouteConfig& cfg,
                                       const rir::Module& mod,
                                       bool retain_response_body_views,
                                       bool allow_unresolved_dns) {
    if (!rir::verify_module(mod).ok) return false;
    MappedUnique<RouteConfig> strict_local_response_probe;
    if (module_has_strict_local_response_metadata(mod)) {
        strict_local_response_probe = make_mapped<RouteConfig>();
        if (!strict_local_response_probe ||
            !strict_local_response_probe->install_strict_local_response_table_with_pre_route(
                mod.strict_local_response_policies,
                mod.strict_local_response_policy_count,
                mod.pre_route_policy_ids,
                mod.unmatched_policy_ids,
                mod.exact_strict_local_response_bindings,
                mod.exact_strict_local_response_binding_count))
            return false;
    }
    // Public compiler/config publication is one transaction: a later failure
    // in any unrelated table cannot leave strict-local selectors half-active.
    // The trivially-copyable metadata base is snapshotted; the final owning
    // host indexes are untouched by this metadata-only transaction.
    static_assert(__is_trivially_copyable(RouteConfigMetadata));
    constexpr size_t snapshot_bytes = sizeof(RouteConfigMetadata);
    MappedArray<u8> before;
    if (!before.init_lazy(snapshot_bytes)) return false;
    __builtin_memcpy(before.data(), &cfg.metadata(), snapshot_bytes);
    const bool had_backend_selection = cfg.backend_selection.initialized();
    const bool populated = detail::populate_verified_route_config(
        cfg, mod, retain_response_body_views, allow_unresolved_dns);
    const bool strict_copied =
        populated &&
        (!strict_local_response_probe ||
         cfg.copy_strict_local_response_table_from_owned(*strict_local_response_probe));
    const bool auth_copied = strict_copied && detail::populate_rs256_configurations(cfg, mod) &&
                             detail::populate_es256_configurations(cfg, mod);
    if (!auth_copied) {
        if (!had_backend_selection) cfg.backend_selection.destroy();
        __builtin_memcpy(&cfg.metadata(), before.data(), snapshot_bytes);
    }
    return auth_copied;
}

inline bool populate_route_config(RouteConfig& cfg,
                                  const rir::Module& mod,
                                  bool retain_response_body_views = false) {
    return populate_route_config_impl(cfg, mod, retain_response_body_views, false);
}

// Only the native compiler producer may serialize unresolved targets. They must
// be resolved and validated by the parent before the configuration is served.
inline bool populate_route_config_for_native_artifact(RouteConfig& cfg, const rir::Module& mod) {
    return populate_route_config_impl(cfg, mod, true, true);
}

// Populate response bodies as views into the RIR module. Use this for bodies
// larger than RouteConfig's owned 8 KiB pool, including workload fixtures.
// The caller must retain `mod` and its backing storage until cfg is no longer
// active and all readers have retired. For a self-contained config, use the
// default populate_route_config() overload and keep bodies within its pool.
inline bool populate_route_config_with_retained_body_views(RouteConfig& cfg,
                                                           const rir::Module& mod) {
    return populate_route_config(cfg, mod, /*retain_response_body_views=*/true);
}

inline bool populate_route_config_for_internal_propagation(RouteConfig& cfg,
                                                           const rir::Module& mod) {
    if (!rir::verify_module_for_internal_propagation(mod).ok) return false;
    MappedUnique<RouteConfig> strict_local_response_probe;
    if (module_has_strict_local_response_metadata(mod)) {
        strict_local_response_probe = make_mapped<RouteConfig>();
        if (!strict_local_response_probe ||
            !strict_local_response_probe
                 ->install_strict_local_response_table_with_pre_route_for_internal_propagation(
                     mod.strict_local_response_policies,
                     mod.strict_local_response_policy_count,
                     mod.pre_route_policy_ids,
                     mod.unmatched_policy_ids,
                     mod.exact_strict_local_response_bindings,
                     mod.exact_strict_local_response_binding_count))
            return false;
    }

    // The internal compiler chain promises whole-operation atomicity. RouteConfig is
    // intentionally non-copyable and large, so keep an object-representation snapshot
    // of the trivially-copyable metadata base on the heap and restore it on every
    // later failure. The final owning host indexes are untouched by this transaction.
    static_assert(__is_trivially_copyable(RouteConfigMetadata));
    constexpr size_t snapshot_bytes = sizeof(RouteConfigMetadata);
    MappedArray<u8> before;
    if (!before.init_lazy(snapshot_bytes)) return false;
    __builtin_memcpy(before.data(), &cfg.metadata(), snapshot_bytes);
    const bool had_backend_selection = cfg.backend_selection.initialized();
    const bool populated = detail::populate_verified_route_config(cfg, mod);
    const bool strict_copied =
        populated && (!strict_local_response_probe ||
                      cfg.copy_strict_local_response_table_from_owned_for_internal_propagation(
                          *strict_local_response_probe));
    if (!strict_copied || !detail::populate_rs256_configurations(cfg, mod) ||
        !detail::populate_es256_configurations(cfg, mod)) {
        if (!had_backend_selection) cfg.backend_selection.destroy();
        __builtin_memcpy(&cfg.metadata(), before.data(), snapshot_bytes);
        return false;
    }
    return true;
}

}  // namespace rut
