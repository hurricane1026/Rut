#include "rut/compiler/mir_build.h"

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/hir.h"
#include "rut/runtime/http_call.h"
#include "rut/runtime/json.h"
#include "rut/runtime/route_method.h"
#include <vector>

namespace rut {

// build_mir lowers one MirFunction per HIR route, including synthesized timer
// routes (analyze.cc reserves kMaxRoutes + kMaxTimers HIR route slots). The MIR
// function table must hold all of them, or a config near the route cap plus timers
// would lower into TooManyItems after passing analysis.
static_assert(MirModule::kMaxFunctions >= HirModule::kMaxRoutes + HirModule::kMaxTimers,
              "MIR function capacity must cover all HIR routes plus timers");

namespace {
template <typename Target>
[[nodiscard]] inline FrontendResult<void> assign_mir_index(Target* out, i64 value, Span span) {
    if (!range_int(value).to(out)) return frontend_error(FrontendError::UnsupportedSyntax, span);
    return {};
}

constexpr auto kHirProbeDepthLimit = range_constant<128>();
using HirProbeDepth = range_int<0, kHirProbeDepthLimit.value() + 2>;
constexpr auto kScopedReadDepthLimit = range_constant<64>();
using ScopedReadDepth = range_int<0, kScopedReadDepthLimit.value() + 2>;

[[nodiscard]] static bool hir_branch_has_checked_arithmetic(const HirExpr& expr,
                                                            HirProbeDepth depth = {}) {
    if (depth > kHirProbeDepthLimit.value()) return true;
    if (expr.kind == HirExprKind::BoundValue || expr.kind == HirExprKind::LocalRef) return false;
    if (expr.kind == HirExprKind::Tuple && expr.checked_arithmetic &&
        !expr.checked_arithmetic_folded)
        return true;
    const auto next_depth = depth.min(kHirProbeDepthLimit) + range_constant<1>();
    if (expr.lhs && hir_branch_has_checked_arithmetic(*expr.lhs, next_depth)) return true;
    if (expr.rhs && hir_branch_has_checked_arithmetic(*expr.rhs, next_depth)) return true;
    for (::safecpp::range_int<0> i; i < range_int{expr.args.len}.index(); ++i)
        if (expr.args[i.index()] &&
            hir_branch_has_checked_arithmetic(*expr.args[i.index()], next_depth))
            return true;
    for (::safecpp::range_int<0> i; i < range_int{expr.field_inits.len}.index(); ++i)
        if (expr.field_inits[i.index()].value &&
            hir_branch_has_checked_arithmetic(*expr.field_inits[i.index()].value, next_depth))
            return true;
    return false;
}

[[nodiscard]] static bool hir_has_http_call(const HirExpr& expr, HirProbeDepth depth = {}) {
    if (depth > kHirProbeDepthLimit.value()) return true;
    if (expr.kind == HirExprKind::BoundValue) return false;
    if (expr.kind == HirExprKind::JsonOp &&
        ((expr.int_value == range_int{u8(json::Op::HttpCall)}.value() ||
          expr.int_value == range_int{u8(json::Op::JwtIssueRs256Async)}.value() ||
          expr.int_value == range_int{u8(json::Op::JwtReissueRs256Async)}.value()) ||
         (expr.int_value >= range_int{u8(json::Op::NetTcp)}.value() &&
          expr.int_value <= range_int{u8(json::Op::NetClose)}.value()) ||
         expr.int_value == range_int{u8(json::Op::NetRelease)}.value()))
        return true;
    const auto next_depth = depth.min(kHirProbeDepthLimit) + range_constant<1>();
    if (expr.lhs && hir_has_http_call(*expr.lhs, next_depth)) return true;
    if (expr.rhs && hir_has_http_call(*expr.rhs, next_depth)) return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.args.len; ++i)
        if (expr.args[i.index()] && hir_has_http_call(*expr.args[i.index()], next_depth))
            return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i)
        if (expr.field_inits[i.index()].value &&
            hir_has_http_call(*expr.field_inits[i.index()].value, next_depth))
            return true;
    return false;
}

static Str entry_label() {
    return {"entry", 5};
}

static Str then_label() {
    return {"then", 4};
}

static Str else_label() {
    return {"else", 4};
}

static Str cont_label() {
    return {"cont", 4};
}

static Str fail_label() {
    return {"fail", 4};
}

static Str match_test_label() {
    return {"match_test", 10};
}

static Str match_case_label() {
    return {"match_case", 10};
}

static Str match_default_label() {
    return {"match_default", 13};
}

static bool response_read_deadline_request_policy_is_admitted_for_term(const MirModule& module,
                                                                       const MirFunction& function,
                                                                       const MirTerminator& term) {
    if (response_read_deadline_request_policy_is_admitted(term.forward_request_policy_id))
        return true;
    if (function.method == kRouteMethodGet &&
        term.forward_request_policy_id ==
            std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab) &&
        forward_response_buffering_uses_content_length_machinery(term.forward_response_buffering) &&
        response_read_timeout_seconds_valid(term.forward_response_read_timeout_seconds))
        return true;
    return term.forward_response_buffering == ForwardResponseBufferingMode::None &&
           fixed_upload_head_route_method_is_admitted(function.method) &&
           fixed_upload_head_request_policy_is_admitted(term.forward_request_policy_id) &&
           term.forward_response_policy_id != 0 &&
           term.forward_response_policy_id <= module.response_policies.len &&
           term.forward_failure_policy_id != 0 &&
           term.forward_failure_policy_id <= module.failure_policies.len &&
           term.forward_timeout_failure_policy_id != 0 &&
           term.forward_timeout_failure_policy_id <= module.failure_policies.len &&
           fixed_upload_head_timeout_policies_valid(
               module.response_policies[one_based_index(term.forward_response_policy_id)],
               module.failure_policies[one_based_index(term.forward_failure_policy_id)],
               module.failure_policies[one_based_index(term.forward_timeout_failure_policy_id)]);
}

static bool complete_content_length_request_policy_is_admitted_for_term(const MirFunction& function,
                                                                        const MirTerminator& term) {
    return complete_content_length_request_policy_is_admitted(term.forward_request_policy_id) ||
           (function.method == kRouteMethodGet &&
            term.forward_request_policy_id ==
                std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab));
}

// HIR -> MIR trust boundary. Inspect the fully built MIR rather than trusting
// the HIR marker, including every timeout-bearing terminal and every field of
// each exact admitted deferred selector.
static bool forward_preflight_metadata_valid(const MirModule& module, const MirFunction& function) {
    if (!forward_preflight_mode_valid(function.forward_preflight_mode)) return false;

    const MirTerminator* preflight_term = nullptr;
    range_int<0, 3> preflight_term_count;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < function.blocks.len; ++bi) {
        const auto& term = function.blocks[bi.index()].term;
        if (term.forward_response_read_timeout_seconds == 0 &&
            term.forward_response_buffering == ForwardResponseBufferingMode::None)
            continue;
        if (!preflight_term_count.try_set((preflight_term_count + range_constant<1>()).value()))
            return false;
        if (preflight_term == nullptr) preflight_term = &term;
    }
    if (preflight_term == nullptr)
        return function.forward_preflight_mode == ForwardPreflightMode::None;
    const bool framing_selection =
        function.forward_preflight_mode == ForwardPreflightMode::AfterRequestFramingSelection;
    if (preflight_term_count != (framing_selection ? 2u : 1u)) return false;
    if (!response_read_deadline_request_policy_is_admitted_for_term(
            module, function, *preflight_term))
        return false;

    const bool complete_buffering = forward_response_buffering_uses_content_length_machinery(
        preflight_term->forward_response_buffering);
    const bool common = function.locals.len == 0 && function.waits.len == 0 &&
                        !function.state_zero_enters_entry && !function.has_explicit_resume_blocks &&
                        function.rate_limit.count == 0 && function.throttle_down_bps == 0 &&
                        function.request_body_limit == 0 && function.http_cache_ttl == 0 &&
                        !function.is_timer;
    if (function.forward_preflight_mode == ForwardPreflightMode::EagerDirect) {
        return common && function.blocks.len == 1 && &function.blocks[0].term == preflight_term &&
               preflight_term->kind == MirTerminatorKind::ForwardUpstream &&
               function.values.len == 0 && function.blocks[0].effects.len == 0 &&
               !preflight_term->has_forward_path() &&
               preflight_term->forward_load_balance.policy != LoadBalancePolicy::ConsistentHash &&
               preflight_term->forward_set_headers.len == 0 &&
               !preflight_term->has_forward_target_transform &&
               !preflight_term->commit_response_mutations &&
               (!complete_buffering ||
                (complete_content_length_route_method_is_admitted(function.method) &&
                 complete_content_length_request_policy_is_admitted_for_term(function,
                                                                             *preflight_term)));
    }
    if (framing_selection) {
        const bool head_framing = function.method == kRouteMethodHead;
        const bool get_framing = function.method == kRouteMethodGet;
        if (!common || (!head_framing && !get_framing) || function.blocks.len != 3 ||
            function.values.len != 0)
            return false;
        const auto& entry = function.blocks[0];
        const auto& then_block = function.blocks[1];
        const auto& else_block = function.blocks[2];
        if (entry.effects.len != 0 || then_block.effects.len != 0 || else_block.effects.len != 0 ||
            entry.term.kind != MirTerminatorKind::Branch || entry.term.then_block != 1 ||
            entry.term.else_block != 2 ||
            entry.term.cond.kind != MirValueKind::ReqHasContentLength ||
            entry.term.cond.type != MirTypeKind::Bool || entry.term.cond.lhs != nullptr ||
            entry.term.cond.rhs != nullptr)
            return false;
        auto exact_forward = [&](const MirTerminator& term,
                                 RequestPolicyId policy,
                                 ForwardResponseBufferingMode buffering) {
            return term.kind == MirTerminatorKind::ForwardUpstream &&
                   term.source_kind == MirTerminatorSourceKind::Literal &&
                   term.local_ref_index == 0xffffffffu && term.status_code == 0 &&
                   !term.commit_response_mutations && term.response_body.ptr == nullptr &&
                   term.response_headers.len == 0 && term.redirect_policy_id == 0 &&
                   term.upstream_index < module.upstreams.len && !term.has_forward_path() &&
                   term.forward_load_balance.policy != LoadBalancePolicy::ConsistentHash &&
                   term.forward_set_headers.len == 0 && !term.has_forward_target_transform &&
                   term.forward_request_policy_id == std::to_underlying(policy) &&
                   response_read_timeout_seconds_valid(
                       term.forward_response_read_timeout_seconds) &&
                   (buffering == ForwardResponseBufferingMode::None
                        ? term.forward_response_buffering == ForwardResponseBufferingMode::None
                        : forward_response_buffering_uses_content_length_machinery(
                              term.forward_response_buffering)) &&
                   response_read_deadline_request_policy_is_admitted_for_term(
                       module, function, term) &&
                   (buffering == ForwardResponseBufferingMode::None ||
                    (get_framing && term.forward_response_policy_id != 0 &&
                     term.forward_response_policy_id <= module.response_policies.len &&
                     term.forward_failure_policy_id != 0 &&
                     term.forward_failure_policy_id <= module.failure_policies.len &&
                     term.forward_timeout_failure_policy_id != 0 &&
                     term.forward_timeout_failure_policy_id <= module.failure_policies.len &&
                     complete_content_length_buffering_policies_valid(
                         module.response_policies[one_based_index(term.forward_response_policy_id)],
                         module.failure_policies[one_based_index(term.forward_failure_policy_id)],
                         module.failure_policies[one_based_index(
                             term.forward_timeout_failure_policy_id)])));
        };
        const auto& after_host = then_block.term;
        const auto& legacy = else_block.term;
        const bool exact_head =
            head_framing &&
            exact_forward(after_host,
                          RequestPolicyId::Http11FixedStripContentLengthAfterHost,
                          ForwardResponseBufferingMode::None) &&
            exact_forward(
                legacy, RequestPolicyId::Http11FixedStrip, ForwardResponseBufferingMode::None);
        const bool exact_get = get_framing &&
                               exact_forward(after_host,
                                             RequestPolicyId::Http11FixedStrip,
                                             ForwardResponseBufferingMode::CompleteContentLength) &&
                               exact_forward(legacy,
                                             RequestPolicyId::Http11FixedTrimSpPreserveHtab,
                                             ForwardResponseBufferingMode::CompleteContentLength);
        return (exact_head || exact_get) && after_host.upstream_index == legacy.upstream_index &&
               after_host.forward_response_policy_id == legacy.forward_response_policy_id &&
               after_host.forward_failure_policy_id == legacy.forward_failure_policy_id &&
               after_host.forward_timeout_failure_policy_id ==
                   legacy.forward_timeout_failure_policy_id &&
               after_host.forward_response_read_timeout_seconds ==
                   legacy.forward_response_read_timeout_seconds &&
               after_host.forward_response_buffering == legacy.forward_response_buffering;
    }
    if (function.forward_preflight_mode != ForwardPreflightMode::AfterCanonicalSelection ||
        !common || function.method == kRouteMethodAny ||
        !complete_content_length_route_method_is_admitted(function.method) ||
        function.blocks.len != 3 || function.values.len != 2)
        return false;

    const auto& entry = function.blocks[0];
    const auto& then_block = function.blocks[1];
    const auto& else_block = function.blocks[2];
    if (entry.effects.len != 0 || then_block.effects.len != 0 || else_block.effects.len != 0 ||
        entry.term.kind != MirTerminatorKind::Branch || entry.term.then_block != 1 ||
        entry.term.else_block != 2 || &else_block.term != preflight_term)
        return false;
    const MirValue& cond = entry.term.cond;
    auto value_is_owned = [&](const MirValue* value) {
        if (value == nullptr) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < function.values.len; ++i) {
            if (value == &function.values[i.index()]) return true;
        }
        return false;
    };
    const bool cond_owned =
        value_is_owned(cond.lhs) && value_is_owned(cond.rhs) && cond.lhs != cond.rhs;
    if (!cond_owned || cond.kind != MirValueKind::Eq || cond.type != MirTypeKind::Bool ||
        cond.lhs->kind != MirValueKind::ReqPathOnly || cond.lhs->type != MirTypeKind::Str ||
        cond.rhs->kind != MirValueKind::StrConst || cond.rhs->type != MirTypeKind::Str ||
        (cond.rhs->str_value.len.value() != 0 && cond.rhs->str_value.ptr == nullptr))
        return false;

    const auto& redirect = then_block.term;
    const bool redirect_valid =
        redirect.kind == MirTerminatorKind::Redirect &&
        redirect.source_kind == MirTerminatorSourceKind::Literal &&
        redirect.local_ref_index == 0xffffffffu && redirect.status_code == 0 &&
        !redirect.commit_response_mutations && redirect.response_body.ptr == nullptr &&
        redirect.response_headers.len == 0 && !redirect.has_forward_path() &&
        redirect.forward_load_balance.policy != LoadBalancePolicy::ConsistentHash &&
        redirect.forward_set_headers.len == 0 && redirect.forward_request_policy_id == 0 &&
        redirect.forward_response_policy_id == 0 && redirect.forward_failure_policy_id == 0 &&
        redirect.forward_timeout_failure_policy_id == 0 &&
        redirect.forward_response_read_timeout_seconds == 0 &&
        redirect.forward_response_buffering == ForwardResponseBufferingMode::None &&
        !redirect.has_forward_target_transform && redirect.redirect_policy_id != 0 &&
        redirect.redirect_policy_id <= module.redirect_policies.len &&
        redirect_policy_spec_valid(
            module.redirect_policies[one_based_index(redirect.redirect_policy_id)]);
    const auto& forward = else_block.term;
    const bool policy_bundle_valid =
        forward.forward_response_policy_id != 0 &&
        forward.forward_response_policy_id <= module.response_policies.len &&
        forward.forward_failure_policy_id != 0 &&
        forward.forward_failure_policy_id <= module.failure_policies.len &&
        forward.forward_timeout_failure_policy_id != 0 &&
        forward.forward_timeout_failure_policy_id <= module.failure_policies.len &&
        response_policy_spec_valid(
            module.response_policies[one_based_index(forward.forward_response_policy_id)]) &&
        forward_failure_policy_spec_valid(
            module.failure_policies[one_based_index(forward.forward_failure_policy_id)]) &&
        forward_timeout_failure_policy_spec_valid(
            module.failure_policies[one_based_index(forward.forward_timeout_failure_policy_id)]) &&
        complete_content_length_buffering_policies_valid(
            module.response_policies[one_based_index(forward.forward_response_policy_id)],
            module.failure_policies[one_based_index(forward.forward_failure_policy_id)],
            module.failure_policies[one_based_index(forward.forward_timeout_failure_policy_id)]);
    const bool forward_valid =
        forward.kind == MirTerminatorKind::ForwardUpstream &&
        forward.source_kind == MirTerminatorSourceKind::Literal &&
        forward.local_ref_index == 0xffffffffu && forward.status_code == 0 &&
        !forward.commit_response_mutations && forward.response_body.ptr == nullptr &&
        forward.response_headers.len == 0 && forward.redirect_policy_id == 0 &&
        forward.upstream_index < module.upstreams.len && !forward.has_forward_path() &&
        forward.forward_load_balance.policy != LoadBalancePolicy::ConsistentHash &&
        forward.forward_set_headers.len == 0 && !forward.has_forward_target_transform &&
        response_read_timeout_seconds_valid(forward.forward_response_read_timeout_seconds) &&
        forward_response_buffering_uses_content_length_machinery(
            forward.forward_response_buffering) &&
        complete_content_length_request_policy_is_admitted_for_term(function, forward) &&
        policy_bundle_valid;
    return redirect_valid && forward_valid;
}

static MirTypeKind mir_type_kind(HirTypeKind kind) {
    if (integer_bits(kind)) return integer_kind<MirTypeKind>(kind);
    return kind == HirTypeKind::Bool ? MirTypeKind::Bool
           : (kind == HirTypeKind::I32 || kind == HirTypeKind::TcpConnection ||
              kind == HirTypeKind::UdpSocket || is_ws_enum_type(kind))
               ? MirTypeKind::I32
           : (kind == HirTypeKind::I64 || kind == HirTypeKind::TimerHandle) ? MirTypeKind::I64
           : (kind == HirTypeKind::Str || kind == HirTypeKind::Json || kind == HirTypeKind::Bytes)
               ? MirTypeKind::Str
           : kind == HirTypeKind::Method    ? MirTypeKind::Method
           : kind == HirTypeKind::ByteSize  ? MirTypeKind::ByteSize
           : kind == HirTypeKind::IP        ? MirTypeKind::IP
           : kind == HirTypeKind::Variant   ? MirTypeKind::Variant
           : kind == HirTypeKind::Tuple     ? MirTypeKind::Tuple
           : kind == HirTypeKind::Struct    ? MirTypeKind::Struct
           : kind == HirTypeKind::Collected ? MirTypeKind::Collected
                                            : MirTypeKind::Unknown;
}

static void expand_hir_flat_shape(const HirModule& module, i64 shape_index, MirValue* out) {
    range_int<0, range_constant<HirModule::kMaxTypeShapes>().value()> index;
    if (!index.try_set(shape_index) || shape_index >= range_int{module.type_shapes.len}.value())
        return;
    const auto& shape = module.type_shapes[index.index()];
    checked_index_range<kMaxTupleSlots> tuple_slots;
    if (shape.type == HirTypeKind::Tuple &&
        !checked_index_range<kMaxTupleSlots>::try_make(shape.tuple_len, &tuple_slots))
        return;
    out->type = mir_type_kind(shape.type);
    out->has_int_range = shape.has_int_range;
    out->int_range = shape.int_range;
    out->variant_index = shape.variant_index;
    out->struct_index = shape.struct_index;
    out->tuple_len = shape.tuple_len;
    if (shape.type != HirTypeKind::Tuple) return;
    for (const auto slot : tuple_slots) {
        range_int<0, HirModule::kMaxTypeShapes> elem_index;
        if (!elem_index.try_set(shape.tuple_elem_shape_indices[slot.index()]) ||
            elem_index >= module.type_shapes.len)
            return;
        const auto& elem = module.type_shapes[elem_index.index()];
        if (elem.type == HirTypeKind::Tuple) return;
        out->tuple_types[slot.index()] = mir_type_kind(elem.type);
        out->tuple_variant_indices[slot.index()].set(range_int{elem.variant_index});
        out->tuple_struct_indices[slot.index()].set(range_int{elem.struct_index});
    }
}

static void apply_expr_shape_if_available(const HirModule& module,
                                          const HirExpr& expr,
                                          MirValue* out) {
    expand_hir_flat_shape(module, expr.shape_index, out);
}

static bool shape_carrier_ready(const MirModule& mir,
                                u32 shape_index,
                                const bool* struct_ready,
                                const bool* variant_ready) {
    range_int<0, MirModule::kMaxTypeShapes> index;
    if (!index.try_set(shape_index) || shape_index >= mir.type_shapes.len) return false;
    const auto& shape = mir.type_shapes[index.index()];
    if (!shape.is_concrete) return false;
    if (shape.type == MirTypeKind::Bool || integer_bits(shape.type) ||
        shape.type == MirTypeKind::Str || shape.type == MirTypeKind::Method)
        return true;
    if (shape.type == MirTypeKind::Struct)
        return shape.struct_index < mir.structs.len && struct_ready[shape.struct_index];
    if (shape.type == MirTypeKind::Collected)
        return shape.collected_elem_shape_index < mir.type_shapes.len &&
               shape_carrier_ready(
                   mir, shape.collected_elem_shape_index, struct_ready, variant_ready);
    if (shape.type == MirTypeKind::Variant)
        return shape.variant_index < mir.variants.len && variant_ready[shape.variant_index];
    if (shape.type != MirTypeKind::Tuple) return false;
    checked_index_range<kMaxMirTupleSlots> tuple_slots;
    if (!checked_index_range<kMaxMirTupleSlots>::try_make(shape.tuple_len, &tuple_slots))
        return false;
    for (const auto slot : tuple_slots) {
        if (!shape_carrier_ready(
                mir, shape.tuple_elem_shape_indices[slot.index()], struct_ready, variant_ready))
            return false;
    }
    return true;
}

static bool shape_slot_carrier_ready(const MirModule& mir,
                                     u32 shape_index,
                                     const bool* struct_ready,
                                     const bool* variant_ready) {
    range_int<0, MirModule::kMaxTypeShapes> index;
    if (!index.try_set(shape_index) || shape_index >= mir.type_shapes.len) return false;
    const auto& shape = mir.type_shapes[index.index()];
    if (!shape.is_concrete) return false;
    if (shape.type == MirTypeKind::Method) return false;
    if (shape.type == MirTypeKind::Bool || integer_bits(shape.type) ||
        shape.type == MirTypeKind::Str)
        return true;
    if (shape.type == MirTypeKind::Struct)
        return shape.struct_index < mir.structs.len && struct_ready[shape.struct_index];
    if (shape.type == MirTypeKind::Variant)
        return shape.variant_index < mir.variants.len && variant_ready[shape.variant_index];
    if (shape.type != MirTypeKind::Tuple) return false;
    checked_index_range<kMaxMirTupleSlots> tuple_slots;
    if (!checked_index_range<kMaxMirTupleSlots>::try_make(shape.tuple_len, &tuple_slots))
        return false;
    for (const auto slot : tuple_slots) {
        if (!shape_carrier_ready(
                mir, shape.tuple_elem_shape_indices[slot.index()], struct_ready, variant_ready))
            return false;
    }
    return true;
}

[[nodiscard]] static bool instance_arg_concrete(const MirModule& mir,
                                                MirTypeKind type,
                                                i64 shape_index) {
    if (shape_index != 0xffffffffLL) {
        range_int<0, range_constant<MirModule::kMaxTypeShapes>().value()> index;
        if (!index.try_set(shape_index) || shape_index >= range_int{mir.type_shapes.len}.value())
            return false;
        return mir.type_shapes[index.index()].is_concrete;
    }
    return type != MirTypeKind::Unknown;
}

[[nodiscard]] static bool instance_fully_concrete(const MirModule& mir,
                                                  i64 arg_count,
                                                  const MirTypeKind* arg_types,
                                                  const MirCompactIndex* shape_indices) {
    static_assert(MirStruct::kMaxTypeParams == MirVariant::kMaxTypeParams);
    range_int<0, range_constant<MirStruct::kMaxTypeParams>().value() + 1> count;
    if (!count.try_set(arg_count)) return false;
    for (::safecpp::range_int<0> ai; ai < count.value(); ++ai) {
        if (!instance_arg_concrete(mir, arg_types[ai.index()], shape_indices[ai.index()].value()))
            return false;
    }
    return true;
}

static bool is_open_generic_struct_decl(const MirStruct& st) {
    return st.type_params.len != 0 && st.template_struct_index == 0xffffffffu;
}

static bool is_open_generic_variant_decl(const MirVariant& variant) {
    return variant.type_params.len != 0 && variant.template_variant_index == 0xffffffffu;
}

static bool field_carrier_ready(const MirModule& mir,
                                const MirStruct::FieldDecl& field,
                                const bool* struct_ready,
                                const bool* variant_ready) {
    if (field.is_error_type) return true;
    if (field.shape_index != 0xffffffffu)
        return shape_slot_carrier_ready(mir, field.shape_index, struct_ready, variant_ready);
    // Note: Method is intentionally omitted here (and in the variant
    // payload analog below). lower_rir's struct-field and variant-
    // payload builders don't yet have a Method carrier — a
    // Method-typed struct field / payload would lower to an Optional
    // <I32> slot and fail in emit_struct_create. Method as a plain
    // value is fine (shape_carrier_ready accepts it) because it's
    // lowered as a bare i8; these per-field helpers only run when
    // there's no shape index to delegate to, so until someone wires
    // Method into the carrier builders, reporting it as "ready"
    // here would mislead the lowering pass. Today's surface DSL
    // can't declare Method-typed struct fields anyway.
    if (field.type == MirTypeKind::Bool || integer_bits(field.type) ||
        field.type == MirTypeKind::Str)
        return true;
    if (field.type == MirTypeKind::Struct)
        return field.struct_index < mir.structs.len && struct_ready[field.struct_index];
    if (field.type == MirTypeKind::Variant)
        return field.variant_index < mir.variants.len && variant_ready[field.variant_index];
    return false;
}

static bool variant_payload_carrier_ready(const MirModule& mir,
                                          const MirVariant::CaseDecl& c,
                                          const bool* struct_ready,
                                          const bool* variant_ready) {
    if (!c.has_payload) return true;
    if (c.payload_shape_index != 0xffffffffu)
        return shape_slot_carrier_ready(mir, c.payload_shape_index, struct_ready, variant_ready);
    // See field_carrier_ready: Method payloads have no lower_rir
    // carrier yet, so don't claim they're ready.
    if (c.payload_type == MirTypeKind::Bool || c.payload_type == MirTypeKind::I32 ||
        c.payload_type == MirTypeKind::Str)
        return true;
    if (c.payload_type == MirTypeKind::Struct)
        return c.payload_struct_index < mir.structs.len && struct_ready[c.payload_struct_index];
    if (c.payload_type == MirTypeKind::Variant)
        return c.payload_variant_index < mir.variants.len && variant_ready[c.payload_variant_index];
    return false;
}

// Context for MIR for-loop unrolling. When lowering the body of a HirForLoop
// iteration, the caller passes a non-null ctx so LocalRefs to the loop variable
// or body-local bindings are replaced with the current iteration's MirValues.
// External callers pass nullptr: route-level code cannot reference those
// bindings because analyze clears their names after the body.
struct ForLoopCtx {
    struct LocalBinding {
        u32 ref_index = 0xffffffffu;
        const MirValue* value = nullptr;
    };
    FixedVec<LocalBinding, HirRoute::kMaxLocals> locals;
    const HirExpr* value_source = nullptr;
    MirValue* value_target = nullptr;
    const ForLoopCtx* value_parent = nullptr;
};

static FrontendResult<MirValue> mir_value(const HirExpr& expr,
                                          const HirModule& module,
                                          MirFunction* fn,
                                          const ForLoopCtx* ctx = nullptr) {
    for (const ForLoopCtx* binding = ctx; binding; binding = binding->value_parent) {
        if (binding->value_source == &expr && binding->value_target != nullptr)
            return *binding->value_target;
    }
    MirValue v{};
    v.shape_index = expr.shape_index;
    v.has_int_range = expr.has_int_range;
    v.int_range = expr.int_range;
    v.may_nil = expr.may_nil;
    v.may_error = expr.may_error;
    v.error_struct_index = expr.error_struct_index;
    v.error_variant_index = expr.error_variant_index;
    v.checked_arithmetic = expr.checked_arithmetic;
    v.wrapping_arithmetic = expr.wrapping_arithmetic;
    v.checked_arithmetic_safe = expr.checked_arithmetic_safe;
    v.checked_arithmetic_folded = expr.checked_arithmetic_folded;
    v.checked_arithmetic_proven_safe = expr.checked_arithmetic_proven_safe;
    v.proven_safe_arithmetic = expr.proven_safe_arithmetic;
    v.skip_lower_bound_check = expr.skip_lower_bound_check;
    v.skip_upper_bound_check = expr.skip_upper_bound_check;
    v.compute_in_i64 = expr.compute_in_i64;
    if (expr.kind == HirExprKind::CollectBytes || expr.kind == HirExprKind::CollectedCount ||
        expr.kind == HirExprKind::CollectedGet) {
        if (!expr.lhs) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto input = mir_value(*expr.lhs, module, fn, ctx);
        if (!input) return core::make_unexpected(input.error());
        if (!fn->values.push(input.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.lhs = &fn->values.back();
        v.type = mir_type_kind(expr.type);
        v.struct_index = expr.struct_index;
        if (expr.kind == HirExprKind::CollectedCount) {
            v.kind = MirValueKind::CollectedCount;
            return v;
        }
        if (!expr.rhs) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto state = mir_value(*expr.rhs, module, fn, ctx);
        if (!state) return core::make_unexpected(state.error());
        if (!fn->values.push(state.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.rhs = &fn->values.back();
        if (expr.kind == HirExprKind::CollectedGet) {
            v.kind = MirValueKind::CollectedGet;
            return v;
        }
        if (expr.args.len != 1 || !expr.args[0] || expr.int_value < 1 || expr.int_value > 64)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        ForLoopCtx input_binding = ctx ? *ctx : ForLoopCtx{};
        input_binding.value_source = expr.lhs;
        input_binding.value_target = v.lhs;
        input_binding.value_parent = ctx;
        ForLoopCtx state_binding = input_binding;
        state_binding.value_source = expr.rhs;
        state_binding.value_target = v.rhs;
        state_binding.value_parent = &input_binding;
        auto step = mir_value(*expr.args[0], module, fn, &state_binding);
        if (!step) return core::make_unexpected(step.error());
        if (!fn->values.push(step.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.args.push(&fn->values.back());
        v.kind = MirValueKind::CollectBytes;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::LetIn) {
        if (expr.lhs == nullptr || expr.rhs == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto initializer = mir_value(*expr.lhs, module, fn, ctx);
        if (!initializer) return core::make_unexpected(initializer.error());
        if (!fn->values.push(initializer.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* key = &fn->values.back();
        ForLoopCtx scoped = ctx ? *ctx : ForLoopCtx{};
        scoped.value_source = expr.lhs;
        scoped.value_target = key;
        scoped.value_parent = ctx;
        auto body = mir_value(*expr.rhs, module, fn, &scoped);
        if (!body) return core::make_unexpected(body.error());
        if (!fn->values.push(body.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v = body.value();
        v.kind = MirValueKind::LetIn;
        v.lhs = key;
        v.rhs = &fn->values.back();
        v.args.len = 0;
        v.field_inits.len = 0;
        return v;
    }
    if (expr.kind == HirExprKind::BoundValue) {
        if (expr.lhs == nullptr || expr.type != expr.lhs->type ||
            expr.may_nil != expr.lhs->may_nil || expr.may_error != expr.lhs->may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        for (const ForLoopCtx* binding = ctx; binding; binding = binding->value_parent) {
            if (binding->value_source != expr.lhs || binding->value_target == nullptr) continue;
            v = *binding->value_target;
            v.kind = MirValueKind::BoundValue;
            v.lhs = binding->value_target;
            v.rhs = nullptr;
            v.args.len = 0;
            v.field_inits.len = 0;
            return v;
        }
        return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
    }
    if (expr.kind == HirExprKind::BoolLit) {
        v.kind = MirValueKind::BoolConst;
        v.type = MirTypeKind::Bool;
        v.bool_value = expr.bool_value;
        return v;
    }
    if (expr.kind == HirExprKind::ByteSizeLit) {
        v.kind = MirValueKind::IntConst;
        v.type = MirTypeKind::ByteSize;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::IntLit) {
        v.kind = MirValueKind::IntConst;
        v.type = mir_type_kind(expr.type);
        v.wide_value = expr.wide_value;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::StrLit || expr.kind == HirExprKind::BytesLit) {
        v.kind = MirValueKind::StrConst;
        v.type = MirTypeKind::Str;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::StringConcat || expr.kind == HirExprKind::StringPredicate ||
        expr.kind == HirExprKind::StringTrim) {
        const bool kPredicate = expr.kind == HirExprKind::StringPredicate;
        const bool kTrim = expr.kind == HirExprKind::StringTrim;
        if (!expr.lhs || !expr.rhs || expr.lhs->type != HirTypeKind::Str ||
            expr.rhs->type != HirTypeKind::Str || expr.lhs->may_nil || expr.lhs->may_error ||
            expr.rhs->may_nil || expr.rhs->may_error || expr.may_nil || expr.may_error ||
            expr.type != (kPredicate ? HirTypeKind::Bool : HirTypeKind::Str) ||
            (kPredicate && (expr.int_value < 0 || expr.int_value > 3)) ||
            (kTrim && (expr.int_value < 0 || expr.int_value > 2)))
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = mir_value(*expr.rhs, module, fn, ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.lhs = &fn->values.back();
        if (!fn->values.push(rhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.rhs = &fn->values.back();
        v.kind = kPredicate ? MirValueKind::StringPredicate
                 : kTrim    ? MirValueKind::StringTrim
                            : MirValueKind::StringConcat;
        v.type = kPredicate ? MirTypeKind::Bool : MirTypeKind::Str;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::Fnv32 || expr.kind == HirExprKind::Fnv64) {
        const bool is_64 = expr.kind == HirExprKind::Fnv64;
        if (!expr.lhs || expr.lhs->type != HirTypeKind::Str || expr.lhs->may_nil ||
            expr.lhs->may_error || expr.may_nil || expr.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto text = mir_value(*expr.lhs, module, fn, ctx);
        if (!text) return core::make_unexpected(text.error());
        if (!fn->values.push(text.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = is_64 ? MirValueKind::Fnv64 : MirValueKind::Fnv32;
        v.type = is_64 ? MirTypeKind::I64 : MirTypeKind::I32;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::IpParse) {
        if (!expr.lhs || expr.lhs->type != HirTypeKind::Str || expr.lhs->may_nil ||
            expr.lhs->may_error || expr.type != HirTypeKind::IP || !expr.may_nil || expr.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto text = mir_value(*expr.lhs, module, fn, ctx);
        if (!text) return core::make_unexpected(text.error());
        if (!fn->values.push(text.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::IpParse;
        v.type = MirTypeKind::IP;
        v.may_nil = true;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::JweDecryptDirA256Gcm) {
        if (!expr.lhs || expr.lhs->type != HirTypeKind::Str || expr.lhs->may_nil ||
            expr.lhs->may_error || expr.type != HirTypeKind::Bytes || !expr.may_nil ||
            expr.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto input = mir_value(*expr.lhs, module, fn, ctx);
        if (!input) return core::make_unexpected(input.error());
        if (!fn->values.push(input.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::JweDecryptDirA256Gcm;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::RandomBytes) {
        if (!expr.lhs || expr.lhs->type != HirTypeKind::I32 || expr.lhs->may_nil ||
            expr.lhs->may_error || expr.type != HirTypeKind::Str || !expr.may_nil || expr.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto count = mir_value(*expr.lhs, module, fn, ctx);
        if (!count) return core::make_unexpected(count.error());
        if (!fn->values.push(count.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::RandomBytes;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::RegexMatch || expr.kind == HirExprKind::RegexCapture) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::RegexCapture ? MirValueKind::RegexCapture
                                                        : MirValueKind::RegexMatch;
        v.type = expr.kind == HirExprKind::RegexCapture ? MirTypeKind::Str : MirTypeKind::Bool;
        v.may_nil = expr.kind == HirExprKind::RegexCapture;
        v.int_value = expr.int_value;
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::Tuple) {
        static_assert(kMaxTupleSlots <= kMaxMirTupleSlots);
        static_assert(HirExpr::kMaxArgs <= MirValue::kMaxArgs);
        checked_index_range<kMaxTupleSlots> tuple_slots;
        checked_index_range<HirExpr::kMaxArgs> argument_slots;
        if (!checked_index_range<kMaxTupleSlots>::try_make(expr.tuple_len, &tuple_slots) ||
            !checked_index_range<HirExpr::kMaxArgs>::try_make(expr.args.len, &argument_slots))
            return frontend_error(FrontendError::TooManyItems, expr.span);
        v.kind = MirValueKind::Tuple;
        v.type = MirTypeKind::Tuple;
        v.int_value = expr.int_value;
        v.tuple_len = expr.tuple_len;
        for (const auto slot : tuple_slots) {
            v.tuple_types[slot.index()] = mir_type_kind(expr.tuple_types[slot.index()]);
            v.tuple_variant_indices[slot.index()].set(
                range_int{expr.tuple_variant_indices[slot.index()]});
            v.tuple_struct_indices[slot.index()].set(
                range_int{expr.tuple_struct_indices[slot.index()]});
        }
        expand_hir_flat_shape(module, expr.shape_index, &v);
        for (const auto slot : argument_slots) {
            auto elem = mir_value(*expr.args[slot.index()], module, fn, ctx);
            if (!elem) return core::make_unexpected(elem.error());
            if (!fn->values.push(elem.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            if (!v.args.push(&fn->values.back()))
                return frontend_error(FrontendError::TooManyItems, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::StructInit || expr.kind == HirExprKind::JsonDecode) {
        v.kind = expr.kind == HirExprKind::JsonDecode ? MirValueKind::JsonDecode
                                                      : MirValueKind::StructInit;
        if (expr.kind == HirExprKind::JsonDecode) {
            auto object = mir_value(*expr.lhs, module, fn, ctx);
            if (!object) return core::make_unexpected(object.error());
            if (!fn->values.push(object.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.lhs = &fn->values.back();
        }
        v.type = MirTypeKind::Struct;
        v.struct_index = expr.struct_index;
        v.str_value = expr.str_value;
        apply_expr_shape_if_available(module, expr, &v);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i) {
            auto field_value = mir_value(*expr.field_inits[i.index()].value, module, fn, ctx);
            if (!field_value) return core::make_unexpected(field_value.error());
            if (!fn->values.push(field_value.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            MirValue::FieldInit field_init{};
            field_init.name = expr.field_inits[i.index()].name;
            field_init.value = &fn->values.back();
            if (!v.field_inits.push(field_init))
                return frontend_error(FrontendError::TooManyItems, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::TupleSlot) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::TupleSlot;
        v.type = mir_type_kind(expr.type);
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.int_value = expr.int_value;
        v.lhs = &fn->values.back();
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::VariantCase) {
        v.kind = MirValueKind::VariantCase;
        v.type = MirTypeKind::Variant;
        v.variant_index = expr.variant_index;
        v.case_index = expr.case_index;
        v.error_variant_index = expr.error_variant_index;
        v.error_case_index = expr.error_case_index;
        v.int_value = expr.int_value;
        apply_expr_shape_if_available(module, expr, &v);
        if (expr.lhs != nullptr) {
            auto payload = mir_value(*expr.lhs, module, fn, ctx);
            if (!payload) return core::make_unexpected(payload.error());
            if (!fn->values.push(payload.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.lhs = &fn->values.back();
        }
        return v;
    }
    if (expr.kind == HirExprKind::Field) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::Field;
        v.type = mir_type_kind(expr.type);
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.tuple_len = expr.tuple_len;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.tuple_len; ++i) {
            v.tuple_types[i.index()] = mir_type_kind(expr.tuple_types[i.index()]);
            v.tuple_variant_indices[i.index()].set(
                range_int{expr.tuple_variant_indices[i.index()]});
            v.tuple_struct_indices[i.index()].set(range_int{expr.tuple_struct_indices[i.index()]});
        }
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        return v;
    }
    if (expr.kind == HirExprKind::StringTransform || expr.kind == HirExprKind::RegexReplace) {
        if (expr.args.len != 3 || expr.type != HirTypeKind::Str || !expr.may_nil ||
            expr.may_error || expr.int_value < 0 || expr.int_value > 3 ||
            ((expr.kind == HirExprKind::RegexReplace) != (expr.int_value == 3)))
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        v.kind = expr.kind == HirExprKind::RegexReplace ? MirValueKind::RegexReplace
                                                        : MirValueKind::StringTransform;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.int_value = expr.int_value;
        v.str_value = expr.str_value;
        for (::safecpp::range_int<0, 4> i; i < 3; ++i) {
            if (!expr.args[i.index()] || expr.args[i.index()]->type != HirTypeKind::Str ||
                expr.args[i.index()]->may_nil || expr.args[i.index()]->may_error)
                return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
            auto item = mir_value(*expr.args[i.index()], module, fn, ctx);
            if (!item) return core::make_unexpected(item.error());
            if (!fn->values.push(item.value()) || !v.args.push(&fn->values.back()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::StringSplit) {
        if (!expr.lhs || !expr.rhs || expr.type != HirTypeKind::Collected || !expr.may_nil ||
            expr.may_error || expr.lhs->type != HirTypeKind::Str || expr.lhs->may_nil ||
            expr.lhs->may_error || expr.rhs->type != HirTypeKind::Str || expr.rhs->may_nil ||
            expr.rhs->may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto text = mir_value(*expr.lhs, module, fn, ctx);
        if (!text) return core::make_unexpected(text.error());
        auto separator = mir_value(*expr.rhs, module, fn, ctx);
        if (!separator) return core::make_unexpected(separator.error());
        if (!fn->values.push(text.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.lhs = &fn->values.back();
        if (!fn->values.push(separator.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.rhs = &fn->values.back();
        v.kind = MirValueKind::StringSplit;
        v.type = MirTypeKind::Collected;
        v.may_nil = true;
        v.shape_index = expr.shape_index;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHeaderAll || expr.kind == HirExprKind::ReqQueryAll) {
        v.kind = expr.kind == HirExprKind::ReqQueryAll ? MirValueKind::ReqQueryAll
                                                       : MirValueKind::ReqHeaderAll;
        v.type = MirTypeKind::Collected;
        v.may_nil = true;
        v.str_value = expr.str_value;
        v.shape_index = expr.shape_index;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHeaderCount || expr.kind == HirExprKind::ReqQueryCount) {
        v.kind = expr.kind == HirExprKind::ReqQueryCount ? MirValueKind::ReqQueryCount
                                                         : MirValueKind::ReqHeaderCount;
        v.type = MirTypeKind::I32;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHeaderAt || expr.kind == HirExprKind::ReqQueryAt) {
        if (expr.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto index = mir_value(*expr.lhs, module, fn, ctx);
        if (!index) return core::make_unexpected(index.error());
        if (!fn->values.push(index.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::ReqQueryAt ? MirValueKind::ReqQueryAt
                                                      : MirValueKind::ReqHeaderAt;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::ReqHeader || expr.kind == HirExprKind::ReqUniqueHeader) {
        v.kind = expr.kind == HirExprKind::ReqUniqueHeader ? MirValueKind::ReqUniqueHeader
                                                           : MirValueKind::ReqHeader;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqSetHeader || expr.kind == HirExprKind::ReqAddHeader ||
        expr.kind == HirExprKind::ReqRemoveHeader) {
        if (expr.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto value = mir_value(*expr.lhs, module, fn, ctx);
        if (!value) return core::make_unexpected(value.error());
        if (!fn->values.push(value.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::ReqRemoveHeader ? MirValueKind::ReqRemoveHeader
                 : expr.kind == HirExprKind::ReqAddHeader  ? MirValueKind::ReqAddHeader
                                                           : MirValueKind::ReqSetHeader;
        v.type = MirTypeKind::Str;
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::RespHeader) {
        if (expr.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto fallback = mir_value(*expr.lhs, module, fn, ctx);
        if (!fallback) return core::make_unexpected(fallback.error());
        if (!fn->values.push(fallback.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::RespHeader;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::RespSetHeader || expr.kind == HirExprKind::RespAddHeader ||
        expr.kind == HirExprKind::RespRemoveHeader) {
        v.kind = expr.kind == HirExprKind::RespSetHeader   ? MirValueKind::RespSetHeader
                 : expr.kind == HirExprKind::RespAddHeader ? MirValueKind::RespAddHeader
                                                           : MirValueKind::RespRemoveHeader;
        v.type = MirTypeKind::Str;
        v.str_value = expr.str_value;
        if (expr.kind != HirExprKind::RespRemoveHeader) {
            if (expr.lhs == nullptr)
                return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
            auto value = mir_value(*expr.lhs, module, fn, ctx);
            if (!value) return core::make_unexpected(value.error());
            if (!fn->values.push(value.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.lhs = &fn->values.back();
        }
        return v;
    }
    if (expr.kind == HirExprKind::ReqParam) {
        v.kind = MirValueKind::ReqParam;
        v.type = MirTypeKind::Str;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqCookie || expr.kind == HirExprKind::ReqUniqueCookie) {
        v.kind = expr.kind == HirExprKind::ReqUniqueCookie ? MirValueKind::ReqUniqueCookie
                                                           : MirValueKind::ReqCookie;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqQuery) {
        v.kind = MirValueKind::ReqQuery;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqQueryString) {
        v.kind = MirValueKind::ReqQueryString;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        return v;
    }
    if (expr.kind == HirExprKind::ReqRoutingString ||
        expr.kind == HirExprKind::ReqConnectionScalar) {
        v.kind = expr.kind == HirExprKind::ReqRoutingString ? MirValueKind::ReqRoutingString
                                                            : MirValueKind::ReqConnectionScalar;
        v.type = expr.type == HirTypeKind::Bool  ? MirTypeKind::Bool
                 : expr.type == HirTypeKind::Str ? MirTypeKind::Str
                                                 : MirTypeKind::I32;
        v.may_nil = expr.may_nil;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqTlsClientCertSha256) {
        v.kind = MirValueKind::ReqTlsClientCertSha256;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        return v;
    }
    if (expr.kind == HirExprKind::ReqPath) {
        v.kind = MirValueKind::ReqPath;
        v.type = MirTypeKind::Str;
        return v;
    }
    if (expr.kind == HirExprKind::ReqPathOnly) {
        v.kind = MirValueKind::ReqPathOnly;
        v.type = MirTypeKind::Str;
        return v;
    }
    if (expr.kind == HirExprKind::WsForward || expr.kind == HirExprKind::WsClose) {
        const bool kForward = expr.kind == HirExprKind::WsForward;
        if (!fn->is_ws_callback || fn->ws_callback_phase == WsCallbackPhase::Close ||
            (kForward && fn->ws_callback_phase != WsCallbackPhase::Message) ||
            expr.type != HirTypeKind::I32 || expr.may_nil || expr.may_error || !expr.lhs ||
            expr.lhs->may_nil || expr.lhs->may_error ||
            (kForward
                 ? (expr.lhs->type != HirTypeKind::Str && expr.lhs->type != HirTypeKind::Bytes) ||
                       expr.rhs || expr.int_value != (expr.lhs->type == HirTypeKind::Bytes ? 2 : 1)
                 : (expr.lhs->type != HirTypeKind::I32 && expr.lhs->type != HirTypeKind::I64) ||
                       !expr.rhs || expr.rhs->type != HirTypeKind::Str || expr.rhs->may_nil ||
                       expr.rhs->may_error))
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.lhs = &fn->values.back();
        if (!kForward) {
            auto rhs = mir_value(*expr.rhs, module, fn, ctx);
            if (!rhs) return core::make_unexpected(rhs.error());
            if (!fn->values.push(rhs.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.rhs = &fn->values.back();
        }
        v.kind = kForward ? MirValueKind::WsForward : MirValueKind::WsClose;
        v.type = MirTypeKind::I32;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::WsMessageField) {
        // A borrowed message has no stored runtime carrier. After ordinary
        // helper normalization, its projections must retain the callback input.
        const HirExpr* receiver = expr.lhs;
        const bool kConnection = receiver && receiver->type == HirTypeKind::WebSocketConnection;
        if (!fn->is_ws_callback || expr.may_nil || expr.may_error ||
            !ws_projection_receiver_valid(expr, fn->ws_callback_phase))
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        v.kind = MirValueKind::WsMessageField;
        v.str_value = expr.str_value;
        v.type = mir_type_kind(expr.type);
        if (kConnection) {
            if ((expr.str_value.eq(lit_str("remoteAddr")) && expr.type == HirTypeKind::IP) ||
                (expr.str_value.eq(lit_str("remotePort")) && expr.type == HirTypeKind::I32) ||
                (expr.str_value.eq(lit_str("isTls")) && expr.type == HirTypeKind::Bool) ||
                (expr.str_value.eq(lit_str("subprotocol")) && expr.type == HirTypeKind::Str))
                return v;
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        }
        if (receiver && receiver->type == HirTypeKind::WebSocketClose) {
            if (((expr.str_value.eq(lit_str("code")) ||
                  expr.str_value.eq(lit_str("upstreamCode"))) &&
                 expr.type == HirTypeKind::I32) ||
                ((expr.str_value.eq(lit_str("reason")) ||
                  expr.str_value.eq(lit_str("upstreamReason"))) &&
                 expr.type == HirTypeKind::Str) ||
                (expr.str_value.eq(lit_str("wasClean")) && expr.type == HirTypeKind::Bool))
                return v;
            return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        }
        const bool kText = expr.str_value.eq(lit_str("text"));
        const bool kBytes = expr.str_value.eq(lit_str("payload"));
        const bool kBool = expr.str_value.eq(lit_str("fromClient")) ||
                           expr.str_value.eq(lit_str("isText")) ||
                           expr.str_value.eq(lit_str("isBinary"));
        if ((kText && expr.type == HirTypeKind::Str) ||
            (kBytes && expr.type == HirTypeKind::Bytes) ||
            (kBool && expr.type == HirTypeKind::Bool) ||
            (expr.str_value.eq(lit_str("len")) && expr.type == HirTypeKind::I64) ||
            (expr.str_value.eq(lit_str("kind")) &&
             expr.type == HirTypeKind::WebSocketMessageKind) ||
            (expr.str_value.eq(lit_str("direction")) &&
             expr.type == HirTypeKind::WebSocketDirection))
            return v;
        return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
    }
    if (expr.kind == HirExprKind::ReqBody) {
        v.kind = MirValueKind::ReqBody;
        v.type = MirTypeKind::Str;
        return v;
    }
    if (expr.kind == HirExprKind::ReqKeepAlive) {
        v.kind = MirValueKind::ReqKeepAlive;
        v.type = MirTypeKind::Bool;
        return v;
    }
    if (expr.kind == HirExprKind::ReqChunked) {
        v.kind = MirValueKind::ReqChunked;
        v.type = MirTypeKind::Bool;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHasContentLength) {
        v.kind = MirValueKind::ReqHasContentLength;
        v.type = MirTypeKind::Bool;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHttp10) {
        v.kind = MirValueKind::ReqHttp10;
        v.type = MirTypeKind::Bool;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHttp11) {
        v.kind = MirValueKind::ReqHttp11;
        v.type = MirTypeKind::Bool;
        return v;
    }
    if (expr.kind == HirExprKind::ReqHttpVersion) {
        v.kind = MirValueKind::ReqHttpVersion;
        v.type = MirTypeKind::Str;
        return v;
    }
    if (expr.kind == HirExprKind::ReqContentLength) {
        v.kind = MirValueKind::ReqContentLength;
        v.type = MirTypeKind::ByteSize;
        return v;
    }
    if (expr.kind == HirExprKind::HttpCallFanout) {
        v.kind = MirValueKind::HttpCallFanout;
        v.int_value = expr.int_value;
        v.type = MirTypeKind::Unknown;
        v.tuple_len = expr.tuple_len;
        return v;
    }
    if (expr.kind == HirExprKind::HttpCallFanoutSlot) {
        if (!expr.lhs) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto base = mir_value(*expr.lhs, module, fn, ctx);
        if (!base) return core::make_unexpected(base.error());
        if (!fn->values.push(base.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::HttpCallFanoutSlot;
        v.lhs = &fn->values.back();
        v.int_value = expr.int_value;
        v.type = MirTypeKind::Str;
        v.may_nil = true;
        return v;
    }
    if (expr.kind == HirExprKind::JsonOp || expr.kind == HirExprKind::HashDigest) {
        v.kind =
            expr.kind == HirExprKind::HashDigest ? MirValueKind::HashDigest : MirValueKind::JsonOp;
        v.int_value = expr.int_value;
        v.type = mir_type_kind(expr.type);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < expr.args.len; ++ai) {
            const auto* arg = expr.args[ai.index()];
            auto child = mir_value(*arg, module, fn, ctx);
            if (!child) return core::make_unexpected(child.error());
            if (!fn->values.push(child.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            if (!v.args.push(&fn->values.back()))
                return frontend_error(FrontendError::TooManyItems, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::Uuid) {
        v.kind = MirValueKind::Uuid;
        v.type = MirTypeKind::Str;
        return v;
    }
    if (expr.kind == HirExprKind::TimerScheduled || expr.kind == HirExprKind::TimerScheduleError) {
        if (!expr.lhs) return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
        auto base = mir_value(*expr.lhs, module, fn, ctx);
        if (!base) return core::make_unexpected(base.error());
        if (!fn->values.push(base.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::TimerScheduled ? MirValueKind::TimerScheduled
                                                          : MirValueKind::TimerScheduleError;
        v.type = expr.kind == HirExprKind::TimerScheduled ? MirTypeKind::Bool : MirTypeKind::Str;
        v.may_nil = false;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::TimerSchedule || expr.kind == HirExprKind::TimerHandleCancel ||
        expr.kind == HirExprKind::TimerHandleReschedule) {
        v.kind = expr.kind == HirExprKind::TimerSchedule ? MirValueKind::TimerSchedule
                 : expr.kind == HirExprKind::TimerHandleCancel
                     ? MirValueKind::TimerHandleCancel
                     : MirValueKind::TimerHandleReschedule;
        v.type = expr.kind == HirExprKind::TimerSchedule ? MirTypeKind::I64 : MirTypeKind::Bool;
        v.may_nil = expr.may_nil;
        v.str_value = expr.str_value;
        if (expr.lhs) {
            auto handle = mir_value(*expr.lhs, module, fn, ctx);
            if (!handle) return core::make_unexpected(handle.error());
            if (!fn->values.push(handle.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.lhs = &fn->values.back();
        }
        if (expr.rhs) {
            auto delay = mir_value(*expr.rhs, module, fn, ctx);
            if (!delay) return core::make_unexpected(delay.error());
            if (!fn->values.push(delay.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            v.rhs = &fn->values.back();
        }
        return v;
    }
    if (expr.kind == HirExprKind::TimerCancel) {
        v.kind = MirValueKind::TimerCancel;
        v.type = MirTypeKind::I64;
        v.str_value = expr.str_value;
        return v;
    }
    if (expr.kind == HirExprKind::TimeNowMicros) {
        v.kind = MirValueKind::TimeNowMicros;
        v.type = MirTypeKind::I64;
        return v;
    }
    if (expr.kind == HirExprKind::TimeNowUnix) {
        v.kind = MirValueKind::TimeNowUnix;
        v.type = MirTypeKind::I64;
        return v;
    }
    if (expr.kind == HirExprKind::ReqRemoteAddr) {
        v.kind = MirValueKind::ReqRemoteAddr;
        v.type = MirTypeKind::IP;
        return v;
    }
    if (expr.kind == HirExprKind::ConstMethod) {
        v.kind = MirValueKind::ConstMethod;
        v.type = MirTypeKind::Method;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::ConstWsCase) {
        v.kind = MirValueKind::IntConst;
        v.type = MirTypeKind::I32;
        v.int_value = expr.int_value;
        return v;
    }
    if (expr.kind == HirExprKind::ReqMethod) {
        v.kind = MirValueKind::ReqMethod;
        v.type = MirTypeKind::Method;
        return v;
    }
    if (expr.kind == HirExprKind::Nil) {
        v.kind = MirValueKind::Nil;
        // Contextualized nils (for example the result of an eager `all`
        // fold) carry the selected optional element shape through MIR so a
        // lexical initializer can materialize the correct optional carrier.
        v.type = mir_type_kind(expr.type);
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.tuple_len = expr.tuple_len;
        for (::safecpp::range_int<0> i; i < range_int{expr.tuple_len}.value() &&
                                        i < range_constant<kMaxMirTupleSlots>().value();
             ++i) {
            v.tuple_types[i.index()] = mir_type_kind(expr.tuple_types[i.index()]);
            v.tuple_variant_indices[i.index()].set(
                range_int{expr.tuple_variant_indices[i.index()]});
            v.tuple_struct_indices[i.index()].set(range_int{expr.tuple_struct_indices[i.index()]});
        }
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::Error) {
        v.kind = MirValueKind::Error;
        v.type = mir_type_kind(expr.type);
        v.int_value = expr.int_value;
        v.msg = expr.msg;
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.tuple_len = expr.tuple_len;
        for (::safecpp::range_int<0> i; i < range_int{expr.tuple_len}.value() &&
                                        i < range_constant<kMaxMirTupleSlots>().value();
             ++i) {
            v.tuple_types[i.index()] = mir_type_kind(expr.tuple_types[i.index()]);
            v.tuple_variant_indices[i.index()].set(
                range_int{expr.tuple_variant_indices[i.index()]});
            v.tuple_struct_indices[i.index()].set(range_int{expr.tuple_struct_indices[i.index()]});
        }
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        v.error_case_index = expr.error_case_index;
        v.str_value = expr.str_value;
        apply_expr_shape_if_available(module, expr, &v);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i) {
            auto field_value = mir_value(*expr.field_inits[i.index()].value, module, fn, ctx);
            if (!field_value) return core::make_unexpected(field_value.error());
            if (!fn->values.push(field_value.value()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
            MirValue::FieldInit field_init{};
            field_init.name = expr.field_inits[i.index()].name;
            field_init.value = &fn->values.back();
            if (!v.field_inits.push(field_init))
                return frontend_error(FrontendError::TooManyItems, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::HttpOriginListAllows ||
        expr.kind == HirExprKind::HttpTokenListAllows ||
        expr.kind == HirExprKind::StandardWebhookValid ||
        expr.kind == HirExprKind::SignedRequestValid ||
        expr.kind == HirExprKind::JwtClaimsValidWithLifetime ||
        expr.kind == HirExprKind::HmacSha256Matches || expr.kind == HirExprKind::BearerMatches ||
        expr.kind == HirExprKind::BasicMatches || expr.kind == HirExprKind::ConstantTimeEqual ||
        expr.kind == HirExprKind::IpInCidr || expr.kind == HirExprKind::Eq ||
        expr.kind == HirExprKind::Lt || expr.kind == HirExprKind::Gt ||
        expr.kind == HirExprKind::BitAnd || expr.kind == HirExprKind::BitOr ||
        expr.kind == HirExprKind::BitXor || expr.kind == HirExprKind::BitShl ||
        expr.kind == HirExprKind::BitShr || expr.kind == HirExprKind::Add ||
        expr.kind == HirExprKind::Sub || expr.kind == HirExprKind::Mul ||
        expr.kind == HirExprKind::Div || expr.kind == HirExprKind::Mod ||
        expr.kind == HirExprKind::MaxInt || expr.kind == HirExprKind::MinInt) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = mir_value(*expr.rhs, module, fn, ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* lhs_ptr = &fn->values.back();
        if (!fn->values.push(rhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* rhs_ptr = &fn->values.back();
        switch (expr.kind) {
            case HirExprKind::HttpOriginListAllows:
                v.kind = MirValueKind::HttpOriginListAllows;
                break;
            case HirExprKind::HttpTokenListAllows:
                v.kind = MirValueKind::HttpTokenListAllows;
                break;
            case HirExprKind::BearerMatches:
                v.kind = MirValueKind::BearerMatches;
                break;
            case HirExprKind::StandardWebhookValid:
                v.kind = MirValueKind::StandardWebhookValid;
                break;
            case HirExprKind::SignedRequestValid:
                v.kind = MirValueKind::SignedRequestValid;
                break;
            case HirExprKind::JwtClaimsValidWithLifetime:
                v.kind = MirValueKind::JwtClaimsValidWithLifetime;
                break;
            case HirExprKind::HmacSha256Matches:
                v.kind = MirValueKind::HmacSha256Matches;
                break;
            case HirExprKind::BasicMatches:
                v.kind = MirValueKind::BasicMatches;
                break;
            case HirExprKind::ConstantTimeEqual:
                v.kind = MirValueKind::ConstantTimeEqual;
                break;
            case HirExprKind::IpInCidr:
                v.kind = MirValueKind::IpInCidr;
                break;
            case HirExprKind::Eq:
                v.kind = MirValueKind::Eq;
                break;
            case HirExprKind::Lt:
                v.kind = MirValueKind::Lt;
                break;
            case HirExprKind::Gt:
                v.kind = MirValueKind::Gt;
                break;
            case HirExprKind::BitAnd:
                v.kind = MirValueKind::BitAnd;
                break;
            case HirExprKind::BitOr:
                v.kind = MirValueKind::BitOr;
                break;
            case HirExprKind::BitXor:
                v.kind = MirValueKind::BitXor;
                break;
            case HirExprKind::BitShl:
                v.kind = MirValueKind::BitShl;
                break;
            case HirExprKind::BitShr:
                v.kind = MirValueKind::BitShr;
                break;
            case HirExprKind::Add:
                v.kind = MirValueKind::Add;
                break;
            case HirExprKind::Sub:
                v.kind = MirValueKind::Sub;
                break;
            case HirExprKind::Mul:
                v.kind = MirValueKind::Mul;
                break;
            case HirExprKind::Div:
                v.kind = MirValueKind::Div;
                break;
            case HirExprKind::MaxInt:
                v.kind = MirValueKind::MaxInt;
                break;
            case HirExprKind::MinInt:
                v.kind = MirValueKind::MinInt;
                break;
            default:
                v.kind = MirValueKind::Mod;
                break;
        }
        const bool is_cmp = expr.kind == HirExprKind::Eq || expr.kind == HirExprKind::Lt ||
                            expr.kind == HirExprKind::Gt;
        // Bit ops stay I32; arith carries the operand width (I32 or I64).
        v.type = is_cmp ? MirTypeKind::Bool : mir_type_kind(expr.type);
        if (is_cmp) {
            v.has_int_range = false;
            v.int_range = {};
        }
        v.wrapping_arithmetic = expr.wrapping_arithmetic;
        v.lhs = lhs_ptr;
        v.rhs = rhs_ptr;
        if (expr.kind == HirExprKind::StandardWebhookValid ||
            expr.kind == HirExprKind::SignedRequestValid ||
            expr.kind == HirExprKind::JwtClaimsValidWithLifetime ||
            expr.kind == HirExprKind::HmacSha256Matches ||
            expr.kind == HirExprKind::HttpTokenListAllows ||
            expr.kind == HirExprKind::HttpOriginListAllows) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
                 i < (expr.kind == HirExprKind::JwtClaimsValidWithLifetime ? 3u
                      : expr.kind == HirExprKind::SignedRequestValid       ? 6u
                      : expr.kind == HirExprKind::StandardWebhookValid     ? 3u
                      : expr.kind == HirExprKind::HmacSha256Matches        ? 2u
                                                                           : 1u);
                 ++i) {
                auto signature = mir_value(*expr.args[i.index()], module, fn, ctx);
                if (!signature) return core::make_unexpected(signature.error());
                if (!fn->values.push(signature.value()))
                    return frontend_error(FrontendError::OutOfMemory, expr.span);
                if (!v.args.push(&fn->values.back()))
                    return frontend_error(FrontendError::TooManyItems, expr.span);
            }
        }
        v.error_variant_index = expr.error_variant_index;
        return v;
    }
    if (expr.kind == HirExprKind::WidenI64 || expr.kind == HirExprKind::IntegerCast ||
        expr.kind == HirExprKind::TryIntegerCast || expr.kind == HirExprKind::BytesCount) {
        auto operand = mir_value(*expr.lhs, module, fn, ctx);
        if (!operand) return core::make_unexpected(operand.error());
        if (!fn->values.push(operand.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::BytesCount       ? MirValueKind::BytesCount
                 : expr.kind == HirExprKind::IntegerCast    ? MirValueKind::IntegerCast
                 : expr.kind == HirExprKind::TryIntegerCast ? MirValueKind::TryIntegerCast
                                                            : MirValueKind::WidenI64;
        v.type = mir_type_kind(expr.type);
        v.lhs = &fn->values.back();
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::CacheGet) {
        auto key = mir_value(*expr.lhs, module, fn, ctx);
        if (!key) return core::make_unexpected(key.error());
        if (!fn->values.push(key.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::CacheGet;
        v.type = MirTypeKind::I64;
        v.may_nil = true;
        v.cache_index = expr.cache_index;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::HashGet || expr.kind == HirExprKind::HashDelete) {
        auto key = mir_value(*expr.lhs, module, fn, ctx);
        if (!key) return core::make_unexpected(key.error());
        if (!fn->values.push(key.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind =
            expr.kind == HirExprKind::HashGet ? MirValueKind::HashGet : MirValueKind::HashDelete;
        v.type = expr.kind == HirExprKind::HashGet ? MirTypeKind::I64 : MirTypeKind::Bool;
        v.may_nil = expr.kind == HirExprKind::HashGet;
        v.cache_index = expr.cache_index;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::HashSet) {
        auto key = mir_value(*expr.lhs, module, fn, ctx);
        if (!key) return core::make_unexpected(key.error());
        auto value = mir_value(*expr.rhs, module, fn, ctx);
        if (!value) return core::make_unexpected(value.error());
        if (!fn->values.push(key.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* key_ptr = &fn->values.back();
        if (!fn->values.push(value.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::HashSet;
        v.type = MirTypeKind::Bool;
        v.cache_index = expr.cache_index;
        v.lhs = key_ptr;
        v.rhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::HashCount) {
        v.kind = MirValueKind::HashCount;
        v.type = MirTypeKind::I64;
        v.cache_index = expr.cache_index;
        return v;
    }
    if (expr.kind == HirExprKind::GaugeGet) {
        auto slot = mir_value(*expr.lhs, module, fn, ctx);
        if (!slot) return core::make_unexpected(slot.error());
        if (!fn->values.push(slot.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::GaugeGet;
        v.type = MirTypeKind::I64;
        v.may_nil = true;
        v.cache_index = expr.cache_index;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::GaugeAcquire) {
        auto slot = mir_value(*expr.lhs, module, fn, ctx);
        if (!slot) return core::make_unexpected(slot.error());
        auto limit = mir_value(*expr.rhs, module, fn, ctx);
        if (!limit) return core::make_unexpected(limit.error());
        if (!fn->values.push(slot.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* slot_ptr = &fn->values.back();
        if (!fn->values.push(limit.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::GaugeAcquire;
        v.type = MirTypeKind::Bool;
        v.cache_index = expr.cache_index;
        v.lhs = slot_ptr;
        v.rhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::GaugeCapacity) {
        v.kind = MirValueKind::GaugeCapacity;
        v.type = MirTypeKind::I64;
        v.cache_index = expr.cache_index;
        return v;
    }
    if (expr.kind == HirExprKind::SetContains || expr.kind == HirExprKind::SetAdd ||
        expr.kind == HirExprKind::SetRemove) {
        auto elem = mir_value(*expr.lhs, module, fn, ctx);
        if (!elem) return core::make_unexpected(elem.error());
        if (!fn->values.push(elem.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = expr.kind == HirExprKind::SetContains
                     ? MirValueKind::SetContains
                     : (expr.kind == HirExprKind::SetAdd ? MirValueKind::SetAdd
                                                         : MirValueKind::SetRemove);
        v.type = MirTypeKind::Bool;
        v.cache_index = expr.cache_index;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::SetCount) {
        v.kind = MirValueKind::SetCount;
        v.type = MirTypeKind::I64;
        v.cache_index = expr.cache_index;
        return v;
    }
    if (expr.kind == HirExprKind::CacheSet || expr.kind == HirExprKind::CacheNotify) {
        auto key = mir_value(*expr.lhs, module, fn, ctx);
        if (!key) return core::make_unexpected(key.error());
        auto value = mir_value(*expr.rhs, module, fn, ctx);
        if (!value) return core::make_unexpected(value.error());
        if (!fn->values.push(key.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* key_ptr = &fn->values.back();
        if (!fn->values.push(value.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind =
            expr.kind == HirExprKind::CacheSet ? MirValueKind::CacheSet : MirValueKind::CacheNotify;
        v.type = MirTypeKind::I64;
        v.cache_index = expr.cache_index;
        v.lhs = key_ptr;
        v.rhs = &fn->values.back();
        if (expr.kind == HirExprKind::CacheNotify) {
            if (expr.args.len != 1 || !expr.args[0])
                return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
            auto target = mir_value(*expr.args[0], module, fn, ctx);
            if (!target) return core::make_unexpected(target.error());
            if (!fn->values.push(target.value()) || !v.args.push(&fn->values.back()))
                return frontend_error(FrontendError::OutOfMemory, expr.span);
        }
        return v;
    }
    if (expr.kind == HirExprKind::RespondGuardThen) {
        auto cond = mir_value(*expr.lhs, module, fn, ctx);
        if (!cond) return core::make_unexpected(cond.error());
        auto then_v = mir_value(*expr.rhs, module, fn, ctx);
        if (!then_v) return core::make_unexpected(then_v.error());
        if (!fn->values.push(cond.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.lhs = &fn->values.back();
        if (!fn->values.push(then_v.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::RespondGuardThen;
        v.type = mir_type_kind(expr.type);
        v.rhs = &fn->values.back();
        v.respond_status_code = expr.respond_status_code;
        v.respond_response_body = expr.respond_response_body;
        MirRespondMetadata metadata{};
        metadata.status_code = expr.respond_status_code;
        metadata.body = expr.respond_response_body;
        for (::safecpp::range_int<0> hi; hi < range_int{expr.respond_response_header_count}.value();
             ++hi) {
            const auto& hdr = expr.respond_response_headers[hi.index()];
            if (!metadata.headers.push({hdr.key, hdr.value}))
                return frontend_error(FrontendError::TooManyItems, expr.span);
        }
        if (!fn->respond_metadata.push(metadata))
            return frontend_error(FrontendError::TooManyItems, expr.span);
        v.respond_metadata = &fn->respond_metadata.back();
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::IfElse) {
        auto cond = mir_value(*expr.lhs, module, fn, ctx);
        if (!cond) return core::make_unexpected(cond.error());
        auto then_v = mir_value(*expr.rhs, module, fn, ctx);
        if (!then_v) return core::make_unexpected(then_v.error());
        auto else_v = mir_value(*expr.args[0], module, fn, ctx);
        if (!else_v) return core::make_unexpected(else_v.error());
        if (!fn->values.push(cond.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* cond_ptr = &fn->values.back();
        if (!fn->values.push(then_v.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* then_ptr = &fn->values.back();
        if (!fn->values.push(else_v.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* else_ptr = &fn->values.back();
        v.kind = MirValueKind::IfElse;
        v.is_branch_conditional =
            !expr.is_eager_fallback &&
            (fn->is_ws_callback || expr.type == HirTypeKind::Collected ||
             hir_requires_ordered_evaluation(expr) || hir_has_http_call(expr) ||
             (expr.rhs && hir_branch_has_checked_arithmetic(*expr.rhs)) ||
             (expr.args.len > 0 && expr.args[0] &&
              hir_branch_has_checked_arithmetic(*expr.args[0])));
        v.type = mir_type_kind(expr.type);
        v.lhs = cond_ptr;
        v.rhs = then_ptr;
        if (!v.args.push(else_ptr)) return frontend_error(FrontendError::TooManyItems, expr.span);
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        v.is_pipe_conditional = expr.is_pipe_conditional;
        v.is_eager_fallback = expr.is_eager_fallback;
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::Or) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = mir_value(*expr.rhs, module, fn, ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* lhs_ptr = &fn->values.back();
        if (!fn->values.push(rhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        MirValue* rhs_ptr = &fn->values.back();
        v.kind = MirValueKind::Or;
        v.type = mir_type_kind(expr.type);
        v.lhs = lhs_ptr;
        v.rhs = rhs_ptr;
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::NoError) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::NoError;
        v.type = MirTypeKind::Bool;
        v.lhs = &fn->values.back();
        v.error_variant_index = expr.error_variant_index;
        return v;
    }
    if (expr.kind == HirExprKind::HasValue) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::HasValue;
        v.type = MirTypeKind::Bool;
        v.lhs = &fn->values.back();
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        return v;
    }
    if (expr.kind == HirExprKind::ValueOf) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::ValueOf;
        v.type = mir_type_kind(expr.type);
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        v.lhs = &fn->values.back();
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::MissingOf) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::MissingOf;
        v.type = mir_type_kind(expr.type);
        v.may_nil = expr.may_nil;
        v.may_error = expr.may_error;
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        v.lhs = &fn->values.back();
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::MatchPayload) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::MatchPayload;
        v.type = mir_type_kind(expr.type);
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.case_index = expr.case_index;
        v.lhs = &fn->values.back();
        v.error_variant_index = expr.error_variant_index;
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::VariantTag) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::VariantTag;
        v.type = MirTypeKind::I32;
        v.variant_index = expr.variant_index;
        v.lhs = &fn->values.back();
        return v;
    }
    if (expr.kind == HirExprKind::LocalRef) {
        if (ctx != nullptr) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < ctx->locals.len; ++li) {
                if (expr.local_index == ctx->locals[li.index()].ref_index &&
                    ctx->locals[li.index()].value != nullptr)
                    return *ctx->locals[li.index()].value;
            }
        }
        v.kind = MirValueKind::LocalRef;
        v.type = mir_type_kind(expr.type);
        v.is_wait_result = expr.is_wait_result;
        v.wait_event_kind = expr.wait_event_kind;
        v.wait_payload = expr.wait_payload;
        v.wait_arm_mask = expr.wait_arm_mask;
        v.wait_index = expr.wait_index;
        v.variant_index = expr.variant_index;
        v.struct_index = expr.struct_index;
        v.local_index = expr.local_index;
        v.error_struct_index = expr.error_struct_index;
        v.error_variant_index = expr.error_variant_index;
        apply_expr_shape_if_available(module, expr, &v);
        return v;
    }
    if (expr.kind == HirExprKind::WaitResult) {
        v.kind = MirValueKind::WaitResult;
        v.type = MirTypeKind::Unknown;
        v.is_wait_result = true;
        v.wait_event_kind = expr.wait_event_kind;
        v.wait_payload = expr.wait_payload;
        v.wait_arm_mask = expr.wait_arm_mask;
        v.wait_index = expr.wait_index;
        return v;
    }
    if (expr.kind == HirExprKind::WaitField) {
        auto lhs = mir_value(*expr.lhs, module, fn, ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (!fn->values.push(lhs.value()))
            return frontend_error(FrontendError::OutOfMemory, expr.span);
        v.kind = MirValueKind::WaitField;
        v.type = mir_type_kind(expr.type);
        v.str_value = expr.str_value;
        v.lhs = &fn->values.back();
        v.wait_index = lhs->wait_index;
        return v;
    }
    return frontend_error(FrontendError::UnsupportedSyntax, expr.span);
}

// Equal source positions retain emission order unless the caller supplies a tie-breaker.
template <typename Step, auto Cap, typename Before>
[[nodiscard]] static bool sort_route_steps(FixedVec<Step, Cap>& steps, Before before) {
    checked_index_range<Cap> slots;
    if (!decltype(slots)::try_make(steps.len, &slots)) return false;
    for (const auto i : slots) {
        if (i == 0) continue;
        const Step key = i.at(steps.data);
        auto position = i;
        auto previous = i;
        while (previous.try_decrement() && before(key, previous.at(steps.data))) {
            position.at(steps.data) = previous.at(steps.data);
            position = previous;
        }
        position.at(steps.data) = key;
    }
    return true;
}

// A count can reach capacity. A nonempty reservation must start below it.
// Layout callers reject a failed plan before consuming any of its indices.
struct BlockPlan {
    using Count = range_int<0, MirFunction::kMaxBlocks + 1>;
    using Index = decltype(MirFunction::blocks.len);
    Count count;
    bool failed = false;
    Span failure_span{};

    void advance(i64 amount, Span span) {
        if (failed) return;
        Count delta;
        if (!delta.try_set(amount) || !count.try_set((count + delta).value())) {
            failed = true;
            failure_span = span;
        }
    }

    [[nodiscard]] Index take(i64 amount, Span span) {
        const auto first = count.to<Index>();
        advance(amount, span);
        return first;
    }
};

[[nodiscard]] static bool valid_route_counts(const HirRoute& route) {
    if (route.guards.len > HirRoute::kMaxGuards || route.waits.len > HirRoute::kMaxWaits ||
        route.locals.len > HirRoute::kMaxLocals ||
        range_int{route.assigns.len} > HirRoute::kMaxAssigns ||
        route.for_loops.len > HirRoute::kMaxForLoops)
        return false;
    const auto& arms = route.control.match_arms;
    if (arms.len > HirControl::kMaxMatchArms ||
        (route.control.kind == HirControlKind::Match && arms.len == 0))
        return false;
    for (range_int<0, HirControl::kMaxMatchArms> i; i < arms.len;) {
        if (arms[i.index()].guards.len > HirMatchArm::kMaxPreludeGuards ||
            range_int{arms[i.index()].scoped_binds.len} > HirMatchArm::kMaxScopedBinds)
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return true;
}

}  // namespace

[[nodiscard]] static FrontendResult<MappedUnique<MirModule>> build_mir_impl(
    const HirModule& module,
    bool internal_strict_local_response_propagation,
    const HirRoute* standalone_route = nullptr) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.functions.len; ++i)
        if (!module.functions[i.index()].exprs.ok())
            return frontend_error(FrontendError::OutOfMemory);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.routes.len; ++i)
        if (!module.routes[i.index()].exprs.ok() ||
            !module.routes[i.index()].terminal_decisions.ok())
            return frontend_error(FrontendError::OutOfMemory);
    if (standalone_route != nullptr &&
        (!standalone_route->exprs.ok() || !standalone_route->terminal_decisions.ok()))
        return frontend_error(FrontendError::OutOfMemory, standalone_route->span);
    if (standalone_route != nullptr && !valid_route_counts(*standalone_route))
        return frontend_error(FrontendError::UnsupportedSyntax, standalone_route->span);
    if (standalone_route != nullptr && standalone_route->terminal_decisions.len != 0)
        return frontend_error(FrontendError::UnsupportedSyntax, standalone_route->span);
    if (standalone_route != nullptr)
        for (::safecpp::range_int<0> ai;
             ai < range_int{standalone_route->control.match_arms.len}.value();
             ++ai)
            if (standalone_route->control.match_arms[ai.index()].body_kind ==
                HirMatchArm::BodyKind::Decision)
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      standalone_route->control.match_arms[ai.index()].span);
    const bool strict_table_valid =
        internal_strict_local_response_propagation
            ? strict_local_response_source_table_valid_for_internal_propagation(
                  module.strict_local_response_policies.data,
                  module.strict_local_response_policies.len,
                  module.pre_route_policy_ids,
                  module.unmatched_policy_ids,
                  module.exact_strict_local_response_bindings.data,
                  module.exact_strict_local_response_bindings.len,
                  kMaxExactStrictLocalResponseBindings)
            : strict_local_response_source_table_valid(
                  module.strict_local_response_policies.data,
                  module.strict_local_response_policies.len,
                  module.pre_route_policy_ids,
                  module.unmatched_policy_ids,
                  module.exact_strict_local_response_bindings.data,
                  module.exact_strict_local_response_bindings.len,
                  kMaxExactStrictLocalResponseBindings);
    if (!strict_table_valid) return frontend_error(FrontendError::UnsupportedSyntax, {});
    auto mir = make_mapped<MirModule>();
    if (!mir) return frontend_error(FrontendError::OutOfMemory);

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.response_policies.len; ++i) {
        if (!mir->response_policies.push(module.response_policies[i.index()]))
            return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.failure_policies.len; ++i) {
        if (!mir->failure_policies.push(module.failure_policies[i.index()]))
            return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.strict_local_response_policies.len;
         ++i) {
        if (!mir->strict_local_response_policies.push(
                module.strict_local_response_policies[i.index()]))
            return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
         i < kStrictLocalResponseMethodSlots;
         ++i) {
        mir->pre_route_policy_ids[i.index()] = module.pre_route_policy_ids[i.index()];
        mir->unmatched_policy_ids[i.index()] = module.unmatched_policy_ids[i.index()];
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < module.exact_strict_local_response_bindings.len;
         ++i) {
        if (!mir->exact_strict_local_response_bindings.push(
                module.exact_strict_local_response_bindings[i.index()]))
            return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.redirect_policies.len; ++i) {
        if (!mir->redirect_policies.push(module.redirect_policies[i.index()]))
            return frontend_error(FrontendError::TooManyItems, {});
    }

    checked_index_range<HirModule::kMaxTypeShapes> source_shape_slots;
    if (!checked_index_range<HirModule::kMaxTypeShapes>::try_make(module.type_shapes.len,
                                                                  &source_shape_slots))
        return frontend_error(FrontendError::UnsupportedSyntax, {});
    static_assert(kMaxTupleSlots <= kMaxMirTupleSlots);
    for (const auto source_slot : source_shape_slots) {
        const auto& source_shape = module.type_shapes[source_slot.index()];
        checked_index_range<kMaxTupleSlots> tuple_slots;
        if (!checked_index_range<kMaxTupleSlots>::try_make(source_shape.tuple_len, &tuple_slots))
            return frontend_error(FrontendError::UnsupportedSyntax, {});
        MirTypeShape shape{};
        shape.collected_elem_shape_index = source_shape.array_elem_shape_index;
        shape.type = mir_type_kind(source_shape.type);
        shape.is_concrete = source_shape.is_concrete;
        shape.has_int_range = source_shape.has_int_range;
        shape.int_range = source_shape.int_range;
        shape.generic_index = source_shape.generic_index;
        shape.variant_index = source_shape.variant_index;
        shape.struct_index = source_shape.struct_index;
        shape.tuple_len = source_shape.tuple_len;
        for (const auto tuple_slot : tuple_slots) {
            shape.tuple_elem_shape_indices[tuple_slot.index()] =
                source_shape.tuple_elem_shape_indices[tuple_slot.index()];
        }
        if (!mir->type_shapes.push(shape)) return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.caches.len; ++i) {
        MirCacheInstance ci{};
        ci.span = module.caches[i.index()].span;
        ci.name = module.caches[i.index()].name;
        ci.capacity = module.caches[i.index()].capacity;
        if (!mir->caches.push(ci)) return frontend_error(FrontendError::TooManyItems, {});
    }
    using HashCount = range_int<0, HirModule::kMaxHashes + 1>;
    using HashSlot = range_int<0, HirModule::kMaxHashes>;
    HashCount hash_count;
    if (!hash_count.try_set(module.hashes.len))
        return frontend_error(FrontendError::TooManyItems, {});
    for (HashCount i; i < hash_count.value(); ++i) {
        HashSlot slot;
        if (!slot.try_set(i.value())) break;
        const auto& src = module.hashes[slot.index()];
        MirHashInstance hi{};
        hi.span = src.span;
        hi.name = src.name;
        hi.key_kind = src.key_kind;
        hi.capacity = src.capacity;
        hi.max_key_bytes = src.max_key_bytes;
        if (!mir->hashes.push(hi)) return frontend_error(FrontendError::TooManyItems, {});
    }
    range_int<0, HirModule::kMaxGauges + 1> gauge_count;
    if (!gauge_count.try_set(module.gauges.len))
        return frontend_error(FrontendError::TooManyItems, {});
    for (range_int<0, HirModule::kMaxGauges + 1> i; i.value() < gauge_count.value(); ++i) {
        MirGaugeInstance gi{};
        gi.span = module.gauges[i.index()].span;
        gi.name = module.gauges[i.index()].name;
        gi.capacity = module.gauges[i.index()].capacity;
        if (!mir->gauges.push(gi)) return frontend_error(FrontendError::TooManyItems, {});
    }
    range_int<0, HirModule::kMaxSets + 1> set_count;
    if (!set_count.try_set(module.sets.len)) return frontend_error(FrontendError::TooManyItems, {});
    for (range_int<0, HirModule::kMaxSets + 1> i; i < set_count.value(); ++i) {
        range_int<0, HirModule::kMaxSets> slot;
        if (!slot.try_set(i.value())) break;
        const auto& src = module.sets[slot.index()];
        MirSetInstance si{};
        si.span = src.span;
        si.name = src.name;
        si.kind = src.kind;
        si.capacity = src.capacity;
        if (!mir->sets.push(si)) return frontend_error(FrontendError::TooManyItems, {});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.upstreams.len; ++i) {
        const auto& source_upstream = module.upstreams[i.index()];
        range_int<0, kMaxStaticBackends> extra_count;
        if (!extra_count.try_set(source_upstream.extra_count) ||
            range_int{source_upstream.weight_count} > kMaxStaticBackends ||
            (!source_upstream.has_address &&
             (source_upstream.extra_count || !source_upstream.failover_mask.empty())) ||
            (source_upstream.weight_count &&
             (!source_upstream.has_address || range_int{source_upstream.weight_count} !=
                                                  (extra_count + range_constant<1>()).value())))
            return frontend_error(FrontendError::UnsupportedSyntax, source_upstream.span);
        MirUpstream up{};
        up.span = module.upstreams[i.index()].span;
        up.name = module.upstreams[i.index()].name;
        up.id = module.upstreams[i.index()].id;
        up.has_address = module.upstreams[i.index()].has_address;
        up.ip = module.upstreams[i.index()].ip;
        up.port = module.upstreams[i.index()].port;
        up.dns_host = module.upstreams[i.index()].dns_host;
        up.extra_count = module.upstreams[i.index()].extra_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.extra_count; ++b) {
            up.extra_ips[b.index()] = module.upstreams[i.index()].extra_ips[b.index()];
            up.extra_ports[b.index()] = module.upstreams[i.index()].extra_ports[b.index()];
        }
        up.tls = module.upstreams[i.index()].tls;
        up.http2 = module.upstreams[i.index()].http2;
        up.hc_enabled = module.upstreams[i.index()].hc_enabled;
        up.hc_headers = module.upstreams[i.index()].hc_headers;
        up.hc_host = module.upstreams[i.index()].hc_host;
        up.hc_https_sni = module.upstreams[i.index()].hc_https_sni;
        up.hc_path = module.upstreams[i.index()].hc_path;
        up.hc_interval_ms = module.upstreams[i.index()].hc_interval_ms;
        up.hc_unhealthy_interval_ms = module.upstreams[i.index()].hc_unhealthy_interval_ms;
        up.hc_concurrency = module.upstreams[i.index()].hc_concurrency;
        up.hc_expected_status = module.upstreams[i.index()].hc_expected_status;
        up.hc_healthy_statuses = module.upstreams[i.index()].hc_healthy_statuses;
        up.hc_unhealthy_statuses = module.upstreams[i.index()].hc_unhealthy_statuses;
        up.hc_thresholds = module.upstreams[i.index()].hc_thresholds;
        up.passive_health = module.upstreams[i.index()].passive_health;
        up.hc_require_initial_success = module.upstreams[i.index()].hc_require_initial_success;
        up.hc_type = module.upstreams[i.index()].hc_type;
        up.hc_timeout_ms = module.upstreams[i.index()].hc_timeout_ms;
        up.failover_mask = module.upstreams[i.index()].failover_mask;
        up.minimum_healthy_weight_percent =
            module.upstreams[i.index()].minimum_healthy_weight_percent;
        up.connect_attempts = module.upstreams[i.index()].connect_attempts;
        up.connect_timeout_seconds = module.upstreams[i.index()].connect_timeout_seconds;
        up.response_header_timeout_seconds =
            module.upstreams[i.index()].response_header_timeout_seconds;
        up.response_body_idle_timeout_seconds =
            module.upstreams[i.index()].response_body_idle_timeout_seconds;
        up.write_timeout_seconds = module.upstreams[i.index()].write_timeout_seconds;
        up.weight_count = module.upstreams[i.index()].weight_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.weight_count; ++b)
            up.backend_weights[b.index()] = module.upstreams[i.index()].backend_weights[b.index()];
        if (!mir->upstreams.push(up)) return frontend_error(FrontendError::TooManyItems, up.span);
    }

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.structs.len; ++i) {
        MirStruct st{};
        st.span = module.structs[i.index()].span;
        st.name = module.structs[i.index()].name;
        st.conforms_error = module.structs[i.index()].conforms_error;
        st.type_params = module.structs[i.index()].type_params;
        st.template_struct_index = module.structs[i.index()].template_struct_index;
        st.instance_type_arg_count = module.structs[i.index()].instance_type_arg_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < st.instance_type_arg_count; ++ai) {
            st.instance_type_args[ai.index()] =
                mir_type_kind(module.structs[i.index()].instance_type_args[ai.index()]);
            st.instance_generic_indices[ai.index()] =
                module.structs[i.index()].instance_generic_indices[ai.index()];
            st.instance_shape_indices[ai.index()].set(
                range_int{module.structs[i.index()].instance_shape_indices[ai.index()]});
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi;
             fi < module.structs[i.index()].fields.len;
             ++fi) {
            MirStruct::FieldDecl field{};
            field.name = module.structs[i.index()].fields[fi.index()].name;
            field.type_name = module.structs[i.index()].fields[fi.index()].type_name;
            field.type = mir_type_kind(module.structs[i.index()].fields[fi.index()].type);
            field.shape_index = module.structs[i.index()].fields[fi.index()].shape_index;
            field.is_error_type = module.structs[i.index()].fields[fi.index()].is_error_type;
            field.has_int_range = module.structs[i.index()].fields[fi.index()].has_int_range;
            field.int_range = module.structs[i.index()].fields[fi.index()].int_range;
            field.variant_index = module.structs[i.index()].fields[fi.index()].variant_index;
            field.struct_index = module.structs[i.index()].fields[fi.index()].struct_index;
            field.tuple_len = module.structs[i.index()].fields[fi.index()].tuple_len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ti; ti < field.tuple_len; ++ti) {
                field.tuple_types[ti.index()] = mir_type_kind(
                    module.structs[i.index()].fields[fi.index()].tuple_types[ti.index()]);
                field.tuple_variant_indices[ti.index()].set(
                    range_int{module.structs[i.index()]
                                  .fields[fi.index()]
                                  .tuple_variant_indices[ti.index()]});
                field.tuple_struct_indices[ti.index()].set(range_int{
                    module.structs[i.index()].fields[fi.index()].tuple_struct_indices[ti.index()]});
            }
            if (!st.fields.push(field)) return frontend_error(FrontendError::TooManyItems, st.span);
        }
        if (!mir->structs.push(st)) return frontend_error(FrontendError::TooManyItems, st.span);
    }

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.variants.len; ++i) {
        MirVariant variant{};
        variant.span = module.variants[i.index()].span;
        variant.name = module.variants[i.index()].name;
        variant.type_params = module.variants[i.index()].type_params;
        variant.template_variant_index = module.variants[i.index()].template_variant_index;
        variant.instance_type_arg_count = module.variants[i.index()].instance_type_arg_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < variant.instance_type_arg_count;
             ++ai) {
            variant.instance_type_args[ai.index()] =
                mir_type_kind(module.variants[i.index()].instance_type_args[ai.index()]);
            variant.instance_generic_indices[ai.index()] =
                module.variants[i.index()].instance_generic_indices[ai.index()];
            variant.instance_shape_indices[ai.index()].set(
                range_int{module.variants[i.index()].instance_shape_indices[ai.index()]});
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ci;
             ci < module.variants[i.index()].cases.len;
             ++ci) {
            MirVariant::CaseDecl case_decl{};
            case_decl.name = module.variants[i.index()].cases[ci.index()].name;
            case_decl.has_payload = module.variants[i.index()].cases[ci.index()].has_payload;
            case_decl.payload_type =
                mir_type_kind(module.variants[i.index()].cases[ci.index()].payload_type);
            case_decl.payload_shape_index =
                module.variants[i.index()].cases[ci.index()].payload_shape_index;
            case_decl.payload_variant_index =
                module.variants[i.index()].cases[ci.index()].payload_variant_index;
            case_decl.payload_struct_index =
                module.variants[i.index()].cases[ci.index()].payload_struct_index;
            case_decl.payload_tuple_len =
                module.variants[i.index()].cases[ci.index()].payload_tuple_len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ti; ti < case_decl.payload_tuple_len;
                 ++ti) {
                case_decl.payload_tuple_types[ti.index()] = mir_type_kind(
                    module.variants[i.index()].cases[ci.index()].payload_tuple_types[ti.index()]);
                case_decl.payload_tuple_variant_indices[ti.index()].set(
                    range_int{module.variants[i.index()]
                                  .cases[ci.index()]
                                  .payload_tuple_variant_indices[ti.index()]});
                case_decl.payload_tuple_struct_indices[ti.index()].set(
                    range_int{module.variants[i.index()]
                                  .cases[ci.index()]
                                  .payload_tuple_struct_indices[ti.index()]});
            }
            if (!variant.cases.push(case_decl))
                return frontend_error(FrontendError::TooManyItems, variant.span);
        }
        if (!mir->variants.push(variant))
            return frontend_error(FrontendError::TooManyItems, variant.span);
    }

    bool struct_ready[MirModule::kMaxStructs]{};
    bool variant_ready[MirModule::kMaxVariants]{};
    bool changed = true;
    while (changed) {
        changed = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir->structs.len; ++i) {
            if (struct_ready[i.index()]) continue;
            const auto& st = mir->structs[i.index()];
            bool ready = true;
            if (is_open_generic_struct_decl(st)) ready = false;
            if (ready && !instance_fully_concrete(*mir,
                                                  st.instance_type_arg_count,
                                                  st.instance_type_args,
                                                  st.instance_shape_indices))
                ready = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; ready && fi < st.fields.len; ++fi) {
                if (!field_carrier_ready(*mir, st.fields[fi.index()], struct_ready, variant_ready))
                    ready = false;
            }
            if (ready) {
                struct_ready[i.index()] = true;
                changed = true;
            }
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir->variants.len; ++i) {
            if (variant_ready[i.index()]) continue;
            const auto& variant = mir->variants[i.index()];
            bool ready = true;
            if (is_open_generic_variant_decl(variant)) ready = false;
            if (ready && !instance_fully_concrete(*mir,
                                                  variant.instance_type_arg_count,
                                                  variant.instance_type_args,
                                                  variant.instance_shape_indices))
                ready = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ci; ready && ci < variant.cases.len;
                 ++ci) {
                if (!variant_payload_carrier_ready(
                        *mir, variant.cases[ci.index()], struct_ready, variant_ready))
                    ready = false;
            }
            if (ready) {
                variant_ready[i.index()] = true;
                changed = true;
            }
        }
    }
    checked_index_range<MirModule::kMaxTypeShapes> mir_shape_slots;
    if (!checked_index_range<MirModule::kMaxTypeShapes>::try_make(mir->type_shapes.len,
                                                                  &mir_shape_slots))
        return frontend_error(FrontendError::UnsupportedSyntax, {});
    for (const auto shape_slot : mir_shape_slots) {
        mir->type_shapes[shape_slot.index()].carrier_ready =
            shape_carrier_ready(*mir, shape_slot.to<unsigned>(), struct_ready, variant_ready);
    }

    bool invalid_redirect_policy = false;
    bool invalid_forward_path = false;
    Diagnostic forward_path_error{};
    const u32 kRouteCount = standalone_route == nullptr ? module.routes.len : 1;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kRouteCount; ++i) {
        const HirRoute& source_route =
            standalone_route == nullptr ? module.routes.data[i.index()] : *standalone_route;
        if (!valid_route_counts(source_route))
            return frontend_error(FrontendError::UnsupportedSyntax, source_route.span);
        MirFunction fn{};
        fn.span = source_route.span;
        fn.method = source_route.method;
        fn.path = source_route.path;
        fn.host = source_route.host;
        fn.name = {"route", 5};
        fn.error_variant_index = source_route.error_variant_index;
        fn.forward_preflight_mode = source_route.forward_preflight_mode;
        fn.rate_limit = source_route.rate_limit;
        fn.throttle_down_bps = source_route.throttle_down_bps;
        fn.request_body_limit = source_route.request_body_limit;
        fn.forward_post_to_put = source_route.forward_post_to_put;
        fn.http_cache_ttl = source_route.http_cache_ttl;
        fn.compress = source_route.compress;
        fn.is_ws_callback = source_route.is_ws_callback;
        fn.ws_callback_phase = source_route.ws_callback_phase;
        fn.is_timer = source_route.is_timer;
        fn.timer_interval_ms = source_route.timer_interval_ms;
        fn.timer_one_shot = source_route.timer_one_shot;
        fn.timer_shard = source_route.timer_shard;

        // Propagate wait(ms) list 1:1. Codegen will turn each into a yield
        // boundary in the generated state machine.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> wi; wi < source_route.waits.len; ++wi) {
            MirFunction::Wait w{};
            w.span = source_route.waits[wi.index()].span;
            switch (source_route.waits[wi.index()].kind) {
                case WaitKind::Event:
                    w.kind = WaitKind::Event;
                    break;
                case WaitKind::HttpRace:
                    w.kind = WaitKind::HttpRace;
                    break;
                default:
                    return frontend_error(FrontendError::UnsupportedSyntax, w.span);
            }
            w.event_kind = source_route.waits[wi.index()].event_kind;
            w.ms = source_route.waits[wi.index()].ms;
            w.arm_mask = source_route.waits[wi.index()].arm_mask;
            w.arm_count = source_route.waits[wi.index()].arm_count;
            for (const auto arm : ::safecpp::checked_index_range<2>::constant<2>()) {
                w.arms[arm.index()].kind = source_route.waits[wi.index()].arms[arm.index()].kind;
                w.arms[arm.index()].payload =
                    source_route.waits[wi.index()].arms[arm.index()].payload;
                w.arms[arm.index()].bind_ref_index =
                    source_route.waits[wi.index()].arms[arm.index()].bind_ref_index;
            }
            if (!fn.waits.push(w)) return frontend_error(FrontendError::TooManyItems, w.span);
        }

        for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < source_route.locals.len; ++li) {
            if (source_route.locals[li.index()].run_at_route_return) continue;
            bool loop_owned = false;
            for (range_int<0, HirRoute::kMaxForLoops> fi; fi < source_route.for_loops.len;) {
                const auto& loop = source_route.for_loops[fi.index()];
                loop_owned |= source_route.locals[li.index()].ref_index == loop.loop_var_ref_index;
                for (range_int<0, HirForLoopBody::kMaxLocals> bi; bi < loop.body.locals.len;) {
                    loop_owned |= source_route.locals[li.index()].ref_index ==
                                  loop.body.locals[bi.index()].ref_index;
                    if (!bi.try_increment()) break;
                }
                if (!fi.try_increment()) break;
            }
            if (loop_owned) continue;
            if (source_route.locals[li.index()].is_control_metadata_only) continue;
            bool decision_subject_owned = false;
            for (range_int<0, HirRoute::kMaxTerminalDecisions> di;
                 di < source_route.terminal_decisions.len;) {
                decision_subject_owned |=
                    range_int{source_route.locals[li.index()].ref_index}.value() ==
                    source_route.terminal_decisions[di.index()].subject_ref_index;
                if (!di.try_increment()) break;
            }
            if (decision_subject_owned) continue;
            // Pure named tuples are substituted at reads. Keep the runtime bindings for
            // destructuring, checked arithmetic, and initializers with ordered effects.
            if (source_route.locals[li.index()].type == HirTypeKind::Tuple &&
                !source_route.locals[li.index()].is_runtime_synthetic &&
                !source_route.locals[li.index()].init.checked_arithmetic &&
                !hir_requires_ordered_evaluation(source_route.locals[li.index()].init) &&
                !hir_contains_respond_guard_then(source_route.locals[li.index()].init))
                continue;
            // Array locals are compile-time constants for for-loop unroll
            // only. They have no runtime MirValue carrier yet, so do not
            // emit a MIR local for them.
            if (source_route.locals[li.index()].type == HirTypeKind::Array ||
                source_route.locals[li.index()].type == HirTypeKind::Response)
                continue;
            // Skip synthetic name-cleared locals. Analyze keeps for-loop
            // loop variables in HirRoute::locals so body LocalRefs bind to
            // a stable ref_index, then blanks the name for scope-hiding
            // (see analyze.cc:10137). MIR unroll substitutes every
            // reference to the loop var with the per-iteration element
            // (see ForLoopCtx in mir_value), so its MIR slot is never
            // read. Emitting it anyway would push a MirLocal whose init
            // is a self-referential LocalRef — lower_rir's
            // materialize_local_init would resolve it to ValueId{0} since
            // the slot is still being initialized, turning any future
            // substitution regression into a silent miscompile.
            //
            // EXCEPT bare statement-effect carriers: they are also name-cleared
            // (unnameable by design) but their init is the side effect itself —
            // dropping one would silently delete the write.
            if (source_route.locals[li.index()].name.len.value() == 0 &&
                !source_route.locals[li.index()].is_runtime_synthetic &&
                source_route.locals[li.index()].init.kind != HirExprKind::CacheSet &&
                source_route.locals[li.index()].init.kind != HirExprKind::HashSet &&
                source_route.locals[li.index()].init.kind != HirExprKind::HashDelete &&
                source_route.locals[li.index()].init.kind != HirExprKind::GaugeAcquire &&
                source_route.locals[li.index()].init.kind != HirExprKind::SetAdd &&
                source_route.locals[li.index()].init.kind != HirExprKind::SetRemove &&
                source_route.locals[li.index()].init.kind != HirExprKind::ReqSetHeader &&
                source_route.locals[li.index()].init.kind != HirExprKind::ReqAddHeader &&
                source_route.locals[li.index()].init.kind != HirExprKind::ReqRemoveHeader &&
                source_route.locals[li.index()].init.kind != HirExprKind::RespSetHeader &&
                source_route.locals[li.index()].init.kind != HirExprKind::RespAddHeader &&
                source_route.locals[li.index()].init.kind != HirExprKind::RespRemoveHeader)
                continue;
            if (source_route.locals[li.index()].is_wait_result) continue;
            MirLocal local{};
            local.span = source_route.locals[li.index()].span;
            local.name = source_route.locals[li.index()].name;
            local.ref_index = source_route.locals[li.index()].ref_index;
            local.type = mir_type_kind(source_route.locals[li.index()].type);
            local.shape_index = source_route.locals[li.index()].shape_index;
            local.may_nil = source_route.locals[li.index()].may_nil;
            local.may_error = source_route.locals[li.index()].may_error;
            local.has_int_range = source_route.locals[li.index()].has_int_range;
            local.int_range = source_route.locals[li.index()].int_range;
            local.variant_index = source_route.locals[li.index()].variant_index;
            local.struct_index = source_route.locals[li.index()].struct_index;
            local.tuple_len = source_route.locals[li.index()].tuple_len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ti; ti < local.tuple_len; ++ti) {
                local.tuple_types[ti.index()] =
                    mir_type_kind(source_route.locals[li.index()].tuple_types[ti.index()]);
                local.tuple_variant_indices[ti.index()].set(
                    range_int{source_route.locals[li.index()].tuple_variant_indices[ti.index()]});
                local.tuple_struct_indices[ti.index()].set(
                    range_int{source_route.locals[li.index()].tuple_struct_indices[ti.index()]});
            }
            local.error_struct_index = source_route.locals[li.index()].error_struct_index;
            local.error_variant_index = source_route.locals[li.index()].error_variant_index;
            local.is_wait_result = source_route.locals[li.index()].is_wait_result;
            local.is_mutable = source_route.locals[li.index()].is_mutable;
            local.wait_event_kind = source_route.locals[li.index()].wait_event_kind;
            local.wait_payload = source_route.locals[li.index()].wait_payload;
            local.wait_arm_mask = source_route.locals[li.index()].wait_arm_mask;
            local.wait_index = source_route.locals[li.index()].wait_index;
            auto init = mir_value(source_route.locals[li.index()].init, module, &fn);
            if (!init) return core::make_unexpected(init.error());
            local.init = init.value();
            if (!fn.locals.push(local))
                return frontend_error(FrontendError::TooManyItems, local.span);
        }
        for (::safecpp::range_int<0> fi; fi < range_int{source_route.http_fanouts.len}.value();
             ++fi) {
            const auto& src = source_route.http_fanouts[fi.index()];
            MirFunction::HttpFanoutSpec dst{};
            dst.arm_count = src.arm_count;
            if (dst.arm_count < 2 || dst.arm_count > MirFunction::HttpFanoutSpec::kMaxArms)
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            for (::safecpp::range_int<0, 256> a{}; a.to<::safecpp::u8>() < dst.arm_count; ++a) {
                if (src.policy_expr_index[a.index()] < 0 ||
                    src.policy_expr_index[a.index()] >= range_int{source_route.exprs.len}.value() ||
                    src.request_expr_index[a.index()] < 0 ||
                    src.request_expr_index[a.index()] >=
                        range_int{source_route.exprs.len}.value() ||
                    src.timeout_expr_index[a.index()] < 0 ||
                    src.timeout_expr_index[a.index()] >= range_int{source_route.exprs.len}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                auto pv =
                    mir_value(source_route.exprs[src.policy_expr_index[a.index()]], module, &fn);
                if (!pv) return core::make_unexpected(pv.error());
                if (!fn.values.push(pv.value()))
                    return frontend_error(FrontendError::OutOfMemory, fn.span);
                dst.policy_val[a.index()] = fn.values.last_index();
                auto rv =
                    mir_value(source_route.exprs[src.request_expr_index[a.index()]], module, &fn);
                if (!rv) return core::make_unexpected(rv.error());
                if (!fn.values.push(rv.value()))
                    return frontend_error(FrontendError::OutOfMemory, fn.span);
                dst.request_val[a.index()] = fn.values.last_index();
                auto tv =
                    mir_value(source_route.exprs[src.timeout_expr_index[a.index()]], module, &fn);
                if (!tv) return core::make_unexpected(tv.error());
                if (!fn.values.push(tv.value()))
                    return frontend_error(FrontendError::OutOfMemory, fn.span);
                dst.timeout_val[a.index()] = fn.values.last_index();
            }
            if (!fn.http_fanouts.push(dst))
                return frontend_error(FrontendError::TooManyItems, fn.span);
        }

        using ResponseEffects = checked_index_range<HirTerminator::kMaxHeaders>;
        ResponseEffects response_effects;
        if (!ResponseEffects::try_make(source_route.response_commit_effects.len, &response_effects))
            return frontend_error(FrontendError::TooManyItems, source_route.span);
        for (const auto slot : response_effects) {
            const i64 index = source_route.response_commit_effects[slot.index()];
            if (index < 0 || index >= range_int{source_route.exprs.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, source_route.span);
            const auto& source = source_route.exprs[index];
            auto effect = mir_value(source, module, &fn);
            if (!effect) return core::make_unexpected(effect.error());
            if (!fn.values.push(effect.value()))
                return frontend_error(FrontendError::OutOfMemory, source.span);
            if (!fn.response_commit_effects.push(fn.values.last_index()))
                return frontend_error(FrontendError::TooManyItems, source.span);
        }

        auto set_term_from_hir = [&](MirTerminator* out,
                                     const HirTerminator& term,
                                     const ForLoopCtx* ctx = nullptr) {
            if (term.kind == HirTerminatorKind::Redirect &&
                (term.redirect_policy_id == 0 ||
                 term.redirect_policy_id > module.redirect_policies.len ||
                 !redirect_policy_spec_valid(
                     module.redirect_policies[one_based_index(term.redirect_policy_id)])))
                invalid_redirect_policy = true;
            out->span = term.span;
            out->status_code = term.status_code;
            out->commit_response_mutations = term.commit_response_mutations;
            out->upstream_index = term.upstream_index;
            out->kind =
                term.kind == HirTerminatorKind::ReturnStatus ? MirTerminatorKind::ReturnStatus
                : term.kind == HirTerminatorKind::Redirect   ? MirTerminatorKind::Redirect
                                                             : MirTerminatorKind::ForwardUpstream;
            out->source_kind = term.source_kind == HirTerminatorSourceKind::LocalRef
                                   ? MirTerminatorSourceKind::LocalRef
                                   : MirTerminatorSourceKind::Literal;
            out->local_ref_index = term.local_ref_index;
            out->response_body = term.response_body;
            out->response_body_local_index = term.response_body_local_index;
            out->forward_set_path = term.forward_set_path;
            if (term.forward_path_expr_index != 0xffffffffu) {
                if (term.forward_path_expr_index >= source_route.exprs.len) {
                    invalid_forward_path = true;
                    forward_path_error = {FrontendError::UnsupportedSyntax, term.span, {}};
                } else {
                    auto value = mir_value(
                        source_route.exprs[term.forward_path_expr_index], module, &fn, ctx);
                    if (!value) {
                        invalid_forward_path = true;
                        forward_path_error = value.error();
                    } else if (!fn.values.push(value.value())) {
                        invalid_forward_path = true;
                        forward_path_error = {FrontendError::OutOfMemory, term.span, {}};
                    } else {
                        out->forward_path_value = &fn.values.back();
                    }
                }
            }
            out->forward_set_body = term.forward_set_body;
            if (term.forward_body_expr_index != 0xffffffffu) {
                if (term.forward_body_expr_index >= source_route.exprs.len) {
                    invalid_forward_path = true;
                    forward_path_error = {FrontendError::UnsupportedSyntax, term.span, {}};
                } else {
                    auto value = mir_value(
                        source_route.exprs[term.forward_body_expr_index], module, &fn, ctx);
                    if (!value) {
                        invalid_forward_path = true;
                        forward_path_error = value.error();
                    } else if (!fn.values.push(value.value())) {
                        invalid_forward_path = true;
                        forward_path_error = {FrontendError::OutOfMemory, term.span, {}};
                    } else {
                        out->forward_body_value = &fn.values.back();
                    }
                }
            }
            out->forward_request_policy_id = term.forward_request_policy_id;
            out->forward_load_balance = term.forward_load_balance;
            out->forward_hash_seed = term.forward_hash_seed;
            if (term.forward_hash_expr_index != 0xffffffffu) {
                if (term.forward_hash_expr_index >= source_route.exprs.len) {
                    invalid_forward_path = true;
                    forward_path_error = {FrontendError::UnsupportedSyntax, term.span, {}};
                } else {
                    auto value = mir_value(
                        source_route.exprs[term.forward_hash_expr_index], module, &fn, ctx);
                    if (!value || !fn.values.push(value.value())) {
                        invalid_forward_path = true;
                        if (!value)
                            forward_path_error = value.error();
                        else
                            forward_path_error = {FrontendError::OutOfMemory, term.span, {}};
                    } else
                        out->forward_hash_value = &fn.values.back();
                }
            }

            out->forward_response_policy_id = term.forward_response_policy_id;
            out->forward_failure_policy_id = term.forward_failure_policy_id;
            out->forward_timeout_failure_policy_id = term.forward_timeout_failure_policy_id;
            out->forward_response_read_timeout_seconds = term.forward_response_read_timeout_seconds;
            out->forward_response_buffering = term.forward_response_buffering;
            out->redirect_policy_id = term.redirect_policy_id;
            out->has_forward_target_transform = term.has_forward_target_transform;
            out->forward_target_transform = term.forward_target_transform;
            out->response_headers.len = 0;
            // Both HIR and MIR cap at 16 headers per terminator, so a
            // straight copy cannot truncate. Static-assert the cap
            // equality here so a future tweak on either side trips
            // the build instead of silently dropping headers.
            static_assert(HirTerminator::kMaxHeaders == MirTerminator::kMaxHeaders,
                          "HIR/MIR header cap must stay in lockstep or a different "
                          "copy strategy (returning an error) is required.");
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < term.response_headers.len; ++i) {
                const auto& p = term.response_headers[i.index()];
                const bool ok = out->response_headers.push({p.key, p.value});
                if (!ok) RUT_TRAP("MIR response headers exceed the HIR header capacity");
            }
            // forward(set_header:) overrides — same cap on both sides (the
            // static_assert above covers kMaxHeaders), straight copy.
            out->forward_set_headers.len = 0;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < term.forward_set_headers.len;
                 ++i) {
                const auto& p = term.forward_set_headers[i.index()];
                if (!out->forward_set_headers.push({p.key, p.value}))
                    RUT_TRAP("MIR forward header overrides exceed the HIR header capacity");
            }
        };
        auto set_arm_effects = [&](MirBlock* out,
                                   const HirMatchArm& arm,
                                   const ForLoopCtx* ctx = nullptr) -> FrontendResult<void> {
            for (::safecpp::range_int<0> ei; ei < range_int{arm.effect_expr_indices.len}.value();
                 ++ei) {
                const i64 expr_index = arm.effect_expr_indices[ei.index()];
                if (expr_index < 0 || expr_index >= range_int{source_route.exprs.len}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                const auto& source = source_route.exprs[expr_index];
                auto effect = mir_value(source, module, &fn, ctx);
                if (!effect) return core::make_unexpected(effect.error());
                if (!fn.values.push(effect.value()))
                    return frontend_error(FrontendError::OutOfMemory, arm.span);
                if (!out->effects.push({fn.values.last_index(), source.span}))
                    return frontend_error(FrontendError::TooManyItems, arm.span);
            }
            return {};
        };
        auto validate_race_arm_binds = [&](const HirMatchArm& arm) -> FrontendResult<void> {
            constexpr i64 kSentinel = 0xffffffff;
            const auto pair_empty = [](i64 expr_index, i64 ref_index) {
                return expr_index == kSentinel && ref_index == kSentinel;
            };
            const auto pair_full = [](i64 expr_index, i64 ref_index) {
                return expr_index != kSentinel && ref_index != kSentinel;
            };
            const auto ref_is_route_local = [&](i64 ref_index) {
                for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                     ++li)
                    if (range_int{source_route.locals[li.index()].ref_index}.value() == ref_index)
                        return true;
                return false;
            };
            const auto valid_ref = [&](i64 ref_index) {
                return ref_index >= 0 && ref_index != kSentinel &&
                       ref_index < range_int{HirRoute::kMaxLocals}.value() &&
                       !ref_is_route_local(ref_index);
            };

            bool has_metadata =
                !pair_empty(arm.bind_expr_index, arm.bind_ref_index) || arm.scoped_binds.len != 0;
            for (::safecpp::range_int<0> gi; gi < range_int{arm.guards.len}.value(); ++gi)
                has_metadata |= !pair_empty(arm.guards[gi.index()].success_bind_expr_index,
                                            arm.guards[gi.index()].success_bind_ref_index);
            if (!has_metadata && arm.race_wait_index == kSentinel) return {};

            // A race arm owns the complete winner match.  Derive its wait from
            // the arm metadata so a forged sibling (or a half-sentinel) cannot
            // silently turn into an ordinary match arm.
            i64 wait_index = kSentinel;
            for (::safecpp::range_int<0> ai;
                 ai < range_int{source_route.control.match_arms.len}.value();
                 ++ai) {
                const auto& candidate = source_route.control.match_arms[ai.index()];
                if (candidate.race_wait_index == kSentinel) continue;
                if (wait_index != kSentinel && wait_index != candidate.race_wait_index)
                    return frontend_error(FrontendError::UnsupportedSyntax, candidate.span);
                wait_index = candidate.race_wait_index;
            }
            if (wait_index == kSentinel || wait_index < 0 ||
                source_route.control.kind != HirControlKind::Match ||
                wait_index >= range_int{source_route.waits.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            const auto& wait = source_route.waits[wait_index];
            if (wait.kind != WaitKind::HttpRace || wait.arm_count != 2)
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);

            const auto& subject = source_route.control.match_expr;
            if (source_route.control.match_arms.len != 2 ||
                subject.kind != HirExprKind::WaitField ||
                !subject.str_value.eq(lit_str("winner")) || subject.type != HirTypeKind::I32 ||
                subject.may_nil || subject.may_error ||
                range_int{subject.wait_index}.value() != wait_index || subject.lhs == nullptr ||
                subject.lhs->kind != HirExprKind::WaitResult ||
                range_int{subject.lhs->wait_index}.value() != wait_index)
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);

            bool seen_pattern[2]{};
            for (::safecpp::range_int<0> ai;
                 ai < range_int{source_route.control.match_arms.len}.value();
                 ++ai) {
                const auto& race_arm = source_route.control.match_arms[ai.index()];
                if (race_arm.race_wait_index != wait_index || race_arm.is_wildcard ||
                    race_arm.pattern.kind != HirExprKind::IntLit ||
                    race_arm.pattern.type != HirTypeKind::I32 || race_arm.pattern.int_value < 0 ||
                    race_arm.pattern.int_value > 1)
                    return frontend_error(FrontendError::UnsupportedSyntax, race_arm.span);
                const i64 pattern = race_arm.pattern.int_value;
                if (seen_pattern[pattern])
                    return frontend_error(FrontendError::UnsupportedSyntax, race_arm.span);
                seen_pattern[pattern] = true;
            }

            if (arm.race_wait_index != wait_index)
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            if (!pair_empty(arm.bind_expr_index, arm.bind_ref_index) &&
                !pair_full(arm.bind_expr_index, arm.bind_ref_index))
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            if (pair_full(arm.bind_expr_index, arm.bind_ref_index) &&
                (arm.bind_expr_index < 0 ||
                 arm.bind_expr_index >= range_int{source_route.exprs.len}.value() ||
                 !valid_ref(arm.bind_ref_index)))
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);

            const i64 arm_index = arm.pattern.int_value;
            const auto& source_arm = wait.arms[arm_index];
            if (source_arm.kind == WaitArmKind::Timer) {
                if (!pair_empty(arm.bind_expr_index, arm.bind_ref_index) ||
                    source_arm.bind_ref_index != kSentinel)
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            } else if (source_arm.kind == WaitArmKind::HttpCall) {
                if (pair_full(arm.bind_expr_index, arm.bind_ref_index)) {
                    if (source_arm.bind_ref_index != arm.bind_ref_index)
                        return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                } else if (source_arm.bind_ref_index != kSentinel) {
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                }
            } else {
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            }

            if (pair_full(arm.bind_expr_index, arm.bind_ref_index)) {
                const auto& bind_expr = source_route.exprs[arm.bind_expr_index];
                if (bind_expr.kind != HirExprKind::WaitField ||
                    bind_expr.type != HirTypeKind::Json || !bind_expr.may_nil ||
                    bind_expr.may_error || !bind_expr.str_value.eq(lit_str("reply")) ||
                    range_int{bind_expr.wait_index}.value() != wait_index ||
                    bind_expr.lhs == nullptr || bind_expr.lhs->kind != HirExprKind::WaitResult ||
                    range_int{bind_expr.lhs->wait_index}.value() != wait_index ||
                    bind_expr.lhs != subject.lhs)
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                if (arm.scoped_binds.len == 0 ||
                    arm.scoped_binds[0].expr_index != arm.bind_expr_index ||
                    arm.scoped_binds[0].ref_index != arm.bind_ref_index ||
                    arm.scoped_binds[0].phase != 0)
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            }

            FixedVec<i64, HirMatchArm::kMaxScopedBinds + HirMatchArm::kMaxPreludeGuards> refs{};
            auto add_ref = [&](i64 ref) {
                for (const auto seen : refs)
                    if (seen == ref) return false;
                return refs.push(ref);
            };
            i64 previous_phase = 0;
            bool first_bind = true;
            for (::safecpp::range_int<0> bi; bi < range_int{arm.scoped_binds.len}.value(); ++bi) {
                const auto& bind = arm.scoped_binds[bi.index()];
                if (!pair_full(bind.expr_index, bind.ref_index) || bind.expr_index < 0 ||
                    bind.expr_index >= range_int{source_route.exprs.len}.value() ||
                    !valid_ref(bind.ref_index) || bind.phase < 0 ||
                    bind.phase > range_int{arm.guards.len}.value() ||
                    (!first_bind && bind.phase < previous_phase))
                    return frontend_error(FrontendError::UnsupportedSyntax, bind.span);
                first_bind = false;
                previous_phase = bind.phase;
                if (!add_ref(bind.ref_index))
                    return frontend_error(FrontendError::UnsupportedSyntax, bind.span);
            }

            range_int<0, 4097> scoped_read_visits;
            const auto scoped_read_is_dominated = [&](const HirExpr& root,
                                                      i64 phase,
                                                      i64 bind_index,
                                                      auto&& self,
                                                      ScopedReadDepth depth = {}) -> bool {
                if (!scoped_read_visits.try_set(
                        (scoped_read_visits + range_constant<1>()).value()) ||
                    depth > kScopedReadDepthLimit.value())
                    return false;
                if (root.kind == HirExprKind::LocalRef) {
                    for (::safecpp::range_int<0> li;
                         li < range_int{source_route.locals.len}.value();
                         ++li)
                        if (source_route.locals[li.index()].ref_index == root.local_index)
                            return true;
                    for (::safecpp::range_int<0> prior; prior < bind_index; ++prior)
                        if (arm.scoped_binds[prior.index()].ref_index ==
                                range_int{root.local_index}.value() &&
                            arm.scoped_binds[prior.index()].phase <= phase)
                            return true;
                    for (::safecpp::range_int<0> prior;
                         prior < phase && prior < range_int{arm.guards.len}.value();
                         ++prior)
                        if (arm.guards[prior.index()].success_bind_ref_index ==
                            range_int{root.local_index}.value())
                            return true;
                    return false;
                }
                const auto next_depth = depth.min(kScopedReadDepthLimit) + range_constant<1>();
                if (root.lhs != nullptr && !self(*root.lhs, phase, bind_index, self, next_depth))
                    return false;
                if (root.rhs != nullptr && !self(*root.rhs, phase, bind_index, self, next_depth))
                    return false;
                for (::safecpp::range_int<0> ai; ai < range_int{root.args.len}.value(); ++ai)
                    if (root.args[ai.index()] != nullptr &&
                        !self(*root.args[ai.index()], phase, bind_index, self, next_depth))
                        return false;
                for (::safecpp::range_int<0> fi; fi < range_int{root.field_inits.len}.value(); ++fi)
                    if (root.field_inits[fi.index()].value != nullptr &&
                        !self(*root.field_inits[fi.index()].value,
                              phase,
                              bind_index,
                              self,
                              next_depth))
                        return false;
                return true;
            };
            for (::safecpp::range_int<0> bi; bi < range_int{arm.scoped_binds.len}.value(); ++bi)
                if (!scoped_read_is_dominated(
                        source_route.exprs[arm.scoped_binds[bi.index()].expr_index],
                        arm.scoped_binds[bi.index()].phase,
                        bi.value(),
                        scoped_read_is_dominated))
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          arm.scoped_binds[bi.index()].span);

            const auto has_scoped_definition = [&](i64 ref_index, i64 guard_index) {
                for (::safecpp::range_int<0> bi; bi < range_int{arm.scoped_binds.len}.value(); ++bi)
                    if (arm.scoped_binds[bi.index()].ref_index == ref_index &&
                        arm.scoped_binds[bi.index()].phase <= guard_index)
                        return true;
                return false;
            };
            const auto same_value_shape = [](const HirExpr& lhs, const HirExpr& rhs) {
                if (lhs.generic_protocol_count > HirExpr::kMaxGenericProtocols ||
                    rhs.generic_protocol_count > HirExpr::kMaxGenericProtocols ||
                    lhs.tuple_len > kMaxTupleSlots || rhs.tuple_len > kMaxTupleSlots)
                    return false;
                if (lhs.type != rhs.type || lhs.generic_index != rhs.generic_index ||
                    !lhs.associated_name.eq(rhs.associated_name) ||
                    lhs.is_json_encoded != rhs.is_json_encoded ||
                    lhs.generic_has_error_constraint != rhs.generic_has_error_constraint ||
                    lhs.generic_has_eq_constraint != rhs.generic_has_eq_constraint ||
                    lhs.generic_has_ord_constraint != rhs.generic_has_ord_constraint ||
                    lhs.variant_index != rhs.variant_index ||
                    lhs.struct_index != rhs.struct_index || lhs.shape_index != rhs.shape_index ||
                    lhs.tuple_len != rhs.tuple_len ||
                    lhs.error_struct_index != rhs.error_struct_index ||
                    lhs.generic_protocol_index != rhs.generic_protocol_index ||
                    lhs.generic_protocol_count != rhs.generic_protocol_count ||
                    lhs.has_int_range != rhs.has_int_range ||
                    (lhs.has_int_range && !ranges_equal(lhs.int_range, rhs.int_range)))
                    return false;
                for (::safecpp::range_int<0> pi; pi < range_int{lhs.generic_protocol_count}.value();
                     ++pi)
                    if (lhs.generic_protocol_indices[pi.index()] !=
                        rhs.generic_protocol_indices[pi.index()])
                        return false;
                for (::safecpp::range_int<0> ti; ti < range_int{lhs.tuple_len}.value(); ++ti)
                    if (lhs.tuple_types[ti.index()] != rhs.tuple_types[ti.index()] ||
                        lhs.tuple_variant_indices[ti.index()] !=
                            rhs.tuple_variant_indices[ti.index()] ||
                        lhs.tuple_struct_indices[ti.index()] !=
                            rhs.tuple_struct_indices[ti.index()])
                        return false;
                return true;
            };
            const auto same_carrier_metadata = [&](const HirExpr& lhs, const HirExpr& rhs) {
                return same_value_shape(lhs, rhs) && lhs.may_nil == rhs.may_nil &&
                       lhs.may_error == rhs.may_error &&
                       lhs.error_variant_index == rhs.error_variant_index;
            };
            const auto resolve_carrier_definition = [&](i64 ref_index,
                                                        i64 guard_index) -> const HirExpr* {
                for (::safecpp::range_int<0> bi; bi < range_int{arm.scoped_binds.len}.value();
                     ++bi) {
                    const auto& bind = arm.scoped_binds[bi.index()];
                    if (bind.ref_index == ref_index && bind.phase <= guard_index)
                        return &source_route.exprs[bind.expr_index];
                }
                for (::safecpp::range_int<0> prior;
                     prior < guard_index && prior < range_int{arm.guards.len}.value();
                     ++prior) {
                    const auto& guard = arm.guards[prior.index()];
                    if (guard.success_bind_ref_index == ref_index &&
                        guard.success_bind_expr_index >= 0 &&
                        guard.success_bind_expr_index < range_int{source_route.exprs.len}.value())
                        return &source_route.exprs[guard.success_bind_expr_index];
                }
                for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                     ++li)
                    if (range_int{source_route.locals[li.index()].ref_index}.value() == ref_index)
                        return &source_route.locals[li.index()].init;
                return nullptr;
            };
            for (::safecpp::range_int<0> gi; gi < range_int{arm.guards.len}.value(); ++gi) {
                const auto& guard = arm.guards[gi.index()];
                const bool empty =
                    pair_empty(guard.success_bind_expr_index, guard.success_bind_ref_index);
                const bool full =
                    pair_full(guard.success_bind_expr_index, guard.success_bind_ref_index);
                if (!empty && !full)
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                if (!full) continue;
                if (guard.success_bind_expr_index < 0 ||
                    guard.success_bind_expr_index >= range_int{source_route.exprs.len}.value() ||
                    !valid_ref(guard.success_bind_ref_index))
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                if (!add_ref(guard.success_bind_ref_index))
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);

                const auto& success = source_route.exprs[guard.success_bind_expr_index];
                if (guard.cond.type != HirTypeKind::Bool || guard.cond.may_nil ||
                    guard.cond.may_error || success.may_nil || success.may_error)
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                i64 carrier_ref = kSentinel;
                if (guard.cond.kind == HirExprKind::HasValue && guard.cond.lhs != nullptr &&
                    guard.cond.lhs->kind == HirExprKind::LocalRef &&
                    success.kind == HirExprKind::ValueOf && success.lhs != nullptr &&
                    success.lhs->kind == HirExprKind::LocalRef &&
                    same_value_shape(success, *success.lhs) &&
                    same_value_shape(*guard.cond.lhs, *success.lhs) &&
                    guard.cond.lhs->local_index == success.lhs->local_index) {
                    carrier_ref = guard.cond.lhs->local_index;
                } else if (guard.cond.kind == HirExprKind::BoolLit && guard.cond.bool_value &&
                           success.kind == HirExprKind::LocalRef) {
                    carrier_ref = success.local_index;
                } else {
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                }
                const HirExpr* carrier_definition =
                    resolve_carrier_definition(carrier_ref, gi.value());
                const HirExpr* success_carrier =
                    success.kind == HirExprKind::ValueOf ? success.lhs : &success;
                if (carrier_definition == nullptr ||
                    (guard.cond.kind == HirExprKind::HasValue &&
                     !same_carrier_metadata(*guard.cond.lhs, *carrier_definition)) ||
                    success_carrier == nullptr ||
                    !same_carrier_metadata(*success_carrier, *carrier_definition))
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                if (success.kind == HirExprKind::ValueOf &&
                    success.error_variant_index != 0xffffffff)
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                if (carrier_ref < 0 || carrier_ref >= range_int{HirRoute::kMaxLocals}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                bool has_prior_definition = has_scoped_definition(carrier_ref, gi.value());
                for (::safecpp::range_int<0> li;
                     !has_prior_definition && li < range_int{source_route.locals.len}.value();
                     ++li)
                    has_prior_definition =
                        range_int{source_route.locals[li.index()].ref_index}.value() == carrier_ref;
                for (::safecpp::range_int<0> prior; !has_prior_definition && prior < gi.value();
                     ++prior)
                    has_prior_definition =
                        arm.guards[prior.index()].success_bind_ref_index == carrier_ref;
                if (!has_prior_definition)
                    return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
            }
            return {};
        };
        auto append_phase_binds = [&](MirBlock& block,
                                      const HirMatchArm& arm,
                                      i64 phase,
                                      ForLoopCtx* ctx = nullptr,
                                      bool validate_race = true) -> FrontendResult<void> {
            if (validate_race) {
                auto valid_race = validate_race_arm_binds(arm);
                if (!valid_race) return core::make_unexpected(valid_race.error());
            }
            if (arm.race_wait_index == 0xffffffffLL) return {};
            if (phase < 0 || phase > range_int{arm.guards.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
            ForLoopCtx scoped_ctx = ctx ? *ctx : ForLoopCtx{};
            auto append_expr =
                [&](i64 expr_index, i64 ref_index, Span span) -> FrontendResult<void> {
                if (expr_index == 0xffffffffLL && ref_index == 0xffffffffLL) return {};
                if (expr_index == 0xffffffffLL || ref_index == 0xffffffffLL || expr_index < 0 ||
                    expr_index >= range_int{source_route.exprs.len}.value() || ref_index < 0 ||
                    ref_index >= range_int{HirRoute::kMaxLocals}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                auto value = mir_value(source_route.exprs[expr_index], module, &fn, &scoped_ctx);
                if (!value) return core::make_unexpected(value.error());
                const i64 value_index = fn.values.len;
                if (!fn.values.push(value.value()))
                    return frontend_error(FrontendError::TooManyItems, span);
                MirValue carrier = value.value();
                carrier.kind = MirValueKind::LocalRef;
                if (auto ok = assign_mir_index(&carrier.local_index, ref_index, span); !ok)
                    return core::make_unexpected(ok.error());
                carrier.lhs = nullptr;
                carrier.rhs = nullptr;
                carrier.args.len = 0;
                carrier.field_inits.len = 0;
                const i64 carrier_index = fn.values.len;
                if (!fn.values.push(carrier))
                    return frontend_error(FrontendError::OutOfMemory, span);
                if (!block.actions.push(
                        {MirBlock::Action::Kind::Bind, -1, ref_index, value_index, span}))
                    return frontend_error(FrontendError::TooManyItems, span);
                ForLoopCtx::LocalBinding binding{};
                if (!range_int{ref_index}.to(&binding.ref_index))
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                binding.value = &fn.values[carrier_index];
                if (!scoped_ctx.locals.push(binding))
                    return frontend_error(FrontendError::TooManyItems, span);
                return {};
            };
            if (phase > 0) {
                const auto& guard = arm.guards[one_based_index(phase)];
                auto result = append_expr(
                    guard.success_bind_expr_index, guard.success_bind_ref_index, guard.span);
                if (!result) return core::make_unexpected(result.error());
            }
            for (::safecpp::range_int<0> bi; bi < range_int{arm.scoped_binds.len}.value(); ++bi) {
                const auto& bind = arm.scoped_binds[bi.index()];
                if (bind.phase != phase) continue;
                auto result = append_expr(bind.expr_index, bind.ref_index, bind.span);
                if (!result) return core::make_unexpected(result.error());
            }
            if (ctx != nullptr) *ctx = scoped_ctx;
            return {};
        };
        auto append_case_phase0 = [&](MirBlock& block,
                                      const HirMatchArm& arm,
                                      ForLoopCtx* ctx = nullptr,
                                      bool validate_race = true) -> FrontendResult<void> {
            if (arm.has_arm_guard) return {};
            return append_phase_binds(block, arm, 0, ctx, validate_race);
        };
        auto append_body_final_binds = [&](MirBlock& block,
                                           const HirMatchArm& arm,
                                           ForLoopCtx* ctx = nullptr,
                                           bool validate_race = true) -> FrontendResult<void> {
            // Non-arm-guarded arms with zero prelude guards already emitted
            // phase-zero bindings into case_block via append_case_phase0.
            if (arm.guards.len == 0 && !arm.has_arm_guard) return {};
            return append_phase_binds(block, arm, arm.guards.len, ctx, validate_race);
        };
        auto set_route_return_effects = [&](MirBlock& block) -> FrontendResult<void> {
            for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                 ++li) {
                const auto& local = source_route.locals[li.index()];
                if (!local.run_at_route_return) continue;
                auto effect = mir_value(local.init, module, &fn);
                if (!effect) return core::make_unexpected(effect.error());
                if (!fn.values.push(effect.value()))
                    return frontend_error(FrontendError::OutOfMemory, local.span);
                if (!block.effects.push({fn.values.last_index(), local.span}))
                    return frontend_error(FrontendError::TooManyItems, local.span);
            }
            return {};
        };
        auto guard_arms = [&](const HirGuard& guard) -> const HirGuardMatchArm* {
            const auto& arms = module.guard_match_arms;
            range_int<0, HirModule::kMaxGuardMatchArms> start;
            const auto size = range_int{guard.fail_match_count};
            if (arms.len > HirModule::kMaxGuardMatchArms || size == 0 ||
                size > HirGuard::kMaxFailMatchArms || !start.try_set(guard.fail_match_start) ||
                start + size > arms.len)
                return nullptr;
            return &arms[start.index()];
        };
        auto guard_fail_block_count = [&](const HirGuard& guard) -> i64 {
            if (guard.fail_kind == HirGuard::FailKind::Term) return 1;
            if (guard.fail_kind == HirGuard::FailKind::LoopBreak ||
                guard.fail_kind == HirGuard::FailKind::LoopContinue)
                return 0;
            constexpr i64 kInvalid = MirFunction::kMaxBlocks + 1;
            BlockPlan blocks;
            if (guard.fail_kind == HirGuard::FailKind::Body) {
                const auto& body = guard.fail_body;
                if (body.locals.len > HirGuardBody::kMaxLocals) return kInvalid;
                if (body.iteration_timer_locals || body.lexical_checked_locals)
                    blocks.advance(body.locals.len, guard.span);
                for (range_int<0, HirGuardBody::kMaxLocals> li; li < body.locals.len;) {
                    if (body.locals[li.index()].timer_guard_failure_status != 0)
                        blocks.advance(1, guard.span);
                    if (!li.try_set((li + range_constant<1>()).value())) break;
                }
                blocks.advance(body.body_kind == HirGuardBody::BodyKind::If ? 3 : 1, guard.span);
            } else {
                const auto* arms = guard_arms(guard);
                if (!arms) return kInvalid;
                blocks.advance(guard.fail_match_count, guard.span);
                for (range_int<0, HirGuard::kMaxFailMatchArms> ai; ai < guard.fail_match_count;) {
                    if (!arms[ai.index()].is_wildcard) blocks.advance(1, guard.span);
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
            }
            return blocks.failed ? kInvalid : blocks.count.value();
        };

        using ArmIndices = BlockPlan::Index[HirControl::kMaxMatchArms];
        using ArmGuards =
            BlockPlan::Index[HirControl::kMaxMatchArms][HirMatchArm::kMaxPreludeGuards];
        ArmIndices match_fallback{}, match_arm_block_index{}, match_arm_body_index{},
            match_arm_then_index{}, match_arm_else_index{};
        ArmGuards match_arm_guard_index{}, match_arm_guard_fail_index{};
        auto plan_match = [&](BlockPlan& plan, bool decisions) {
            const auto& arms = source_route.control.match_arms;
            using ArmIndex = range_int<0, HirControl::kMaxMatchArms>;
            using ArmCount = range_int<1, HirControl::kMaxMatchArms + 1>;
            using GuardIndex = range_int<0, HirMatchArm::kMaxPreludeGuards>;
            ArmCount arm_count;
            if (!arm_count.try_set(arms.len)) {
                plan.advance(MirFunction::kMaxBlocks + 1, source_route.span);
                return;
            }
            const auto test_limit = arm_count - range_constant<1>();
            // A failed test branches to the next test, or to the default arm.
            ArmIndex previous;
            for (ArmIndex ai; ai < test_limit.value();) {
                const auto test = plan.take(1, source_route.span);
                if (ai != 0) previous.at(match_fallback) = test;
                previous = ai;
                if (!ai.try_set((ai + range_constant<1>()).value())) break;
            }
            for (ArmIndex ai; ai < arm_count.value();) {
                const auto& arm = arms[ai.index()];
                ai.at(match_arm_block_index) = plan.take(1, arm.span);
                ai.at(match_arm_body_index) = ai.at(match_arm_block_index);
                if (arm.guards.len != 0) {
                    if (arm.has_arm_guard)
                        GuardIndex{}.at(ai.at(match_arm_guard_index)) = plan.take(1, arm.span);
                    for (GuardIndex gi{range_constant<1>()}; gi < arm.guards.len;) {
                        gi.at(ai.at(match_arm_guard_index)) =
                            plan.take(1, arm.guards[gi.index()].span);
                        if (!gi.try_set((gi + range_constant<1>()).value())) break;
                    }
                    ai.at(match_arm_body_index) = plan.take(1, arm.span);
                    for (GuardIndex gi; gi < arm.guards.len;) {
                        gi.at(ai.at(match_arm_guard_fail_index)) =
                            plan.take(guard_fail_block_count(arm.guards[gi.index()]),
                                      arm.guards[gi.index()].span);
                        if (!gi.try_set((gi + range_constant<1>()).value())) break;
                    }
                } else if (arm.has_arm_guard ||
                           (decisions && arm.body_kind == HirMatchArm::BodyKind::Decision)) {
                    ai.at(match_arm_body_index) = plan.take(1, arm.span);
                }
                if (arm.body_kind == HirMatchArm::BodyKind::If) {
                    ai.at(match_arm_then_index) = plan.take(1, arm.span);
                    ai.at(match_arm_else_index) = plan.take(1, arm.span);
                }
                if (!ai.try_set((ai + range_constant<1>()).value())) break;
            }
            previous.at(match_fallback) = test_limit.at(match_arm_block_index);
        };
        BlockPlan::Index route_guard_fail[HirRoute::kMaxGuards]{};
        auto plan_guard_failures = [&](BlockPlan& plan) {
            for (range_int<0, HirRoute::kMaxGuards> gi; gi < source_route.guards.len;) {
                const auto& guard = source_route.guards[gi.index()];
                gi.at(route_guard_fail) = plan.take(guard_fail_block_count(guard), guard.span);
                if (!gi.try_set((gi + range_constant<1>()).value())) break;
            }
        };
        auto emit_guard_fail = [&](const HirGuard& guard,
                                   const ForLoopCtx* ctx = nullptr,
                                   i64 loop_target = 0xffffffffu) -> FrontendResult<void> {
            if (guard.fail_kind == HirGuard::FailKind::Term) {
                MirBlock fail_block{};
                fail_block.label = fail_label();
                set_term_from_hir(&fail_block.term, guard.fail_term, ctx);
                if (!fn.blocks.push(fail_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                return {};
            }

            if (guard.fail_kind == HirGuard::FailKind::LoopBreak ||
                guard.fail_kind == HirGuard::FailKind::LoopContinue) {
                // Loop-control guards branch to an unrolled step block instead
                // of owning fail blocks; reaching here means the caller missed
                // that resolution.
                return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
            }

            if (guard.fail_kind == HirGuard::FailKind::Body) {
                ForLoopCtx scoped_ctx{};
                const ForLoopCtx* body_ctx = ctx;
                if (guard.fail_body.locals.len != 0 && !guard.fail_body.lexical_timer_locals &&
                    !guard.fail_body.lexical_checked_locals) {
                    if (ctx != nullptr) scoped_ctx = *ctx;
                    body_ctx = &scoped_ctx;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> li;
                         li < guard.fail_body.locals.len;
                         ++li) {
                        const auto& local = guard.fail_body.locals[li.index()];
                        auto local_value = mir_value(local.init, module, &fn, body_ctx);
                        if (!local_value) return core::make_unexpected(local_value.error());
                        if (!fn.values.push(local_value.value()))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        ForLoopCtx::LocalBinding binding{};
                        binding.ref_index = local.ref_index;
                        binding.value = &fn.values.back();
                        if (!scoped_ctx.locals.push(binding))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                    }
                }
                if (guard.fail_body.iteration_timer_locals ||
                    guard.fail_body.lexical_checked_locals) {
                    if (ctx != nullptr) scoped_ctx = *ctx;
                    body_ctx = &scoped_ctx;
                    // Each iteration owns fresh initializer identities. Emit every
                    // binding in order so handle aliases and repeated reads reuse
                    // the evaluated result, including in the final condition.
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> li;
                         li < guard.fail_body.locals.len;
                         ++li) {
                        const auto& local = guard.fail_body.locals[li.index()];
                        auto value = mir_value(local.init, module, &fn, body_ctx);
                        if (!value) return core::make_unexpected(value.error());
                        if (local.timer_guard_failure_status != 0) {
                            if (local.timer_guard_failure_status < 100 ||
                                local.timer_guard_failure_status > 599 ||
                                value->type != MirTypeKind::Bool || value->may_nil ||
                                value->may_error)
                                return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                            range_int<100, 600> status;
                            if (!status.try_set(local.timer_guard_failure_status))
                                return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                            MirBlock check{};
                            check.label = fail_label();
                            check.term.kind = MirTerminatorKind::Branch;
                            check.term.span = local.span;
                            check.term.cond = value.value();
                            BlockPlan layout;
                            layout.advance(fn.blocks.len, local.span);
                            layout.advance(1, local.span);
                            check.term.else_block = layout.take(1, local.span);
                            check.term.then_block = layout.take(1, local.span);
                            if (layout.failed)
                                return frontend_error(FrontendError::TooManyItems, local.span);
                            if (!fn.blocks.push(check))
                                return frontend_error(FrontendError::TooManyItems, local.span);
                            MirBlock failure{};
                            failure.label = fail_label();
                            failure.term.kind = MirTerminatorKind::ReturnStatus;
                            failure.term.span = local.span;
                            // This explicit guard return has no HIR terminator.
                            // Apply the route's deferred chain just as for a
                            // guard written directly in the loop body.
                            failure.term.commit_response_mutations =
                                !fn.response_commit_effects.empty();
                            if (!status.try_to_signed(&failure.term.status_code))
                                return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                            if (!fn.blocks.push(failure))
                                return frontend_error(FrontendError::TooManyItems, local.span);
                            continue;
                        }
                        if (!fn.values.push(value.value()))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        const auto value_index = fn.values.last_index();
                        MirBlock local_block{};
                        local_block.label = fail_label();
                        if (!local_block.effects.push({value_index, local.span, true}))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        local_block.term.kind = MirTerminatorKind::Branch;
                        local_block.term.span = local.span;
                        BlockPlan layout;
                        layout.advance(fn.blocks.len, local.span);
                        layout.advance(1, local.span);
                        local_block.term.then_block = layout.take(1, local.span);
                        if (layout.failed)
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        local_block.term.else_block = local_block.term.then_block;
                        local_block.term.cond.kind = MirValueKind::BoolConst;
                        local_block.term.cond.type = MirTypeKind::Bool;
                        local_block.term.cond.bool_value = true;
                        if (!fn.blocks.push(local_block))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        MirValue bound{};
                        bound.kind = MirValueKind::BoundValue;
                        bound.type = value->type;
                        bound.shape_index = value->shape_index;
                        bound.has_int_range = value->has_int_range;
                        bound.int_range = value->int_range;
                        bound.lhs = &fn.values[value_index];
                        if (!fn.values.push(bound))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        ForLoopCtx::LocalBinding binding{};
                        binding.ref_index = local.ref_index;
                        binding.value = &fn.values.back();
                        if (!scoped_ctx.locals.push(binding))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                    }
                }
                MirBlock fail_block{};
                fail_block.label = fail_label();
                if (guard.fail_body.body_kind == HirGuardBody::BodyKind::If) {
                    fail_block.term.kind = MirTerminatorKind::Branch;
                    fail_block.term.span = guard.fail_body.cond.span;
                    auto cond = mir_value(guard.fail_body.cond, module, &fn, body_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    fail_block.term.cond = cond.value();
                    BlockPlan layout;
                    layout.advance(fn.blocks.len, guard.span);
                    layout.advance(1, guard.span);
                    const auto then_index = layout.take(1, guard.span);
                    const auto else_index = layout.take(1, guard.span);
                    if (layout.failed)
                        return frontend_error(FrontendError::TooManyItems, guard.span);
                    fail_block.term.then_block = then_index;
                    fail_block.term.else_block = else_index;
                    if (!fn.blocks.push(fail_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);

                    MirBlock then_block{};
                    then_block.label = then_label();
                    set_term_from_hir(&then_block.term, guard.fail_body.then_term, body_ctx);
                    if (!fn.blocks.push(then_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);

                    MirBlock else_block{};
                    else_block.label = else_label();
                    set_term_from_hir(&else_block.term, guard.fail_body.else_term, body_ctx);
                    if (!fn.blocks.push(else_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                } else if (guard.fail_body.body_kind == HirGuardBody::BodyKind::LoopBreak ||
                           guard.fail_body.body_kind == HirGuardBody::BodyKind::LoopContinue) {
                    if (loop_target == 0xffffffffLL)
                        return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
                    fail_block.term.kind = MirTerminatorKind::Branch;
                    fail_block.term.span = guard.span;
                    fail_block.term.cond.kind = MirValueKind::BoolConst;
                    fail_block.term.cond.type = MirTypeKind::Bool;
                    fail_block.term.cond.bool_value = true;
                    if (auto ok =
                            assign_mir_index(&fail_block.term.then_block, loop_target, guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok =
                            assign_mir_index(&fail_block.term.else_block, loop_target, guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (!fn.blocks.push(fail_block))
                        return frontend_error(FrontendError::TooManyItems, guard.span);
                } else {
                    set_term_from_hir(&fail_block.term, guard.fail_body.direct_term, body_ctx);
                    if (!fn.blocks.push(fail_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }
                return {};
            }

            u32 test_index[HirGuard::kMaxFailMatchArms]{};
            u32 case_index[HirGuard::kMaxFailMatchArms]{};
            const auto* arms = guard_arms(guard);
            if (!arms) return frontend_error(FrontendError::UnsupportedSyntax, guard.span);
            BlockPlan plan;
            plan.advance(fn.blocks.len, guard.span);
            u32 default_index = 0xffffffffu;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < guard.fail_match_count; ++ai) {
                const auto& arm = arms[ai.index()];
                if (!arm.is_wildcard) test_index[ai.index()] = plan.take(1, arm.span);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < guard.fail_match_count; ++ai) {
                const auto& arm = arms[ai.index()];
                case_index[ai.index()] = plan.take(1, arm.span);
                if (arm.is_wildcard) default_index = case_index[ai.index()];
            }

            if (plan.failed) return frontend_error(FrontendError::TooManyItems, plan.failure_span);
            auto subject = mir_value(guard.fail_match_expr, module, &fn, ctx);
            if (!subject) return core::make_unexpected(subject.error());
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < guard.fail_match_count; ++ai) {
                const auto& arm = arms[ai.index()];
                if (arm.is_wildcard) continue;
                MirBlock test_block{};
                test_block.label = match_test_label();
                auto arm_pattern = mir_value(arm.pattern, module, &fn, ctx);
                if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                test_block.term.kind = MirTerminatorKind::Branch;
                test_block.term.use_cmp = true;
                test_block.term.span = arm.span;
                test_block.term.lhs = subject.value();
                test_block.term.rhs = arm_pattern.value();
                test_block.term.then_block = case_index[ai.index()];
                u32 next_test = default_index;
                range_int<0, HirGuard::kMaxFailMatchArms> next;
                if (next.try_set((range_int{ai.to<unsigned>()} + range_constant<1>()).value())) {
                    for (; next < guard.fail_match_count;) {
                        if (!arms[next.index()].is_wildcard) {
                            next_test = next.at(test_index);
                            break;
                        }
                        if (!next.try_set((next + range_constant<1>()).value())) break;
                    }
                }
                test_block.term.else_block = next_test;
                if (!fn.blocks.push(test_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }

            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < guard.fail_match_count; ++ai) {
                const auto& arm = arms[ai.index()];
                MirBlock case_block{};
                case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                set_term_from_hir(&case_block.term, arm.direct_term, ctx);
                if (!fn.blocks.push(case_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            return {};
        };
        auto set_match_arm_guard_branch = [&](MirBlock& block,
                                              const HirMatchArm& arm,
                                              u32 first_guard_index,
                                              u32 body_index,
                                              auto&& fallthrough) -> FrontendResult<void> {
            auto cond = mir_value(arm.arm_guard, module, &fn);
            if (!cond) return core::make_unexpected(cond.error());
            block.term.kind = MirTerminatorKind::Branch;
            block.term.span = arm.arm_guard.span;
            block.term.cond = cond.value();
            block.term.then_block = arm.guards.len != 0 ? first_guard_index : body_index;
            auto fallback = fallthrough();
            if (!fallback) return core::make_unexpected(fallback.error());
            if (auto ok =
                    assign_mir_index(&block.term.else_block, fallback.value(), arm.arm_guard.span);
                !ok)
                return core::make_unexpected(ok.error());
            return {};
        };
        auto emit_match_prelude_guard_blocks = [&](const HirMatchArm& arm,
                                                   i64 ai,
                                                   auto guard_index,
                                                   auto guard_fail_index,
                                                   const auto* body_index) -> FrontendResult<void> {
            using GuardIndex = range_int<0, HirMatchArm::kMaxPreludeGuards>;
            range_int<0, HirMatchArm::kMaxPreludeGuards + 1> cursor;
            if (!arm.has_arm_guard) cursor = range_constant<1>();
            while (cursor < arm.guards.len) {
                GuardIndex guard;
                if (!guard.try_set(cursor.value()))
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                const auto gi = guard.index();
                cursor = guard + range_constant<1>();
                MirBlock guard_block{};
                guard_block.label = cont_label();
                auto cond = mir_value(arm.guards[gi].cond, module, &fn);
                if (!cond) return core::make_unexpected(cond.error());
                guard_block.term.kind = MirTerminatorKind::Branch;
                guard_block.term.span = arm.guards[gi].span;
                guard_block.term.cond = cond.value();
                guard_block.term.then_block = body_index[ai];
                if (cursor < arm.guards.len) {
                    GuardIndex next_guard;
                    if (!next_guard.try_set(cursor.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                    guard_block.term.then_block = guard_index[ai][next_guard.index()];
                }
                guard_block.term.else_block = guard_fail_index[ai][gi];
                if (gi != 0 || arm.has_arm_guard) {
                    auto binding = append_phase_binds(guard_block, arm, gi);
                    if (!binding) return core::make_unexpected(binding.error());
                }
                if (!fn.blocks.push(guard_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            return {};
        };
        auto emit_decision_node = [&](i64 decision_index,
                                      i64 entry_index,
                                      const ForLoopCtx* parent_ctx,
                                      auto&& self) -> FrontendResult<void> {
            if (decision_index < 0 ||
                decision_index >= range_int{source_route.terminal_decisions.len}.value() ||
                entry_index < 0 || entry_index >= range_int{fn.blocks.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            const auto& decision = source_route.terminal_decisions[decision_index];
            if (!decision.complete || decision.subject_expr_index < 0 ||
                decision.subject_expr_index >= range_int{source_route.exprs.len}.value() ||
                (decision.kind == HirTerminalDecision::Kind::Match &&
                 (decision.subject_local_expr_index < 0 ||
                  decision.subject_local_expr_index >=
                      range_int{source_route.exprs.len}.value())) ||
                decision.subject_ref_index < 0 ||
                decision.subject_ref_index >= range_int{HirRoute::kMaxLocals}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, decision.span);

            auto subject =
                mir_value(source_route.exprs[decision.subject_expr_index], module, &fn, parent_ctx);
            if (!subject) return core::make_unexpected(subject.error());
            const i64 subject_value_index = fn.values.len;
            if (!fn.values.push(subject.value()))
                return frontend_error(FrontendError::OutOfMemory, decision.span);
            MirValue subject_carrier = fn.values[subject_value_index];
            subject_carrier.kind = MirValueKind::LocalRef;
            if (auto ok = assign_mir_index(
                    &subject_carrier.local_index, decision.subject_ref_index, decision.span);
                !ok)
                return core::make_unexpected(ok.error());
            subject_carrier.lhs = nullptr;
            subject_carrier.rhs = nullptr;
            subject_carrier.args.len = 0;
            subject_carrier.field_inits.len = 0;
            const i64 subject_carrier_index = fn.values.len;
            if (!fn.values.push(subject_carrier))
                return frontend_error(FrontendError::OutOfMemory, decision.span);
            MirValue* subject_value = &fn.values[subject_carrier_index];
            ForLoopCtx node_ctx = parent_ctx ? *parent_ctx : ForLoopCtx{};
            node_ctx.value_source = &source_route.exprs[decision.subject_expr_index];
            node_ctx.value_target = subject_value;
            node_ctx.value_parent = parent_ctx;
            ForLoopCtx::LocalBinding subject_binding{};
            if (!range_int{decision.subject_ref_index}.to(&subject_binding.ref_index))
                return frontend_error(FrontendError::UnsupportedSyntax, decision.span);
            subject_binding.value = subject_value;
            if (!node_ctx.locals.push(subject_binding))
                return frontend_error(FrontendError::TooManyItems, decision.span);
            if (!fn.blocks[entry_index].actions.push({MirBlock::Action::Kind::Bind,
                                                      -1,
                                                      decision.subject_ref_index,
                                                      subject_value_index,
                                                      decision.span}))
                return frontend_error(FrontendError::TooManyItems, decision.span);

            i64 case_index[HirTerminalDecision::kMaxArms]{};
            i64 arm_test_index[HirTerminalDecision::kMaxArms]{};
            i64 guard_index[HirTerminalDecision::kMaxArms][HirMatchArm::kMaxPreludeGuards]{};
            i64 guard_fail_index[HirTerminalDecision::kMaxArms][HirMatchArm::kMaxPreludeGuards]{};
            i64 body_index[HirTerminalDecision::kMaxArms]{};
            const bool decision_is_if = decision.kind == HirTerminalDecision::Kind::If;
            for (::safecpp::range_int<0> ai; ai < range_int{decision.arms.len}.value(); ++ai) {
                for (::safecpp::range_int<0> gi;
                     gi < range_constant<HirMatchArm::kMaxPreludeGuards>().value();
                     ++gi) {
                    guard_index[ai.index()][gi.index()] = 0xffffffff;
                    guard_fail_index[ai.index()][gi.index()] = 0xffffffff;
                }
                body_index[ai.index()] = 0xffffffff;
                arm_test_index[ai.index()] = 0xffffffff;
            }
            bool has_test = false;
            bool has_wildcard = false;
            for (range_int<0, HirTerminalDecision::kMaxArms> ai;
                 !decision_is_if && ai < decision.arms.len;) {
                if (decision.arms[ai.index()].is_wildcard) {
                    has_wildcard = true;
                } else if (!has_test) {
                    ai.at(arm_test_index) = entry_index;
                    has_test = true;
                } else {
                    if (!fn.blocks.push(MirBlock{}))
                        return frontend_error(FrontendError::TooManyItems, decision.span);
                    ai.at(arm_test_index) = fn.blocks.last_index();
                }
                if (!ai.try_set((ai + range_constant<1>()).value())) break;
            }
            for (::safecpp::range_int<0> ai; ai < range_int{decision.arms.len}.value(); ++ai) {
                if (!fn.blocks.push(MirBlock{}))
                    return frontend_error(FrontendError::TooManyItems, decision.span);
                case_index[ai.index()] = fn.blocks.last_index();
            }
            i64 no_match_index = 0xffffffff;
            if (!decision_is_if && !has_wildcard) {
                if (!fn.blocks.push(MirBlock{}))
                    return frontend_error(FrontendError::TooManyItems, decision.span);
                no_match_index = fn.blocks.last_index();
                fn.blocks[no_match_index].term.kind = MirTerminatorKind::ReturnStatus;
                fn.blocks[no_match_index].term.status_code = 500;
                fn.blocks[no_match_index].term.span = decision.span;
            }

            for (range_int<0, HirTerminalDecision::kMaxArms> decision_arm;
                 !decision_is_if && decision_arm < decision.arms.len;) {
                const auto& arm = decision.arms[decision_arm.index()];
                if (!arm.is_wildcard) {
                    MirBlock& test = fn.blocks[decision_arm.at(arm_test_index)];
                    test.label = match_test_label();
                    test.term.kind = MirTerminatorKind::Branch;
                    test.term.use_cmp = true;
                    test.term.span = arm.span;
                    if (arm.pattern.kind == HirExprKind::VariantCase) {
                        MirValue tag{};
                        tag.kind = MirValueKind::VariantTag;
                        tag.type = MirTypeKind::I32;
                        tag.lhs = subject_value;
                        tag.variant_index = arm.pattern.variant_index;
                        const i64 tag_index = fn.values.len;
                        if (!fn.values.push(tag))
                            return frontend_error(FrontendError::OutOfMemory, arm.span);
                        MirValue case_value{};
                        case_value.kind = MirValueKind::IntConst;
                        case_value.type = MirTypeKind::I32;
                        case_value.int_value = arm.pattern.case_index;
                        const i64 case_value_index = fn.values.len;
                        if (!fn.values.push(case_value))
                            return frontend_error(FrontendError::OutOfMemory, arm.span);
                        test.term.lhs = fn.values[tag_index];
                        test.term.rhs = fn.values[case_value_index];
                    } else {
                        auto pattern = mir_value(arm.pattern, module, &fn, &node_ctx);
                        if (!pattern) return core::make_unexpected(pattern.error());
                        test.term.lhs = *subject_value;
                        test.term.rhs = pattern.value();
                    }
                    i64 next = no_match_index;
                    range_int<0, HirTerminalDecision::kMaxArms> next_ai;
                    if (next_ai.try_set((decision_arm + range_constant<1>()).value())) {
                        for (; next_ai < decision.arms.len;) {
                            if (!decision.arms[next_ai.index()].is_wildcard) {
                                next = next_ai.at(arm_test_index);
                                break;
                            }
                            if (next == no_match_index) next = next_ai.at(case_index);
                            if (!next_ai.try_set((next_ai + range_constant<1>()).value())) break;
                        }
                    }
                    if (auto ok = assign_mir_index(
                            &test.term.then_block, decision_arm.at(case_index), test.term.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok = assign_mir_index(&test.term.else_block, next, test.term.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                }
                if (!decision_arm.try_set((decision_arm + range_constant<1>()).value())) break;
            }
            if (decision_is_if) {
                fn.blocks[entry_index].term.kind = MirTerminatorKind::Branch;
                fn.blocks[entry_index].term.span = decision.span;
                if (decision.bind_value) {
                    if (decision.subject.may_nil || decision.subject.may_error) {
                        MirValue has_value{};
                        has_value.kind = MirValueKind::HasValue;
                        has_value.type = MirTypeKind::Bool;
                        has_value.lhs = subject_value;
                        const i64 cond_index = fn.values.len;
                        if (!fn.values.push(has_value))
                            return frontend_error(FrontendError::OutOfMemory, decision.span);
                        fn.blocks[entry_index].term.cond = fn.values[cond_index];
                    } else {
                        MirValue available{};
                        available.kind = MirValueKind::BoolConst;
                        available.type = MirTypeKind::Bool;
                        available.bool_value = true;
                        const i64 cond_index = fn.values.len;
                        if (!fn.values.push(available))
                            return frontend_error(FrontendError::OutOfMemory, decision.span);
                        fn.blocks[entry_index].term.cond = fn.values[cond_index];
                    }
                } else {
                    fn.blocks[entry_index].term.cond = *subject_value;
                }
                if (auto ok = assign_mir_index(
                        &fn.blocks[entry_index].term.then_block, case_index[0], decision.span);
                    !ok)
                    return core::make_unexpected(ok.error());
                if (auto ok = assign_mir_index(
                        &fn.blocks[entry_index].term.else_block, case_index[1], decision.span);
                    !ok)
                    return core::make_unexpected(ok.error());
            } else if (!has_test) {
                fn.blocks[entry_index].term.kind = MirTerminatorKind::Jump;
                if (auto ok = assign_mir_index(
                        &fn.blocks[entry_index].term.then_block, case_index[0], decision.span);
                    !ok)
                    return core::make_unexpected(ok.error());
            }

            for (::safecpp::range_int<0> ai; ai < range_int{decision.arms.len}.value(); ++ai) {
                const auto& arm = decision.arms[ai.index()];
                ForLoopCtx arm_ctx = node_ctx;
                const bool has_body = arm.has_arm_guard || arm.guards.len != 0 ||
                                      arm.body_kind == HirMatchArm::BodyKind::Decision;
                const i64 first_guard = arm.has_arm_guard ? 0 : 1;
                if (has_body) {
                    for (auto gi = ::rut::checked_loop_start(first_guard);
                         gi < range_int{arm.guards.len}.value();
                         ++gi) {
                        if (!fn.blocks.push(MirBlock{}))
                            return frontend_error(FrontendError::TooManyItems, arm.span);
                        guard_index[ai.index()][gi.index()] = fn.blocks.last_index();
                    }
                    if (!fn.blocks.push(MirBlock{}))
                        return frontend_error(FrontendError::TooManyItems, arm.span);
                    body_index[ai.index()] = fn.blocks.last_index();
                }
                for (::safecpp::range_int<0> gi; gi < range_int{arm.guards.len}.value(); ++gi) {
                    guard_fail_index[ai.index()][gi.index()] = fn.blocks.len;
                    // A guard failure may read bindings established by this
                    // arm's earlier phases, but never a success binding from
                    // the failing guard. Reconstruct that path-sensitive
                    // scope from definitions only. Do not lower an
                    // initializer again: the actual phase actions already
                    // run on the guard predecessor.
                    ForLoopCtx fail_ctx = node_ctx;
                    auto add_definition = [&](i64 ref_index,
                                              const HirExpr& definition,
                                              Span span) -> FrontendResult<void> {
                        HirExpr local = definition;
                        local.kind = HirExprKind::LocalRef;
                        if (auto ok = assign_mir_index(&local.local_index, ref_index, span); !ok)
                            return core::make_unexpected(ok.error());
                        local.lhs = nullptr;
                        local.rhs = nullptr;
                        local.args.len = 0;
                        local.field_inits.len = 0;
                        auto value = mir_value(local, module, &fn);
                        if (!value) return core::make_unexpected(value.error());
                        MirValue carrier = value.value();
                        carrier.kind = MirValueKind::LocalRef;
                        if (auto ok = assign_mir_index(&carrier.local_index, ref_index, span); !ok)
                            return core::make_unexpected(ok.error());
                        carrier.lhs = nullptr;
                        carrier.rhs = nullptr;
                        carrier.args.len = 0;
                        carrier.field_inits.len = 0;
                        if (!fn.values.push(carrier))
                            return frontend_error(FrontendError::OutOfMemory, span);
                        ForLoopCtx::LocalBinding fail_binding{};
                        if (!range_int{ref_index}.to(&fail_binding.ref_index))
                            return frontend_error(FrontendError::UnsupportedSyntax, span);
                        fail_binding.value = &fn.values.back();
                        if (!fail_ctx.locals.push(fail_binding))
                            return frontend_error(FrontendError::TooManyItems, span);
                        return {};
                    };
                    range_int<0, HirMatchArm::kMaxPreludeGuards> guard_position;
                    if (!guard_position.try_set(gi.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                    const auto phases = guard_position + range_constant<1>();
                    const HirGuard* previous = nullptr;
                    for (range_int<0, HirMatchArm::kMaxPreludeGuards> phase;
                         phase < phases.value();) {
                        if (previous) {
                            const auto& prior = *previous;
                            if (prior.success_bind_expr_index != 0xffffffffLL) {
                                auto added = add_definition(
                                    prior.success_bind_ref_index,
                                    source_route.exprs[prior.success_bind_expr_index],
                                    prior.span);
                                if (!added) return core::make_unexpected(added.error());
                            }
                        }
                        previous = &arm.guards[phase.index()];
                        for (::safecpp::range_int<0> bi;
                             bi < range_int{arm.scoped_binds.len}.value();
                             ++bi) {
                            const auto& bind = arm.scoped_binds[bi.index()];
                            if (bind.phase != phase.value()) continue;
                            auto added = add_definition(
                                bind.ref_index, source_route.exprs[bind.expr_index], bind.span);
                            if (!added) return core::make_unexpected(added.error());
                        }
                        if (!phase.try_set((phase + range_constant<1>()).value())) break;
                    }
                    auto emitted = emit_guard_fail(arm.guards[gi.index()], &fail_ctx);
                    if (!emitted) return core::make_unexpected(emitted.error());
                }

                range_int<0, HirTerminalDecision::kMaxArms> decision_arm;
                if (!decision_arm.try_set(ai.value()))
                    return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                MirBlock& case_block = fn.blocks[case_index[ai.index()]];
                case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                auto fallback = [&]() -> i64 {
                    range_int<0, HirTerminalDecision::kMaxArms> next_ai;
                    if (next_ai.try_set((decision_arm + range_constant<1>()).value()) &&
                        next_ai < decision.arms.len) {
                        if (!decision.arms[next_ai.index()].is_wildcard)
                            return next_ai.at(arm_test_index);
                        return next_ai.at(case_index);
                    }
                    return no_match_index;
                };
                if (!arm.has_arm_guard) {
                    auto binding = append_case_phase0(case_block, arm, &arm_ctx, false);
                    if (!binding) return core::make_unexpected(binding.error());
                }
                if (!has_body && !arm.has_arm_guard) {
                    auto effects = set_arm_effects(&case_block, arm, &arm_ctx);
                    if (!effects) return core::make_unexpected(effects.error());
                }
                if (arm.has_arm_guard) {
                    auto cond = mir_value(arm.arm_guard, module, &fn, &arm_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    case_block.term.kind = MirTerminatorKind::Branch;
                    case_block.term.span = arm.arm_guard.span;
                    case_block.term.cond = cond.value();
                    if (auto ok = assign_mir_index(&case_block.term.then_block,
                                                   arm.guards.len != 0 ? guard_index[ai.index()][0]
                                                                       : body_index[ai.index()],
                                                   arm.arm_guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok = assign_mir_index(
                            &case_block.term.else_block, fallback(), arm.arm_guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                } else if (arm.guards.len != 0) {
                    auto cond = mir_value(arm.guards[0].cond, module, &fn, &arm_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    case_block.term.kind = MirTerminatorKind::Branch;
                    case_block.term.span = arm.guards[0].span;
                    case_block.term.cond = cond.value();
                    if (auto ok = assign_mir_index(&case_block.term.then_block,
                                                   arm.guards.len > 1 ? guard_index[ai.index()][1]
                                                                      : body_index[ai.index()],
                                                   arm.guards[0].span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok = assign_mir_index(&case_block.term.else_block,
                                                   guard_fail_index[ai.index()][0],
                                                   arm.guards[0].span);
                        !ok)
                        return core::make_unexpected(ok.error());
                } else if (has_body) {
                    case_block.term.kind = MirTerminatorKind::Jump;
                    if (auto ok = assign_mir_index(
                            &case_block.term.then_block, body_index[ai.index()], arm.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                    auto cond = mir_value(arm.cond, module, &fn, &arm_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    case_block.term.kind = MirTerminatorKind::Branch;
                    case_block.term.span = arm.cond.span;
                    case_block.term.cond = cond.value();
                    case_block.term.then_block = fn.blocks.len;
                    if (!fn.blocks.push(MirBlock{}))
                        return frontend_error(FrontendError::TooManyItems, arm.span);
                    const i64 then_block = fn.blocks.last_index();
                    if (!fn.blocks.push(MirBlock{}))
                        return frontend_error(FrontendError::TooManyItems, arm.span);
                    const i64 else_block = fn.blocks.last_index();
                    if (auto ok =
                            assign_mir_index(&case_block.term.then_block, then_block, arm.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok =
                            assign_mir_index(&case_block.term.else_block, else_block, arm.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    set_term_from_hir(&fn.blocks[then_block].term, arm.then_term, &arm_ctx);
                    set_term_from_hir(&fn.blocks[else_block].term, arm.else_term, &arm_ctx);
                } else {
                    set_term_from_hir(&case_block.term, arm.direct_term, &arm_ctx);
                }
                for (auto gi = ::rut::checked_loop_start(first_guard);
                     gi < range_int{arm.guards.len}.value();
                     ++gi) {
                    MirBlock& guard_block = fn.blocks[guard_index[ai.index()][gi.index()]];
                    const auto& guard = arm.guards[gi.index()];
                    auto cond = mir_value(guard.cond, module, &fn, &arm_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    guard_block.label = cont_label();
                    guard_block.term.kind = MirTerminatorKind::Branch;
                    guard_block.term.span = guard.span;
                    guard_block.term.cond = cond.value();
                    range_int<0, HirMatchArm::kMaxPreludeGuards> current_guard;
                    if (!current_guard.try_set(gi.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                    range_int<1, HirMatchArm::kMaxPreludeGuards> next_guard;
                    const i64 next_then =
                        next_guard.try_set((current_guard + range_constant<1>()).value()) &&
                                next_guard < arm.guards.len
                            ? guard_index[ai.index()][next_guard.index()]
                            : body_index[ai.index()];
                    if (auto ok =
                            assign_mir_index(&guard_block.term.then_block, next_then, guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok = assign_mir_index(&guard_block.term.else_block,
                                                   guard_fail_index[ai.index()][gi.index()],
                                                   guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    auto binding =
                        append_phase_binds(guard_block, arm, gi.value(), &arm_ctx, false);
                    if (!binding) return core::make_unexpected(binding.error());
                }
                if (has_body) {
                    MirBlock& body = fn.blocks[body_index[ai.index()]];
                    body.label = cont_label();
                    // Final-phase bindings and effects are part of the arm
                    // body entry.  A nested Decision evaluates its subject
                    // at that entry, so these actions must precede the child
                    // subject bind rather than being appended afterwards.
                    auto binding = append_body_final_binds(body, arm, &arm_ctx, false);
                    if (!binding) return core::make_unexpected(binding.error());
                    auto effects = set_arm_effects(&body, arm, &arm_ctx);
                    if (!effects) return core::make_unexpected(effects.error());
                    if (arm.body_kind == HirMatchArm::BodyKind::Decision) {
                        auto nested =
                            self(arm.decision_index, body_index[ai.index()], &arm_ctx, self);
                        if (!nested) return core::make_unexpected(nested.error());
                    } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        auto cond = mir_value(arm.cond, module, &fn, &arm_ctx);
                        if (!cond) return core::make_unexpected(cond.error());
                        body.term.kind = MirTerminatorKind::Branch;
                        body.term.span = arm.cond.span;
                        body.term.cond = cond.value();
                        const i64 then_block = fn.blocks.len;
                        if (!fn.blocks.push(MirBlock{}))
                            return frontend_error(FrontendError::TooManyItems, arm.span);
                        const i64 else_block = fn.blocks.len;
                        if (!fn.blocks.push(MirBlock{}))
                            return frontend_error(FrontendError::TooManyItems, arm.span);
                        if (auto ok = assign_mir_index(&body.term.then_block, then_block, arm.span);
                            !ok)
                            return core::make_unexpected(ok.error());
                        if (auto ok = assign_mir_index(&body.term.else_block, else_block, arm.span);
                            !ok)
                            return core::make_unexpected(ok.error());
                        set_term_from_hir(&fn.blocks[then_block].term, arm.then_term, &arm_ctx);
                        set_term_from_hir(&fn.blocks[else_block].term, arm.else_term, &arm_ctx);
                    } else {
                        set_term_from_hir(&body.term, arm.direct_term, &arm_ctx);
                    }
                }
            }
            return {};
        };
        if (fn.waits.len != 0 && source_route.assigns.len != 0)
            return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
        if (fn.waits.len != 0 && source_route.for_loops.len == 0) {
            if (source_route.control.kind != HirControlKind::Direct &&
                source_route.control.kind != HirControlKind::If &&
                source_route.control.kind != HirControlKind::Match) {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }

            struct RouteStep {
                enum class Kind : u8 { Guard, Wait };
                Kind kind;
                u32 index;
                Span span;
            };
            FixedVec<RouteStep, HirRoute::kMaxGuards + HirRoute::kMaxWaits> steps{};
            const auto guard_count = range_int{source_route.guards.len}.value();
            const auto wait_count = range_int{fn.waits.len}.value();
            for (range_int<0, HirRoute::kMaxGuards> gi; gi.value() < guard_count;) {
                const auto index = gi.to<decltype(RouteStep::index)>();
                if (!steps.push(
                        {RouteStep::Kind::Guard, index, source_route.guards[gi.index()].span}))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                const auto next = gi + range_constant<1>();
                if (next.value() == guard_count) break;
                if (!gi.try_set(next.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            for (range_int<0, HirRoute::kMaxWaits> wi; wi.value() < wait_count;) {
                const auto index = wi.to<decltype(RouteStep::index)>();
                if (!steps.push({RouteStep::Kind::Wait, index, fn.waits[wi.index()].span}))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                const auto next = wi + range_constant<1>();
                if (next.value() == wait_count) break;
                if (!wi.try_set(next.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            if (!sort_route_steps(steps, [](const auto& a, const auto& b) {
                    return a.span.start < b.span.start;
                }))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            const auto step_count = steps.len;
            const auto step_limit = range_int{step_count}.value();
            const auto terminal_index = step_count;
            BlockPlan plan;
            plan.advance(terminal_index, fn.span);
            const bool is_if = source_route.control.kind == HirControlKind::If;
            if (source_route.control.kind != HirControlKind::Match) plan.advance(1, fn.span);
            const auto then_index = is_if ? plan.take(1, fn.span) : BlockPlan::Index{};
            const auto else_index = is_if ? plan.take(1, fn.span) : BlockPlan::Index{};
            u32 match_arm_count = 0;
            u32 match_test_count = 0;
            u32 match_end_index = 0;
            bool has_terminal_decision_root = false;
            if (source_route.control.kind == HirControlKind::Match) {
                match_arm_count = source_route.control.match_arms.len;
                match_test_count = source_route.control.match_arms.last_index();
                const auto arm_limit = range_int{match_arm_count}.value();
                plan_match(plan, true);
                for (range_int<0, HirControl::kMaxMatchArms> ai; ai.value() < arm_limit;) {
                    has_terminal_decision_root |=
                        source_route.control.match_arms[ai.index()].body_kind ==
                        HirMatchArm::BodyKind::Decision;
                    const auto next = ai + range_constant<1>();
                    if (next.value() == arm_limit) break;
                    if (!ai.try_set(next.value()))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }
                if (has_terminal_decision_root) {
                    constexpr i64 kSentinel = 0xffffffff;
                    if (range_int{source_route.terminal_decisions.len}.value() >
                        HirRoute::kMaxTerminalDecisions)
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    struct DecisionDefs {
                        const HirExpr* defs[HirRoute::kMaxLocals]{};
                        bool present[HirRoute::kMaxLocals]{};
                    };
                    const auto same_def_metadata = [](const HirExpr& lhs, const HirExpr& rhs) {
                        if (lhs.generic_protocol_count > HirExpr::kMaxGenericProtocols ||
                            rhs.generic_protocol_count > HirExpr::kMaxGenericProtocols ||
                            lhs.tuple_len > kMaxTupleSlots || rhs.tuple_len > kMaxTupleSlots)
                            return false;
                        if (lhs.type != rhs.type || lhs.generic_index != rhs.generic_index ||
                            !lhs.associated_name.eq(rhs.associated_name) ||
                            lhs.is_json_encoded != rhs.is_json_encoded ||
                            lhs.generic_has_error_constraint != rhs.generic_has_error_constraint ||
                            lhs.generic_has_eq_constraint != rhs.generic_has_eq_constraint ||
                            lhs.generic_has_ord_constraint != rhs.generic_has_ord_constraint ||
                            lhs.generic_protocol_index != rhs.generic_protocol_index ||
                            lhs.generic_protocol_count != rhs.generic_protocol_count ||
                            lhs.variant_index != rhs.variant_index ||
                            lhs.struct_index != rhs.struct_index ||
                            lhs.shape_index != rhs.shape_index || lhs.tuple_len != rhs.tuple_len ||
                            lhs.error_struct_index != rhs.error_struct_index ||
                            lhs.error_variant_index != rhs.error_variant_index ||
                            lhs.is_wait_result != rhs.is_wait_result ||
                            lhs.wait_event_kind != rhs.wait_event_kind ||
                            lhs.wait_payload != rhs.wait_payload ||
                            lhs.wait_arm_mask != rhs.wait_arm_mask ||
                            lhs.wait_index != rhs.wait_index || lhs.may_nil != rhs.may_nil ||
                            lhs.may_error != rhs.may_error ||
                            lhs.has_int_range != rhs.has_int_range ||
                            (lhs.has_int_range && !ranges_equal(lhs.int_range, rhs.int_range)))
                            return false;
                        for (::safecpp::range_int<0> pi;
                             pi < range_int{lhs.generic_protocol_count}.value();
                             ++pi)
                            if (lhs.generic_protocol_indices[pi.index()] !=
                                rhs.generic_protocol_indices[pi.index()])
                                return false;
                        for (::safecpp::range_int<0> ti; ti < range_int{lhs.tuple_len}.value();
                             ++ti)
                            if (lhs.tuple_types[ti.index()] != rhs.tuple_types[ti.index()] ||
                                lhs.tuple_variant_indices[ti.index()] !=
                                    rhs.tuple_variant_indices[ti.index()] ||
                                lhs.tuple_struct_indices[ti.index()] !=
                                    rhs.tuple_struct_indices[ti.index()])
                                return false;
                        return true;
                    };
                    u8 colors[HirRoute::kMaxTerminalDecisions]{};
                    range_int<0, __int128_t{HirRoute::kMaxTerminalDecisions} + 1> visited;
                    range_int<0, 17> total_arms;
                    constexpr auto kMaxDecisionDepth = range_constant<3>();
                    using DecisionDepth = range_int<0, kMaxDecisionDepth.value() + 2>;
                    auto validate_node = [&](i64 index,
                                             i64 owner_wait,
                                             u8 owner_arm,
                                             DecisionDepth depth,
                                             const DecisionDefs& inherited_defs,
                                             auto&& self) -> bool {
                        if (index < 0 ||
                            index >= range_int{source_route.terminal_decisions.len}.value() ||
                            index >= range_int{HirRoute::kMaxTerminalDecisions}.value() ||
                            depth > kMaxDecisionDepth.value())
                            return false;
                        if (colors[index] == 1) return false;
                        if (colors[index] == 2) return false;
                        colors[index] = 1;
                        const auto& node = source_route.terminal_decisions[index];
                        if (!node.complete || node.owner_wait_index != owner_wait ||
                            node.owner_arm != owner_arm || depth != node.depth ||
                            node.subject_expr_index < 0 ||
                            node.subject_expr_index >= range_int{source_route.exprs.len}.value() ||
                            (node.kind == HirTerminalDecision::Kind::Match &&
                             (node.subject_local_expr_index < 0 ||
                              node.subject_local_expr_index >=
                                  range_int{source_route.exprs.len}.value())) ||
                            node.subject_ref_index < 0 ||
                            node.subject_ref_index >= range_int{HirRoute::kMaxLocals}.value() ||
                            node.arms.len == 0 ||
                            range_int{node.arms.len}.value() > HirTerminalDecision::kMaxArms ||
                            (node.kind != HirTerminalDecision::Kind::Match &&
                             node.kind != HirTerminalDecision::Kind::If)) {
                            return false;
                        }
                        if (!same_def_metadata(node.subject,
                                               source_route.exprs[node.subject_expr_index]))
                            return false;
                        range_int<1, __int128_t{HirTerminalDecision::kMaxArms} + 1> arm_count;
                        if (!arm_count.try_set(node.arms.len) ||
                            !total_arms.try_set((total_arms + arm_count).value()))
                            return false;
                        if (node.kind == HirTerminalDecision::Kind::If) {
                            if (node.arms.len != 2) return false;
                            if (!node.bind_value &&
                                (node.subject.type != HirTypeKind::Bool || node.subject.may_nil ||
                                 node.subject.may_error))
                                return false;
                        }
                        if (node.kind == HirTerminalDecision::Kind::Match) {
                            if (node.bind_value) return false;
                            const auto& pooled_subject =
                                source_route.exprs[node.subject_local_expr_index];
                            if (pooled_subject.kind != HirExprKind::LocalRef ||
                                range_int{pooled_subject.local_index}.value() !=
                                    node.subject_ref_index ||
                                !same_def_metadata(pooled_subject, node.subject))
                                return false;
                        }
                        range_int<0, 4097> subject_visits;
                        const auto subject_reads_are_dominated =
                            [&](const HirExpr& root,
                                auto&& walk,
                                ScopedReadDepth walk_depth = {}) -> bool {
                            if (!subject_visits.try_set(
                                    (subject_visits + range_constant<1>()).value()) ||
                                walk_depth > kScopedReadDepthLimit.value())
                                return false;
                            if (root.args.len > HirExpr::kMaxArgs ||
                                root.field_inits.len > HirExpr::kMaxFieldInits)
                                return false;
                            if (root.kind == HirExprKind::LocalRef) {
                                if (root.local_index >= HirRoute::kMaxLocals) return false;
                                if (inherited_defs.present[root.local_index])
                                    return inherited_defs.defs[root.local_index] != nullptr &&
                                           same_def_metadata(
                                               root, *inherited_defs.defs[root.local_index]);
                                for (::safecpp::range_int<0> li;
                                     li < range_int{source_route.locals.len}.value();
                                     ++li)
                                    if (source_route.locals[li.index()].ref_index ==
                                        root.local_index)
                                        return same_def_metadata(
                                            root, source_route.locals[li.index()].init);
                                return false;
                            }
                            const auto next_depth =
                                walk_depth.min(kScopedReadDepthLimit) + range_constant<1>();
                            if (root.lhs != nullptr && !walk(*root.lhs, walk, next_depth))
                                return false;
                            if (root.rhs != nullptr && !walk(*root.rhs, walk, next_depth))
                                return false;
                            for (::safecpp::range_int<0> arg;
                                 arg < range_int{root.args.len}.value();
                                 ++arg)
                                if (root.args[arg.index()] != nullptr &&
                                    !walk(*root.args[arg.index()], walk, next_depth))
                                    return false;
                            for (::safecpp::range_int<0> field;
                                 field < range_int{root.field_inits.len}.value();
                                 ++field)
                                if (root.field_inits[field.index()].value != nullptr &&
                                    !walk(*root.field_inits[field.index()].value, walk, next_depth))
                                    return false;
                            return true;
                        };
                        if (!subject_reads_are_dominated(node.subject, subject_reads_are_dominated))
                            return false;
                        constexpr i64 kLocalSentinel = 0xffffffff;
                        for (::safecpp::range_int<0> ai; ai < range_int{node.arms.len}.value();
                             ++ai) {
                            const auto& child = node.arms[ai.index()];
                            i64 previous_phase = 0;
                            bool first_bind = true;
                            DecisionDefs arm_defs = inherited_defs;
                            if (arm_defs.present[node.subject_ref_index]) {
                                return false;
                            }
                            arm_defs.present[node.subject_ref_index] = true;
                            arm_defs.defs[node.subject_ref_index] = &node.subject;
                            if (child.race_wait_index != owner_wait ||
                                child.race_logical_arm != owner_arm ||
                                child.guards.len > HirMatchArm::kMaxPreludeGuards ||
                                range_int{child.scoped_binds.len}.value() >
                                    HirMatchArm::kMaxScopedBinds ||
                                child.effect_expr_indices.len > HirMatchArm::kMaxEffects)
                                return false;
                            range_int<0, 4097> read_visits;
                            const auto read_is_dominated = [&](const HirExpr& root,
                                                               i64 phase,
                                                               i64 bind_limit,
                                                               auto&& walk,
                                                               ScopedReadDepth depth = {}) -> bool {
                                if (!read_visits.try_set(
                                        (read_visits + range_constant<1>()).value()) ||
                                    depth > kScopedReadDepthLimit.value())
                                    return false;
                                if (root.args.len > HirExpr::kMaxArgs ||
                                    root.field_inits.len > HirExpr::kMaxFieldInits)
                                    return false;
                                if (root.kind == HirExprKind::LocalRef) {
                                    if (root.local_index >= HirRoute::kMaxLocals) return false;
                                    if (arm_defs.present[root.local_index]) {
                                        return arm_defs.defs[root.local_index] != nullptr &&
                                               same_def_metadata(root,
                                                                 *arm_defs.defs[root.local_index]);
                                    }
                                    for (::safecpp::range_int<0> li;
                                         li < range_int{source_route.locals.len}.value();
                                         ++li)
                                        if (source_route.locals[li.index()].ref_index ==
                                            root.local_index)
                                            return same_def_metadata(
                                                root, source_route.locals[li.index()].init);
                                    return false;
                                }
                                const auto next_depth =
                                    depth.min(kScopedReadDepthLimit) + range_constant<1>();
                                if (root.lhs != nullptr &&
                                    !walk(*root.lhs, phase, bind_limit, walk, next_depth))
                                    return false;
                                if (root.rhs != nullptr &&
                                    !walk(*root.rhs, phase, bind_limit, walk, next_depth))
                                    return false;
                                for (::safecpp::range_int<0> arg;
                                     arg < range_int{root.args.len}.value();
                                     ++arg)
                                    if (root.args[arg.index()] != nullptr &&
                                        !walk(*root.args[arg.index()],
                                              phase,
                                              bind_limit,
                                              walk,
                                              next_depth))
                                        return false;
                                for (::safecpp::range_int<0> field;
                                     field < range_int{root.field_inits.len}.value();
                                     ++field)
                                    if (root.field_inits[field.index()].value != nullptr &&
                                        !walk(*root.field_inits[field.index()].value,
                                              phase,
                                              bind_limit,
                                              walk,
                                              next_depth))
                                        return false;
                                return true;
                            };
                            i64 source_previous_phase = 0;
                            bool source_first_bind = true;
                            bool source_owned[HirRoute::kMaxLocals]{};
                            for (range_int<0, HirMatchArm::kMaxScopedBinds> bi;
                                 bi < child.scoped_binds.len;) {
                                const auto& bind = child.scoped_binds[bi.index()];
                                if (bind.expr_index < 0 ||
                                    bind.expr_index >= range_int{source_route.exprs.len}.value() ||
                                    bind.ref_index == kLocalSentinel || bind.ref_index < 0 ||
                                    bind.ref_index >= range_int{HirRoute::kMaxLocals}.value() ||
                                    bind.phase < 0 ||
                                    bind.phase > range_int{child.guards.len}.value() ||
                                    (!source_first_bind && bind.phase < source_previous_phase) ||
                                    source_owned[bind.ref_index])
                                    return false;
                                source_first_bind = false;
                                source_previous_phase = bind.phase;
                                source_owned[bind.ref_index] = true;
                                if (!bi.try_set((bi + range_constant<1>()).value())) break;
                            }
                            for (range_int<0, HirMatchArm::kMaxPreludeGuards + 1> phase;;) {
                                range_int<0, HirMatchArm::kMaxScopedBinds + 1> bind_cursor;
                                while (bind_cursor < child.scoped_binds.len) {
                                    range_int<0, HirMatchArm::kMaxScopedBinds> bind_index;
                                    if (!bind_index.try_set(bind_cursor.value())) return false;
                                    const auto bi = bind_index.index();
                                    bind_cursor = bind_index + range_constant<1>();
                                    const auto& bind = child.scoped_binds[bi];
                                    if (bind.expr_index < 0 ||
                                        bind.expr_index >=
                                            range_int{source_route.exprs.len}.value() ||
                                        bind.ref_index == kLocalSentinel || bind.ref_index < 0 ||
                                        bind.ref_index >= range_int{HirRoute::kMaxLocals}.value() ||
                                        bind.phase < 0 ||
                                        bind.phase > range_int{child.guards.len}.value())
                                        return false;
                                    if (bind.phase != phase) continue;
                                    if ((!first_bind && bind.phase < previous_phase)) return false;
                                    first_bind = false;
                                    previous_phase = bind.phase;
                                    if (!read_is_dominated(source_route.exprs[bind.expr_index],
                                                           bind.phase,
                                                           bi,
                                                           read_is_dominated)) {
                                        return false;
                                    }
                                    if (arm_defs.present[bind.ref_index]) {
                                        return false;
                                    }
                                    arm_defs.present[bind.ref_index] = true;
                                    arm_defs.defs[bind.ref_index] =
                                        &source_route.exprs[bind.expr_index];
                                }
                                if (phase == child.guards.len) break;
                                range_int<0, HirMatchArm::kMaxPreludeGuards> guard_index;
                                if (!guard_index.try_set(phase.value())) return false;
                                const auto gi = guard_index.index();
                                phase = guard_index + range_constant<1>();
                                const auto& guard = child.guards[gi];
                                const bool expr_empty =
                                    guard.success_bind_expr_index == kLocalSentinel;
                                const bool ref_empty =
                                    guard.success_bind_ref_index == kLocalSentinel;
                                if (expr_empty != ref_empty ||
                                    (!expr_empty &&
                                     (guard.success_bind_expr_index < 0 ||
                                      guard.success_bind_expr_index >=
                                          range_int{source_route.exprs.len}.value() ||
                                      guard.success_bind_ref_index < 0 ||
                                      guard.success_bind_ref_index >=
                                          range_int{HirRoute::kMaxLocals}.value())))
                                    return false;
                                if (!read_is_dominated(
                                        guard.cond, gi, child.scoped_binds.len, read_is_dominated))
                                    return false;
                                if (!expr_empty) {
                                    if (arm_defs.present[guard.success_bind_ref_index])
                                        return false;
                                    const HirExpr& success =
                                        source_route.exprs[guard.success_bind_expr_index];
                                    if (guard.cond.type != HirTypeKind::Bool ||
                                        guard.cond.may_nil || guard.cond.may_error)
                                        return false;
                                    const HirExpr* success_carrier = nullptr;
                                    if (guard.cond.kind == HirExprKind::HasValue) {
                                        if (guard.cond.lhs == nullptr ||
                                            guard.cond.lhs->kind != HirExprKind::LocalRef ||
                                            success.kind != HirExprKind::ValueOf ||
                                            success.lhs == nullptr ||
                                            success.lhs->kind != HirExprKind::LocalRef ||
                                            guard.cond.lhs->local_index != success.lhs->local_index)
                                            return false;
                                        success_carrier = success.lhs;
                                    } else if (!(guard.cond.kind == HirExprKind::BoolLit &&
                                                 guard.cond.bool_value &&
                                                 success.kind == HirExprKind::LocalRef)) {
                                        return false;
                                    } else {
                                        success_carrier = &success;
                                    }
                                    if (success_carrier == nullptr ||
                                        success_carrier->local_index >= HirRoute::kMaxLocals ||
                                        !arm_defs.present[success_carrier->local_index] ||
                                        !same_def_metadata(
                                            *success_carrier,
                                            *arm_defs.defs[success_carrier->local_index]))
                                        return false;
                                    if (guard.cond.kind == HirExprKind::HasValue &&
                                        !same_def_metadata(
                                            *guard.cond.lhs,
                                            *arm_defs.defs[success_carrier->local_index]))
                                        return false;
                                    if (success.kind == HirExprKind::ValueOf &&
                                        range_int{success.error_variant_index}.value() != kSentinel)
                                        return false;
                                    arm_defs.present[guard.success_bind_ref_index] = true;
                                    arm_defs.defs[guard.success_bind_ref_index] = &success;
                                }
                            }
                            for (::safecpp::range_int<0> ei;
                                 ei < range_int{child.effect_expr_indices.len}.value();
                                 ++ei)
                                if (child.effect_expr_indices[ei.index()] >=
                                        range_int{source_route.exprs.len}.value() ||
                                    !read_is_dominated(
                                        source_route.exprs[child.effect_expr_indices[ei.index()]],
                                        child.guards.len,
                                        child.scoped_binds.len,
                                        read_is_dominated))
                                    return false;
                            const auto term_refs_valid = [&](const HirTerminator& term) {
                                if (term.source_kind == HirTerminatorSourceKind::LocalRef &&
                                    (term.local_ref_index >= HirRoute::kMaxLocals ||
                                     !arm_defs.present[term.local_ref_index]))
                                    return false;
                                if (range_int{term.response_body_local_index}.value() !=
                                        kSentinel &&
                                    (term.response_body_local_index >= HirRoute::kMaxLocals ||
                                     !arm_defs.present[term.response_body_local_index]))
                                    return false;
                                if (range_int{term.forward_path_expr_index}.value() != kSentinel &&
                                    (term.forward_path_expr_index >= source_route.exprs.len ||
                                     !read_is_dominated(
                                         source_route.exprs[term.forward_path_expr_index],
                                         child.guards.len,
                                         child.scoped_binds.len,
                                         read_is_dominated)))
                                    return false;
                                if (range_int{term.forward_body_expr_index}.value() != kSentinel &&
                                    (term.forward_body_expr_index >= source_route.exprs.len ||
                                     !read_is_dominated(
                                         source_route.exprs[term.forward_body_expr_index],
                                         child.guards.len,
                                         child.scoped_binds.len,
                                         read_is_dominated)))
                                    return false;
                                if (range_int{term.forward_hash_expr_index}.value() != kSentinel &&
                                    (term.forward_hash_expr_index >= source_route.exprs.len ||
                                     !read_is_dominated(
                                         source_route.exprs[term.forward_hash_expr_index],
                                         child.guards.len,
                                         child.scoped_binds.len,
                                         read_is_dominated)))
                                    return false;
                                return term.response_headers.len <= HirTerminator::kMaxHeaders &&
                                       term.forward_set_headers.len <= HirTerminator::kMaxHeaders;
                            };
                            if (child.body_kind == HirMatchArm::BodyKind::Direct &&
                                !term_refs_valid(child.direct_term))
                                return false;
                            if (child.body_kind == HirMatchArm::BodyKind::If &&
                                !read_is_dominated(child.cond,
                                                   child.guards.len,
                                                   child.scoped_binds.len,
                                                   read_is_dominated))
                                return false;
                            if (child.body_kind == HirMatchArm::BodyKind::If &&
                                (!term_refs_valid(child.then_term) ||
                                 !term_refs_valid(child.else_term)))
                                return false;
                            if (child.body_kind == HirMatchArm::BodyKind::Decision) {
                                if (child.decision_index == kSentinel ||
                                    child.decision_index >= HirRoute::kMaxTerminalDecisions)
                                    return false;
                                const DecisionDefs child_defs = arm_defs;
                                if (!self(child.decision_index,
                                          owner_wait,
                                          owner_arm,
                                          depth.min(kMaxDecisionDepth) + range_constant<1>(),
                                          child_defs,
                                          self))
                                    return false;
                            } else if (child.body_kind != HirMatchArm::BodyKind::Direct &&
                                       child.body_kind != HirMatchArm::BodyKind::If) {
                                return false;
                            }
                        }
                        if (!visited.try_set((visited + range_constant<1>()).value())) return false;
                        colors[index] = 2;
                        return true;
                    };
                    for (::safecpp::range_int<0> ai; ai < range_int{match_arm_count}.value();
                         ++ai) {
                        const auto& root = source_route.control.match_arms[ai.index()];
                        if (root.body_kind != HirMatchArm::BodyKind::Decision) continue;
                        DecisionDefs root_defs{};
                        for (::safecpp::range_int<0> local;
                             local < range_int{source_route.locals.len}.value();
                             ++local) {
                            const i64 ref = source_route.locals[local.index()].ref_index;
                            if (ref < 0 || ref >= range_int{HirRoute::kMaxLocals}.value() ||
                                root_defs.present[ref])
                                return frontend_error(FrontendError::UnsupportedSyntax, root.span);
                            root_defs.present[ref] = true;
                            root_defs.defs[ref] = &source_route.locals[local.index()].init;
                        }
                        for (::safecpp::range_int<0> bind;
                             bind < range_int{root.scoped_binds.len}.value();
                             ++bind) {
                            const auto& scoped = root.scoped_binds[bind.index()];
                            if (scoped.expr_index < 0 ||
                                scoped.expr_index >= range_int{source_route.exprs.len}.value() ||
                                scoped.ref_index < 0 ||
                                scoped.ref_index >= range_int{HirRoute::kMaxLocals}.value() ||
                                root_defs.present[scoped.ref_index])
                                return frontend_error(FrontendError::UnsupportedSyntax, root.span);
                            root_defs.present[scoped.ref_index] = true;
                            root_defs.defs[scoped.ref_index] =
                                &source_route.exprs[scoped.expr_index];
                        }
                        for (::safecpp::range_int<0> guard;
                             guard < range_int{root.guards.len}.value();
                             ++guard) {
                            const auto& success = root.guards[guard.index()];
                            if (success.success_bind_ref_index == kSentinel) continue;
                            if (success.success_bind_expr_index < 0 ||
                                success.success_bind_expr_index >=
                                    range_int{source_route.exprs.len}.value() ||
                                success.success_bind_ref_index < 0 ||
                                success.success_bind_ref_index >=
                                    range_int{HirRoute::kMaxLocals}.value() ||
                                root_defs.present[success.success_bind_ref_index])
                                return frontend_error(FrontendError::UnsupportedSyntax, root.span);
                            root_defs.present[success.success_bind_ref_index] = true;
                            root_defs.defs[success.success_bind_ref_index] =
                                &source_route.exprs[success.success_bind_expr_index];
                        }
                        if (root.decision_index < 0 ||
                            root.decision_index >=
                                range_int{source_route.terminal_decisions.len}.value() ||
                            !validate_node(root.decision_index,
                                           root.race_wait_index,
                                           root.race_logical_arm,
                                           range_constant<0>(),
                                           root_defs,
                                           validate_node)) {
                            return frontend_error(FrontendError::UnsupportedSyntax, root.span);
                        }
                    }
                    if (visited != source_route.terminal_decisions.len) {
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    }
                    auto count_extra = [&](i64 index, auto&& self) -> bool {
                        if (index < 0 ||
                            index >= range_int{source_route.terminal_decisions.len}.value())
                            return false;
                        const auto& node = source_route.terminal_decisions[index];
                        checked_index_range<HirTerminalDecision::kMaxArms> arm_slots;
                        if (!checked_index_range<HirTerminalDecision::kMaxArms>::try_make(
                                node.arms.len, &arm_slots))
                            return false;
                        // The entry block already hosts the first non-wildcard test.
                        bool first = true;
                        bool wildcard = false;
                        for (const auto arm_slot : arm_slots) {
                            const auto& child = node.arms[arm_slot.index()];
                            checked_index_range<HirMatchArm::kMaxPreludeGuards> guard_slots;
                            if (!checked_index_range<HirMatchArm::kMaxPreludeGuards>::try_make(
                                    child.guards.len, &guard_slots))
                                return false;
                            if (child.is_wildcard)
                                wildcard = true;
                            else if (first)
                                first = false;
                            else
                                plan.advance(1, child.span);
                            plan.advance(1, child.span);
                            if (child.has_arm_guard || child.guards.len != 0 ||
                                child.body_kind == HirMatchArm::BodyKind::Decision) {
                                plan.advance(1, child.span);
                                if (child.has_arm_guard)
                                    plan.advance(child.guards.len, child.span);
                                else if (child.guards.len > 0)
                                    plan.advance(child.guards.last_index(), child.span);
                            }
                            for (const auto guard_slot : guard_slots) {
                                const auto& guard = child.guards[guard_slot.index()];
                                plan.advance(guard_fail_block_count(guard), guard.span);
                            }
                            if (child.body_kind == HirMatchArm::BodyKind::If)
                                plan.advance(2, child.span);
                            if (child.body_kind == HirMatchArm::BodyKind::Decision)
                                if (!self(child.decision_index, self)) return false;
                        }
                        if (!wildcard) plan.advance(1, node.span);
                        return true;
                    };
                    checked_index_range<HirControl::kMaxMatchArms> root_slots;
                    if (!checked_index_range<HirControl::kMaxMatchArms>::try_make(match_arm_count,
                                                                                  &root_slots))
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    for (const auto root_slot : root_slots) {
                        const auto& root = source_route.control.match_arms[root_slot.index()];
                        if (root.body_kind == HirMatchArm::BodyKind::Decision)
                            if (!count_extra(root.decision_index, count_extra))
                                return frontend_error(FrontendError::UnsupportedSyntax, root.span);
                    }
                }
                match_end_index = plan.count.to<decltype(match_end_index)>();
            }
            u32 guard_fail_index[HirRoute::kMaxGuards]{};
            using StepIndex = range_int<0, HirRoute::kMaxGuards + HirRoute::kMaxWaits>;
            for (StepIndex si; si.value() < step_limit;) {
                const auto step_index = si.index();
                if (steps[step_index].kind == RouteStep::Kind::Guard) {
                    const auto gi = steps[step_index].index;
                    guard_fail_index[gi] = plan.take(
                        guard_fail_block_count(source_route.guards[gi]), steps[step_index].span);
                }
                const auto next = si + range_constant<1>();
                if (next.value() == step_limit) break;
                if (!si.try_set(next.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            if (plan.failed) return frontend_error(FrontendError::TooManyItems, plan.failure_span);
            range_int<0, MirFunction::kMaxWaits + 1> wait_ordinal;
            fn.has_explicit_resume_blocks = true;
            fn.state_zero_enters_entry = true;
            fn.resume_blocks[0] = 0;
            for (StepIndex si; si.value() < step_limit;) {
                MirBlock step_block{};
                const auto step_index = si.index();
                step_block.label = step_index == 0 ? entry_label() : cont_label();
                BlockPlan::Index next_index;
                const auto next = si + range_constant<1>();
                if (!next.to(&next_index))
                    return frontend_error(FrontendError::TooManyItems, steps[step_index].span);
                if (steps[step_index].kind == RouteStep::Kind::Guard) {
                    const auto& guard = source_route.guards[steps[step_index].index];
                    step_block.term.kind = MirTerminatorKind::Branch;
                    step_block.term.span = guard.span;
                    auto cond = mir_value(guard.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    step_block.term.cond = cond.value();
                    step_block.term.then_block = next_index;
                    step_block.term.else_block = guard_fail_index[steps[step_index].index];
                } else {
                    const auto& wait = fn.waits[steps[step_index].index];
                    if (!wait_ordinal.try_set((wait_ordinal + range_constant<1>()).value()))
                        return frontend_error(FrontendError::TooManyItems, wait.span);
                    step_block.term.kind = wait.kind == WaitKind::HttpRace
                                               ? MirTerminatorKind::YieldHttpRace
                                               : MirTerminatorKind::YieldTimer;
                    step_block.term.span = wait.span;
                    step_block.term.yield_event_kind = wait.event_kind;
                    step_block.term.yield_ms = wait.ms;
                    step_block.term.yield_arm_mask = wait.arm_mask;
                    step_block.term.yield_next_state = wait_ordinal.to<u16>();
                    if (wait.kind == WaitKind::HttpRace) {
                        if (wait.arm_count != 2)
                            return frontend_error(FrontendError::UnsupportedSyntax, wait.span);
                        step_block.term.yield_wait_index = steps[step_index].index;
                        bool has_http = false;
                        for (const auto arm : ::safecpp::checked_index_range<2>::constant<2>()) {
                            const auto& source_arm =
                                source_route.waits[steps[step_index].index].arms[arm.index()];
                            if (source_arm.kind == WaitArmKind::Timer) {
                                if (source_arm.payload == 0 || source_arm.payload > 60000)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          wait.span);
                                continue;
                            }
                            if (source_arm.kind != WaitArmKind::HttpCall ||
                                source_arm.policy_expr_index < 0 ||
                                source_arm.policy_expr_index >=
                                    range_int{source_route.exprs.len}.value() ||
                                source_arm.request_expr_index < 0 ||
                                source_arm.request_expr_index >=
                                    range_int{source_route.exprs.len}.value() ||
                                source_arm.timeout_expr_index < 0 ||
                                source_arm.timeout_expr_index >=
                                    range_int{source_route.exprs.len}.value())
                                return frontend_error(FrontendError::UnsupportedSyntax, wait.span);
                            has_http = true;
                            const i64 indices[3] = {source_arm.policy_expr_index,
                                                    source_arm.request_expr_index,
                                                    source_arm.timeout_expr_index};
                            const HirExpr& policy_expr = source_route.exprs[indices[0]];
                            const HirExpr& request_expr = source_route.exprs[indices[1]];
                            const HirExpr& timeout_expr = source_route.exprs[indices[2]];
                            if (policy_expr.type != HirTypeKind::Str || policy_expr.may_nil ||
                                policy_expr.may_error || request_expr.type != HirTypeKind::Json ||
                                request_expr.may_nil || request_expr.may_error ||
                                timeout_expr.type != HirTypeKind::I32 || timeout_expr.may_nil ||
                                timeout_expr.may_error)
                                return frontend_error(FrontendError::UnsupportedSyntax, wait.span);
                            MirValue* outputs[3] = {nullptr, nullptr, nullptr};
                            i64 output_indices[3]{};
                            for (const auto value :
                                 ::safecpp::checked_index_range<3>::constant<3>()) {
                                auto materialized = mir_value(
                                    source_route.exprs[indices[value.index()]], module, &fn);
                                if (!materialized)
                                    return core::make_unexpected(materialized.error());
                                output_indices[value.index()] = fn.values.len;
                                if (!fn.values.push(materialized.value()))
                                    return frontend_error(FrontendError::TooManyItems, wait.span);
                                outputs[value.index()] = &fn.values.back();
                            }
                            HttpsEndpoint policy_endpoint;
                            if (outputs[0]->type != MirTypeKind::Str ||
                                outputs[1]->type != MirTypeKind::Str ||
                                outputs[0]->kind != MirValueKind::StrConst ||
                                !http_call_policy(outputs[0]->str_value, policy_endpoint) ||
                                outputs[2]->type != MirTypeKind::I32 ||
                                outputs[2]->kind != MirValueKind::IntConst ||
                                outputs[2]->int_value < 1 || outputs[2]->int_value > 60000)
                                return frontend_error(FrontendError::UnsupportedSyntax, wait.span);
                            auto& materialized_arm =
                                fn.waits[steps[step_index].index].arms[arm.index()];
                            materialized_arm.policy_value_index = output_indices[0];
                            materialized_arm.request_value_index = output_indices[1];
                            materialized_arm.timeout_value_index = output_indices[2];
                        }
                        if (!has_http)
                            return frontend_error(FrontendError::UnsupportedSyntax, wait.span);
                    }
                    wait_ordinal.at(fn.resume_blocks) = next_index;
                }
                if (!fn.blocks.push(step_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                if (next.value() == step_limit) break;
                if (!si.try_set(next.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }
            if (wait_ordinal != wait_count)
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);

            MirBlock terminal_block{};
            terminal_block.label = cont_label();
            if (source_route.control.kind == HirControlKind::Direct) {
                set_term_from_hir(&terminal_block.term, source_route.control.direct_term);
                if (!fn.blocks.push(terminal_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            } else if (source_route.control.kind == HirControlKind::If) {
                terminal_block.term.kind = MirTerminatorKind::Branch;
                terminal_block.term.span = source_route.control.cond.span;
                auto cond = mir_value(source_route.control.cond, module, &fn);
                if (!cond) return core::make_unexpected(cond.error());
                terminal_block.term.cond = cond.value();
                terminal_block.term.then_block = then_index;
                terminal_block.term.else_block = else_index;
                if (!fn.blocks.push(terminal_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                MirBlock then_block{};
                then_block.label = then_label();
                set_term_from_hir(&then_block.term, source_route.control.then_term);
                if (!fn.blocks.push(then_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                MirBlock else_block{};
                else_block.label = else_label();
                set_term_from_hir(&else_block.term, source_route.control.else_term);
                if (!fn.blocks.push(else_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            } else if (source_route.control.kind == HirControlKind::Match) {
                if (has_terminal_decision_root) {
                    auto subject = mir_value(source_route.control.match_expr, module, &fn);
                    if (!subject) return core::make_unexpected(subject.error());
                    for (::safecpp::range_int<0> ai; ai < range_int{match_test_count}.value();
                         ++ai) {
                        MirBlock test_block{};
                        test_block.label = ai == 0 ? cont_label() : match_test_label();
                        const auto& arm = source_route.control.match_arms[ai.index()];
                        auto pattern = mir_value(arm.pattern, module, &fn);
                        if (!pattern) return core::make_unexpected(pattern.error());
                        test_block.term.kind = MirTerminatorKind::Branch;
                        test_block.term.use_cmp = true;
                        test_block.term.span = arm.span;
                        test_block.term.lhs = subject.value();
                        test_block.term.rhs = pattern.value();
                        test_block.term.then_block = match_arm_block_index[ai.index()];
                        test_block.term.else_block = match_fallback[ai.index()];
                        if (!fn.blocks.push(test_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    }
                    for (::safecpp::range_int<0> ai; ai < range_int{match_arm_count}.value();
                         ++ai) {
                        const auto& arm = source_route.control.match_arms[ai.index()];
                        MirBlock case_block{};
                        case_block.label =
                            arm.is_wildcard ? match_default_label() : match_case_label();
                        if (match_test_count == 0 && ai == 0 &&
                            hir_requires_ordered_evaluation(source_route.control.match_expr)) {
                            if (!fn.values.push(subject.value()))
                                return frontend_error(FrontendError::OutOfMemory,
                                                      source_route.control.match_expr.span);
                            if (!case_block.effects.push({fn.values.last_index(),
                                                          source_route.control.match_expr.span,
                                                          false}))
                                return frontend_error(FrontendError::TooManyItems,
                                                      source_route.control.match_expr.span);
                        }
                        if (arm.has_arm_guard) {
                            auto cond = mir_value(arm.arm_guard, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            case_block.term.kind = MirTerminatorKind::Branch;
                            case_block.term.span = arm.arm_guard.span;
                            case_block.term.cond = cond.value();
                            case_block.term.then_block = arm.guards.len != 0
                                                             ? match_arm_guard_index[ai.index()][0]
                                                             : match_arm_body_index[ai.index()];
                            case_block.term.else_block = match_arm_body_index[ai.index()];
                            if (ai < range_int{match_test_count}.index()) {
                                range_int<0, HirControl::kMaxMatchArms - 1> index;
                                if (!index.try_set(ai.value()))
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          arm.span);
                                case_block.term.else_block =
                                    match_arm_block_index[(index + range_constant<1>()).index()];
                            }
                        } else if (arm.guards.len != 0) {
                            auto cond = mir_value(arm.guards[0].cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            case_block.term.kind = MirTerminatorKind::Branch;
                            case_block.term.span = arm.guards[0].span;
                            case_block.term.cond = cond.value();
                            case_block.term.then_block = arm.guards.len > 1
                                                             ? match_arm_guard_index[ai.index()][1]
                                                             : match_arm_body_index[ai.index()];
                            case_block.term.else_block = match_arm_guard_fail_index[ai.index()][0];
                        } else if (arm.body_kind == HirMatchArm::BodyKind::Decision) {
                            case_block.term.kind = MirTerminatorKind::Jump;
                            case_block.term.then_block = match_arm_body_index[ai.index()];
                        } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            auto cond = mir_value(arm.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            case_block.term.kind = MirTerminatorKind::Branch;
                            case_block.term.span = arm.cond.span;
                            case_block.term.cond = cond.value();
                            case_block.term.then_block = match_arm_then_index[ai.index()];
                            case_block.term.else_block = match_arm_else_index[ai.index()];
                        } else {
                            set_term_from_hir(&case_block.term, arm.direct_term);
                        }
                        const bool has_body = arm.guards.len != 0 || arm.has_arm_guard ||
                                              arm.body_kind == HirMatchArm::BodyKind::Decision;
                        auto case_binding = append_case_phase0(case_block, arm);
                        if (!case_binding) return core::make_unexpected(case_binding.error());
                        if (!has_body && !arm.has_arm_guard) {
                            auto effects = set_arm_effects(&case_block, arm);
                            if (!effects) return core::make_unexpected(effects.error());
                        }
                        if (!fn.blocks.push(case_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        auto guard_blocks =
                            emit_match_prelude_guard_blocks(arm,
                                                            ai.value(),
                                                            match_arm_guard_index,
                                                            match_arm_guard_fail_index,
                                                            match_arm_body_index);
                        if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                        if (has_body) {
                            MirBlock body_block{};
                            body_block.label = cont_label();
                            if (arm.body_kind == HirMatchArm::BodyKind::Decision) {
                                // The shared decision emitter fills this block after all
                                // root arm prefixes have been laid out.
                            } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                body_block.term.kind = MirTerminatorKind::Branch;
                                body_block.term.span = arm.cond.span;
                                auto cond = mir_value(arm.cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                body_block.term.cond = cond.value();
                                body_block.term.then_block = match_arm_then_index[ai.index()];
                                body_block.term.else_block = match_arm_else_index[ai.index()];
                            } else {
                                set_term_from_hir(&body_block.term, arm.direct_term);
                            }
                            auto binding = append_body_final_binds(body_block, arm);
                            if (!binding) return core::make_unexpected(binding.error());
                            auto effects = set_arm_effects(&body_block, arm);
                            if (!effects) return core::make_unexpected(effects.error());
                            if (!fn.blocks.push(body_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            for (range_int<0, HirMatchArm::kMaxPreludeGuards> gi;
                                 gi < arm.guards.len;) {
                                auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                                if (!emitted) return core::make_unexpected(emitted.error());
                                if (!gi.try_set((gi + range_constant<1>()).value())) break;
                            }
                        }
                        if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            MirBlock then_block{};
                            then_block.label = then_label();
                            set_term_from_hir(&then_block.term, arm.then_term);
                            if (!fn.blocks.push(then_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            MirBlock else_block{};
                            else_block.label = else_label();
                            set_term_from_hir(&else_block.term, arm.else_term);
                            if (!fn.blocks.push(else_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                        }
                    }
                    for (::safecpp::range_int<0> ai; ai < range_int{match_arm_count}.value();
                         ++ai) {
                        const auto& arm = source_route.control.match_arms[ai.index()];
                        if (arm.body_kind != HirMatchArm::BodyKind::Decision) continue;
                        auto emitted = emit_decision_node(arm.decision_index,
                                                          match_arm_body_index[ai.index()],
                                                          nullptr,
                                                          emit_decision_node);
                        if (!emitted) return core::make_unexpected(emitted.error());
                    }
                    if (fn.blocks.len != match_end_index) {
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    }
                } else {
                    auto subject = mir_value(source_route.control.match_expr, module, &fn);
                    if (!subject) return core::make_unexpected(subject.error());
                    auto arm_fallthrough_target = [&](i64 ai) -> FrontendResult<i64> {
                        if (ai < range_int{match_test_count}.index()) return match_fallback[ai];
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              source_route.control.match_arms[ai].span);
                    };
                    if (match_test_count == 0) {
                        MirBlock case_block{};
                        const auto& arm = source_route.control.match_arms[0];
                        case_block.label =
                            arm.is_wildcard ? match_default_label() : match_case_label();
                        if (hir_requires_ordered_evaluation(source_route.control.match_expr)) {
                            if (!fn.values.push(subject.value()))
                                return frontend_error(FrontendError::OutOfMemory,
                                                      source_route.control.match_expr.span);
                            if (!case_block.effects.push({fn.values.last_index(),
                                                          source_route.control.match_expr.span,
                                                          false}))
                                return frontend_error(FrontendError::TooManyItems,
                                                      source_route.control.match_expr.span);
                        }
                        if (arm.has_arm_guard) {
                            auto guarded = set_match_arm_guard_branch(
                                case_block,
                                arm,
                                match_arm_guard_index[0][0],
                                match_arm_body_index[0],
                                [&] { return arm_fallthrough_target(0); });
                            if (!guarded) return core::make_unexpected(guarded.error());
                        } else if (arm.guards.len != 0) {
                            auto cond = mir_value(arm.guards[0].cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            case_block.term.kind = MirTerminatorKind::Branch;
                            case_block.term.span = arm.guards[0].span;
                            case_block.term.cond = cond.value();
                            case_block.term.then_block = arm.guards.len > 1
                                                             ? match_arm_guard_index[0][1]
                                                             : match_arm_body_index[0];
                            case_block.term.else_block = match_arm_guard_fail_index[0][0];
                        } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            case_block.term.kind = MirTerminatorKind::Branch;
                            case_block.term.span = arm.cond.span;
                            auto cond = mir_value(arm.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            case_block.term.cond = cond.value();
                            case_block.term.then_block = match_arm_then_index[0];
                            case_block.term.else_block = match_arm_else_index[0];
                        } else {
                            set_term_from_hir(&case_block.term, arm.direct_term);
                        }
                        auto binding = append_case_phase0(case_block, arm);
                        if (!binding) return core::make_unexpected(binding.error());
                        if (!arm.has_arm_guard && arm.guards.len == 0) {
                            auto effects = set_arm_effects(&case_block, arm);
                            if (!effects) return core::make_unexpected(effects.error());
                        }
                        if (!fn.blocks.push(case_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        auto guard_blocks =
                            emit_match_prelude_guard_blocks(arm,
                                                            0,
                                                            match_arm_guard_index,
                                                            match_arm_guard_fail_index,
                                                            match_arm_body_index);
                        if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                        if (arm.guards.len != 0 || arm.has_arm_guard) {
                            MirBlock body_block{};
                            body_block.label = cont_label();
                            if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                body_block.term.kind = MirTerminatorKind::Branch;
                                body_block.term.span = arm.cond.span;
                                auto cond = mir_value(arm.cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                body_block.term.cond = cond.value();
                                body_block.term.then_block = match_arm_then_index[0];
                                body_block.term.else_block = match_arm_else_index[0];
                            } else {
                                set_term_from_hir(&body_block.term, arm.direct_term);
                            }
                            auto binding = append_phase_binds(body_block, arm, arm.guards.len);
                            if (!binding) return core::make_unexpected(binding.error());
                            auto effects = set_arm_effects(&body_block, arm);
                            if (!effects) return core::make_unexpected(effects.error());
                            if (!fn.blocks.push(body_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < arm.guards.len;
                                 ++gi) {
                                auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                                if (!emitted) return core::make_unexpected(emitted.error());
                            }
                        }
                        if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            MirBlock then_block{};
                            then_block.label = then_label();
                            set_term_from_hir(&then_block.term, arm.then_term);
                            if (!fn.blocks.push(then_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            MirBlock else_block{};
                            else_block.label = else_label();
                            set_term_from_hir(&else_block.term, arm.else_term);
                            if (!fn.blocks.push(else_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                        }
                    } else {
                        for (::safecpp::range_int<0> ai; ai < range_int{match_test_count}.value();
                             ++ai) {
                            MirBlock test_block{};
                            test_block.label = ai == 0 ? cont_label() : match_test_label();
                            const auto& arm = source_route.control.match_arms[ai.index()];
                            auto arm_pattern = mir_value(arm.pattern, module, &fn);
                            if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                            test_block.term.kind = MirTerminatorKind::Branch;
                            test_block.term.use_cmp = true;
                            test_block.term.span = arm.span;
                            test_block.term.lhs = subject.value();
                            test_block.term.rhs = arm_pattern.value();
                            test_block.term.then_block = match_arm_block_index[ai.index()];
                            test_block.term.else_block = match_fallback[ai.index()];
                            if (!fn.blocks.push(test_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                        }

                        range_int<0, HirControl::kMaxMatchArms + 1> arm_cursor;
                        while (arm_cursor < match_arm_count) {
                            range_int<0, HirControl::kMaxMatchArms> arm_slot_index;
                            if (!arm_slot_index.try_set(arm_cursor.value()))
                                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                            const auto ai = arm_slot_index.index();
                            arm_cursor = arm_slot_index + range_constant<1>();
                            MirBlock case_block{};
                            const auto& arm = source_route.control.match_arms[ai];
                            case_block.label =
                                arm.is_wildcard ? match_default_label() : match_case_label();
                            if (arm.has_arm_guard) {
                                auto guarded = set_match_arm_guard_branch(
                                    case_block,
                                    arm,
                                    match_arm_guard_index[ai][0],
                                    match_arm_body_index[ai],
                                    [&] { return arm_fallthrough_target(ai); });
                                if (!guarded) return core::make_unexpected(guarded.error());
                            } else if (arm.guards.len != 0) {
                                auto cond = mir_value(arm.guards[0].cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                case_block.term.kind = MirTerminatorKind::Branch;
                                case_block.term.span = arm.guards[0].span;
                                case_block.term.cond = cond.value();
                                case_block.term.then_block = arm.guards.len > 1
                                                                 ? match_arm_guard_index[ai][1]
                                                                 : match_arm_body_index[ai];
                                case_block.term.else_block = match_arm_guard_fail_index[ai][0];
                            } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                case_block.term.kind = MirTerminatorKind::Branch;
                                case_block.term.span = arm.cond.span;
                                auto cond = mir_value(arm.cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                case_block.term.cond = cond.value();
                                case_block.term.then_block = match_arm_then_index[ai];
                                case_block.term.else_block = match_arm_else_index[ai];
                            } else {
                                set_term_from_hir(&case_block.term, arm.direct_term);
                            }
                            auto binding = append_case_phase0(case_block, arm);
                            if (!binding) return core::make_unexpected(binding.error());
                            if (!arm.has_arm_guard && arm.guards.len == 0) {
                                auto effects = set_arm_effects(&case_block, arm);
                                if (!effects) return core::make_unexpected(effects.error());
                            }
                            if (!fn.blocks.push(case_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            auto guard_blocks =
                                emit_match_prelude_guard_blocks(arm,
                                                                ai,
                                                                match_arm_guard_index,
                                                                match_arm_guard_fail_index,
                                                                match_arm_body_index);
                            if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                            if (arm.guards.len != 0 || arm.has_arm_guard) {
                                MirBlock body_block{};
                                body_block.label = cont_label();
                                if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                    body_block.term.kind = MirTerminatorKind::Branch;
                                    body_block.term.span = arm.cond.span;
                                    auto cond = mir_value(arm.cond, module, &fn);
                                    if (!cond) return core::make_unexpected(cond.error());
                                    body_block.term.cond = cond.value();
                                    body_block.term.then_block = match_arm_then_index[ai];
                                    body_block.term.else_block = match_arm_else_index[ai];
                                } else {
                                    set_term_from_hir(&body_block.term, arm.direct_term);
                                }
                                auto binding = append_phase_binds(body_block, arm, arm.guards.len);
                                if (!binding) return core::make_unexpected(binding.error());
                                auto effects = set_arm_effects(&body_block, arm);
                                if (!effects) return core::make_unexpected(effects.error());
                                if (!fn.blocks.push(body_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                                for (::safecpp::range_int<0> gi;
                                     gi < range_int{arm.guards.len}.value();
                                     ++gi) {
                                    auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                                    if (!emitted) return core::make_unexpected(emitted.error());
                                }
                            }
                            if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                MirBlock then_block{};
                                then_block.label = then_label();
                                set_term_from_hir(&then_block.term, arm.then_term);
                                if (!fn.blocks.push(then_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                                MirBlock else_block{};
                                else_block.label = else_label();
                                set_term_from_hir(&else_block.term, arm.else_term);
                                if (!fn.blocks.push(else_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                            }
                        }
                    }
                }
            }

            for (StepIndex si; si.value() < step_limit;) {
                const auto step_index = si.index();
                if (steps[step_index].kind == RouteStep::Kind::Guard) {
                    auto emitted = emit_guard_fail(source_route.guards[steps[step_index].index]);
                    if (!emitted) return core::make_unexpected(emitted.error());
                }
                const auto next = si + range_constant<1>();
                if (next.value() == step_limit) break;
                if (!si.try_set(next.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }

            if (invalid_forward_path) return core::make_unexpected(forward_path_error);
            if (!forward_preflight_metadata_valid(*mir, fn)) {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }
            if (!mir->functions.push(fn))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            if (!mir->functions.back().values.ok())
                return frontend_error(FrontendError::OutOfMemory);
            continue;
        }

        // Phase 4b/4c for-loop unroll. A guard-only for-loop compiles to a
        // flat chain of per-iteration virtual body steps. A loop body with a
        // terminator lowers only the first iteration, since the terminator
        // exits the route before any later iteration can run. Virtual loop
        // steps sort at the source position of the containing for statement;
        // within that expansion they keep loop iteration and body order.
        //
        // Preconditions (checked below): route control is Direct, If, or
        // Match and every for-loop body has at least one body step. Rejected
        // shapes (runtime iterables, empty bodies) get
        // FrontendError::UnsupportedSyntax pointing at the relevant span.
        bool has_range_loop = false;
        for (::safecpp::range_int<0> fi; fi < range_int{source_route.for_loops.len}.value(); ++fi) {
            if (source_route.for_loops[fi.index()].is_range) has_range_loop = true;
        }
        if (has_range_loop || source_route.assigns.len != 0) {
            if (fn.waits.len != 0) return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            if (source_route.control.kind != HirControlKind::Direct &&
                source_route.control.kind != HirControlKind::If)
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            for (::safecpp::range_int<0> fi; fi < range_int{source_route.for_loops.len}.value();
                 ++fi) {
                if (!source_route.for_loops[fi.index()].is_range)
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        source_route.for_loops[fi.index()].span,
                        lit_str("static array for-loops cannot be combined with var/range loops"));
            }

            struct RtStep {
                enum class Kind : u8 { Bind, Guard, Assign, For };
                Kind kind;
                i64 index;
                i64 order;
            };
            FixedVec<RtStep,
                     HirRoute::kMaxLocals + HirRoute::kMaxGuards + HirRoute::kMaxAssigns +
                         HirRoute::kMaxForLoops>
                steps{};
            for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                 ++li) {
                const auto& local = source_route.locals[li.index()];
                bool emitted = false;
                for (::safecpp::range_int<0> mi; mi < range_int{fn.locals.len}.value(); ++mi)
                    emitted |= fn.locals[mi.index()].ref_index == local.ref_index;
                if (emitted && !steps.push({RtStep::Kind::Bind, li.value(), local.span.start}))
                    return frontend_error(FrontendError::TooManyItems, local.span);
            }
            for (::safecpp::range_int<0> gi; gi < range_int{source_route.guards.len}.value(); ++gi)
                if (!steps.push({RtStep::Kind::Guard,
                                 gi.value(),
                                 source_route.guards[gi.index()].span.start}))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            for (::safecpp::range_int<0> ai; ai < range_int{source_route.assigns.len}.value(); ++ai)
                if (!steps.push({RtStep::Kind::Assign,
                                 ai.value(),
                                 source_route.assigns[ai.index()].span.start}))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            for (::safecpp::range_int<0> fi; fi < range_int{source_route.for_loops.len}.value();
                 ++fi)
                if (!steps.push({RtStep::Kind::For,
                                 fi.value(),
                                 source_route.for_loops[fi.index()].span.start}))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            if (!sort_route_steps(steps, [](const auto& a, const auto& b) {
                    return a.order < b.order ||
                           (a.order == b.order && b.kind == RtStep::Kind::Bind &&
                            a.kind == RtStep::Kind::Guard);
                }))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            const i64 step_count = steps.len;

            auto push_block = [&](Str label) -> FrontendResult<i64> {
                MirBlock blk{};
                blk.label = label;
                const i64 idx = fn.blocks.len;
                if (!fn.blocks.push(blk))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                return idx;
            };
            auto append_assign = [&](i64 blk_idx, const HirAssign& a) -> FrontendResult<void> {
                auto v = mir_value(a.value, module, &fn);
                if (!v) return core::make_unexpected(v.error());
                if (!fn.values.push(v.value()))
                    return frontend_error(FrontendError::OutOfMemory, a.span);
                const i64 val_idx = fn.values.last_index();
                if (!fn.blocks[blk_idx].assigns.push({a.local_ref_index, val_idx, a.span}))
                    return frontend_error(FrontendError::TooManyItems, a.span);
                i64 slot = -1;
                for (::safecpp::range_int<0> li; li < range_int{fn.locals.len}.value(); ++li)
                    if (range_int{fn.locals[li.index()].ref_index}.value() == a.local_ref_index)
                        slot = li.value();
                if (!fn.blocks[blk_idx].actions.push(
                        {MirBlock::Action::Kind::Assign, slot, a.local_ref_index, val_idx, a.span}))
                    return frontend_error(FrontendError::TooManyItems, a.span);
                return {};
            };

            auto append_bind = [&](i64 blk_idx, const HirLocal& local) -> FrontendResult<void> {
                i64 slot = -1;
                for (::safecpp::range_int<0> li; li < range_int{fn.locals.len}.value(); ++li)
                    if (fn.locals[li.index()].ref_index == local.ref_index) slot = li.value();
                if (slot < 0) return {};
                if (!fn.blocks[blk_idx].actions.push(
                        {MirBlock::Action::Kind::Bind, slot, local.ref_index, -1, local.span}))
                    return frontend_error(FrontendError::TooManyItems, local.span);
                return {};
            };

            auto entry_res = push_block(entry_label());
            if (!entry_res) return core::make_unexpected(entry_res.error());
            i64 cur_idx = entry_res.value();

            for (::safecpp::range_int<0> si; si < step_count; ++si) {
                const RtStep& st = steps[si.index()];
                if (st.kind == RtStep::Kind::Bind) {
                    auto br = append_bind(cur_idx, source_route.locals[st.index]);
                    if (!br) return core::make_unexpected(br.error());
                } else if (st.kind == RtStep::Kind::Assign) {
                    auto ar = append_assign(cur_idx, source_route.assigns[st.index]);
                    if (!ar) return core::make_unexpected(ar.error());
                } else if (st.kind == RtStep::Kind::Guard) {
                    const HirGuard& guard = source_route.guards[st.index];
                    auto cond = mir_value(guard.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    auto next_res = push_block(cont_label());
                    if (!next_res) return core::make_unexpected(next_res.error());
                    const i64 fail_idx = fn.blocks.len;
                    auto emitted = emit_guard_fail(guard);
                    if (!emitted) return core::make_unexpected(emitted.error());
                    fn.blocks[cur_idx].term.kind = MirTerminatorKind::Branch;
                    fn.blocks[cur_idx].term.span = guard.span;
                    fn.blocks[cur_idx].term.cond = cond.value();
                    if (auto ok = assign_mir_index(
                            &fn.blocks[cur_idx].term.then_block, next_res.value(), guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    if (auto ok = assign_mir_index(
                            &fn.blocks[cur_idx].term.else_block, fail_idx, guard.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    cur_idx = next_res.value();
                } else {
                    const HirForLoop& fl = source_route.for_loops[st.index];
                    auto start_v = mir_value(fl.range_start, module, &fn);
                    if (!start_v) return core::make_unexpected(start_v.error());
                    auto end_v = mir_value(fl.range_end, module, &fn);
                    if (!end_v) return core::make_unexpected(end_v.error());
                    auto header_res = push_block(cont_label());
                    auto body_res = push_block(cont_label());
                    if (!header_res || !body_res)
                        return frontend_error(FrontendError::TooManyItems, fl.span);
                    const i64 header_idx = header_res.value();
                    const i64 body_idx = body_res.value();
                    constexpr i64 kExitPlaceholder = 0xffffffffu;
                    FixedVec<i64, MirFunction::kMaxBlocks> break_blocks;
                    FixedVec<i64, MirFunction::kMaxBlocks> continue_blocks;

                    fn.blocks[cur_idx].term.kind = MirTerminatorKind::Jump;
                    fn.blocks[cur_idx].term.span = fl.span;
                    if (auto ok = assign_mir_index(
                            &fn.blocks[cur_idx].term.then_block, header_idx, fl.span);
                        !ok)
                        return core::make_unexpected(ok.error());

                    fn.blocks[header_idx].term.kind = MirTerminatorKind::LoopHeader;
                    fn.blocks[header_idx].term.span = fl.span;
                    fn.blocks[header_idx].term.lhs = start_v.value();
                    fn.blocks[header_idx].term.rhs = end_v.value();
                    fn.blocks[header_idx].term.use_cmp = fl.range_inclusive;
                    fn.blocks[header_idx].term.local_ref_index = fl.loop_var_ref_index;
                    if (auto ok = assign_mir_index(
                            &fn.blocks[header_idx].term.then_block, body_idx, fl.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    fn.blocks[header_idx].term.else_block = kExitPlaceholder;
                    fn.blocks[header_idx].term.latch_block = kExitPlaceholder;

                    i64 body_cur = body_idx;
                    bool body_terminated = false;
                    for (::safecpp::range_int<0> bi; bi < range_int{fl.body.steps.len}.value();
                         ++bi) {
                        const auto& bstep = fl.body.steps[bi.index()];
                        if (body_terminated) break;
                        if (bstep.kind == HirForLoopBody::Step::Kind::Assign) {
                            auto ar = append_assign(body_cur, fl.body.assigns[bstep.index]);
                            if (!ar) return core::make_unexpected(ar.error());
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::Let) {
                            const HirLocal& bl = fl.body.locals[bstep.index];
                            auto lv = mir_value(bl.init, module, &fn);
                            if (!lv) return core::make_unexpected(lv.error());
                            if (!fn.values.push(lv.value()))
                                return frontend_error(FrontendError::OutOfMemory, bstep.span);
                            const i64 val_idx = fn.values.last_index();
                            if (!fn.blocks[body_cur].assigns.push(
                                    {bl.ref_index, val_idx, bstep.span}))
                                return frontend_error(FrontendError::TooManyItems, bstep.span);
                            i64 slot = -1;
                            for (::safecpp::range_int<0> li; li < range_int{fn.locals.len}.value();
                                 ++li)
                                if (fn.locals[li.index()].ref_index == bl.ref_index)
                                    slot = li.value();
                            if (!fn.blocks[body_cur].actions.push({MirBlock::Action::Kind::Bind,
                                                                   slot,
                                                                   bl.ref_index,
                                                                   val_idx,
                                                                   bstep.span}))
                                return frontend_error(FrontendError::TooManyItems, bstep.span);
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::Break) {
                            fn.blocks[body_cur].term.kind = MirTerminatorKind::Jump;
                            fn.blocks[body_cur].term.span = bstep.span;
                            fn.blocks[body_cur].term.then_block = kExitPlaceholder;
                            if (!break_blocks.push(body_cur))
                                return frontend_error(FrontendError::TooManyItems, bstep.span);
                            body_terminated = true;
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::Continue) {
                            fn.blocks[body_cur].term.kind = MirTerminatorKind::Jump;
                            fn.blocks[body_cur].term.span = bstep.span;
                            fn.blocks[body_cur].term.then_block = kExitPlaceholder;
                            if (!continue_blocks.push(body_cur))
                                return frontend_error(FrontendError::TooManyItems, bstep.span);
                            body_terminated = true;
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::Term) {
                            set_term_from_hir(&fn.blocks[body_cur].term, fl.body.term);
                            body_terminated = true;
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::Guard) {
                            const HirGuard& g = fl.body.guards[bstep.index];
                            auto cond = mir_value(g.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            auto next_b = push_block(cont_label());
                            if (!next_b) return core::make_unexpected(next_b.error());
                            i64 fail_target = kExitPlaceholder;
                            if (g.fail_kind == HirGuard::FailKind::LoopContinue) {
                                if (!continue_blocks.push(body_cur))
                                    return frontend_error(FrontendError::TooManyItems, g.span);
                            } else if (g.fail_kind == HirGuard::FailKind::LoopBreak) {
                                if (!break_blocks.push(body_cur))
                                    return frontend_error(FrontendError::TooManyItems, g.span);
                            } else {
                                fail_target = fn.blocks.len;
                                auto emitted = emit_guard_fail(g);
                                if (!emitted) return core::make_unexpected(emitted.error());
                            }
                            fn.blocks[body_cur].term.kind = MirTerminatorKind::Branch;
                            fn.blocks[body_cur].term.span = g.span;
                            fn.blocks[body_cur].term.cond = cond.value();
                            if (auto ok = assign_mir_index(
                                    &fn.blocks[body_cur].term.then_block, next_b.value(), g.span);
                                !ok)
                                return core::make_unexpected(ok.error());
                            if (auto ok = assign_mir_index(
                                    &fn.blocks[body_cur].term.else_block, fail_target, g.span);
                                !ok)
                                return core::make_unexpected(ok.error());
                            body_cur = next_b.value();
                        } else if (bstep.kind == HirForLoopBody::Step::Kind::If) {
                            const HirForLoopIf& bif = fl.body.ifs[bstep.index];
                            auto cond = mir_value(bif.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            auto then_b = push_block(cont_label());
                            auto else_b = push_block(cont_label());
                            if (!then_b || !else_b)
                                return frontend_error(FrontendError::TooManyItems, bif.span);
                            const bool need_merge =
                                bif.then_kind == HirForLoopIf::BranchKind::Assign ||
                                bif.else_kind == HirForLoopIf::BranchKind::Assign;
                            i64 merge_idx = 0;
                            if (need_merge) {
                                auto merge_b = push_block(cont_label());
                                if (!merge_b)
                                    return frontend_error(FrontendError::TooManyItems, bif.span);
                                merge_idx = merge_b.value();
                            }
                            fn.blocks[body_cur].term.kind = MirTerminatorKind::Branch;
                            fn.blocks[body_cur].term.span = bif.span;
                            fn.blocks[body_cur].term.cond = cond.value();
                            if (auto ok = assign_mir_index(
                                    &fn.blocks[body_cur].term.then_block, then_b.value(), bif.span);
                                !ok)
                                return core::make_unexpected(ok.error());
                            if (auto ok = assign_mir_index(
                                    &fn.blocks[body_cur].term.else_block, else_b.value(), bif.span);
                                !ok)
                                return core::make_unexpected(ok.error());

                            auto emit_if_branch = [&](i64 blk_idx,
                                                      HirForLoopIf::BranchKind kind,
                                                      const HirTerminator& term,
                                                      i64 assign_idx) -> FrontendResult<void> {
                                if (kind == HirForLoopIf::BranchKind::Term) {
                                    set_term_from_hir(&fn.blocks[blk_idx].term, term);
                                } else if (kind == HirForLoopIf::BranchKind::Break) {
                                    fn.blocks[blk_idx].term.kind = MirTerminatorKind::Jump;
                                    fn.blocks[blk_idx].term.span = bif.span;
                                    fn.blocks[blk_idx].term.then_block = kExitPlaceholder;
                                    if (!break_blocks.push(blk_idx))
                                        return frontend_error(FrontendError::TooManyItems,
                                                              bif.span);
                                } else if (kind == HirForLoopIf::BranchKind::Continue) {
                                    fn.blocks[blk_idx].term.kind = MirTerminatorKind::Jump;
                                    fn.blocks[blk_idx].term.span = bif.span;
                                    fn.blocks[blk_idx].term.then_block = kExitPlaceholder;
                                    if (!continue_blocks.push(blk_idx))
                                        return frontend_error(FrontendError::TooManyItems,
                                                              bif.span);
                                } else {
                                    if (assign_idx < 0 ||
                                        assign_idx >= range_int{fl.body.assigns.len}.value())
                                        return frontend_error(FrontendError::UnsupportedSyntax,
                                                              bif.span);
                                    auto ar = append_assign(blk_idx, fl.body.assigns[assign_idx]);
                                    if (!ar) return core::make_unexpected(ar.error());
                                    fn.blocks[blk_idx].term.kind = MirTerminatorKind::Jump;
                                    fn.blocks[blk_idx].term.span = bif.span;
                                    if (auto ok =
                                            assign_mir_index(&fn.blocks[blk_idx].term.then_block,
                                                             merge_idx,
                                                             bif.span);
                                        !ok)
                                        return core::make_unexpected(ok.error());
                                }
                                return {};
                            };
                            auto tr = emit_if_branch(then_b.value(),
                                                     bif.then_kind,
                                                     bif.then_term,
                                                     bif.then_assign_index);
                            if (!tr) return core::make_unexpected(tr.error());
                            auto er = emit_if_branch(else_b.value(),
                                                     bif.else_kind,
                                                     bif.else_term,
                                                     bif.else_assign_index);
                            if (!er) return core::make_unexpected(er.error());
                            if (need_merge) {
                                body_cur = merge_idx;
                            } else {
                                body_terminated = true;
                            }
                        }
                    }
                    if (!body_terminated) {
                        fn.blocks[body_cur].term.kind = MirTerminatorKind::Jump;
                        fn.blocks[body_cur].term.span = fl.span;
                        fn.blocks[body_cur].term.then_block = kExitPlaceholder;
                        if (!continue_blocks.push(body_cur))
                            return frontend_error(FrontendError::TooManyItems, fl.span);
                    }
                    if (continue_blocks.len == 0)
                        return frontend_error(
                            FrontendError::UnsupportedSyntax,
                            fl.span,
                            lit_str("range-loop body must have a reachable backedge"));
                    auto latch_res = push_block(cont_label());
                    if (!latch_res) return frontend_error(FrontendError::TooManyItems, fl.span);
                    const i64 latch_idx = latch_res.value();
                    fn.blocks[header_idx].term.latch_block = latch_idx;
                    for (::safecpp::range_int<0> cki; cki < range_int{continue_blocks.len}.value();
                         ++cki) {
                        auto& ct = fn.blocks[continue_blocks[cki.index()]].term;
                        if (ct.kind == MirTerminatorKind::Jump &&
                            range_int{ct.then_block}.value() == kExitPlaceholder) {
                            if (auto ok = assign_mir_index(&ct.then_block, latch_idx, fl.span); !ok)
                                return core::make_unexpected(ok.error());
                        } else if (ct.kind == MirTerminatorKind::Branch &&
                                   range_int{ct.else_block}.value() == kExitPlaceholder) {
                            if (auto ok = assign_mir_index(&ct.else_block, latch_idx, fl.span); !ok)
                                return core::make_unexpected(ok.error());
                        }
                    }
                    fn.blocks[latch_idx].term.kind = MirTerminatorKind::Jump;
                    fn.blocks[latch_idx].term.span = fl.span;
                    if (auto ok = assign_mir_index(
                            &fn.blocks[latch_idx].term.then_block, header_idx, fl.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    auto exit_res = push_block(cont_label());
                    if (!exit_res) return frontend_error(FrontendError::TooManyItems, fl.span);
                    const i64 exit_idx = exit_res.value();
                    if (auto ok = assign_mir_index(
                            &fn.blocks[header_idx].term.else_block, exit_idx, fl.span);
                        !ok)
                        return core::make_unexpected(ok.error());
                    for (::safecpp::range_int<0> bki; bki < range_int{break_blocks.len}.value();
                         ++bki) {
                        auto& bt = fn.blocks[break_blocks[bki.index()]].term;
                        if (bt.kind == MirTerminatorKind::Jump &&
                            range_int{bt.then_block}.value() == kExitPlaceholder) {
                            if (auto ok = assign_mir_index(&bt.then_block, exit_idx, fl.span); !ok)
                                return core::make_unexpected(ok.error());
                        } else if (bt.kind == MirTerminatorKind::Branch &&
                                   range_int{bt.else_block}.value() == kExitPlaceholder) {
                            if (auto ok = assign_mir_index(&bt.else_block, exit_idx, fl.span); !ok)
                                return core::make_unexpected(ok.error());
                        }
                    }
                    cur_idx = exit_idx;
                }
            }

            if (source_route.control.kind == HirControlKind::Direct) {
                set_term_from_hir(&fn.blocks[cur_idx].term, source_route.control.direct_term);
                auto effects = set_route_return_effects(fn.blocks[cur_idx]);
                if (!effects) return core::make_unexpected(effects.error());
            } else {
                auto cond = mir_value(source_route.control.cond, module, &fn);
                if (!cond) return core::make_unexpected(cond.error());
                auto then_b = push_block(cont_label());
                auto else_b = push_block(cont_label());
                if (!then_b || !else_b) return frontend_error(FrontendError::TooManyItems, fn.span);
                fn.blocks[cur_idx].term.kind = MirTerminatorKind::Branch;
                fn.blocks[cur_idx].term.span = source_route.span;
                fn.blocks[cur_idx].term.cond = cond.value();
                if (auto ok = assign_mir_index(
                        &fn.blocks[cur_idx].term.then_block, then_b.value(), source_route.span);
                    !ok)
                    return core::make_unexpected(ok.error());
                if (auto ok = assign_mir_index(
                        &fn.blocks[cur_idx].term.else_block, else_b.value(), source_route.span);
                    !ok)
                    return core::make_unexpected(ok.error());
                set_term_from_hir(&fn.blocks[then_b.value()].term, source_route.control.then_term);
                set_term_from_hir(&fn.blocks[else_b.value()].term, source_route.control.else_term);
            }

            if (invalid_forward_path) return core::make_unexpected(forward_path_error);
            if (!forward_preflight_metadata_valid(*mir, fn)) {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }
            if (!mir->functions.push(fn))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            if (!mir->functions.back().values.ok())
                return frontend_error(FrontendError::OutOfMemory);
            continue;
        }

        if (source_route.for_loops.len != 0) {
            const auto lookup_limit =
                range_int{source_route.locals.len} + range_constant<HirRoute::kMaxLocals>();
            using LookupDepth = range_int<0, HirRoute::kMaxLocals * 2 + 1>;
            auto iter_array_for = [&](const HirForLoop& fl) -> const HirExpr* {
                auto resolve_array =
                    [&](auto&& self, const HirExpr& expr, i64 level) -> const HirExpr* {
                    LookupDepth depth;
                    if (!depth.try_set(level) || depth > lookup_limit.value()) return nullptr;
                    if (expr.kind == HirExprKind::ArrayLit) return &expr;
                    if (expr.kind != HirExprKind::LocalRef) return nullptr;
                    for (::safecpp::range_int<0> li;
                         li < range_int{source_route.locals.len}.value();
                         ++li) {
                        const auto& local = source_route.locals[li.index()];
                        if (local.ref_index == expr.local_index)
                            return self(self, local.init, (depth + range_constant<1>()).value());
                    }
                    return nullptr;
                };
                return resolve_array(resolve_array, fl.iter_expr, 0);
            };
            struct RouteStep {
                enum class Kind : u8 {
                    Guard,
                    If,
                    Match,
                    Term,
                    Effect,
                    // Direct `break`: an unconditional branch to the step after
                    // the innermost loop. Needed when an earlier `continue`
                    // guard can bypass the break, so later iterations stay
                    // reachable and still have to leave the loop.
                    Break,
                };
                Kind kind = Kind::Guard;
                const HirGuard* guard = nullptr;
                const HirForLoopIf* body_if = nullptr;
                const HirGuard* then_body = nullptr;
                const HirGuard* else_body = nullptr;
                const HirForLoopMatch* body_match = nullptr;
                const HirTerminator* term = nullptr;
                u32 effect_value_index = 0xffffffffu;
                Span span{};
                u32 order_start = 0;
                bool has_ctx = false;
                u32 ctx_index = 0xffffffffu;
                // Outermost for-loop that emitted this step (target remapping
                // base for break/continue) and the innermost loop-iteration slot
                // the step belongs to (0xffffffff for route-level guards).
                u32 top_loop = 0xffffffffu;
                u32 iter_slot = 0xffffffffu;
            };
            struct IterSlot {
                // Emission-order positions relative to the top-level loop run:
                // first step of this iteration and the first step after it.
                u32 first_rel = 0xffffffffu;
                u32 after_rel = 0xffffffffu;
                // First step after the whole loop instance (`break` target) and
                // the next iteration slot of the same instance, if any.
                u32 exit_rel = 0xffffffffu;
                u32 next_slot = 0xffffffffu;
            };
            constexpr u32 kMaxUnrolled = HirExpr::kMaxArgs * HirForLoopBody::kMaxSteps;
            constexpr u32 kMaxForRouteSteps =
                HirRoute::kMaxGuards + HirRoute::kMaxForLoops * kMaxUnrolled;
            FixedVec<RouteStep, kMaxForRouteSteps> steps{};
            std::vector<ForLoopCtx> step_contexts;
            step_contexts.reserve(kMaxForRouteSteps);
            // Upper bound: one slot per iteration of the top-level loop plus one
            // per iteration of every nested instance (nesting is capped at two
            // levels by HirRoute::kMaxForLoops).
            constexpr u32 kMaxLoopIterSlots =
                HirExpr::kMaxArgs + HirExpr::kMaxArgs * HirExpr::kMaxArgs;
            FixedVec<IterSlot, kMaxLoopIterSlots> iter_slots{};
            MirValue array_local_values[HirRoute::kMaxLocals][HirExpr::kMaxArgs]{};
            bool array_local_ready[HirRoute::kMaxLocals]{};
            auto set_step_ctx = [&](RouteStep* step,
                                    const ForLoopCtx& ctx) -> FrontendResult<void> {
                range_int<0, kMaxForRouteSteps> ctx_slot;
                if (!ctx_slot.try_set(step_contexts.size()))
                    return frontend_error(FrontendError::TooManyItems, step->span);
                step->has_ctx = true;
                step->ctx_index = ctx_slot.to<decltype(step->ctx_index)>();
                step_contexts.push_back(ctx);
                return {};
            };
            auto route_step_ctx = [&](const RouteStep& step) -> const ForLoopCtx* {
                if (!step.has_ctx) return nullptr;
                if (step.ctx_index >= step_contexts.size()) return nullptr;
                return &step_contexts[step.ctx_index];
            };
            auto array_local_index = [&](auto&& self, const HirExpr& expr, i64 level) -> i64 {
                LookupDepth depth;
                if (!depth.try_set(level) || depth > lookup_limit.value() ||
                    expr.kind != HirExprKind::LocalRef)
                    return -1;
                for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                     ++li) {
                    if (source_route.locals[li.index()].ref_index != expr.local_index) continue;
                    if (source_route.locals[li.index()].type == HirTypeKind::Array &&
                        source_route.locals[li.index()].init.kind == HirExprKind::ArrayLit)
                        return li.value();
                    return self(self,
                                source_route.locals[li.index()].init,
                                (depth + range_constant<1>()).value());
                }
                return -1;
            };
            auto push_ctx_binding = [&](ForLoopCtx* ctx,
                                        u32 ref_index,
                                        MirValue value,
                                        Span span) -> FrontendResult<void> {
                if (!fn.values.push(value)) return frontend_error(FrontendError::OutOfMemory, span);
                ForLoopCtx::LocalBinding binding{};
                binding.ref_index = ref_index;
                binding.value = &fn.values.back();
                if (!ctx->locals.push(binding))
                    return frontend_error(FrontendError::TooManyItems, span);
                return {};
            };
            bool for_loop_is_child[kMaxForRouteSteps]{};
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < source_route.for_loops.len;
                 ++fi) {
                const auto& fl = source_route.for_loops[fi.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < fl.body.steps.len; ++si) {
                    const auto& body_step = fl.body.steps[si.index()];
                    if (body_step.kind == HirForLoopBody::Step::Kind::For) {
                        if (body_step.index >= source_route.for_loops.len)
                            return frontend_error(FrontendError::UnsupportedSyntax, body_step.span);
                        for_loop_is_child[body_step.index] = true;
                    }
                }
            }
            auto emit_for_loop = [&](auto&& self,
                                     u32 fi,
                                     const ForLoopCtx* parent_ctx,
                                     u32 order_start,
                                     u32 top_loop,
                                     u32 top_base) -> FrontendResult<void> {
                const auto& fl = source_route.for_loops[fi];
                const HirExpr* iter_array = iter_array_for(fl);
                // This unroll requires a compile-time-known array literal,
                // either inline in the for expression or through a
                // route-local array constant. Other array-producing
                // expressions need a runtime array carrier before they can
                // be lowered.
                const bool supported = fl.body.steps.len != 0 && iter_array != nullptr;
                if (!supported || iter_array->args.len > HirExpr::kMaxArgs ||
                    fl.loop_var_ref_index == 0xffffffffu) {
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        fl.span,
                        lit_str("static for-loop body must contain at least one supported step"));
                }
                MirValue iterable_values[HirExpr::kMaxArgs]{};
                const i64 declared_array = array_local_index(array_local_index, fl.iter_expr, 0);
                for (::safecpp::range_int<0> ai; ai < range_int{iter_array->args.len}.value();
                     ++ai) {
                    if (declared_array >= 0 && array_local_ready[declared_array]) {
                        iterable_values[ai.index()] =
                            array_local_values[declared_array][ai.index()];
                        continue;
                    }
                    auto elem = mir_value(*iter_array->args[ai.index()], module, &fn, parent_ctx);
                    if (!elem) return core::make_unexpected(elem.error());
                    iterable_values[ai.index()] = elem.value();
                    if (hir_requires_ordered_evaluation(*iter_array->args[ai.index()])) {
                        if (!fn.values.push(elem.value()))
                            return frontend_error(FrontendError::OutOfMemory, fl.span);
                        RouteStep effect{};
                        effect.kind = RouteStep::Kind::Effect;
                        effect.effect_value_index = fn.values.last_index();
                        effect.span = iter_array->args[ai.index()]->span;
                        effect.order_start = order_start;
                        effect.top_loop = top_loop;
                        if (!steps.push(effect))
                            return frontend_error(FrontendError::TooManyItems, fl.span);
                        iterable_values[ai.index()] = MirValue{};
                        iterable_values[ai.index()].kind = MirValueKind::BoundValue;
                        iterable_values[ai.index()].type = elem->type;
                        iterable_values[ai.index()].shape_index = elem->shape_index;
                        iterable_values[ai.index()].has_int_range = elem->has_int_range;
                        iterable_values[ai.index()].int_range = elem->int_range;
                        iterable_values[ai.index()].lhs = &fn.values.back();
                    }
                }
                const u32 iter_count =
                    fl.body.has_term && iter_array->args.len != 0 ? 1u : iter_array->args.len;
                // One slot per iteration of this loop instance, so a `continue`
                // can target the next iteration's first step. Positions are
                // recorded relative to the top-level loop run, which keeps them
                // valid after the global source-order sort below.
                BlockPlan::Index slots[HirExpr::kMaxArgs]{};
                for (range_int<0, HirExpr::kMaxArgs> ai; ai < iter_count;) {
                    if (ai != 0) iter_slots.back().next_slot = iter_slots.len;
                    ai.at(slots) = iter_slots.len;
                    if (!iter_slots.push(IterSlot{}))
                        return frontend_error(FrontendError::TooManyItems, fl.span);
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                auto set_relative = [&](auto& target) {
                    return (range_int{steps.len} - range_int{top_base}).to(&target);
                };
                for (range_int<0, HirExpr::kMaxArgs> ai; ai < iter_count;) {
                    const auto slot = ai.at(slots);
                    ForLoopCtx ctx = parent_ctx ? *parent_ctx : ForLoopCtx{};
                    auto loop_binding = push_ctx_binding(
                        &ctx, fl.loop_var_ref_index, ai.at(iterable_values), fl.span);
                    if (!loop_binding) return core::make_unexpected(loop_binding.error());
                    if (!set_relative(iter_slots[slot].first_rel))
                        return frontend_error(FrontendError::UnsupportedSyntax, fl.span);
                    const auto stamp = [&](RouteStep* step) {
                        step->top_loop = top_loop;
                        step->iter_slot = slot;
                    };
                    bool loop_done = false;
                    // A `continue` guard earlier in this iteration can bypass a
                    // direct `break`, so later iterations stay reachable and the
                    // break must branch to the loop exit instead of falling
                    // through into the next iteration.
                    bool continue_can_bypass_break = false;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fl.body.steps.len;
                         ++bi) {
                        const auto& body_step = fl.body.steps[bi.index()];
                        // Compile-time loop control: `continue` skips the rest of
                        // the current iteration (its fallthrough already lands on
                        // the next iteration's first step).
                        if (body_step.kind == HirForLoopBody::Step::Kind::Continue) break;
                        if (body_step.kind == HirForLoopBody::Step::Kind::Break) {
                            RouteStep step{};
                            step.kind = RouteStep::Kind::Break;
                            step.span = body_step.span;
                            step.order_start = order_start;
                            stamp(&step);
                            if (!steps.push(step))
                                return frontend_error(FrontendError::TooManyItems, fl.span);
                            // Without a bypassing continue the later iterations
                            // are unreachable; dropping them keeps the unrolled
                            // graph free of dead blocks.
                            loop_done = !continue_can_bypass_break;
                            break;
                        }
                        if (body_step.kind == HirForLoopBody::Step::Kind::Let) {
                            if (body_step.index >= fl.body.locals.len)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      body_step.span);
                            const auto& local = fl.body.locals[body_step.index];
                            auto local_value = mir_value(local.init, module, &fn, &ctx);
                            if (!local_value) return core::make_unexpected(local_value.error());
                            const bool timer_effect =
                                local_value->kind == MirValueKind::TimerSchedule ||
                                local_value->kind == MirValueKind::TimerHandleCancel ||
                                local_value->kind == MirValueKind::TimerHandleReschedule;
                            const auto checked_effect = [&](auto&& self, const MirValue& value) {
                                if (value.checked_arithmetic && !value.checked_arithmetic_folded)
                                    return true;
                                switch (value.kind) {
                                    case MirValueKind::Add:
                                    case MirValueKind::Sub:
                                    case MirValueKind::Mul:
                                    case MirValueKind::Div:
                                    case MirValueKind::Mod:
                                    case MirValueKind::IntegerCast:
                                    case MirValueKind::TryIntegerCast:
                                        return true;
                                    default:
                                        break;
                                }
                                if (value.lhs && self(self, *value.lhs)) return true;
                                if (value.rhs && self(self, *value.rhs)) return true;
                                for (::safecpp::range_int<0> ai;
                                     ai < range_int{value.args.len}.value();
                                     ++ai)
                                    if (value.args[ai.index()] &&
                                        self(self, *value.args[ai.index()]))
                                        return true;
                                for (::safecpp::range_int<0> fi;
                                     fi < range_int{value.field_inits.len}.value();
                                     ++fi)
                                    if (value.field_inits[fi.index()].value &&
                                        self(self, *value.field_inits[fi.index()].value))
                                        return true;
                                return false;
                            };
                            const bool checked_arithmetic =
                                checked_effect(checked_effect, *local_value);
                            MirValue binding_value = local_value.value();
                            if (timer_effect || checked_arithmetic) {
                                if (!fn.values.push(local_value.value()))
                                    return frontend_error(FrontendError::OutOfMemory, local.span);
                                RouteStep step{};
                                step.kind = RouteStep::Kind::Effect;
                                step.effect_value_index = fn.values.last_index();
                                step.span = body_step.span;
                                step.order_start = order_start;
                                stamp(&step);
                                if (!steps.push(step))
                                    return frontend_error(FrontendError::TooManyItems, local.span);
                                binding_value = MirValue{};
                                binding_value.kind = MirValueKind::BoundValue;
                                binding_value.type = local_value->type;
                                binding_value.shape_index = local_value->shape_index;
                                binding_value.has_int_range = local_value->has_int_range;
                                binding_value.int_range = local_value->int_range;
                                binding_value.checked_arithmetic = local_value->checked_arithmetic;
                                binding_value.wrapping_arithmetic =
                                    local_value->wrapping_arithmetic;
                                binding_value.checked_arithmetic_safe =
                                    local_value->checked_arithmetic_safe;
                                binding_value.checked_arithmetic_folded =
                                    local_value->checked_arithmetic_folded;
                                binding_value.checked_arithmetic_proven_safe =
                                    local_value->checked_arithmetic_proven_safe;
                                binding_value.proven_safe_arithmetic =
                                    local_value->proven_safe_arithmetic;
                                binding_value.skip_lower_bound_check =
                                    local_value->skip_lower_bound_check;
                                binding_value.skip_upper_bound_check =
                                    local_value->skip_upper_bound_check;
                                binding_value.compute_in_i64 = local_value->compute_in_i64;
                                binding_value.lhs = &fn.values.back();
                            }
                            auto local_binding =
                                push_ctx_binding(&ctx, local.ref_index, binding_value, local.span);
                            if (!local_binding) return core::make_unexpected(local_binding.error());
                            continue;
                        }
                        if (body_step.kind == HirForLoopBody::Step::Kind::Guard) {
                            if (body_step.index >= fl.body.guards.len)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      body_step.span);
                            RouteStep step{};
                            step.kind = RouteStep::Kind::Guard;
                            step.guard = &fl.body.guards[body_step.index];
                            step.span = fl.body.guards[body_step.index].span;
                            step.order_start = order_start;
                            if (step.guard->fail_kind == HirGuard::FailKind::LoopContinue)
                                continue_can_bypass_break = true;
                            stamp(&step);
                            auto ctx_set = set_step_ctx(&step, ctx);
                            if (!ctx_set) return core::make_unexpected(ctx_set.error());
                            if (!steps.push(step))
                                return frontend_error(FrontendError::TooManyItems, fl.span);
                            continue;
                        }
                        if (body_step.kind == HirForLoopBody::Step::Kind::If) {
                            if (body_step.index >= fl.body.ifs.len)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      body_step.span);
                            RouteStep step{};
                            step.kind = RouteStep::Kind::If;
                            step.body_if = &fl.body.ifs[body_step.index];
                            if (step.body_if->then_body_index != 0xffffffffu) {
                                if (step.body_if->then_body_index >= fl.body.guards.len)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          body_step.span);
                                step.then_body = &fl.body.guards[step.body_if->then_body_index];
                            }
                            if (step.body_if->else_body_index != 0xffffffffu) {
                                if (step.body_if->else_body_index >= fl.body.guards.len)
                                    return frontend_error(FrontendError::UnsupportedSyntax,
                                                          body_step.span);
                                step.else_body = &fl.body.guards[step.body_if->else_body_index];
                            }
                            step.span = fl.body.ifs[body_step.index].span;
                            step.order_start = order_start;
                            stamp(&step);
                            auto ctx_set = set_step_ctx(&step, ctx);
                            if (!ctx_set) return core::make_unexpected(ctx_set.error());
                            if (!steps.push(step))
                                return frontend_error(FrontendError::TooManyItems, fl.span);
                            const auto& body_if = fl.body.ifs[body_step.index];
                            const bool all_term =
                                body_if.then_kind == HirForLoopIf::BranchKind::Term &&
                                body_if.else_kind == HirForLoopIf::BranchKind::Term;
                            if (!all_term) {
                                // A continue branch keeps later iterations
                                // reachable; without one only an earlier
                                // continue guard can bypass this exit.
                                const bool has_continue =
                                    body_if.then_kind == HirForLoopIf::BranchKind::Continue ||
                                    body_if.else_kind == HirForLoopIf::BranchKind::Continue;
                                if (!has_continue) loop_done = !continue_can_bypass_break;
                            }
                            continue;
                        }
                        if (body_step.kind == HirForLoopBody::Step::Kind::Match) {
                            if (body_step.index >= fl.body.matches.len)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      body_step.span);
                            RouteStep step{};
                            step.kind = RouteStep::Kind::Match;
                            step.body_match = &fl.body.matches[body_step.index];
                            step.span = fl.body.matches[body_step.index].span;
                            step.order_start = order_start;
                            stamp(&step);
                            auto ctx_set = set_step_ctx(&step, ctx);
                            if (!ctx_set) return core::make_unexpected(ctx_set.error());
                            if (!steps.push(step))
                                return frontend_error(FrontendError::TooManyItems, fl.span);
                            continue;
                        }
                        if (body_step.kind == HirForLoopBody::Step::Kind::For) {
                            if (body_step.index >= source_route.for_loops.len)
                                return frontend_error(FrontendError::UnsupportedSyntax,
                                                      body_step.span);
                            auto child =
                                self(self, body_step.index, &ctx, order_start, top_loop, top_base);
                            if (!child) return core::make_unexpected(child.error());
                            continue;
                        }
                        RouteStep step{};
                        step.kind = RouteStep::Kind::Term;
                        step.term = &fl.body.term;
                        step.span = fl.body.term.span;
                        step.order_start = order_start;
                        stamp(&step);
                        auto ctx_set = set_step_ctx(&step, ctx);
                        if (!ctx_set) return core::make_unexpected(ctx_set.error());
                        if (!steps.push(step))
                            return frontend_error(FrontendError::TooManyItems, fl.span);
                    }
                    if (!set_relative(iter_slots[slot].after_rel))
                        return frontend_error(FrontendError::UnsupportedSyntax, fl.span);
                    if (loop_done) break;
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                // `break` leaves the whole instance, so every iteration of this
                // instance shares the position after its last emitted step.
                for (range_int<0, HirExpr::kMaxArgs> ai; ai < iter_count;) {
                    if (!set_relative(iter_slots[ai.at(slots)].exit_rel))
                        return frontend_error(FrontendError::UnsupportedSyntax, fl.span);
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                return {};
            };
            for (::safecpp::range_int<0> li; li < range_int{source_route.locals.len}.value();
                 ++li) {
                const auto& local = source_route.locals[li.index()];
                if (local.type != HirTypeKind::Array || local.init.kind != HirExprKind::ArrayLit)
                    continue;
                array_local_ready[li.index()] = true;
                for (::safecpp::range_int<0> ai; ai < range_int{local.init.args.len}.value();
                     ++ai) {
                    auto elem = mir_value(*local.init.args[ai.index()], module, &fn);
                    if (!elem) return core::make_unexpected(elem.error());
                    array_local_values[li.index()][ai.index()] = elem.value();
                    if (hir_requires_ordered_evaluation(*local.init.args[ai.index()])) {
                        if (!fn.values.push(elem.value()))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        RouteStep effect{};
                        effect.kind = RouteStep::Kind::Effect;
                        effect.effect_value_index = fn.values.last_index();
                        effect.span = local.init.args[ai.index()]->span;
                        effect.order_start = local.span.start;
                        if (!steps.push(effect))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        array_local_values[li.index()][ai.index()] = MirValue{};
                        array_local_values[li.index()][ai.index()].kind = MirValueKind::BoundValue;
                        array_local_values[li.index()][ai.index()].type = elem->type;
                        array_local_values[li.index()][ai.index()].shape_index = elem->shape_index;
                        array_local_values[li.index()][ai.index()].has_int_range =
                            elem->has_int_range;
                        array_local_values[li.index()][ai.index()].int_range = elem->int_range;
                        array_local_values[li.index()][ai.index()].lhs = &fn.values.back();
                    }
                }
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < source_route.guards.len; ++gi) {
                RouteStep step{};
                step.kind = RouteStep::Kind::Guard;
                step.guard = &source_route.guards[gi.index()];
                step.span = source_route.guards[gi.index()].span;
                step.order_start = step.span.start;
                if (!steps.push(step))
                    return frontend_error(FrontendError::TooManyItems,
                                          source_route.guards[gi.index()].span);
            }
            if (source_route.control.kind != HirControlKind::Direct &&
                source_route.control.kind != HirControlKind::If &&
                source_route.control.kind != HirControlKind::Match) {
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      source_route.for_loops[0].span);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < source_route.for_loops.len;
                 ++fi) {
                if (for_loop_is_child[fi.index()]) continue;
                const u32 top_base = u32{steps.len};
                auto emitted = emit_for_loop(emit_for_loop,
                                             fi.to<unsigned>(),
                                             nullptr,
                                             source_route.for_loops[fi.index()].span.start,
                                             fi.to<unsigned>(),
                                             top_base);
                if (!emitted) return core::make_unexpected(emitted.error());
            }
            if (!sort_route_steps(steps, [](const auto& a, const auto& b) {
                    return a.order_start < b.order_start;
                }))
                return frontend_error(FrontendError::TooManyItems, source_route.span);

            u32 step_count = steps.len;
            bool has_terminating_step = false;
            u32 terminating_step_index = 0xffffffffu;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < steps.len; ++si) {
                const bool all_term_if =
                    steps[si.index()].kind == RouteStep::Kind::If &&
                    steps[si.index()].body_if->then_kind == HirForLoopIf::BranchKind::Term &&
                    steps[si.index()].body_if->else_kind == HirForLoopIf::BranchKind::Term;
                if (steps[si.index()].kind == RouteStep::Kind::Term || all_term_if ||
                    steps[si.index()].kind == RouteStep::Kind::Match) {
                    if (!(range_int{si} + range_constant<1>()).to(&step_count))
                        return frontend_error(FrontendError::TooManyItems, steps[si.index()].span);
                    has_terminating_step = true;
                    terminating_step_index = si.to<unsigned>();
                    break;
                }
            }

            const auto terminal_index = step_count;
            BlockPlan plan;
            plan.advance(step_count, source_route.span);
            const bool route_control_is_if =
                source_route.control.kind == HirControlKind::If && !has_terminating_step;
            if (!has_terminating_step && source_route.control.kind != HirControlKind::Match)
                plan.advance(1, source_route.span);
            const auto then_index =
                route_control_is_if ? plan.take(1, fn.span) : BlockPlan::Index{};
            const auto else_index =
                route_control_is_if ? plan.take(1, fn.span) : BlockPlan::Index{};
            u32 match_arm_count = 0;
            u32 match_test_count = 0;
            u32 body_match_extra_test_index[HirForLoopMatch::kMaxMatchArms]{};
            u32 body_match_test_ordinal[HirForLoopMatch::kMaxMatchArms]{};
            u32 body_match_guard_index[HirForLoopMatch::kMaxMatchArms]{};
            u32 body_match_prelude_guard_index[HirForLoopMatch::kMaxMatchArms]
                                              [HirForLoopMatchArm::kMaxPreludeGuards]{};
            u32 body_match_prelude_guard_fail_index[HirForLoopMatch::kMaxMatchArms]
                                                   [HirForLoopMatchArm::kMaxPreludeGuards]{};
            decltype(+body_match_extra_test_index[0])
                body_match_arm_local_index[HirForLoopMatch::kMaxMatchArms]
                                          [HirForLoopMatchArm::kMaxLocals]{};
            bool body_match_arm_local_needs_block[HirForLoopMatch::kMaxMatchArms]
                                                 [HirForLoopMatchArm::kMaxLocals]{};
            u32 body_match_case_index[HirForLoopMatch::kMaxMatchArms]{};
            u32 body_match_then_index[HirForLoopMatch::kMaxMatchArms]{};
            u32 body_match_else_index[HirForLoopMatch::kMaxMatchArms]{};
            range_int<0, HirForLoopMatch::kMaxMatchArms + 1> body_match_non_wildcard_count;
            if (source_route.control.kind == HirControlKind::Match && !has_terminating_step) {
                match_arm_count = source_route.control.match_arms.len;
                match_test_count = source_route.control.match_arms.last_index();
                plan_match(plan, false);
            }
            auto if_branch_blocks = [&](const HirGuard* body) -> i64 {
                return body == nullptr ? 1 : guard_fail_block_count(*body);
            };
            auto emit_if_branch = [&](const HirGuard* body,
                                      const HirTerminator& term,
                                      const ForLoopCtx* ctx,
                                      i64 loop_target = 0xffffffffu) -> FrontendResult<void> {
                if (body != nullptr) return emit_guard_fail(*body, ctx, loop_target);
                MirBlock block{};
                block.label = cont_label();
                set_term_from_hir(&block.term, term, ctx);
                if (!fn.blocks.push(block))
                    return frontend_error(FrontendError::TooManyItems, term.span);
                return {};
            };
            u32 guard_fail_index[kMaxForRouteSteps]{};
            if (has_terminating_step && steps[terminating_step_index].kind == RouteStep::Kind::If) {
                const auto& step = steps[terminating_step_index];
                plan.advance(if_branch_blocks(step.then_body), step.span);
                plan.advance(if_branch_blocks(step.else_body), step.span);
            } else if (has_terminating_step &&
                       steps[terminating_step_index].kind == RouteStep::Kind::Match) {
                const auto& body_match = *steps[terminating_step_index].body_match;
                if (body_match.arms.len > HirForLoopMatch::kMaxMatchArms)
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          steps[terminating_step_index].span);
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    if (body_match.arms[ai.index()].locals.len > HirForLoopMatchArm::kMaxLocals ||
                        body_match.arms[ai.index()].guards.len >
                            HirForLoopMatchArm::kMaxPreludeGuards)
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              body_match.arms[ai.index()].span);
                    if (!body_match.arms[ai.index()].is_wildcard) {
                        body_match_test_ordinal[ai.index()] =
                            body_match_non_wildcard_count.to<BlockPlan::Index>();
                        if (!body_match_non_wildcard_count.try_set(
                                (body_match_non_wildcard_count + range_constant<1>()).value()))
                            return frontend_error(FrontendError::TooManyItems,
                                                  body_match.arms[ai.index()].span);
                    }
                }
                for (range_int<0, HirForLoopMatch::kMaxMatchArms> ai{range_constant<1>()};
                     ai < body_match_non_wildcard_count.value();) {
                    ai.at(body_match_extra_test_index) =
                        plan.take(1, steps[terminating_step_index].span);
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                for (range_int<0, HirForLoopMatch::kMaxMatchArms> ai; ai < body_match.arms.len;) {
                    for (range_int<0, HirForLoopMatchArm::kMaxLocals> li;
                         li < body_match.arms[ai.index()].locals.len;) {
                        const bool needs = hir_requires_ordered_evaluation(
                            body_match.arms[ai.index()].locals[li.index()].init);
                        li.at(ai.at(body_match_arm_local_needs_block)) = needs;
                        if (needs)
                            li.at(ai.at(body_match_arm_local_index)) =
                                plan.take(1, body_match.arms[ai.index()].locals[li.index()].span);
                        if (!li.try_set((li + range_constant<1>()).value())) break;
                    }
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    if (body_match.arms[ai.index()].has_arm_guard)
                        body_match_guard_index[ai.index()] =
                            plan.take(1, body_match.arms[ai.index()].span);
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                         gi < body_match.arms[ai.index()].prelude_guard_count();
                         ++gi) {
                        body_match_prelude_guard_index[ai.index()][gi.index()] =
                            plan.take(1, body_match.arms[ai.index()].guards[gi.index()].span);
                    }
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    const auto& arm = body_match.arms[ai.index()];
                    if (arm.timer_body_index != 0xffffffffu &&
                        (arm.guards.len == 0 || arm.timer_body_index != arm.guards.last_index()))
                        return frontend_error(FrontendError::UnsupportedSyntax, arm.span);
                    const auto case_blocks =
                        arm.timer_body_index == 0xffffffffu
                            ? 1LL
                            : guard_fail_block_count(arm.guards[arm.timer_body_index]);
                    body_match_case_index[ai.index()] = plan.take(case_blocks, arm.span);
                    if (body_match.arms[ai.index()].body_kind == HirForLoopMatchArm::BodyKind::If) {
                        body_match_then_index[ai.index()] =
                            plan.take(1, body_match.arms[ai.index()].span);
                        body_match_else_index[ai.index()] =
                            plan.take(1, body_match.arms[ai.index()].span);
                    }
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                         gi < body_match.arms[ai.index()].prelude_guard_count();
                         ++gi) {
                        body_match_prelude_guard_fail_index[ai.index()][gi.index()] = plan.take(
                            guard_fail_block_count(body_match.arms[ai.index()].guards[gi.index()]),
                            body_match.arms[ai.index()].guards[gi.index()].span);
                    }
                }
            }
            // Static loop-control targets. Steps of one top-level loop stay
            // contiguous and in emission order after the source-order sort, so
            // a loop-relative position maps to a block index by adding the
            // loop's first step block.
            u32 top_block_start[HirRoute::kMaxForLoops];
            for (::safecpp::range_int<0, __int128_t{HirRoute::kMaxForLoops} + 1> fi;
                 fi < HirRoute::kMaxForLoops;
                 ++fi)
                top_block_start[fi.index()] = 0xffffffffu;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < step_count; ++si) {
                const auto top = steps[si.index()].top_loop;
                if (top < HirRoute::kMaxForLoops && top_block_start[top] == 0xffffffffu)
                    top_block_start[top] = si.to<unsigned>();
            }
            auto loop_control_target = [&](const RouteStep& step, bool want_break) -> u32 {
                const u32 top = step.top_loop;
                if (top >= HirRoute::kMaxForLoops || step.iter_slot >= iter_slots.len ||
                    top_block_start[top] == 0xffffffffu)
                    return terminal_index;
                const auto& slot = iter_slots[step.iter_slot];
                u32 rel = slot.exit_rel;
                if (rel == 0xffffffffu) rel = slot.after_rel;
                if (!want_break && slot.next_slot != 0xffffffffu &&
                    iter_slots[slot.next_slot].first_rel != 0xffffffffu)
                    rel = iter_slots[slot.next_slot].first_rel;
                if (rel == 0xffffffffu) return terminal_index;
                const auto target = range_int{top_block_start[top]} + range_int{rel};
                return target.min(range_int{step_count}).to<BlockPlan::Index>();
            };
            // Route-terminating branches of a conditional loop-body if keep
            // their own block; break/continue branches jump to loop targets.
            u32 cond_if_then_block[kMaxForRouteSteps]{};
            u32 cond_if_else_block[kMaxForRouteSteps]{};
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < step_count; ++si) {
                if (steps[si.index()].kind != RouteStep::Kind::If) continue;
                const auto& body_if = *steps[si.index()].body_if;
                const bool all_term = body_if.then_kind == HirForLoopIf::BranchKind::Term &&
                                      body_if.else_kind == HirForLoopIf::BranchKind::Term;
                if (all_term) continue;
                if (body_if.then_kind == HirForLoopIf::BranchKind::Term ||
                    steps[si.index()].then_body != nullptr)
                    cond_if_then_block[si.index()] = plan.take(
                        if_branch_blocks(steps[si.index()].then_body), steps[si.index()].span);
                if (body_if.else_kind == HirForLoopIf::BranchKind::Term ||
                    steps[si.index()].else_body != nullptr)
                    cond_if_else_block[si.index()] = plan.take(
                        if_branch_blocks(steps[si.index()].else_body), steps[si.index()].span);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < step_count; ++si) {
                if (steps[si.index()].kind != RouteStep::Kind::Guard) continue;
                const auto fail_kind = steps[si.index()].guard->fail_kind;
                if (fail_kind == HirGuard::FailKind::LoopBreak ||
                    fail_kind == HirGuard::FailKind::LoopContinue) {
                    guard_fail_index[si.index()] = loop_control_target(
                        steps[si.index()], fail_kind == HirGuard::FailKind::LoopBreak);
                    continue;
                }
                guard_fail_index[si.index()] = plan.take(
                    guard_fail_block_count(*steps[si.index()].guard), steps[si.index()].span);
            }
            if (plan.failed)
                return frontend_error(FrontendError::TooManyItems,
                                      plan.failure_span,
                                      lit_str("static for-loop block budget exceeded"));

            ForLoopCtx body_match_arm_contexts[HirForLoopMatch::kMaxMatchArms]{};
            bool body_match_arm_context_ready[HirForLoopMatch::kMaxMatchArms]{};
            auto extend_for_loop_match_arm_ctx =
                [&](const HirForLoopMatchArm& arm,
                    const ForLoopCtx* base_ctx,
                    ForLoopCtx* scoped_ctx,
                    i64 arm_index) -> FrontendResult<const ForLoopCtx*> {
                if (body_match_arm_context_ready[arm_index])
                    return &body_match_arm_contexts[arm_index];
                if (arm.locals.len == 0) {
                    if (base_ctx != nullptr) body_match_arm_contexts[arm_index] = *base_ctx;
                    body_match_arm_context_ready[arm_index] = true;
                    return base_ctx != nullptr ? &body_match_arm_contexts[arm_index] : nullptr;
                }
                if (base_ctx != nullptr) *scoped_ctx = *base_ctx;
                const ForLoopCtx* body_ctx = scoped_ctx;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < arm.locals.len; ++li) {
                    const auto& local = arm.locals[li.index()];
                    auto local_value = mir_value(local.init, module, &fn, body_ctx);
                    if (!local_value) return core::make_unexpected(local_value.error());
                    auto local_binding = push_ctx_binding(
                        scoped_ctx, local.ref_index, local_value.value(), local.span);
                    if (!local_binding) return core::make_unexpected(local_binding.error());
                }
                return body_ctx;
            };
            auto body_match_arm_entry_index = [&](const HirForLoopMatchArm& arm,
                                                  u32 arm_index) -> u32 {
                if (arm.locals.len != 0) {
                    i64 first_effectful = -1;
                    for (range_int<0, HirForLoopMatchArm::kMaxLocals> li; li < arm.locals.len;) {
                        if (body_match_arm_local_needs_block[arm_index][li.index()]) {
                            first_effectful = li.value();
                            break;
                        }
                        if (!li.try_set((li + range_constant<1>()).value())) break;
                    }
                    if (first_effectful < 0) {
                        if (arm.has_arm_guard) return body_match_guard_index[arm_index];
                        if (arm.prelude_guard_count() != 0)
                            return body_match_prelude_guard_index[arm_index][0];
                        return body_match_case_index[arm_index];
                    }
                    if (arm.body_kind == HirForLoopMatchArm::BodyKind::If &&
                        arm.cond.span.start < arm.locals[first_effectful].span.start)
                        return body_match_case_index[arm_index];
                    const bool locals_before_guards =
                        arm.has_arm_guard
                            ? arm.locals[first_effectful].span.start < arm.arm_guard.span.start
                            : (arm.prelude_guard_count() == 0 ||
                               arm.locals[first_effectful].span.start < arm.guards[0].span.start);
                    if (locals_before_guards)
                        return body_match_arm_local_index[arm_index][first_effectful];
                }
                if (arm.has_arm_guard) return body_match_guard_index[arm_index];
                if (arm.prelude_guard_count() != 0)
                    return body_match_prelude_guard_index[arm_index][0];
                return body_match_case_index[arm_index];
            };
            auto body_match_arm_has_effectful_local = [&](const HirForLoopMatchArm& arm,
                                                          i64 arm_index) {
                for (range_int<0, HirForLoopMatchArm::kMaxLocals> li; li < arm.locals.len;) {
                    if (body_match_arm_local_needs_block[arm_index][li.index()]) return true;
                    if (!li.try_set((li + range_constant<1>()).value())) break;
                }
                return false;
            };
            auto body_match_next_guard = [&](const HirForLoopMatchArm& arm, Span after) -> i64 {
                i64 result = -1;
                i64 result_start = 0x7fffffffffffffffLL;
                for (range_int<0, HirForLoopMatchArm::kMaxPreludeGuards> gi;
                     gi < arm.prelude_guard_count();) {
                    const auto guard_start = range_int{arm.guards[gi.index()].span.start};
                    if (guard_start > after.start && guard_start < result_start) {
                        result = gi.value();
                        result_start = guard_start.value();
                    }
                    if (!gi.try_set((gi + range_constant<1>()).value())) break;
                }
                if (arm.has_arm_guard && arm.arm_guard.span.start > after.start &&
                    range_int{arm.arm_guard.span.start}.value() < result_start)
                    result = arm.prelude_guard_count();
                return result;
            };
            auto body_match_guard_target = [&](const HirForLoopMatchArm& arm,
                                               i64 arm_index,
                                               i64 guard_ordinal) {
                const Span guard_span = guard_ordinal < range_int{arm.prelude_guard_count()}.value()
                                            ? arm.guards[guard_ordinal].span
                                            : arm.arm_guard.span;
                const i64 next_guard = body_match_next_guard(arm, guard_span);
                const i64 next_guard_start =
                    next_guard < 0 ? 0x7fffffffffffffffLL
                                   : (next_guard < range_int{arm.prelude_guard_count()}.value()
                                          ? arm.guards[next_guard].span.start
                                          : arm.arm_guard.span.start);
                for (range_int<0, HirForLoopMatchArm::kMaxLocals> li; li < arm.locals.len;) {
                    if (body_match_arm_local_needs_block[arm_index][li.index()] &&
                        arm.locals[li.index()].span.start > guard_span.start &&
                        range_int{arm.locals[li.index()].span.start}.value() < next_guard_start)
                        return body_match_arm_local_index[arm_index][li.index()];
                    if (!li.try_set((li + range_constant<1>()).value())) break;
                }
                if (next_guard >= 0) {
                    return next_guard < range_int{arm.prelude_guard_count()}.value()
                               ? body_match_prelude_guard_index[arm_index][next_guard]
                               : body_match_guard_index[arm_index];
                }
                return body_match_case_index[arm_index];
            };
            auto prepare_body_match_arm_contexts =
                [&](const HirForLoopMatch& body_match,
                    const ForLoopCtx* ctx) -> FrontendResult<void> {
                range_int<0, HirForLoopMatch::kMaxMatchArms + 1> arm_cursor;
                while (arm_cursor < body_match.arms.len) {
                    range_int<0, HirForLoopMatch::kMaxMatchArms> arm_slot_index;
                    if (!arm_slot_index.try_set(arm_cursor.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    const auto ai = arm_slot_index.index();
                    arm_cursor = arm_slot_index + range_constant<1>();
                    const auto& arm = body_match.arms[ai];
                    auto& scoped_ctx = body_match_arm_contexts[ai];
                    if (ctx != nullptr) scoped_ctx = *ctx;
                    range_int<0, HirForLoopMatchArm::kMaxLocals + 1> local_cursor;
                    while (local_cursor < arm.locals.len) {
                        range_int<0, HirForLoopMatchArm::kMaxLocals> li;
                        if (!li.try_set(local_cursor.value()) ||
                            !local_cursor.try_set((local_cursor + range_constant<1>()).value()))
                            return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                        const auto& local = arm.locals[li.index()];
                        auto value = mir_value(local.init, module, &fn, &scoped_ctx);
                        if (!value) return core::make_unexpected(value.error());
                        if (!fn.values.push(value.value()))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        const auto value_index = fn.values.last_index();
                        if (!body_match_arm_local_needs_block[ai][li.index()]) {
                            ForLoopCtx::LocalBinding binding{};
                            binding.ref_index = local.ref_index;
                            binding.value = &fn.values[value_index];
                            if (!scoped_ctx.locals.push(binding))
                                return frontend_error(FrontendError::TooManyItems, local.span);
                            continue;
                        }
                        MirBlock local_block{};
                        local_block.label = cont_label();
                        if (!local_block.effects.push({value_index, local.span, true}))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        local_block.term.kind = MirTerminatorKind::Branch;
                        local_block.term.span = local.span;
                        local_block.term.then_block = [&]() {
                            const i64 next_guard = body_match_next_guard(arm, local.span);
                            auto next_local = li;
                            while (next_local.try_set((next_local + range_constant<1>()).value()) &&
                                   next_local < arm.locals.len) {
                                const auto index = next_local.index();
                                if (!body_match_arm_local_needs_block[ai][index]) continue;
                                if (next_guard < 0 ||
                                    arm.locals[index].span.start <
                                        (next_guard < range_int{arm.prelude_guard_count()}.value()
                                             ? arm.guards[next_guard].span.start
                                             : arm.arm_guard.span.start))
                                    return body_match_arm_local_index[ai][index];
                                break;
                            }
                            if (next_guard >= 0)
                                return next_guard < range_int{arm.prelude_guard_count()}.value()
                                           ? body_match_prelude_guard_index[ai][next_guard]
                                           : body_match_guard_index[ai];
                            return body_match_case_index[ai];
                        }();
                        local_block.term.else_block = local_block.term.then_block;
                        local_block.term.cond.kind = MirValueKind::BoolConst;
                        local_block.term.cond.type = MirTypeKind::Bool;
                        local_block.term.cond.bool_value = true;
                        if (!fn.blocks.push(local_block))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        MirValue bound{};
                        bound.kind = MirValueKind::BoundValue;
                        bound.type = value->type;
                        bound.shape_index = value->shape_index;
                        bound.has_int_range = value->has_int_range;
                        bound.int_range = value->int_range;
                        bound.lhs = &fn.values[value_index];
                        if (!fn.values.push(bound))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        ForLoopCtx::LocalBinding binding{};
                        binding.ref_index = local.ref_index;
                        binding.value = &fn.values.back();
                        if (!scoped_ctx.locals.push(binding))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                    }
                    body_match_arm_context_ready[ai] = true;
                }
                return {};
            };
            auto emit_body_match_prelude_guards =
                [&](const HirForLoopMatch& body_match,
                    const ForLoopCtx* ctx) -> FrontendResult<void> {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    const auto& arm = body_match.arms[ai.index()];
                    ForLoopCtx scoped_ctx{};
                    auto body_ctx =
                        extend_for_loop_match_arm_ctx(arm, ctx, &scoped_ctx, ai.to<unsigned>());
                    if (!body_ctx) return core::make_unexpected(body_ctx.error());
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                         gi < arm.prelude_guard_count();
                         ++gi) {
                        MirBlock guard_block{};
                        guard_block.label = cont_label();
                        guard_block.term.kind = MirTerminatorKind::Branch;
                        guard_block.term.span = arm.guards[gi.index()].span;
                        auto cond =
                            mir_value(arm.guards[gi.index()].cond, module, &fn, body_ctx.value());
                        if (!cond) return core::make_unexpected(cond.error());
                        guard_block.term.cond = cond.value();
                        range_int<1, HirForLoopMatchArm::kMaxPreludeGuards> next_guard;
                        guard_block.term.then_block =
                            body_match_arm_has_effectful_local(arm, ai.to<unsigned>())
                                ? body_match_guard_target(arm, ai.to<unsigned>(), gi.to<unsigned>())
                                : (next_guard.try_set(
                                       (range_int{gi} + range_constant<1>()).value()) &&
                                           next_guard < arm.prelude_guard_count()
                                       ? body_match_prelude_guard_index[ai.index()]
                                                                       [next_guard.index()]
                                       : body_match_case_index[ai.index()]);
                        guard_block.term.else_block =
                            body_match_prelude_guard_fail_index[ai.index()][gi.index()];
                        if (!fn.blocks.push(guard_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    }
                }
                return {};
            };
            auto emit_body_match_prelude_guard_fails =
                [&](const HirForLoopMatch& body_match,
                    const ForLoopCtx* ctx) -> FrontendResult<void> {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    const auto& arm = body_match.arms[ai.index()];
                    ForLoopCtx scoped_ctx{};
                    auto body_ctx =
                        extend_for_loop_match_arm_ctx(arm, ctx, &scoped_ctx, ai.to<unsigned>());
                    if (!body_ctx) return core::make_unexpected(body_ctx.error());
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                         gi < arm.prelude_guard_count();
                         ++gi) {
                        auto emitted = emit_guard_fail(arm.guards[gi.index()], body_ctx.value());
                        if (!emitted) return core::make_unexpected(emitted.error());
                    }
                }
                return {};
            };

            range_int<0, kMaxForRouteSteps + 1> step_cursor;
            while (step_cursor < step_count) {
                range_int<0, kMaxForRouteSteps> step_pos;
                if (!step_pos.try_set(step_cursor.value()) ||
                    !step_cursor.try_set((step_cursor + range_constant<1>()).value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                BlockPlan::Count position;
                if (!position.try_set(step_pos.value()))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                const auto si = position.to<BlockPlan::Index>();
                const ForLoopCtx* step_ctx = route_step_ctx(steps[si]);
                MirBlock block{};
                block.label = si == 0 ? entry_label() : cont_label();
                if (steps[si].kind == RouteStep::Kind::Effect) {
                    if (!block.effects.push({steps[si].effect_value_index, steps[si].span, true}))
                        return frontend_error(FrontendError::TooManyItems, steps[si].span);
                    block.term.kind = MirTerminatorKind::Branch;
                    block.term.span = steps[si].span;
                    block.term.cond.kind = MirValueKind::BoolConst;
                    block.term.cond.type = MirTypeKind::Bool;
                    block.term.cond.bool_value = true;
                    BlockPlan::Index next;
                    if (!(range_int{si} + range_constant<1>()).to(&next))
                        return frontend_error(FrontendError::TooManyItems, steps[si].span);
                    block.term.then_block = next;
                    block.term.else_block = next;
                    if (!fn.blocks.push(block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    continue;
                }
                if (steps[si].kind == RouteStep::Kind::Term) {
                    set_term_from_hir(&block.term, *steps[si].term, step_ctx);
                    if (!fn.blocks.push(block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    continue;
                }
                if (steps[si].kind == RouteStep::Kind::If) {
                    const auto& body_if = *steps[si].body_if;
                    block.term.kind = MirTerminatorKind::Branch;
                    block.term.span = body_if.span;
                    auto cond = mir_value(body_if.cond, module, &fn, step_ctx);
                    if (!cond) return core::make_unexpected(cond.error());
                    block.term.cond = cond.value();
                    const bool all_term = body_if.then_kind == HirForLoopIf::BranchKind::Term &&
                                          body_if.else_kind == HirForLoopIf::BranchKind::Term;
                    if (all_term) {
                        block.term.then_block = terminal_index;
                        range_int<0, MirFunction::kMaxBlocks + 1> branch_blocks;
                        if (!branch_blocks.try_set(if_branch_blocks(steps[si].then_body)) ||
                            !(range_int{terminal_index} + branch_blocks).to(&block.term.else_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    } else {
                        block.term.then_block =
                            (body_if.then_kind == HirForLoopIf::BranchKind::Term ||
                             steps[si].then_body != nullptr)
                                ? cond_if_then_block[si]
                                : loop_control_target(
                                      steps[si],
                                      body_if.then_kind == HirForLoopIf::BranchKind::Break);
                        block.term.else_block =
                            (body_if.else_kind == HirForLoopIf::BranchKind::Term ||
                             steps[si].else_body != nullptr)
                                ? cond_if_else_block[si]
                                : loop_control_target(
                                      steps[si],
                                      body_if.else_kind == HirForLoopIf::BranchKind::Break);
                    }
                    if (!fn.blocks.push(block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    continue;
                }
                if (steps[si].kind == RouteStep::Kind::Match) {
                    const auto& body_match = *steps[si].body_match;
                    if (body_match.arms.len == 0)
                        return frontend_error(FrontendError::UnsupportedSyntax, body_match.span);
                    auto subject = mir_value(body_match.match_expr, module, &fn, step_ctx);
                    if (!subject) return core::make_unexpected(subject.error());
                    auto body_match_fallthrough_target = [&](u32 arm_index) -> u32 {
                        const auto next = range_int{arm_index} + range_constant<1>();
                        unsigned next_idx = 0;
                        if (next.to(&next_idx) && next_idx < body_match.arms.len) {
                            if (body_match.arms[next_idx].is_wildcard)
                                return body_match_arm_entry_index(body_match.arms[next_idx],
                                                                  next_idx);
                            const auto ordinal = body_match_test_ordinal[next_idx];
                            return ordinal == 0 ? si : body_match_extra_test_index[ordinal];
                        }
                        return body_match_arm_entry_index(body_match.arms.back(),
                                                          body_match.arms.last_index());
                    };
                    if (body_match_non_wildcard_count == 0) {
                        if (hir_requires_ordered_evaluation(body_match.match_expr)) {
                            if (!fn.values.push(subject.value()))
                                return frontend_error(FrontendError::OutOfMemory,
                                                      body_match.match_expr.span);
                            if (!block.effects.push(
                                    {fn.values.last_index(), body_match.match_expr.span, false}))
                                return frontend_error(FrontendError::TooManyItems,
                                                      body_match.match_expr.span);
                        }
                        block.term.kind = MirTerminatorKind::Branch;
                        block.term.cond.kind = MirValueKind::BoolConst;
                        block.term.cond.type = MirTypeKind::Bool;
                        block.term.cond.bool_value = true;
                        block.term.then_block = body_match_arm_entry_index(body_match.arms[0], 0);
                        block.term.else_block = block.term.then_block;
                    } else {
                        auto arm_pattern =
                            mir_value(body_match.arms[0].pattern, module, &fn, step_ctx);
                        if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                        block.term.kind = MirTerminatorKind::Branch;
                        block.term.use_cmp = true;
                        block.term.span = body_match.arms[0].span;
                        block.term.lhs = subject.value();
                        block.term.rhs = arm_pattern.value();
                        block.term.then_block = body_match_arm_entry_index(body_match.arms[0], 0);
                        block.term.else_block = body_match_non_wildcard_count > 1
                                                    ? body_match_extra_test_index[1]
                                                    : body_match_fallthrough_target(0);
                    }
                    if (!fn.blocks.push(block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    continue;
                }
                if (steps[si].kind == RouteStep::Kind::Break) {
                    const u32 target = loop_control_target(steps[si], true);
                    block.term.kind = MirTerminatorKind::Branch;
                    block.term.span = steps[si].span;
                    block.term.cond.kind = MirValueKind::BoolConst;
                    block.term.cond.type = MirTypeKind::Bool;
                    block.term.cond.bool_value = true;
                    block.term.then_block = target;
                    block.term.else_block = target;
                    if (!fn.blocks.push(block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    continue;
                }
                block.term.kind = MirTerminatorKind::Branch;
                block.term.span = steps[si].guard->span;
                auto cond = mir_value(steps[si].guard->cond, module, &fn, step_ctx);
                if (!cond) return core::make_unexpected(cond.error());
                block.term.cond = cond.value();
                if (!(range_int{si} + range_constant<1>()).to(&block.term.then_block))
                    return frontend_error(FrontendError::TooManyItems, steps[si].span);
                block.term.else_block = guard_fail_index[si];
                if (!fn.blocks.push(block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }

            const ForLoopCtx* terminating_ctx =
                has_terminating_step ? route_step_ctx(steps[terminating_step_index]) : nullptr;
            if (has_terminating_step && steps[terminating_step_index].kind == RouteStep::Kind::If) {
                const auto& body_if = *steps[terminating_step_index].body_if;
                auto then_branch = emit_if_branch(
                    steps[terminating_step_index].then_body, body_if.then_term, terminating_ctx);
                if (!then_branch) return core::make_unexpected(then_branch.error());
                auto else_branch = emit_if_branch(
                    steps[terminating_step_index].else_body, body_if.else_term, terminating_ctx);
                if (!else_branch) return core::make_unexpected(else_branch.error());
            } else if (has_terminating_step &&
                       steps[terminating_step_index].kind == RouteStep::Kind::Match) {
                const auto& body_match = *steps[terminating_step_index].body_match;
                auto subject = mir_value(body_match.match_expr, module, &fn, terminating_ctx);
                if (!subject) return core::make_unexpected(subject.error());
                auto body_match_fallthrough_target = [&](u32 arm_index) -> u32 {
                    const auto next = range_int{arm_index} + range_constant<1>();
                    unsigned next_idx = 0;
                    if (next.to(&next_idx) && next_idx < body_match.arms.len) {
                        if (body_match.arms[next_idx].is_wildcard)
                            return body_match_arm_entry_index(body_match.arms[next_idx], next_idx);
                        return body_match_extra_test_index[body_match_test_ordinal[next_idx]];
                    }
                    return body_match_arm_entry_index(body_match.arms.back(),
                                                      body_match.arms.last_index());
                };
                for (range_int<0, HirForLoopMatch::kMaxMatchArms> ai{range_constant<1>()};
                     ai < body_match_non_wildcard_count.value();) {
                    MirBlock test_block{};
                    test_block.label = match_test_label();
                    auto arm_pattern = mir_value(
                        body_match.arms[ai.index()].pattern, module, &fn, terminating_ctx);
                    if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                    test_block.term.kind = MirTerminatorKind::Branch;
                    test_block.term.use_cmp = true;
                    test_block.term.span = body_match.arms[ai.index()].span;
                    test_block.term.lhs = subject.value();
                    test_block.term.rhs = arm_pattern.value();
                    test_block.term.then_block = body_match_arm_entry_index(
                        body_match.arms[ai.index()], ai.to<decltype(body_match.arms.len)>());
                    range_int<1, HirForLoopMatch::kMaxMatchArms> next_test;
                    test_block.term.else_block =
                        next_test.try_set((ai + range_constant<1>()).value()) &&
                                next_test < body_match_non_wildcard_count.value()
                            ? body_match_extra_test_index[next_test.index()]
                            : body_match_fallthrough_target(ai.to<decltype(body_match.arms.len)>());
                    if (!fn.blocks.push(test_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                auto prepared_arm_contexts =
                    prepare_body_match_arm_contexts(body_match, terminating_ctx);
                if (!prepared_arm_contexts)
                    return core::make_unexpected(prepared_arm_contexts.error());
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    const auto& arm = body_match.arms[ai.index()];
                    if (!arm.has_arm_guard) continue;
                    ForLoopCtx scoped_ctx{};
                    auto body_ctx = extend_for_loop_match_arm_ctx(
                        arm, terminating_ctx, &scoped_ctx, ai.to<unsigned>());
                    if (!body_ctx) return core::make_unexpected(body_ctx.error());
                    MirBlock guard_block{};
                    guard_block.label = cont_label();
                    guard_block.term.kind = MirTerminatorKind::Branch;
                    guard_block.term.span = arm.arm_guard.span;
                    auto guard = mir_value(arm.arm_guard, module, &fn, body_ctx.value());
                    if (!guard) return core::make_unexpected(guard.error());
                    guard_block.term.cond = guard.value();
                    guard_block.term.then_block =
                        body_match_arm_has_effectful_local(arm, ai.to<unsigned>())
                            ? body_match_guard_target(
                                  arm, ai.to<unsigned>(), arm.prelude_guard_count())
                            : (arm.prelude_guard_count() != 0
                                   ? body_match_prelude_guard_index[ai.index()][0]
                                   : body_match_case_index[ai.index()]);
                    guard_block.term.else_block = body_match_fallthrough_target(ai.to<unsigned>());
                    if (!fn.blocks.push(guard_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }
                auto prelude_guards = emit_body_match_prelude_guards(body_match, terminating_ctx);
                if (!prelude_guards) return core::make_unexpected(prelude_guards.error());
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < body_match.arms.len; ++ai) {
                    const auto& arm = body_match.arms[ai.index()];
                    ForLoopCtx scoped_ctx{};
                    auto body_ctx = extend_for_loop_match_arm_ctx(
                        arm, terminating_ctx, &scoped_ctx, ai.to<unsigned>());
                    if (!body_ctx) return core::make_unexpected(body_ctx.error());
                    if (arm.timer_body_index != 0xffffffffu) {
                        auto emitted =
                            emit_guard_fail(arm.guards[arm.timer_body_index], body_ctx.value());
                        if (!emitted) return core::make_unexpected(emitted.error());
                        continue;
                    }
                    MirBlock case_block{};
                    case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                    if (arm.body_kind == HirForLoopMatchArm::BodyKind::If) {
                        case_block.term.kind = MirTerminatorKind::Branch;
                        case_block.term.span = arm.cond.span;
                        auto cond = mir_value(arm.cond, module, &fn, body_ctx.value());
                        if (!cond) return core::make_unexpected(cond.error());
                        case_block.term.cond = cond.value();
                        case_block.term.then_block = body_match_then_index[ai.index()];
                        for (range_int<0, HirForLoopMatchArm::kMaxLocals> li;
                             li < arm.locals.len;) {
                            if (body_match_arm_local_needs_block[ai.index()][li.index()] &&
                                arm.locals[li.index()].span.start > arm.cond.span.start) {
                                case_block.term.then_block =
                                    body_match_arm_local_index[ai.index()][li.index()];
                                break;
                            }
                            if (!li.try_set((li + range_constant<1>()).value())) break;
                        }
                        case_block.term.else_block = body_match_else_index[ai.index()];
                    } else {
                        set_term_from_hir(&case_block.term, arm.direct_term, body_ctx.value());
                    }
                    if (!fn.blocks.push(case_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    if (arm.body_kind == HirForLoopMatchArm::BodyKind::If) {
                        MirBlock then_block{};
                        then_block.label = then_label();
                        set_term_from_hir(&then_block.term, arm.then_term, body_ctx.value());
                        if (!fn.blocks.push(then_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);

                        MirBlock else_block{};
                        else_block.label = else_label();
                        set_term_from_hir(&else_block.term, arm.else_term, body_ctx.value());
                        if (!fn.blocks.push(else_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    }
                }
                auto prelude_fails =
                    emit_body_match_prelude_guard_fails(body_match, terminating_ctx);
                if (!prelude_fails) return core::make_unexpected(prelude_fails.error());
            }

            if (!has_terminating_step) {
                // Body block: the route's terminal control after every
                // guard-only loop iteration has passed.
                MirBlock body_block{};
                body_block.label = cont_label();
                if (source_route.control.kind == HirControlKind::Direct) {
                    set_term_from_hir(&body_block.term, source_route.control.direct_term);
                    if (!fn.blocks.push(body_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                } else if (source_route.control.kind == HirControlKind::If) {
                    body_block.term.kind = MirTerminatorKind::Branch;
                    body_block.term.span = source_route.control.cond.span;
                    auto if_cond = mir_value(source_route.control.cond, module, &fn);
                    if (!if_cond) return core::make_unexpected(if_cond.error());
                    body_block.term.cond = if_cond.value();
                    body_block.term.then_block = then_index;
                    body_block.term.else_block = else_index;
                    if (!fn.blocks.push(body_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);

                    MirBlock then_block{};
                    then_block.label = then_label();
                    set_term_from_hir(&then_block.term, source_route.control.then_term);
                    if (!fn.blocks.push(then_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);

                    MirBlock else_block{};
                    else_block.label = else_label();
                    set_term_from_hir(&else_block.term, source_route.control.else_term);
                    if (!fn.blocks.push(else_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                } else {
                    auto subject = mir_value(source_route.control.match_expr, module, &fn);
                    if (!subject) return core::make_unexpected(subject.error());
                    auto arm_fallthrough_target = [&](i64 ai) -> FrontendResult<i64> {
                        if (ai < range_int{match_test_count}.index()) return match_fallback[ai];
                        return frontend_error(FrontendError::UnsupportedSyntax,
                                              source_route.control.match_arms[ai].span);
                    };
                    if (match_test_count == 0) {
                        const auto& arm = source_route.control.match_arms[0];
                        body_block.label =
                            arm.is_wildcard ? match_default_label() : match_case_label();
                        if (hir_requires_ordered_evaluation(source_route.control.match_expr)) {
                            if (!fn.values.push(subject.value()))
                                return frontend_error(FrontendError::OutOfMemory,
                                                      source_route.control.match_expr.span);
                            if (!body_block.effects.push({fn.values.last_index(),
                                                          source_route.control.match_expr.span,
                                                          false}))
                                return frontend_error(FrontendError::TooManyItems,
                                                      source_route.control.match_expr.span);
                        }
                        if (arm.has_arm_guard) {
                            auto guarded = set_match_arm_guard_branch(
                                body_block,
                                arm,
                                match_arm_guard_index[0][0],
                                match_arm_body_index[0],
                                [&] { return arm_fallthrough_target(0); });
                            if (!guarded) return core::make_unexpected(guarded.error());
                        } else if (arm.guards.len != 0) {
                            auto cond = mir_value(arm.guards[0].cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            body_block.term.kind = MirTerminatorKind::Branch;
                            body_block.term.span = arm.guards[0].span;
                            body_block.term.cond = cond.value();
                            body_block.term.then_block = arm.guards.len > 1
                                                             ? match_arm_guard_index[0][1]
                                                             : match_arm_body_index[0];
                            body_block.term.else_block = match_arm_guard_fail_index[0][0];
                        } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            body_block.term.kind = MirTerminatorKind::Branch;
                            body_block.term.span = arm.cond.span;
                            auto cond = mir_value(arm.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            body_block.term.cond = cond.value();
                            body_block.term.then_block = match_arm_then_index[0];
                            body_block.term.else_block = match_arm_else_index[0];
                        } else {
                            set_term_from_hir(&body_block.term, arm.direct_term);
                        }
                        auto binding = append_case_phase0(body_block, arm);
                        if (!binding) return core::make_unexpected(binding.error());
                        if (!fn.blocks.push(body_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        auto guard_blocks =
                            emit_match_prelude_guard_blocks(arm,
                                                            0,
                                                            match_arm_guard_index,
                                                            match_arm_guard_fail_index,
                                                            match_arm_body_index);
                        if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                        if (arm.guards.len != 0 || arm.has_arm_guard) {
                            MirBlock match_body_block{};
                            match_body_block.label = cont_label();
                            if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                match_body_block.term.kind = MirTerminatorKind::Branch;
                                match_body_block.term.span = arm.cond.span;
                                auto cond = mir_value(arm.cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                match_body_block.term.cond = cond.value();
                                match_body_block.term.then_block = match_arm_then_index[0];
                                match_body_block.term.else_block = match_arm_else_index[0];
                            } else {
                                set_term_from_hir(&match_body_block.term, arm.direct_term);
                            }
                            auto binding =
                                append_phase_binds(match_body_block, arm, arm.guards.len);
                            if (!binding) return core::make_unexpected(binding.error());
                            if (!fn.blocks.push(match_body_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < arm.guards.len;
                                 ++gi) {
                                auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                                if (!emitted) return core::make_unexpected(emitted.error());
                            }
                        }
                        if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            MirBlock then_block{};
                            then_block.label = then_label();
                            set_term_from_hir(&then_block.term, arm.then_term);
                            if (!fn.blocks.push(then_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            MirBlock else_block{};
                            else_block.label = else_label();
                            set_term_from_hir(&else_block.term, arm.else_term);
                            if (!fn.blocks.push(else_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                        }
                    } else {
                        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < match_test_count;
                             ++ai) {
                            MirBlock test_block{};
                            test_block.label = ai == 0 ? cont_label() : match_test_label();
                            const auto& arm = source_route.control.match_arms[ai.index()];
                            auto arm_pattern = mir_value(arm.pattern, module, &fn);
                            if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                            test_block.term.kind = MirTerminatorKind::Branch;
                            test_block.term.use_cmp = true;
                            test_block.term.span = arm.span;
                            test_block.term.lhs = subject.value();
                            test_block.term.rhs = arm_pattern.value();
                            test_block.term.then_block = match_arm_block_index[ai.index()];
                            test_block.term.else_block = match_fallback[ai.index()];
                            if (!fn.blocks.push(test_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                        }
                        range_int<0, HirControl::kMaxMatchArms + 1> arm_cursor;
                        while (arm_cursor < match_arm_count) {
                            range_int<0, HirControl::kMaxMatchArms> arm_slot_index;
                            if (!arm_slot_index.try_set(arm_cursor.value()))
                                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                            const auto ai = arm_slot_index.index();
                            arm_cursor = arm_slot_index + range_constant<1>();
                            MirBlock case_block{};
                            const auto& arm = source_route.control.match_arms[ai];
                            case_block.label =
                                arm.is_wildcard ? match_default_label() : match_case_label();
                            if (arm.has_arm_guard) {
                                auto guarded = set_match_arm_guard_branch(
                                    case_block,
                                    arm,
                                    match_arm_guard_index[ai][0],
                                    match_arm_body_index[ai],
                                    [&] { return arm_fallthrough_target(ai); });
                                if (!guarded) return core::make_unexpected(guarded.error());
                            } else if (arm.guards.len != 0) {
                                auto cond = mir_value(arm.guards[0].cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                case_block.term.kind = MirTerminatorKind::Branch;
                                case_block.term.span = arm.guards[0].span;
                                case_block.term.cond = cond.value();
                                case_block.term.then_block = arm.guards.len > 1
                                                                 ? match_arm_guard_index[ai][1]
                                                                 : match_arm_body_index[ai];
                                case_block.term.else_block = match_arm_guard_fail_index[ai][0];
                            } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                case_block.term.kind = MirTerminatorKind::Branch;
                                case_block.term.span = arm.cond.span;
                                auto cond = mir_value(arm.cond, module, &fn);
                                if (!cond) return core::make_unexpected(cond.error());
                                case_block.term.cond = cond.value();
                                case_block.term.then_block = match_arm_then_index[ai];
                                case_block.term.else_block = match_arm_else_index[ai];
                            } else {
                                set_term_from_hir(&case_block.term, arm.direct_term);
                            }
                            auto binding = append_case_phase0(case_block, arm);
                            if (!binding) return core::make_unexpected(binding.error());
                            if (!fn.blocks.push(case_block))
                                return frontend_error(FrontendError::TooManyItems, fn.span);
                            auto guard_blocks =
                                emit_match_prelude_guard_blocks(arm,
                                                                ai,
                                                                match_arm_guard_index,
                                                                match_arm_guard_fail_index,
                                                                match_arm_body_index);
                            if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                            if (arm.guards.len != 0 || arm.has_arm_guard) {
                                MirBlock match_body_block{};
                                match_body_block.label = cont_label();
                                if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                    match_body_block.term.kind = MirTerminatorKind::Branch;
                                    match_body_block.term.span = arm.cond.span;
                                    auto cond = mir_value(arm.cond, module, &fn);
                                    if (!cond) return core::make_unexpected(cond.error());
                                    match_body_block.term.cond = cond.value();
                                    match_body_block.term.then_block = match_arm_then_index[ai];
                                    match_body_block.term.else_block = match_arm_else_index[ai];
                                } else {
                                    set_term_from_hir(&match_body_block.term, arm.direct_term);
                                }
                                auto binding =
                                    append_phase_binds(match_body_block, arm, arm.guards.len);
                                if (!binding) return core::make_unexpected(binding.error());
                                if (!fn.blocks.push(match_body_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                                for (::safecpp::range_int<0> gi;
                                     gi < range_int{arm.guards.len}.value();
                                     ++gi) {
                                    auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                                    if (!emitted) return core::make_unexpected(emitted.error());
                                }
                            }
                            if (arm.body_kind == HirMatchArm::BodyKind::If) {
                                MirBlock then_block{};
                                then_block.label = then_label();
                                set_term_from_hir(&then_block.term, arm.then_term);
                                if (!fn.blocks.push(then_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                                MirBlock else_block{};
                                else_block.label = else_label();
                                set_term_from_hir(&else_block.term, arm.else_term);
                                if (!fn.blocks.push(else_block))
                                    return frontend_error(FrontendError::TooManyItems, fn.span);
                            }
                        }
                    }
                }
            }

            // Terminator blocks for conditional loop-body ifs, in the same
            // order their indices were reserved above.
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < step_count; ++si) {
                if (steps[si.index()].kind != RouteStep::Kind::If) continue;
                const auto& body_if = *steps[si.index()].body_if;
                const bool all_term = body_if.then_kind == HirForLoopIf::BranchKind::Term &&
                                      body_if.else_kind == HirForLoopIf::BranchKind::Term;
                if (all_term) continue;
                const ForLoopCtx* step_ctx = route_step_ctx(steps[si.index()]);
                if (body_if.then_kind == HirForLoopIf::BranchKind::Term ||
                    steps[si.index()].then_body != nullptr) {
                    auto branch = emit_if_branch(
                        steps[si.index()].then_body,
                        body_if.then_term,
                        step_ctx,
                        loop_control_target(steps[si.index()],
                                            body_if.then_kind == HirForLoopIf::BranchKind::Break));
                    if (!branch) return core::make_unexpected(branch.error());
                }
                if (body_if.else_kind == HirForLoopIf::BranchKind::Term ||
                    steps[si.index()].else_body != nullptr) {
                    auto branch = emit_if_branch(
                        steps[si.index()].else_body,
                        body_if.else_term,
                        step_ctx,
                        loop_control_target(steps[si.index()],
                                            body_if.else_kind == HirForLoopIf::BranchKind::Break));
                    if (!branch) return core::make_unexpected(branch.error());
                }
            }

            // Fail blocks, one per route/virtual guard step.
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < step_count; ++si) {
                if (steps[si.index()].kind != RouteStep::Kind::Guard) continue;
                const auto fail_kind = steps[si.index()].guard->fail_kind;
                // Loop-control guards branch straight to an unrolled step block.
                if (fail_kind == HirGuard::FailKind::LoopBreak ||
                    fail_kind == HirGuard::FailKind::LoopContinue)
                    continue;
                auto emitted =
                    emit_guard_fail(*steps[si.index()].guard, route_step_ctx(steps[si.index()]));
                if (!emitted) return core::make_unexpected(emitted.error());
            }

            if (invalid_forward_path) return core::make_unexpected(forward_path_error);
            if (!forward_preflight_metadata_valid(*mir, fn)) {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }
            if (!mir->functions.push(fn))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            if (!mir->functions.back().values.ok())
                return frontend_error(FrontendError::OutOfMemory);
            continue;
        }

        if (fn.waits.len != 0 && source_route.decorator_guard_count != 0) {
            const u32 kGuardCount = source_route.guards.len;
            const bool kScope = source_route.control.kind == HirControlKind::Direct &&
                                fn.waits.len <= MirFunction::kMaxWaits;
            if (!kScope) return frontend_error(FrontendError::UnsupportedSyntax, fn.span);

            const u32 kYieldIndex = kGuardCount;
            BlockPlan plan;
            plan.advance(kYieldIndex, fn.span);
            plan.advance(1, fn.span);
            const auto kTerminalIndex = plan.take(1, fn.span);
            plan_guard_failures(plan);
            if (plan.failed) return frontend_error(FrontendError::TooManyItems, plan.failure_span);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                const auto& guard = source_route.guards[gi.index()];
                MirBlock guard_block{};
                guard_block.label = gi == 0 ? entry_label() : cont_label();
                guard_block.term.kind = MirTerminatorKind::Branch;
                guard_block.term.span = guard.span;
                auto cond = mir_value(guard.cond, module, &fn);
                if (!cond) return core::make_unexpected(cond.error());
                guard_block.term.cond = cond.value();
                if (!(range_int{gi} + range_constant<1>()).to(&guard_block.term.then_block))
                    return frontend_error(FrontendError::TooManyItems, guard.span);
                guard_block.term.else_block = route_guard_fail[gi.index()];
                if (!fn.blocks.push(guard_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
            }

            MirBlock yield_block{};
            yield_block.label = cont_label();
            yield_block.term.kind = MirTerminatorKind::YieldTimer;
            yield_block.term.span = fn.waits[0].span;
            yield_block.term.yield_event_kind = fn.waits[0].event_kind;
            yield_block.term.yield_ms = fn.waits[0].ms;
            yield_block.term.yield_arm_mask = fn.waits[0].arm_mask;
            yield_block.term.yield_next_state = 1;
            if (!fn.blocks.push(yield_block))
                return frontend_error(FrontendError::TooManyItems, fn.span);

            MirBlock terminal_block{};
            terminal_block.label = cont_label();
            set_term_from_hir(&terminal_block.term, source_route.control.direct_term);
            if (!fn.blocks.push(terminal_block))
                return frontend_error(FrontendError::TooManyItems, fn.span);

            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                auto emitted = emit_guard_fail(source_route.guards[gi.index()]);
                if (!emitted) return core::make_unexpected(emitted.error());
            }

            fn.state_zero_enters_entry = true;
            fn.resume_terminal_block = kTerminalIndex;
            if (invalid_forward_path) return core::make_unexpected(forward_path_error);
            if (!forward_preflight_metadata_valid(*mir, fn)) {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }
            if (!mir->functions.push(fn))
                return frontend_error(FrontendError::TooManyItems, fn.span);
            if (!mir->functions.back().values.ok())
                return frontend_error(FrontendError::OutOfMemory);
            continue;
        }

        MirBlock block{};
        block.label = entry_label();
        if (source_route.guards.len != 0) {
            const u32 kGuardCount = source_route.guards.len;

            if (source_route.control.kind == HirControlKind::Direct) {
                const u32 kBodyIndex = kGuardCount;
                BlockPlan plan;
                plan.advance(kBodyIndex, fn.span);
                plan.advance(1, fn.span);
                plan_guard_failures(plan);
                if (plan.failed)
                    return frontend_error(FrontendError::TooManyItems, plan.failure_span);
                const auto& guard0 = source_route.guards[0];
                block.term.kind = MirTerminatorKind::Branch;
                block.term.span = guard0.span;
                auto cond0 = mir_value(guard0.cond, module, &fn);
                if (!cond0) return core::make_unexpected(cond0.error());
                block.term.cond = cond0.value();
                block.term.then_block = kGuardCount > 1 ? 1 : kBodyIndex;
                block.term.else_block = route_guard_fail[0];
                if (!fn.blocks.push(block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                for (::safecpp::range_int<1, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    MirBlock guard_block{};
                    guard_block.label = cont_label();
                    const auto& guard = source_route.guards[gi.index()];
                    guard_block.term.kind = MirTerminatorKind::Branch;
                    guard_block.term.span = guard.span;
                    auto cond = mir_value(guard.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    guard_block.term.cond = cond.value();
                    if (!(range_int{gi} + range_constant<1>()).to(&guard_block.term.then_block))
                        return frontend_error(FrontendError::TooManyItems, guard.span);
                    guard_block.term.else_block = route_guard_fail[gi.index()];
                    if (!fn.blocks.push(guard_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }

                MirBlock cont_block{};
                cont_block.label = cont_label();
                set_term_from_hir(&cont_block.term, source_route.control.direct_term);
                auto effects = set_route_return_effects(cont_block);
                if (!effects) return core::make_unexpected(effects.error());
                if (!fn.blocks.push(cont_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    auto emitted = emit_guard_fail(source_route.guards[gi.index()]);
                    if (!emitted) return core::make_unexpected(emitted.error());
                }
            } else if (source_route.control.kind == HirControlKind::If) {
                const u32 kBodyIndex = kGuardCount;
                BlockPlan plan;
                plan.advance(kBodyIndex, fn.span);
                plan.advance(1, fn.span);
                const auto kThenIndex = plan.take(1, fn.span);
                const auto kElseIndex = plan.take(1, fn.span);
                plan_guard_failures(plan);
                if (plan.failed)
                    return frontend_error(FrontendError::TooManyItems, plan.failure_span);
                const auto& guard0 = source_route.guards[0];
                block.term.kind = MirTerminatorKind::Branch;
                block.term.span = guard0.span;
                auto cond0 = mir_value(guard0.cond, module, &fn);
                if (!cond0) return core::make_unexpected(cond0.error());
                block.term.cond = cond0.value();
                block.term.then_block = kGuardCount > 1 ? 1 : kBodyIndex;
                block.term.else_block = route_guard_fail[0];
                if (!fn.blocks.push(block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                for (::safecpp::range_int<1, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    MirBlock guard_block{};
                    guard_block.label = cont_label();
                    const auto& guard = source_route.guards[gi.index()];
                    guard_block.term.kind = MirTerminatorKind::Branch;
                    guard_block.term.span = guard.span;
                    auto cond = mir_value(guard.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    guard_block.term.cond = cond.value();
                    if (!(range_int{gi} + range_constant<1>()).to(&guard_block.term.then_block))
                        return frontend_error(FrontendError::TooManyItems, guard.span);
                    guard_block.term.else_block = route_guard_fail[gi.index()];
                    if (!fn.blocks.push(guard_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }

                MirBlock cont_block{};
                cont_block.label = cont_label();
                cont_block.term.kind = MirTerminatorKind::Branch;
                cont_block.term.span = source_route.control.cond.span;
                auto if_cond = mir_value(source_route.control.cond, module, &fn);
                if (!if_cond) return core::make_unexpected(if_cond.error());
                cont_block.term.cond = if_cond.value();
                cont_block.term.then_block = kThenIndex;
                cont_block.term.else_block = kElseIndex;
                if (!fn.blocks.push(cont_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                MirBlock then_block{};
                then_block.label = then_label();
                set_term_from_hir(&then_block.term, source_route.control.then_term);
                if (!fn.blocks.push(then_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                MirBlock else_block{};
                else_block.label = else_label();
                set_term_from_hir(&else_block.term, source_route.control.else_term);
                if (!fn.blocks.push(else_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    auto emitted = emit_guard_fail(source_route.guards[gi.index()]);
                    if (!emitted) return core::make_unexpected(emitted.error());
                }
            } else if (source_route.control.kind == HirControlKind::Match) {
                const u32 kArmCount = source_route.control.match_arms.len;
                const auto kTestCount = source_route.control.match_arms.last_index();
                BlockPlan plan;
                plan.advance(kGuardCount, fn.span);
                plan_match(plan, false);

                plan_guard_failures(plan);
                if (plan.failed)
                    return frontend_error(FrontendError::TooManyItems, plan.failure_span);
                const auto& guard0 = source_route.guards[0];
                block.term.kind = MirTerminatorKind::Branch;
                block.term.span = guard0.span;
                auto cond0 = mir_value(guard0.cond, module, &fn);
                if (!cond0) return core::make_unexpected(cond0.error());
                block.term.cond = cond0.value();
                block.term.then_block =
                    kGuardCount > 1 ? 1 : (kTestCount > 0 ? kGuardCount : match_arm_block_index[0]);
                block.term.else_block = route_guard_fail[0];
                if (!fn.blocks.push(block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);

                for (::safecpp::range_int<1, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    MirBlock guard_block{};
                    guard_block.label = cont_label();
                    const auto& guard = source_route.guards[gi.index()];
                    guard_block.term.kind = MirTerminatorKind::Branch;
                    guard_block.term.span = guard.span;
                    auto cond = mir_value(guard.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    guard_block.term.cond = cond.value();
                    if (!(range_int{gi} + range_constant<1>()).to(&guard_block.term.then_block))
                        return frontend_error(FrontendError::TooManyItems, guard.span);
                    guard_block.term.else_block = route_guard_fail[gi.index()];
                    if (!fn.blocks.push(guard_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }

                auto subject = mir_value(source_route.control.match_expr, module, &fn);
                if (!subject) return core::make_unexpected(subject.error());
                auto arm_fallthrough_target = [&](u32 ai) -> FrontendResult<u32> {
                    if (ai < kTestCount) return match_fallback[ai];
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          source_route.control.match_arms[ai].span);
                };
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < kTestCount; ++ai) {
                    MirBlock test_block{};
                    test_block.label = ai == 0 ? cont_label() : match_test_label();
                    const auto& arm = source_route.control.match_arms[ai.index()];
                    auto arm_pattern = mir_value(arm.pattern, module, &fn);
                    if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                    test_block.term.kind = MirTerminatorKind::Branch;
                    test_block.term.use_cmp = true;
                    test_block.term.span = arm.span;
                    test_block.term.lhs = subject.value();
                    test_block.term.rhs = arm_pattern.value();
                    test_block.term.then_block = match_arm_block_index[ai.index()];
                    test_block.term.else_block = match_fallback[ai.index()];
                    if (!fn.blocks.push(test_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }

                range_int<0, HirControl::kMaxMatchArms + 1> arm_cursor;
                while (arm_cursor < kArmCount) {
                    range_int<0, HirControl::kMaxMatchArms> arm_slot_index;
                    if (!arm_slot_index.try_set(arm_cursor.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    const auto ai = arm_slot_index.index();
                    arm_cursor = arm_slot_index + range_constant<1>();
                    MirBlock case_block{};
                    const auto& arm = source_route.control.match_arms[ai];
                    case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                    if (kTestCount == 0 &&
                        hir_requires_ordered_evaluation(source_route.control.match_expr)) {
                        if (!fn.values.push(subject.value()))
                            return frontend_error(FrontendError::OutOfMemory,
                                                  source_route.control.match_expr.span);
                        if (!case_block.effects.push({fn.values.last_index(),
                                                      source_route.control.match_expr.span,
                                                      false}))
                            return frontend_error(FrontendError::TooManyItems,
                                                  source_route.control.match_expr.span);
                    }
                    if (arm.has_arm_guard) {
                        auto guarded = set_match_arm_guard_branch(
                            case_block,
                            arm,
                            match_arm_guard_index[ai][0],
                            match_arm_body_index[ai],
                            [&] { return arm_fallthrough_target(arm_slot_index.to<unsigned>()); });
                        if (!guarded) return core::make_unexpected(guarded.error());
                    } else if (arm.guards.len != 0) {
                        auto cond = mir_value(arm.guards[0].cond, module, &fn);
                        if (!cond) return core::make_unexpected(cond.error());
                        case_block.term.kind = MirTerminatorKind::Branch;
                        case_block.term.span = arm.guards[0].span;
                        case_block.term.cond = cond.value();
                        case_block.term.then_block = arm.guards.len > 1
                                                         ? match_arm_guard_index[ai][1]
                                                         : match_arm_body_index[ai];
                        case_block.term.else_block = match_arm_guard_fail_index[ai][0];
                    } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        case_block.term.kind = MirTerminatorKind::Branch;
                        case_block.term.span = arm.cond.span;
                        auto cond = mir_value(arm.cond, module, &fn);
                        if (!cond) return core::make_unexpected(cond.error());
                        case_block.term.cond = cond.value();
                        case_block.term.then_block = match_arm_then_index[ai];
                        case_block.term.else_block = match_arm_else_index[ai];
                    } else {
                        set_term_from_hir(&case_block.term, arm.direct_term);
                    }
                    auto binding = append_case_phase0(case_block, arm);
                    if (!binding) return core::make_unexpected(binding.error());
                    if (!arm.has_arm_guard && arm.guards.len == 0) {
                        auto effects = set_arm_effects(&case_block, arm);
                        if (!effects) return core::make_unexpected(effects.error());
                    }
                    if (!fn.blocks.push(case_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    auto guard_blocks = emit_match_prelude_guard_blocks(arm,
                                                                        ai,
                                                                        match_arm_guard_index,
                                                                        match_arm_guard_fail_index,
                                                                        match_arm_body_index);
                    if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                    if (arm.guards.len != 0 || arm.has_arm_guard) {
                        MirBlock body_block{};
                        body_block.label = cont_label();
                        if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            body_block.term.kind = MirTerminatorKind::Branch;
                            body_block.term.span = arm.cond.span;
                            auto cond = mir_value(arm.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            body_block.term.cond = cond.value();
                            body_block.term.then_block = match_arm_then_index[ai];
                            body_block.term.else_block = match_arm_else_index[ai];
                        } else {
                            set_term_from_hir(&body_block.term, arm.direct_term);
                        }
                        auto binding = append_phase_binds(body_block, arm, arm.guards.len);
                        if (!binding) return core::make_unexpected(binding.error());
                        auto effects = set_arm_effects(&body_block, arm);
                        if (!effects) return core::make_unexpected(effects.error());
                        if (!fn.blocks.push(body_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < arm.guards.len;
                             ++gi) {
                            auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                            if (!emitted) return core::make_unexpected(emitted.error());
                        }
                    }
                    if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        MirBlock then_block{};
                        then_block.label = then_label();
                        set_term_from_hir(&then_block.term, arm.then_term);
                        if (!fn.blocks.push(then_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        MirBlock else_block{};
                        else_block.label = else_label();
                        set_term_from_hir(&else_block.term, arm.else_term);
                        if (!fn.blocks.push(else_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    }
                }

                for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < kGuardCount; ++gi) {
                    auto emitted = emit_guard_fail(source_route.guards[gi.index()]);
                    if (!emitted) return core::make_unexpected(emitted.error());
                }
            } else {
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            }
        } else if (source_route.control.kind == HirControlKind::If) {
            block.term.kind = MirTerminatorKind::Branch;
            block.term.span = source_route.control.cond.span;
            auto cond = mir_value(source_route.control.cond, module, &fn);
            if (!cond) return core::make_unexpected(cond.error());
            block.term.cond = cond.value();
            block.term.then_block = 1;
            block.term.else_block = 2;
            if (!fn.blocks.push(block)) return frontend_error(FrontendError::TooManyItems, fn.span);

            MirBlock then_block{};
            then_block.label = then_label();
            set_term_from_hir(&then_block.term, source_route.control.then_term);
            if (!fn.blocks.push(then_block))
                return frontend_error(FrontendError::TooManyItems, fn.span);

            MirBlock else_block{};
            else_block.label = else_label();
            set_term_from_hir(&else_block.term, source_route.control.else_term);
            if (!fn.blocks.push(else_block))
                return frontend_error(FrontendError::TooManyItems, fn.span);
        } else if (source_route.control.kind == HirControlKind::Match) {
            const u32 kArmCount = source_route.control.match_arms.len;
            const auto kTestCount = source_route.control.match_arms.last_index();
            BlockPlan plan;
            plan_match(plan, false);
            if (plan.failed) return frontend_error(FrontendError::TooManyItems, plan.failure_span);
            auto subject = mir_value(source_route.control.match_expr, module, &fn);
            if (!subject) return core::make_unexpected(subject.error());
            auto arm_fallthrough_target = [&](u32 ai) -> FrontendResult<u32> {
                if (ai < kTestCount) return match_fallback[ai];
                return frontend_error(FrontendError::UnsupportedSyntax,
                                      source_route.control.match_arms[ai].span);
            };
            if (kTestCount == 0) {
                MirBlock case_block{};
                const auto& arm = source_route.control.match_arms[0];
                case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                if (hir_requires_ordered_evaluation(source_route.control.match_expr)) {
                    if (!fn.values.push(subject.value()))
                        return frontend_error(FrontendError::OutOfMemory,
                                              source_route.control.match_expr.span);
                    if (!case_block.effects.push(
                            {fn.values.last_index(), source_route.control.match_expr.span, false}))
                        return frontend_error(FrontendError::TooManyItems,
                                              source_route.control.match_expr.span);
                }
                if (arm.has_arm_guard) {
                    auto guarded = set_match_arm_guard_branch(
                        case_block, arm, match_arm_guard_index[0][0], match_arm_body_index[0], [&] {
                            return arm_fallthrough_target(0);
                        });
                    if (!guarded) return core::make_unexpected(guarded.error());
                } else if (arm.guards.len != 0) {
                    auto cond = mir_value(arm.guards[0].cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    case_block.term.kind = MirTerminatorKind::Branch;
                    case_block.term.span = arm.guards[0].span;
                    case_block.term.cond = cond.value();
                    case_block.term.then_block =
                        arm.guards.len > 1 ? match_arm_guard_index[0][1] : match_arm_body_index[0];
                    case_block.term.else_block = match_arm_guard_fail_index[0][0];
                } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                    case_block.term.kind = MirTerminatorKind::Branch;
                    case_block.term.span = arm.cond.span;
                    auto cond = mir_value(arm.cond, module, &fn);
                    if (!cond) return core::make_unexpected(cond.error());
                    case_block.term.cond = cond.value();
                    case_block.term.then_block = match_arm_then_index[0];
                    case_block.term.else_block = match_arm_else_index[0];
                } else {
                    set_term_from_hir(&case_block.term, arm.direct_term);
                }
                auto binding = append_case_phase0(case_block, arm);
                if (!binding) return core::make_unexpected(binding.error());
                if (!arm.has_arm_guard && arm.guards.len == 0) {
                    auto effects = set_arm_effects(&case_block, arm);
                    if (!effects) return core::make_unexpected(effects.error());
                }
                if (!fn.blocks.push(case_block))
                    return frontend_error(FrontendError::TooManyItems, fn.span);
                auto guard_blocks = emit_match_prelude_guard_blocks(arm,
                                                                    0,
                                                                    match_arm_guard_index,
                                                                    match_arm_guard_fail_index,
                                                                    match_arm_body_index);
                if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                if (arm.guards.len != 0 || arm.has_arm_guard) {
                    MirBlock body_block{};
                    body_block.label = cont_label();
                    if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        body_block.term.kind = MirTerminatorKind::Branch;
                        body_block.term.span = arm.cond.span;
                        auto cond = mir_value(arm.cond, module, &fn);
                        if (!cond) return core::make_unexpected(cond.error());
                        body_block.term.cond = cond.value();
                        body_block.term.then_block = match_arm_then_index[0];
                        body_block.term.else_block = match_arm_else_index[0];
                    } else {
                        set_term_from_hir(&body_block.term, arm.direct_term);
                    }
                    auto binding = append_phase_binds(body_block, arm, arm.guards.len);
                    if (!binding) return core::make_unexpected(binding.error());
                    auto effects = set_arm_effects(&body_block, arm);
                    if (!effects) return core::make_unexpected(effects.error());
                    if (!fn.blocks.push(body_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < arm.guards.len; ++gi) {
                        auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                        if (!emitted) return core::make_unexpected(emitted.error());
                    }
                }
                if (arm.body_kind == HirMatchArm::BodyKind::If) {
                    MirBlock then_block{};
                    then_block.label = then_label();
                    set_term_from_hir(&then_block.term, arm.then_term);
                    if (!fn.blocks.push(then_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    MirBlock else_block{};
                    else_block.label = else_label();
                    set_term_from_hir(&else_block.term, arm.else_term);
                    if (!fn.blocks.push(else_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }
            } else {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < kTestCount; ++ai) {
                    MirBlock test_block{};
                    test_block.label = match_test_label();
                    const auto& arm = source_route.control.match_arms[ai.index()];
                    auto arm_pattern = mir_value(arm.pattern, module, &fn);
                    if (!arm_pattern) return core::make_unexpected(arm_pattern.error());
                    test_block.term.kind = MirTerminatorKind::Branch;
                    test_block.term.use_cmp = true;
                    test_block.term.span = arm.span;
                    test_block.term.lhs = subject.value();
                    test_block.term.rhs = arm_pattern.value();
                    test_block.term.then_block = match_arm_block_index[ai.index()];
                    test_block.term.else_block = match_fallback[ai.index()];
                    if (!fn.blocks.push(test_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                }

                range_int<0, HirControl::kMaxMatchArms + 1> arm_cursor;
                while (arm_cursor < kArmCount) {
                    range_int<0, HirControl::kMaxMatchArms> arm_slot_index;
                    if (!arm_slot_index.try_set(arm_cursor.value()))
                        return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
                    const auto ai = arm_slot_index.index();
                    arm_cursor = arm_slot_index + range_constant<1>();
                    MirBlock case_block{};
                    const auto& arm = source_route.control.match_arms[ai];
                    case_block.label = arm.is_wildcard ? match_default_label() : match_case_label();
                    if (arm.has_arm_guard) {
                        auto guarded = set_match_arm_guard_branch(
                            case_block,
                            arm,
                            match_arm_guard_index[ai][0],
                            match_arm_body_index[ai],
                            [&] { return arm_fallthrough_target(arm_slot_index.to<unsigned>()); });
                        if (!guarded) return core::make_unexpected(guarded.error());
                    } else if (arm.guards.len != 0) {
                        auto cond = mir_value(arm.guards[0].cond, module, &fn);
                        if (!cond) return core::make_unexpected(cond.error());
                        case_block.term.kind = MirTerminatorKind::Branch;
                        case_block.term.span = arm.guards[0].span;
                        case_block.term.cond = cond.value();
                        case_block.term.then_block = arm.guards.len > 1
                                                         ? match_arm_guard_index[ai][1]
                                                         : match_arm_body_index[ai];
                        case_block.term.else_block = match_arm_guard_fail_index[ai][0];
                    } else if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        case_block.term.kind = MirTerminatorKind::Branch;
                        case_block.term.span = arm.cond.span;
                        auto cond = mir_value(arm.cond, module, &fn);
                        if (!cond) return core::make_unexpected(cond.error());
                        case_block.term.cond = cond.value();
                        case_block.term.then_block = match_arm_then_index[ai];
                        case_block.term.else_block = match_arm_else_index[ai];
                    } else {
                        set_term_from_hir(&case_block.term, arm.direct_term);
                    }
                    auto binding = append_case_phase0(case_block, arm);
                    if (!binding) return core::make_unexpected(binding.error());
                    if (!arm.has_arm_guard && arm.guards.len == 0) {
                        auto effects = set_arm_effects(&case_block, arm);
                        if (!effects) return core::make_unexpected(effects.error());
                    }
                    if (!fn.blocks.push(case_block))
                        return frontend_error(FrontendError::TooManyItems, fn.span);
                    auto guard_blocks = emit_match_prelude_guard_blocks(arm,
                                                                        ai,
                                                                        match_arm_guard_index,
                                                                        match_arm_guard_fail_index,
                                                                        match_arm_body_index);
                    if (!guard_blocks) return core::make_unexpected(guard_blocks.error());
                    if (arm.guards.len != 0 || arm.has_arm_guard) {
                        MirBlock body_block{};
                        body_block.label = cont_label();
                        if (arm.body_kind == HirMatchArm::BodyKind::If) {
                            body_block.term.kind = MirTerminatorKind::Branch;
                            body_block.term.span = arm.cond.span;
                            auto cond = mir_value(arm.cond, module, &fn);
                            if (!cond) return core::make_unexpected(cond.error());
                            body_block.term.cond = cond.value();
                            body_block.term.then_block = match_arm_then_index[ai];
                            body_block.term.else_block = match_arm_else_index[ai];
                        } else {
                            set_term_from_hir(&body_block.term, arm.direct_term);
                        }
                        auto binding = append_phase_binds(body_block, arm, arm.guards.len);
                        if (!binding) return core::make_unexpected(binding.error());
                        auto effects = set_arm_effects(&body_block, arm);
                        if (!effects) return core::make_unexpected(effects.error());
                        if (!fn.blocks.push(body_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi; gi < arm.guards.len;
                             ++gi) {
                            auto emitted = emit_guard_fail(arm.guards[gi.index()]);
                            if (!emitted) return core::make_unexpected(emitted.error());
                        }
                    }
                    if (arm.body_kind == HirMatchArm::BodyKind::If) {
                        MirBlock then_block{};
                        then_block.label = then_label();
                        set_term_from_hir(&then_block.term, arm.then_term);
                        if (!fn.blocks.push(then_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                        MirBlock else_block{};
                        else_block.label = else_label();
                        set_term_from_hir(&else_block.term, arm.else_term);
                        if (!fn.blocks.push(else_block))
                            return frontend_error(FrontendError::TooManyItems, fn.span);
                    }
                }
            }
        } else {
            set_term_from_hir(&block.term, source_route.control.direct_term);
            auto effects = set_route_return_effects(block);
            if (!effects) return core::make_unexpected(effects.error());
            if (!fn.blocks.push(block)) return frontend_error(FrontendError::TooManyItems, fn.span);
        }
        if (invalid_forward_path) return core::make_unexpected(forward_path_error);
        if (!forward_preflight_metadata_valid(*mir, fn)) {
            return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
        }
        if (!mir->functions.push(fn)) return frontend_error(FrontendError::TooManyItems, fn.span);
        if (!mir->functions.back().values.ok()) return frontend_error(FrontendError::OutOfMemory);
    }

    if (invalid_redirect_policy) return frontend_error(FrontendError::UnsupportedSyntax);
    return mir;
}

[[nodiscard]] FrontendResult<MappedUnique<MirModule>> build_mir(const HirModule& module) {
    return build_mir_impl(module, false);
}

[[nodiscard]] FrontendResult<MappedUnique<MirModule>> build_mir_route(const HirModule& module,
                                                                      const HirRoute& route) {
    return build_mir_impl(module, false, &route);
}

[[nodiscard]] FrontendResult<MappedUnique<MirModule>> build_mir_for_internal_propagation(
    const HirModule& module) {
    return build_mir_impl(module, true);
}

}  // namespace rut
