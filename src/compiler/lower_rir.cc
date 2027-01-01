#include "rut/compiler/lower_rir.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/timer_status.h"
#include "rut/common/types.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/mir.h"
#include "rut/compiler/rir_builder.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/route_method.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {

namespace {

[[nodiscard]] static bool is_mir_yield(MirTerminatorKind kind) {
    return kind == MirTerminatorKind::YieldTimer || kind == MirTerminatorKind::YieldHttpRace;
}

[[nodiscard]] static bool response_read_deadline_request_policy_is_admitted_for_term(
    const MirModule& module RUT_NOESCAPE, u8 route_method, const MirTerminator& term) {
    if (response_read_deadline_request_policy_is_admitted(term.forward_request_policy_id))
        return true;
    if (route_method == kRouteMethodGet &&
        term.forward_request_policy_id ==
            std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab) &&
        forward_response_buffering_uses_content_length_machinery(term.forward_response_buffering) &&
        response_read_timeout_seconds_valid(term.forward_response_read_timeout_seconds))
        return true;
    return term.forward_response_buffering == ForwardResponseBufferingMode::None &&
           fixed_upload_head_route_method_is_admitted(route_method) &&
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

static bool complete_content_length_request_policy_is_admitted_for_term(u8 route_method,
                                                                        const MirTerminator& term) {
    return complete_content_length_request_policy_is_admitted(term.forward_request_policy_id) ||
           (route_method == kRouteMethodGet &&
            term.forward_request_policy_id ==
                std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab));
}

#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
static u8 yield_kind_abi(WaitEventKind kind) {
    switch (kind) {
        case WaitEventKind::Timer:
            return std::to_underlying(jit::YieldKind::Timer);
        case WaitEventKind::Any:
            return std::to_underlying(jit::YieldKind::Any);
        case WaitEventKind::Recv:
            return std::to_underlying(jit::YieldKind::Recv);
        case WaitEventKind::Send:
            return std::to_underlying(jit::YieldKind::Send);
        case WaitEventKind::UpstreamConnect:
            return std::to_underlying(jit::YieldKind::UpstreamConnect);
        case WaitEventKind::UpstreamRecv:
            return std::to_underlying(jit::YieldKind::UpstreamRecv);
        case WaitEventKind::UpstreamSend:
            return std::to_underlying(jit::YieldKind::UpstreamSend);
    }
    return std::to_underlying(jit::YieldKind::Timer);
}

namespace {

[[nodiscard]] constexpr u64 unsigned_bits(i64 value) {
    if (value >= 0) return range_int{value}.max(range_constant<0>()).to_u64();
    const auto offset = range_int{value}.min(range_constant<-1>()) - range_constant<INT64_MIN>();
    return (u64{1} << 63u) | offset.to_u64();
}

[[nodiscard]] constexpr unsigned low32_bits(i64 value) {
    return bounded_remainder<(u64{1} << 32u)>(unsigned_bits(value)).to<unsigned>();
}

[[nodiscard]] constexpr int low32_signed(i64 value) {
    const auto bits = bounded_remainder<(u64{1} << 32u)>(unsigned_bits(value)).to_u64();
    constexpr u64 kSignBit = u64{1} << 31u;
    const auto low = bounded_remainder<kSignBit>(bits);
    return bits < kSignBit ? low.to<int>()
                           : (range_int<INT32_MIN, INT32_MIN + 1>{} + low).to<int>();
}

}  // namespace

#pragma GCC diagnostic pop

using WaitIndex = range_int<0, range_constant<MirFunction::kMaxWaits>().value()>;

[[nodiscard]] static constexpr auto wait_kind_slot(WaitIndex wait_index) {
    return wait_index.scaled_by<2>();
}

[[nodiscard]] static constexpr auto wait_result_slot(WaitIndex wait_index) {
    return wait_kind_slot(wait_index) + range_constant<1>();
}

struct VariantLoweringInfo {
    const rir::Type* struct_type = nullptr;
    const rir::Type* payload_bool_type = nullptr;
    const rir::Type* payload_i32_type = nullptr;
    const rir::Type* payload_str_type = nullptr;
    const rir::Type* payload_tuple_type = nullptr;
    const rir::Type* payload_variant_type = nullptr;
    const rir::Type* payload_struct_type = nullptr;
    const rir::Type* payload_bool_opt_type = nullptr;
    const rir::Type* payload_i32_opt_type = nullptr;
    const rir::Type* payload_str_opt_type = nullptr;
    const rir::Type* payload_tuple_opt_type = nullptr;
    const rir::Type* payload_variant_opt_type = nullptr;
    const rir::Type* payload_struct_opt_type = nullptr;
    rir::StructDef* payload_tuple_struct_def = nullptr;
    u32 payload_tuple_len = 0;
    MirTypeKind payload_tuple_types[kMaxMirTupleSlots]{};
    MirCompactIndex payload_tuple_variant_indices[kMaxMirTupleSlots]{};
    MirCompactIndex payload_tuple_struct_indices[kMaxMirTupleSlots]{};
    u32 payload_variant_index = 0xffffffffu;
    u32 payload_struct_index = 0xffffffffu;
    u32 payload_shape_index = 0xffffffffu;
    rir::StructDef* struct_def = nullptr;
};

struct CheckedOperandValues {
    rir::ValueId value = rir::kNoValue;
    rir::ValueId failed = rir::kNoValue;
};

struct ErrorLoweringInfo {
    const rir::Type* struct_type = nullptr;
    const rir::Type* error_type = nullptr;
    const rir::Type* error_opt_type = nullptr;
    const rir::Type* payload_inner_type = nullptr;
    const rir::Type* payload_opt_type = nullptr;
    rir::StructDef* struct_def = nullptr;
};

struct ScalarErrorRangeEntry {
    MirTypeKind kind = MirTypeKind::Unknown;
    IntRange range{};
    ErrorLoweringInfo info{};
    ScalarErrorRangeEntry* next = nullptr;
};

struct ScalarErrorLowering {
    ErrorLoweringInfo canonical[5]{};
    rir::Builder* builder = nullptr;
    ScalarErrorRangeEntry* ranges = nullptr;
};

struct TupleLoweringInfo {
    const rir::Type* struct_type = nullptr;
    rir::StructDef* struct_def = nullptr;
    u32 tuple_len = 0;
    MirTypeKind tuple_types[kMaxMirTupleSlots]{};
    bool tuple_has_int_range[kMaxMirTupleSlots]{};
    IntRange tuple_int_ranges[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_variant_indices[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_struct_indices[kMaxMirTupleSlots]{};
};

struct FlatMirShape {
    MirTypeKind type = MirTypeKind::Unknown;
    bool has_int_range = false;
    IntRange int_range{};
    u32 variant_index = 0xffffffffu;
    u32 struct_index = 0xffffffffu;
    MirTypeKind collected_element = MirTypeKind::Unknown;
    u32 collected_struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    MirTypeKind tuple_types[kMaxMirTupleSlots]{};
    bool tuple_has_int_range[kMaxMirTupleSlots]{};
    IntRange tuple_int_ranges[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_variant_indices[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_struct_indices[kMaxMirTupleSlots]{};
};

[[nodiscard]]
static FrontendResult<const rir::Type*> rir_type_for_flat_shape(
    const FlatMirShape& shape,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span);

static Str lit(const char* s) {
    i64 n = 0;
    for (::safecpp::range_int<0> i; i < INT64_MAX; ++i) {
        if (!s[i.index()]) {
            n = i.value();
            break;
        }
    }
    return {s, n};
}

// The arena accepts a physical u32 allocation size; source strings remain i64.
[[nodiscard]] static char* alloc_string_bytes(MmapArena& arena, Str src) {
    u32 size = 0;
    if (!src.len.to(&size)) return nullptr;
    return arena.alloc_array<char>(size);
}

// Intern a compiler-only target transform into the RIR-owned arena.  The table
// entry is published only after both literal copies succeed; an arena
// allocation that fails may consume unreclaimable arena space, but cannot
// leave a partially visible transform or advance the stable ID sequence.
static FrontendResult<u16> intern_target_transform(rir::Module& mod,
                                                   const ForwardTargetTransformSpec& spec,
                                                   Span span) {
    if (!forward_target_transform_spec_valid(spec))
        return frontend_error(FrontendError::UnsupportedSyntax, span);

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.target_transform_count; ++i) {
        range_int<0, kMaxForwardTargetTransforms> id;
        if (forward_target_transform_spec_equal(mod.target_transforms[i.index()], spec) &&
            id.try_set(i.to<unsigned>()))
            return (id + range_constant<1>()).to<u16>();
    }
    if (mod.target_transform_count >= kMaxForwardTargetTransforms)
        return frontend_error(FrontendError::TooManyItems, span);

    using TransformBytes = range_int<0, __int128_t{kForwardTargetTransformBytes} + 1>;
    TransformBytes remaining = range_constant<kForwardTargetTransformBytes>();
    const auto account_bytes =
        [&remaining] [[nodiscard]] (const ForwardTargetTransformSpec& value) {
            return remaining.try_set((remaining - value.strip_prefix.len).value()) &&
                   remaining.try_set((remaining - value.replace_prefix.len).value());
        };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.target_transform_count; ++i) {
        if (!account_bytes(mod.target_transforms[i.index()]))
            return frontend_error(FrontendError::TooManyItems, span);
    }
    if (!account_bytes(spec)) return frontend_error(FrontendError::TooManyItems, span);

    auto copy = [&](Str src, Str* out) -> bool {
        u32 size = 0;
        if (!src.len.to(&size)) return false;
        char* dst = mod.arena->alloc_array<char>(size);
        if (!dst) return false;
        for (::safecpp::range_int<0> i; i < src.len.value(); ++i)
            dst[i.index()] = src.ptr[i.index()];
        *out = {dst, src.len.value()};
        return true;
    };
    Str strip{};
    Str replace{};
    if (!copy(spec.strip_prefix, &strip) || !copy(spec.replace_prefix, &replace))
        return frontend_error(FrontendError::OutOfMemory, span);

    range_int<0, kMaxForwardTargetTransforms> index;
    if (!index.try_set(mod.target_transform_count))
        return frontend_error(FrontendError::TooManyItems, span);
    index.at(mod.target_transforms) = {strip, replace, spec.mode};
    const auto next_count = index + range_constant<1>();
    mod.target_transform_count = next_count.to<decltype(mod.target_transform_count)>();
    return next_count.to<u16>();
}

static Str payload_field_name(MirTypeKind kind) {
    if (kind == MirTypeKind::Bool) return lit("payload_bool");
    if (kind == MirTypeKind::Str) return lit("payload_str");
    if (kind == MirTypeKind::Tuple) return lit("payload_tuple");
    if (kind == MirTypeKind::Variant) return lit("payload_variant");
    if (kind == MirTypeKind::Struct) return lit("payload_struct");
    return lit("payload_i32");
}

static const rir::Type* payload_inner_type(const VariantLoweringInfo& info, MirTypeKind kind) {
    if (kind == MirTypeKind::Bool) return info.payload_bool_type;
    if (kind == MirTypeKind::Str) return info.payload_str_type;
    if (kind == MirTypeKind::Tuple) return info.payload_tuple_type;
    if (kind == MirTypeKind::Variant) return info.payload_variant_type;
    if (kind == MirTypeKind::Struct) return info.payload_struct_type;
    return info.payload_i32_type;
}

static const rir::Type* payload_opt_type(const VariantLoweringInfo& info, MirTypeKind kind) {
    if (kind == MirTypeKind::Bool) return info.payload_bool_opt_type;
    if (kind == MirTypeKind::Str) return info.payload_str_opt_type;
    if (kind == MirTypeKind::Tuple) return info.payload_tuple_opt_type;
    if (kind == MirTypeKind::Variant) return info.payload_variant_opt_type;
    if (kind == MirTypeKind::Struct) return info.payload_struct_opt_type;
    return info.payload_i32_opt_type;
}

[[nodiscard]] static ErrorLoweringInfo* error_info_for(MirTypeKind kind,
                                                       i64 variant_index,
                                                       i64 error_struct_index,
                                                       ScalarErrorLowering& scalar_infos,
                                                       ErrorLoweringInfo* variant_infos,
                                                       ErrorLoweringInfo* struct_infos) {
    if (error_struct_index != 0xffffffffLL) {
        range_int<0, range_constant<MirModule::kMaxStructs>().value()> index;
        if (!index.try_set(error_struct_index)) return nullptr;
        return &struct_infos[index.index()];
    }
    if (kind == MirTypeKind::Bool) return &scalar_infos.canonical[0];
    if (kind == MirTypeKind::I32) return &scalar_infos.canonical[1];
    if (kind == MirTypeKind::Str) return &scalar_infos.canonical[2];
    if (kind == MirTypeKind::Int) return &scalar_infos.canonical[4];
    if (kind == MirTypeKind::Variant) {
        range_int<0, range_constant<MirModule::kMaxVariants>().value()> index;
        if (!index.try_set(variant_index)) return nullptr;
        return &variant_infos[index.index()];
    }
    return &scalar_infos.canonical[3];
}

[[nodiscard]] static Str error_payload_field_name();
[[nodiscard]] static Str error_field_name();

[[nodiscard]] static FrontendResult<ErrorLoweringInfo> make_error_info(
    rir::Builder& builder, Str name, const rir::Type* error_type, const rir::Type* payload_inner) {
    ErrorLoweringInfo info{};
    Str stable_name = name;
    if (name.len.value() != 0) {
        range_int<0, __int128_t{UINT32_MAX} + 1> name_size;
        if (!name.ptr || !name_size.try_set(name.len.value()))
            return frontend_error(FrontendError::OutOfMemory);
        char* name_copy = builder.mod->arena->alloc_array<char>(name_size);
        if (!name_copy) return frontend_error(FrontendError::OutOfMemory);
        __builtin_memcpy(name_copy, name.ptr, name_size.to_u64());
        stable_name = {name_copy, name.len};
    }
    auto error_opt_ty = builder.make_type(rir::TypeKind::Optional, error_type);
    if (!error_opt_ty) return frontend_error(FrontendError::OutOfMemory);
    auto payload_opt_ty = builder.make_type(rir::TypeKind::Optional, payload_inner);
    if (!payload_opt_ty) return frontend_error(FrontendError::OutOfMemory);
    rir::FieldDef fields[2] = {{error_field_name(), error_opt_ty.value()},
                               {error_payload_field_name(), payload_opt_ty.value()}};
    auto sd = builder.create_struct(stable_name, fields, 2);
    if (!sd) return frontend_error(FrontendError::OutOfMemory);
    auto struct_ty = builder.make_type(rir::TypeKind::Struct, nullptr, sd.value());
    if (!struct_ty) return frontend_error(FrontendError::OutOfMemory);
    info.struct_type = struct_ty.value();
    info.error_type = error_type;
    info.error_opt_type = error_opt_ty.value();
    info.payload_inner_type = payload_inner;
    info.payload_opt_type = payload_opt_ty.value();
    info.struct_def = sd.value();
    return info;
}

[[nodiscard]] static ErrorLoweringInfo* error_info_for(const FlatMirShape& shape,
                                                       i64 error_struct_index,
                                                       ScalarErrorLowering& scalar_infos,
                                                       ErrorLoweringInfo* variant_infos,
                                                       ErrorLoweringInfo* struct_infos) {
    if (error_struct_index == 0xffffffffLL && shape.has_int_range &&
        (shape.type == MirTypeKind::I32 || shape.type == MirTypeKind::Int)) {
        if (is_canonical_power_of_two(shape.int_range))
            return error_info_for(shape.type,
                                  shape.variant_index,
                                  error_struct_index,
                                  scalar_infos,
                                  variant_infos,
                                  struct_infos);
        for (auto* entry = scalar_infos.ranges; entry; entry = entry->next) {
            const auto& a = entry->range;
            const auto& b = shape.int_range;
            if (entry->kind == shape.type && ranges_equal(a, b)) return &entry->info;
        }
        if (!scalar_infos.builder) return nullptr;
        auto payload = scalar_infos.builder->make_range_type(shape.int_range);
        if (!payload) return nullptr;
        auto error_type = scalar_infos.canonical[0].error_type;
        if (!error_type) return nullptr;
        auto info = make_error_info(
            *scalar_infos.builder, lit("__error_range"), error_type, payload.value());
        if (!info) return nullptr;
        auto* entry = scalar_infos.builder->mod->arena->alloc_t<ScalarErrorRangeEntry>();
        if (!entry) return nullptr;
        entry->kind = shape.type;
        entry->range = shape.int_range;
        entry->info = info.value();
        entry->next = scalar_infos.ranges;
        scalar_infos.ranges = entry;
        return &entry->info;
    }
    return error_info_for(shape.type,
                          shape.variant_index,
                          error_struct_index,
                          scalar_infos,
                          variant_infos,
                          struct_infos);
}

static Str error_payload_field_name() {
    return lit("payload");
}

static Str error_field_name() {
    return lit("err");
}

static Str error_code_field_name() {
    return lit("code");
}

static Str error_msg_field_name() {
    return lit("msg");
}

static Str error_file_field_name() {
    return lit("file");
}

static Str error_func_field_name() {
    return lit("func");
}

static Str error_line_field_name() {
    return lit("line");
}

static Str error_check_label() {
    return lit("error_check");
}

static Str error_return_label() {
    return lit("error_return");
}

static Str branch_cond_payload_label() {
    return lit("branch_cond_payload");
}

static Str prelude_label() {
    return lit("prelude");
}

static bool copy_str(MmapArena& arena, Str src, Str* out) {
    range_int<0, __int128_t{UINT32_MAX}> length;
    if (!length.try_set(src.len.value())) return false;
    const u32 capacity = (length + range_int<1, 2>{}).to<u32>();
    char* mem = arena.alloc_array<char>(capacity);
    if (!mem) return false;
    if (length.value() != 0) {
        constexpr auto kOne = range_constant<1>();
        const auto last = length - kOne;
        range_int<0, UINT32_MAX - 1> slot;
        do {
            mem[slot.index()] = src.ptr[slot.index()];
        } while (slot.try_set_at_most(slot + kOne, last));
    }
    mem[length.index()] = '\0';
    out->ptr = mem;
    out->len = src.len;
    return true;
}

[[nodiscard]] static bool build_indexed_name(MmapArena& arena, Str prefix, i64 index, Str* out);

[[nodiscard]] static bool build_route_name(MmapArena& arena, i64 index, Str* out) {
    return build_indexed_name(arena, lit("route_"), index, out);
}

[[nodiscard]]
static bool same_tuple_shape(const VariantLoweringInfo& info,
                             i64 tuple_len,
                             const MirTypeKind* tuple_types,
                             const MirCompactIndex* tuple_variant_indices,
                             const MirCompactIndex* tuple_struct_indices) {
    if (tuple_len < 0 || tuple_len > range_constant<kMaxMirTupleSlots>().value() ||
        range_int{info.payload_tuple_len}.value() != tuple_len)
        return false;
    for (::safecpp::range_int<0> i; i < tuple_len; ++i) {
        if (info.payload_tuple_types[i.index()] != tuple_types[i.index()]) return false;
        if (info.payload_tuple_types[i.index()] == MirTypeKind::Variant &&
            info.payload_tuple_variant_indices[i.index()] != tuple_variant_indices[i.index()])
            return false;
        if (info.payload_tuple_types[i.index()] == MirTypeKind::Struct &&
            info.payload_tuple_struct_indices[i.index()] != tuple_struct_indices[i.index()])
            return false;
    }
    return true;
}

[[nodiscard]] static bool build_tuple_field_name(MmapArena& arena, i64 index, Str* out) {
    range_int<0, range_constant<kMaxMirTupleSlots>().value()> slot;
    if (!slot.try_set(index)) return false;
    return build_indexed_name(arena, lit("_"), (slot + range_constant<1>()).value(), out);
}

[[nodiscard]] static bool same_tuple_shape(const TupleLoweringInfo& info,
                                           i64 tuple_len,
                                           const MirTypeKind* tuple_types,
                                           const MirCompactIndex* tuple_variant_indices,
                                           const MirCompactIndex* tuple_struct_indices,
                                           const bool* tuple_has_int_range = nullptr,
                                           const IntRange* tuple_int_ranges = nullptr) {
    if (tuple_len < 0 || tuple_len > range_constant<kMaxMirTupleSlots>().value() ||
        range_int{info.tuple_len}.value() != tuple_len)
        return false;
    for (::safecpp::range_int<0> i; i < tuple_len; ++i) {
        if (info.tuple_types[i.index()] != tuple_types[i.index()]) return false;
        const bool has_range = tuple_has_int_range ? tuple_has_int_range[i.index()] : false;
        if (info.tuple_has_int_range[i.index()] != has_range) return false;
        if (has_range && (!tuple_int_ranges || !ranges_equal(info.tuple_int_ranges[i.index()],
                                                             tuple_int_ranges[i.index()])))
            return false;
        if (info.tuple_types[i.index()] == MirTypeKind::Variant &&
            info.tuple_variant_indices[i.index()] != tuple_variant_indices[i.index()])
            return false;
        if (info.tuple_types[i.index()] == MirTypeKind::Struct &&
            info.tuple_struct_indices[i.index()] != tuple_struct_indices[i.index()])
            return false;
    }
    return true;
}

static FlatMirShape fallback_shape(const MirValue& value) {
    FlatMirShape out{};
    out.type = value.type;
    out.has_int_range = value.has_int_range;
    out.int_range = value.int_range;
    out.variant_index = value.variant_index;
    out.struct_index = value.struct_index;
    out.tuple_len = value.tuple_len;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.tuple_len; ++i) {
        out.tuple_types[i.index()] = value.tuple_types[i.index()];
        out.tuple_variant_indices[i.index()] = value.tuple_variant_indices[i.index()];
        out.tuple_struct_indices[i.index()] = value.tuple_struct_indices[i.index()];
    }
    if (value.type == MirTypeKind::Tuple && value.checked_arithmetic && value.tuple_len >= 1 &&
        value.has_int_range) {
        out.tuple_has_int_range[0] = true;
        out.tuple_int_ranges[0] = value.int_range;
    }
    return out;
}

[[nodiscard]] static bool instance_arg_concrete(const MirModule& mir RUT_NOESCAPE,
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

[[nodiscard]]
static bool instance_fully_concrete(const MirModule& mir RUT_NOESCAPE,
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

static FlatMirShape fallback_shape(const MirStruct::FieldDecl& field) {
    FlatMirShape out{};
    out.type = field.type;
    out.has_int_range = field.has_int_range;
    out.int_range = field.int_range;
    out.variant_index = field.variant_index;
    out.struct_index = field.struct_index;
    out.tuple_len = field.tuple_len;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < field.tuple_len; ++i) {
        out.tuple_types[i.index()] = field.tuple_types[i.index()];
        out.tuple_variant_indices[i.index()] = field.tuple_variant_indices[i.index()];
        out.tuple_struct_indices[i.index()] = field.tuple_struct_indices[i.index()];
    }
    return out;
}

static FlatMirShape fallback_shape(const MirLocal& local) {
    FlatMirShape out{};
    out.type = local.type;
    out.has_int_range = local.has_int_range;
    out.int_range = local.int_range;
    out.variant_index = local.variant_index;
    out.struct_index = local.struct_index;
    out.tuple_len = local.tuple_len;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < local.tuple_len; ++i) {
        out.tuple_types[i.index()] = local.tuple_types[i.index()];
        out.tuple_variant_indices[i.index()] = local.tuple_variant_indices[i.index()];
        out.tuple_struct_indices[i.index()] = local.tuple_struct_indices[i.index()];
    }
    if (local.type == MirTypeKind::Tuple && local.init.checked_arithmetic && local.tuple_len >= 1 &&
        local.init.has_int_range) {
        out.tuple_has_int_range[0] = true;
        out.tuple_int_ranges[0] = local.init.int_range;
    }
    return out;
}

static FlatMirShape fallback_shape(const MirVariant::CaseDecl& c) {
    FlatMirShape out{};
    out.type = c.payload_type;
    out.variant_index = c.payload_variant_index;
    out.struct_index = c.payload_struct_index;
    out.tuple_len = c.payload_tuple_len;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < c.payload_tuple_len; ++i) {
        out.tuple_types[i.index()] = c.payload_tuple_types[i.index()];
        out.tuple_variant_indices[i.index()] = c.payload_tuple_variant_indices[i.index()];
        out.tuple_struct_indices[i.index()] = c.payload_tuple_struct_indices[i.index()];
    }
    return out;
}

static FlatMirShape fallback_payload_shape(const VariantLoweringInfo& info) {
    FlatMirShape out{};
    if (info.payload_tuple_len != 0) {
        out.type = MirTypeKind::Tuple;
        out.tuple_len = info.payload_tuple_len;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < info.payload_tuple_len; ++i) {
            out.tuple_types[i.index()] = info.payload_tuple_types[i.index()];
            out.tuple_variant_indices[i.index()] = info.payload_tuple_variant_indices[i.index()];
            out.tuple_struct_indices[i.index()] = info.payload_tuple_struct_indices[i.index()];
        }
        return out;
    }
    if (info.payload_variant_index != 0xffffffffu) {
        out.type = MirTypeKind::Variant;
        out.variant_index = info.payload_variant_index;
        return out;
    }
    if (info.payload_struct_index != 0xffffffffu) {
        out.type = MirTypeKind::Struct;
        out.struct_index = info.payload_struct_index;
    }
    return out;
}

[[nodiscard]]
static FlatMirShape tuple_elem_shape(i64 index,
                                     const MirTypeKind* tuple_types,
                                     const MirCompactIndex* tuple_variant_indices,
                                     const MirCompactIndex* tuple_struct_indices,
                                     const bool* tuple_has_int_range = nullptr,
                                     const IntRange* tuple_int_ranges = nullptr) {
    FlatMirShape out{};
    range_int<0, range_constant<kMaxMirTupleSlots>().value()> slot;
    if (!slot.try_set(index)) return out;
    out.type = tuple_types[slot.index()];
    if (tuple_has_int_range && tuple_has_int_range[slot.index()] && tuple_int_ranges) {
        out.has_int_range = true;
        out.int_range = tuple_int_ranges[slot.index()];
    }
    if (out.type == MirTypeKind::Variant)
        out.variant_index =
            tuple_variant_indices[slot.index()].range().to<decltype(out.variant_index)>();
    if (out.type == MirTypeKind::Struct)
        out.struct_index =
            tuple_struct_indices[slot.index()].range().to<decltype(out.struct_index)>();
    return out;
}

static void expand_flat_shape(const MirModule& mir RUT_NOESCAPE,
                              i64 shape_index,
                              FlatMirShape* out) {
    range_int<0, range_constant<MirModule::kMaxTypeShapes>().value()> index;
    if (!index.try_set(shape_index) || shape_index >= range_int{mir.type_shapes.len}.value())
        return;
    const auto& shape = mir.type_shapes[index.index()];
    if (!shape.carrier_ready) return;
    out->type = shape.type;
    out->has_int_range = shape.has_int_range;
    out->int_range = shape.int_range;
    out->variant_index = shape.variant_index;
    out->struct_index = shape.struct_index;
    out->tuple_len = shape.tuple_len;
    if (shape.type == MirTypeKind::Collected) {
        if (shape.collected_elem_shape_index >= mir.type_shapes.len) return;
        const auto& element = mir.type_shapes[shape.collected_elem_shape_index];
        out->collected_element = element.type;
        out->collected_struct_index = element.struct_index;
    }
    if (shape.type != MirTypeKind::Tuple) return;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < shape.tuple_len; ++i) {
        const auto elem_index = shape.tuple_elem_shape_indices[i.index()];
        if (elem_index >= mir.type_shapes.len) return;
        const auto& elem = mir.type_shapes[elem_index];
        if (!elem.carrier_ready) return;
        if (elem.type == MirTypeKind::Tuple) return;
        out->tuple_types[i.index()] = elem.type;
        out->tuple_has_int_range[i.index()] = elem.has_int_range;
        out->tuple_int_ranges[i.index()] = elem.int_range;
        out->tuple_variant_indices[i.index()].set(range_int{elem.variant_index});
        out->tuple_struct_indices[i.index()].set(range_int{elem.struct_index});
    }
    return;
}

[[nodiscard]] static FlatMirShape resolved_shape(const MirModule& mir RUT_NOESCAPE,
                                                 const MirValue& value) {
    auto out = fallback_shape(value);
    expand_flat_shape(mir, value.shape_index, &out);
    return out;
}

[[nodiscard]] static FlatMirShape resolved_shape(const MirModule& mir RUT_NOESCAPE,
                                                 const MirStruct::FieldDecl& field) {
    auto out = fallback_shape(field);
    expand_flat_shape(mir, field.shape_index, &out);
    return out;
}

[[nodiscard]] static FlatMirShape resolved_shape(const MirModule& mir RUT_NOESCAPE,
                                                 const MirLocal& local) {
    auto out = fallback_shape(local);
    expand_flat_shape(mir, local.shape_index, &out);
    return out;
}

[[nodiscard]] static FlatMirShape resolved_shape(const MirModule& mir RUT_NOESCAPE,
                                                 const MirVariant::CaseDecl& c) {
    auto out = fallback_shape(c);
    expand_flat_shape(mir, c.payload_shape_index, &out);
    return out;
}

[[nodiscard]] static FlatMirShape resolved_payload_shape(const MirModule& mir RUT_NOESCAPE,
                                                         const VariantLoweringInfo& info) {
    auto out = fallback_payload_shape(info);
    expand_flat_shape(mir, info.payload_shape_index, &out);
    return out;
}

[[nodiscard]] static bool build_indexed_name(MmapArena& arena, Str prefix, i64 index, Str* out) {
    range_int<0, UINT32_MAX + 1LL> bounded_index;
    range_int<0, 55> prefix_length;
    if (!bounded_index.try_set(index) || !prefix_length.try_set(prefix.len.value()) ||
        (prefix_length.value() != 0 && !prefix.ptr))
        return false;
    char buf[64];
    if (prefix_length.value() != 0) __builtin_memcpy(buf, prefix.ptr, prefix_length.to_u64());
    range_int<0, 65> pos = prefix_length;
    char tmp[10];
    range_int<0, 11> digits_used;
    auto n = bounded_index;
    constexpr char digits[] = "0123456789";
    do {
        range_int<0, sizeof(tmp)> slot;
        if (!slot.try_set(digits_used.value())) return false;
        tmp[slot.index()] = digits[bounded_remainder<10>(n.to_u64()).index()];
        digits_used = slot + range_constant<1>();
        const auto quotient = n.divided_by<10>();
        if (!n.try_set(quotient.value())) return false;
    } while (n != 0);
    while (digits_used.value() != 0) {
        range_int<1, sizeof(tmp) + 1> remaining;
        if (!remaining.try_set(digits_used.value())) return false;
        const auto digit = remaining - range_constant<1>();
        digits_used = digit;
        range_int<0, sizeof(buf)> slot;
        if (!slot.try_set(pos.value())) return false;
        buf[slot.index()] = tmp[digit.index()];
        pos = slot + range_constant<1>();
    }
    return copy_str(arena, {buf, pos.value()}, out);
}

[[nodiscard]]
static FrontendResult<const TupleLoweringInfo*> get_or_create_tuple_lowering(
    i64 tuple_len,
    const MirTypeKind* tuple_types,
    const MirCompactIndex* tuple_variant_indices,
    const MirCompactIndex* tuple_struct_indices,
    const VariantLoweringInfo* variant_infos,
    const rir::StructDef* const* user_struct_defs,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    rir::Builder& b,
    Span span,
    const bool* tuple_has_int_range = nullptr,
    const IntRange* tuple_int_ranges = nullptr) {
    range_int<0, range_constant<kMaxMirTupleSlots>().value() + 1> tuple_length;
    if (!tuple_length.try_set(tuple_len)) return frontend_error(FrontendError::TooManyItems, span);
    range_int<0, 65> tuple_count;
    if (!tuple_info_count || !tuple_count.try_set(*tuple_info_count))
        return frontend_error(FrontendError::TooManyItems, span);
    for (::safecpp::range_int<0> i; i < tuple_count.value(); ++i) {
        if (same_tuple_shape(tuple_infos[i.index()],
                             tuple_len,
                             tuple_types,
                             tuple_variant_indices,
                             tuple_struct_indices,
                             tuple_has_int_range,
                             tuple_int_ranges))
            return &tuple_infos[i.index()];
    }
    if (tuple_count.value() >= 64) return frontend_error(FrontendError::TooManyItems, span);
    auto& info = tuple_infos[tuple_count.index()];
    info.tuple_len = tuple_length.to<decltype(info.tuple_len)>();
    for (::safecpp::range_int<0> i; i < tuple_len; ++i) {
        info.tuple_types[i.index()] = tuple_types[i.index()];
        info.tuple_has_int_range[i.index()] =
            tuple_has_int_range ? tuple_has_int_range[i.index()] : false;
        info.tuple_int_ranges[i.index()] =
            info.tuple_has_int_range[i.index()] ? tuple_int_ranges[i.index()] : IntRange{};
        info.tuple_variant_indices[i.index()] = tuple_variant_indices[i.index()];
        info.tuple_struct_indices[i.index()] = tuple_struct_indices[i.index()];
    }
    rir::FieldDef fields[kMaxMirTupleSlots]{};
    for (::safecpp::range_int<0> i; i < tuple_len; ++i) {
        if (!build_tuple_field_name(*b.mod->arena, i.value(), &fields[i.index()].name))
            return frontend_error(FrontendError::OutOfMemory, span);
        const auto elem_shape = tuple_elem_shape(i.value(),
                                                 tuple_types,
                                                 tuple_variant_indices,
                                                 tuple_struct_indices,
                                                 tuple_has_int_range,
                                                 tuple_int_ranges);
        auto field_ty = rir_type_for_flat_shape(
            elem_shape, variant_infos, tuple_infos, tuple_info_count, user_struct_defs, b, span);
        if (!field_ty) return core::make_unexpected(field_ty.error());
        fields[i.index()].type = field_ty.value();
    }
    Str name{};
    if (!build_indexed_name(*b.mod->arena, lit("__tuple_"), *tuple_info_count, &name))
        return frontend_error(FrontendError::OutOfMemory, span);
    auto sd = b.create_struct(name, fields, tuple_length.to<decltype(info.tuple_len)>());
    if (!sd) return frontend_error(FrontendError::OutOfMemory, span);
    auto struct_ty = b.make_type(rir::TypeKind::Struct, nullptr, sd.value());
    if (!struct_ty) return frontend_error(FrontendError::OutOfMemory, span);
    info.struct_def = sd.value();
    info.struct_type = struct_ty.value();
    range_int<0, 64> final_count;
    if (!final_count.try_set(*tuple_info_count))
        return frontend_error(FrontendError::TooManyItems, span);
    *tuple_info_count = (final_count + range_constant<1>()).value();
    return &info;
}

[[nodiscard]]
static FrontendResult<const rir::Type*> rir_type_for_shape(
    MirTypeKind type,
    i64 variant_index,
    i64 struct_index,
    i64 tuple_len,
    const MirTypeKind* tuple_types,
    const MirCompactIndex* tuple_variant_indices,
    const MirCompactIndex* tuple_struct_indices,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span,
    bool has_int_range = false,
    const IntRange& int_range = {},
    const bool* tuple_has_int_range = nullptr,
    const IntRange* tuple_int_ranges = nullptr) {
    range_int<0, range_constant<kMaxMirTupleSlots>().value() + 1> tuple_length;
    if (!tuple_length.try_set(tuple_len)) return frontend_error(FrontendError::TooManyItems, span);
    if (type == MirTypeKind::Bool) {
        auto ty = b.make_type(rir::TypeKind::Bool);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (integer_bits(type)) {
        auto ty = has_int_range ? b.make_range_type(int_range)
                                : b.make_type(integer_kind<rir::TypeKind>(type));
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::Str) {
        auto ty = b.make_type(rir::TypeKind::Str);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::Method) {
        auto ty = b.make_type(rir::TypeKind::Method);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::ByteSize) {
        auto ty = b.make_type(rir::TypeKind::ByteSize);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::IP) {
        auto ty = b.make_type(rir::TypeKind::IP);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::Variant && variant_index != 0xffffffffLL) {
        range_int<0, range_constant<MirModule::kMaxVariants>().value()> index;
        if (!index.try_set(variant_index))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        if (variant_infos[index.index()].struct_type != nullptr)
            return variant_infos[index.index()].struct_type;
    }
    if (type == MirTypeKind::Variant) {
        auto ty = b.make_type(rir::TypeKind::I32);
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    if (type == MirTypeKind::Tuple) {
        auto tuple_info = get_or_create_tuple_lowering(tuple_len,
                                                       tuple_types,
                                                       tuple_variant_indices,
                                                       tuple_struct_indices,
                                                       variant_infos,
                                                       user_struct_defs,
                                                       tuple_infos,
                                                       tuple_info_count,
                                                       b,
                                                       span,
                                                       tuple_has_int_range,
                                                       tuple_int_ranges);
        if (!tuple_info) return core::make_unexpected(tuple_info.error());
        return tuple_info.value()->struct_type;
    }
    range_int<0, range_constant<MirModule::kMaxStructs>().value()> struct_slot;
    if (type == MirTypeKind::Struct && struct_index != 0xffffffffLL &&
        !struct_slot.try_set(struct_index))
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    if (type == MirTypeKind::Struct && struct_index != 0xffffffffLL &&
        user_struct_defs[struct_slot.index()] != nullptr) {
        auto ty = b.make_type(rir::TypeKind::Struct,
                              nullptr,
                              const_cast<rir::StructDef*>(user_struct_defs[struct_slot.index()]));
        if (!ty) return frontend_error(FrontendError::OutOfMemory, span);
        return ty.value();
    }
    return frontend_error(FrontendError::UnsupportedSyntax, span);
}

[[nodiscard]]
static FrontendResult<const rir::Type*> rir_type_for_flat_shape(
    const FlatMirShape& shape,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span) {
    if (shape.type == MirTypeKind::Collected) {
        FlatMirShape element{};
        element.type = shape.collected_element;
        element.struct_index = shape.collected_struct_index;
        auto inner = rir_type_for_flat_shape(
            element, variant_infos, tuple_infos, tuple_info_count, user_struct_defs, b, span);
        if (!inner) return core::make_unexpected(inner.error());
        auto array = b.make_type(rir::TypeKind::Array, inner.value());
        if (!array) return frontend_error(FrontendError::UnsupportedSyntax, span);
        return array.value();
    }
    return rir_type_for_shape(shape.type,
                              shape.variant_index,
                              shape.struct_index,
                              shape.tuple_len,
                              shape.tuple_types,
                              shape.tuple_variant_indices,
                              shape.tuple_struct_indices,
                              variant_infos,
                              tuple_infos,
                              tuple_info_count,
                              user_struct_defs,
                              b,
                              span,
                              shape.has_int_range,
                              shape.int_range,
                              shape.tuple_has_int_range,
                              shape.tuple_int_ranges);
}

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_eq_for_flat_shape(
    const FlatMirShape& shape,
    rir::ValueId lhs,
    rir::ValueId rhs,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span);

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_ord_for_flat_shape(
    const FlatMirShape& shape,
    rir::ValueId lhs,
    rir::ValueId rhs,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span,
    bool less_than);

static FrontendResult<rir::ValueId> emit_eq_for_standard_error(rir::ValueId lhs,
                                                               rir::ValueId rhs,
                                                               rir::Builder& b,
                                                               Span span) {
    auto i32_ty = b.make_type(rir::TypeKind::I32);
    if (!i32_ty) return frontend_error(FrontendError::OutOfMemory, span);
    auto str_ty = b.make_type(rir::TypeKind::Str);
    if (!str_ty) return frontend_error(FrontendError::OutOfMemory, span);
    struct FieldSpec {
        Str name;
        const rir::Type* type;
    };
    const FieldSpec fields[] = {
        {error_code_field_name(), i32_ty.value()},
        {error_msg_field_name(), str_ty.value()},
        {error_file_field_name(), str_ty.value()},
        {error_func_field_name(), str_ty.value()},
        {error_line_field_name(), i32_ty.value()},
    };
    auto result = b.emit_const_bool(true, {span.line, span.col});
    if (!result) return frontend_error(FrontendError::OutOfMemory, span);
    for (const auto& field : fields) {
        auto lhs_field = b.emit_struct_field(lhs, field.name, field.type, {span.line, span.col});
        if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
        auto rhs_field = b.emit_struct_field(rhs, field.name, field.type, {span.line, span.col});
        if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
        auto eq = b.emit_cmp(
            rir::Opcode::CmpEq, lhs_field.value(), rhs_field.value(), {span.line, span.col});
        if (!eq) return frontend_error(FrontendError::OutOfMemory, span);
        auto next =
            b.emit_select(result.value(), eq.value(), result.value(), {span.line, span.col});
        if (!next) return frontend_error(FrontendError::OutOfMemory, span);
        result = next;
    }
    return result.value();
}

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_eq_for_shape(MirTypeKind type,
                                                      i64 variant_index,
                                                      i64 struct_index,
                                                      i64 tuple_len,
                                                      const MirTypeKind* tuple_types,
                                                      const MirCompactIndex* tuple_variant_indices,
                                                      const MirCompactIndex* tuple_struct_indices,
                                                      rir::ValueId lhs,
                                                      rir::ValueId rhs,
                                                      const MirModule& mir RUT_NOESCAPE,
                                                      const VariantLoweringInfo* variant_infos,
                                                      TupleLoweringInfo* tuple_infos,
                                                      i64* tuple_info_count,
                                                      ScalarErrorLowering& error_scalar_infos,
                                                      ErrorLoweringInfo* error_variant_infos,
                                                      ErrorLoweringInfo* error_struct_infos,
                                                      const rir::StructDef* const* user_struct_defs,
                                                      rir::Builder& b,
                                                      Span span,
                                                      const bool* tuple_has_int_range = nullptr,
                                                      const IntRange* tuple_int_ranges = nullptr) {
    range_int<0, range_constant<kMaxMirTupleSlots>().value() + 1> tuple_length;
    if (!tuple_length.try_set(tuple_len)) return frontend_error(FrontendError::TooManyItems, span);
    range_int<0, range_constant<MirModule::kMaxStructs>().value()> struct_slot;
    range_int<0, range_constant<MirModule::kMaxVariants>().value()> variant_slot;
    if ((type == MirTypeKind::Struct && !struct_slot.try_set(struct_index)) ||
        (type == MirTypeKind::Variant && !variant_slot.try_set(variant_index)))
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    if (type == MirTypeKind::Bool || integer_bits(type) || type == MirTypeKind::Str ||
        type == MirTypeKind::Method || type == MirTypeKind::ByteSize || type == MirTypeKind::IP) {
        auto cmp = b.emit_cmp(rir::Opcode::CmpEq, lhs, rhs, {span.line, span.col});
        if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
        return cmp.value();
    }
    if (type == MirTypeKind::Tuple) {
        auto result = b.emit_const_bool(true, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        for (::safecpp::range_int<0> i; i < tuple_len; ++i) {
            Str field_name{};
            if (!build_tuple_field_name(*b.mod->arena, i.value(), &field_name))
                return frontend_error(FrontendError::OutOfMemory, span);
            const auto elem_shape = tuple_elem_shape(i.value(),
                                                     tuple_types,
                                                     tuple_variant_indices,
                                                     tuple_struct_indices,
                                                     tuple_has_int_range,
                                                     tuple_int_ranges);
            auto field_ty = rir_type_for_flat_shape(elem_shape,
                                                    variant_infos,
                                                    tuple_infos,
                                                    tuple_info_count,
                                                    user_struct_defs,
                                                    b,
                                                    span);
            if (!field_ty) return core::make_unexpected(field_ty.error());
            auto lhs_field =
                b.emit_struct_field(lhs, field_name, field_ty.value(), {span.line, span.col});
            if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_field =
                b.emit_struct_field(rhs, field_name, field_ty.value(), {span.line, span.col});
            if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto eq = emit_eq_for_flat_shape(elem_shape,
                                             lhs_field.value(),
                                             rhs_field.value(),
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             span);
            if (!eq) return core::make_unexpected(eq.error());
            auto next =
                b.emit_select(result.value(), eq.value(), result.value(), {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next;
        }
        return result.value();
    }
    if (type == MirTypeKind::Struct) {
        if (struct_index >= range_int{mir.structs.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto result = b.emit_const_bool(true, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        const auto& st = mir.structs[struct_slot.index()];
        checked_index_range<MirStruct::kMaxFields> field_slots;
        if (!checked_index_range<MirStruct::kMaxFields>::try_make(st.fields.len, &field_slots))
            return frontend_error(FrontendError::TooManyItems, span);
        for (const auto field_slot : field_slots) {
            const auto& field = st.fields[field_slot.index()];
            const auto field_shape = resolved_shape(mir, field);
            if (field.is_error_type) {
                const rir::Type* error_ty = error_scalar_infos.canonical[0].error_type;
                if (error_ty == nullptr)
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                auto lhs_field =
                    b.emit_struct_field(lhs, field.name, error_ty, {span.line, span.col});
                if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
                auto rhs_field =
                    b.emit_struct_field(rhs, field.name, error_ty, {span.line, span.col});
                if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
                auto eq = emit_eq_for_standard_error(lhs_field.value(), rhs_field.value(), b, span);
                if (!eq) return core::make_unexpected(eq.error());
                auto next = b.emit_select(
                    result.value(), eq.value(), result.value(), {span.line, span.col});
                if (!next) return frontend_error(FrontendError::OutOfMemory, span);
                result = next;
                continue;
            }
            auto field_ty = rir_type_for_flat_shape(field_shape,
                                                    variant_infos,
                                                    tuple_infos,
                                                    tuple_info_count,
                                                    user_struct_defs,
                                                    b,
                                                    span);
            if (!field_ty) return core::make_unexpected(field_ty.error());
            auto lhs_field =
                b.emit_struct_field(lhs, field.name, field_ty.value(), {span.line, span.col});
            if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_field =
                b.emit_struct_field(rhs, field.name, field_ty.value(), {span.line, span.col});
            if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto eq = emit_eq_for_flat_shape(field_shape,
                                             lhs_field.value(),
                                             rhs_field.value(),
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             span);
            if (!eq) return core::make_unexpected(eq.error());
            auto next =
                b.emit_select(result.value(), eq.value(), result.value(), {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next;
        }
        return result.value();
    }
    if (type == MirTypeKind::Variant) {
        if (variant_index >= range_int{mir.variants.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        if (variant_infos[variant_slot.index()].struct_type == nullptr) {
            auto cmp = b.emit_cmp(rir::Opcode::CmpEq, lhs, rhs, {span.line, span.col});
            if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
            return cmp.value();
        }
        auto i32_ty = b.make_type(rir::TypeKind::I32);
        if (!i32_ty) return frontend_error(FrontendError::OutOfMemory, span);
        auto lhs_tag = b.emit_struct_field(lhs, lit("tag"), i32_ty.value(), {span.line, span.col});
        if (!lhs_tag) return frontend_error(FrontendError::OutOfMemory, span);
        auto rhs_tag = b.emit_struct_field(rhs, lit("tag"), i32_ty.value(), {span.line, span.col});
        if (!rhs_tag) return frontend_error(FrontendError::OutOfMemory, span);
        auto result =
            b.emit_cmp(rir::Opcode::CmpEq, lhs_tag.value(), rhs_tag.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        const auto& variant = mir.variants[variant_slot.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < variant.cases.len; ++i) {
            const auto& c = variant.cases[i.index()];
            if (!c.has_payload) continue;
            const auto payload_shape = resolved_shape(mir, c);
            const auto payload_kind = payload_shape.type;
            auto case_tag = b.emit_const_i32(low32_signed(i.to<unsigned>()), {span.line, span.col});
            if (!case_tag) return frontend_error(FrontendError::OutOfMemory, span);
            auto case_match = b.emit_cmp(
                rir::Opcode::CmpEq, lhs_tag.value(), case_tag.value(), {span.line, span.col});
            if (!case_match) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_opt_ty =
                payload_opt_type(variant_infos[variant_slot.index()], payload_kind);
            auto payload_inner_ty =
                payload_inner_type(variant_infos[variant_slot.index()], payload_kind);
            auto lhs_payload_opt = b.emit_struct_field(
                lhs, payload_field_name(payload_kind), payload_opt_ty, {span.line, span.col});
            if (!lhs_payload_opt) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_payload_opt = b.emit_struct_field(
                rhs, payload_field_name(payload_kind), payload_opt_ty, {span.line, span.col});
            if (!rhs_payload_opt) return frontend_error(FrontendError::OutOfMemory, span);
            auto lhs_payload =
                b.emit_opt_unwrap(lhs_payload_opt.value(), payload_inner_ty, {span.line, span.col});
            if (!lhs_payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_payload =
                b.emit_opt_unwrap(rhs_payload_opt.value(), payload_inner_ty, {span.line, span.col});
            if (!rhs_payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_eq = emit_eq_for_flat_shape(payload_shape,
                                                     lhs_payload.value(),
                                                     rhs_payload.value(),
                                                     mir,
                                                     variant_infos,
                                                     tuple_infos,
                                                     tuple_info_count,
                                                     error_scalar_infos,
                                                     error_variant_infos,
                                                     error_struct_infos,
                                                     user_struct_defs,
                                                     b,
                                                     span);
            if (!payload_eq) return core::make_unexpected(payload_eq.error());
            auto next = b.emit_select(
                case_match.value(), payload_eq.value(), result.value(), {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next;
        }
        return result.value();
    }
    return frontend_error(FrontendError::UnsupportedSyntax, span);
}

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_eq_for_flat_shape(
    const FlatMirShape& shape,
    rir::ValueId lhs,
    rir::ValueId rhs,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span) {
    return emit_eq_for_shape(shape.type,
                             shape.variant_index,
                             shape.struct_index,
                             shape.tuple_len,
                             shape.tuple_types,
                             shape.tuple_variant_indices,
                             shape.tuple_struct_indices,
                             lhs,
                             rhs,
                             mir,
                             variant_infos,
                             tuple_infos,
                             tuple_info_count,
                             error_scalar_infos,
                             error_variant_infos,
                             error_struct_infos,
                             user_struct_defs,
                             b,
                             span,
                             shape.tuple_has_int_range,
                             shape.tuple_int_ranges);
}

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_ord_for_shape(
    MirTypeKind type,
    i64 variant_index,
    i64 struct_index,
    i64 tuple_len,
    const MirTypeKind* tuple_types,
    const MirCompactIndex* tuple_variant_indices,
    const MirCompactIndex* tuple_struct_indices,
    rir::ValueId lhs,
    rir::ValueId rhs,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span,
    bool less_than,
    const bool* tuple_has_int_range = nullptr,
    const IntRange* tuple_int_ranges = nullptr) {
    range_int<0, range_constant<kMaxMirTupleSlots>().value() + 1> tuple_length;
    if (!tuple_length.try_set(tuple_len)) return frontend_error(FrontendError::TooManyItems, span);
    range_int<0, range_constant<MirModule::kMaxStructs>().value()> struct_slot;
    range_int<0, range_constant<MirModule::kMaxVariants>().value()> variant_slot;
    if ((type == MirTypeKind::Struct && !struct_slot.try_set(struct_index)) ||
        (type == MirTypeKind::Variant && !variant_slot.try_set(variant_index)))
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    if (integer_bits(type) || type == MirTypeKind::Str || type == MirTypeKind::ByteSize) {
        auto op = less_than ? rir::Opcode::CmpLt : rir::Opcode::CmpGt;
        auto cmp = b.emit_cmp(op, lhs, rhs, {span.line, span.col});
        if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
        return cmp.value();
    }
    if (type == MirTypeKind::Tuple) {
        auto result = b.emit_const_bool(false, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        auto remaining = tuple_length;
        while (remaining.value() != 0) {
            if (!remaining.try_set((remaining - range_constant<1>()).value()))
                return frontend_error(FrontendError::TooManyItems, span);
            const i64 i = remaining.value();
            Str field_name{};
            if (!build_tuple_field_name(*b.mod->arena, i, &field_name))
                return frontend_error(FrontendError::OutOfMemory, span);
            const auto elem_shape = tuple_elem_shape(i,
                                                     tuple_types,
                                                     tuple_variant_indices,
                                                     tuple_struct_indices,
                                                     tuple_has_int_range,
                                                     tuple_int_ranges);
            auto field_ty = rir_type_for_flat_shape(elem_shape,
                                                    variant_infos,
                                                    tuple_infos,
                                                    tuple_info_count,
                                                    user_struct_defs,
                                                    b,
                                                    span);
            if (!field_ty) return core::make_unexpected(field_ty.error());
            auto lhs_field =
                b.emit_struct_field(lhs, field_name, field_ty.value(), {span.line, span.col});
            if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_field =
                b.emit_struct_field(rhs, field_name, field_ty.value(), {span.line, span.col});
            if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto eq = emit_eq_for_flat_shape(elem_shape,
                                             lhs_field.value(),
                                             rhs_field.value(),
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             span);
            if (!eq) return core::make_unexpected(eq.error());
            auto ord = emit_ord_for_flat_shape(elem_shape,
                                               lhs_field.value(),
                                               rhs_field.value(),
                                               mir,
                                               variant_infos,
                                               tuple_infos,
                                               tuple_info_count,
                                               error_scalar_infos,
                                               error_variant_infos,
                                               error_struct_infos,
                                               user_struct_defs,
                                               b,
                                               span,
                                               less_than);
            if (!ord) return core::make_unexpected(ord.error());
            auto next =
                b.emit_select(eq.value(), result.value(), ord.value(), {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next;
        }
        return result.value();
    }
    if (type == MirTypeKind::Struct) {
        if (struct_index >= range_int{mir.structs.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto result = b.emit_const_bool(false, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        const auto& st = mir.structs[struct_slot.index()];
        range_int<0, MirStruct::kMaxFields + 1> remaining;
        if (!remaining.try_set(st.fields.len))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        while (remaining != 0) {
            const auto i = remaining.max(range_constant<1>()) - range_constant<1>();
            remaining = i;
            const auto& field = st.fields[i.index()];
            const auto field_shape = resolved_shape(mir, field);
            if (field.is_error_type) return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto field_ty = rir_type_for_flat_shape(field_shape,
                                                    variant_infos,
                                                    tuple_infos,
                                                    tuple_info_count,
                                                    user_struct_defs,
                                                    b,
                                                    span);
            if (!field_ty) return core::make_unexpected(field_ty.error());
            auto lhs_field =
                b.emit_struct_field(lhs, field.name, field_ty.value(), {span.line, span.col});
            if (!lhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_field =
                b.emit_struct_field(rhs, field.name, field_ty.value(), {span.line, span.col});
            if (!rhs_field) return frontend_error(FrontendError::OutOfMemory, span);
            auto eq = emit_eq_for_flat_shape(field_shape,
                                             lhs_field.value(),
                                             rhs_field.value(),
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             span);
            if (!eq) return core::make_unexpected(eq.error());
            auto ord = emit_ord_for_flat_shape(field_shape,
                                               lhs_field.value(),
                                               rhs_field.value(),
                                               mir,
                                               variant_infos,
                                               tuple_infos,
                                               tuple_info_count,
                                               error_scalar_infos,
                                               error_variant_infos,
                                               error_struct_infos,
                                               user_struct_defs,
                                               b,
                                               span,
                                               less_than);
            if (!ord) return core::make_unexpected(ord.error());
            auto next =
                b.emit_select(eq.value(), result.value(), ord.value(), {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next;
        }
        return result.value();
    }
    if (type == MirTypeKind::Variant) {
        if (variant_index >= range_int{mir.variants.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto& info = variant_infos[variant_slot.index()];
        auto i32_ty = b.make_type(rir::TypeKind::I32);
        if (!i32_ty) return frontend_error(FrontendError::OutOfMemory, span);
        if (info.struct_type == nullptr) {
            auto op = less_than ? rir::Opcode::CmpLt : rir::Opcode::CmpGt;
            auto cmp = b.emit_cmp(op, lhs, rhs, {span.line, span.col});
            if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
            return cmp.value();
        }
        auto lhs_tag = b.emit_struct_field(lhs, lit("tag"), i32_ty.value(), {span.line, span.col});
        if (!lhs_tag) return frontend_error(FrontendError::OutOfMemory, span);
        auto rhs_tag = b.emit_struct_field(rhs, lit("tag"), i32_ty.value(), {span.line, span.col});
        if (!rhs_tag) return frontend_error(FrontendError::OutOfMemory, span);
        auto initial = b.emit_cmp(less_than ? rir::Opcode::CmpLt : rir::Opcode::CmpGt,
                                  lhs_tag.value(),
                                  rhs_tag.value(),
                                  {span.line, span.col});
        if (!initial) return frontend_error(FrontendError::OutOfMemory, span);
        auto result = initial.value();
        const auto& variant = mir.variants[variant_slot.index()];
        range_int<0, MirVariant::kMaxCases + 1> remaining;
        if (!remaining.try_set(variant.cases.len))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        while (remaining != 0) {
            const auto i = remaining.max(range_constant<1>()) - range_constant<1>();
            remaining = i;
            const auto& c = variant.cases[i.index()];
            if (!c.has_payload) continue;
            const auto payload_shape = resolved_shape(mir, c);
            const auto payload_kind = payload_shape.type;
            auto case_tag = b.emit_const_i32(i.to<int>(), {span.line, span.col});
            if (!case_tag) return frontend_error(FrontendError::OutOfMemory, span);
            auto case_match = b.emit_cmp(
                rir::Opcode::CmpEq, lhs_tag.value(), case_tag.value(), {span.line, span.col});
            if (!case_match) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_opt_ty = payload_opt_type(info, payload_kind);
            auto payload_inner_ty = payload_inner_type(info, payload_kind);
            auto lhs_payload_opt = b.emit_struct_field(
                lhs, payload_field_name(payload_kind), payload_opt_ty, {span.line, span.col});
            if (!lhs_payload_opt) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_payload_opt = b.emit_struct_field(
                rhs, payload_field_name(payload_kind), payload_opt_ty, {span.line, span.col});
            if (!rhs_payload_opt) return frontend_error(FrontendError::OutOfMemory, span);
            auto lhs_payload =
                b.emit_opt_unwrap(lhs_payload_opt.value(), payload_inner_ty, {span.line, span.col});
            if (!lhs_payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto rhs_payload =
                b.emit_opt_unwrap(rhs_payload_opt.value(), payload_inner_ty, {span.line, span.col});
            if (!rhs_payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_ord = emit_ord_for_flat_shape(payload_shape,
                                                       lhs_payload.value(),
                                                       rhs_payload.value(),
                                                       mir,
                                                       variant_infos,
                                                       tuple_infos,
                                                       tuple_info_count,
                                                       error_scalar_infos,
                                                       error_variant_infos,
                                                       error_struct_infos,
                                                       user_struct_defs,
                                                       b,
                                                       span,
                                                       less_than);
            if (!payload_ord) return core::make_unexpected(payload_ord.error());
            auto next = b.emit_select(
                case_match.value(), payload_ord.value(), result, {span.line, span.col});
            if (!next) return frontend_error(FrontendError::OutOfMemory, span);
            result = next.value();
        }
        return result;
    }
    return frontend_error(FrontendError::UnsupportedSyntax, span);
}

[[nodiscard]]
static FrontendResult<rir::ValueId> emit_ord_for_flat_shape(
    const FlatMirShape& shape,
    rir::ValueId lhs,
    rir::ValueId rhs,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    Span span,
    bool less_than) {
    return emit_ord_for_shape(shape.type,
                              shape.variant_index,
                              shape.struct_index,
                              shape.tuple_len,
                              shape.tuple_types,
                              shape.tuple_variant_indices,
                              shape.tuple_struct_indices,
                              lhs,
                              rhs,
                              mir,
                              variant_infos,
                              tuple_infos,
                              tuple_info_count,
                              error_scalar_infos,
                              error_variant_infos,
                              error_struct_infos,
                              user_struct_defs,
                              b,
                              span,
                              less_than,
                              shape.tuple_has_int_range,
                              shape.tuple_int_ranges);
}

struct RaceLowered {
    rir::ValueId aggregate = rir::kNoValue;
    rir::ValueId outcome = rir::kNoValue;
    rir::ValueId winner = rir::kNoValue;
    rir::ValueId reply = rir::kNoValue;
    rir::BlockId resume_gate = rir::kNoBlock;
    rir::BlockId continuation = rir::kNoBlock;
};

struct RaceLoweringContext {
    struct Entry : RaceLowered {
        bool emitted = false;
        bool projected = false;
    };
    const MirFunction* function = nullptr;
    const rir::Type** result_type = nullptr;
    const rir::Type** fanout_types = nullptr;
    Entry waits[MirFunction::kMaxWaits]{};
};

[[nodiscard]]
static FrontendResult<rir::ValueId> materialize_local_init(
    const MirLocal& local,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* error_struct_def,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    const rir::ValueId* locals,
    i64 local_count,
    Str func_name,
    Str source_name,
    RaceLoweringContext* race_ctx);

[[nodiscard]]
static FrontendResult<rir::ValueId> materialize_value(const MirValue& value,
                                                      const MirModule& mir RUT_NOESCAPE,
                                                      const VariantLoweringInfo* variant_infos,
                                                      TupleLoweringInfo* tuple_infos,
                                                      i64* tuple_info_count,
                                                      ScalarErrorLowering& error_scalar_infos,
                                                      ErrorLoweringInfo* error_variant_infos,
                                                      ErrorLoweringInfo* error_struct_infos,
                                                      const rir::StructDef* const* user_struct_defs,
                                                      rir::Builder& b,
                                                      const rir::ValueId* locals,
                                                      i64 local_count,
                                                      Span span,
                                                      RaceLoweringContext* race_ctx) {
    if (local_count < 0 || local_count > range_constant<MirFunction::kMaxLocals>().value())
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    auto make_inner_type = [&](const FlatMirShape& shape) -> FrontendResult<const rir::Type*> {
        return rir_type_for_flat_shape(
            shape, variant_infos, tuple_infos, tuple_info_count, user_struct_defs, b, span);
    };

    if (value.kind == MirValueKind::CollectBytes || value.kind == MirValueKind::CollectedCount ||
        value.kind == MirValueKind::CollectedGet) {
        if (!value.lhs) return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto kMaterialize = [&](const MirValue& source) {
            return materialize_value(source,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        };
        const rir::SourceLoc location{span.line, span.col};
        auto input = kMaterialize(*value.lhs);
        if (!input) return core::make_unexpected(input.error());
        if (value.kind == MirValueKind::CollectedCount) {
            auto result = b.emit_array_len(input.value(), location);
            if (!result) return frontend_error(FrontendError::UnsupportedSyntax, span);
            return result.value();
        }
        if (!value.rhs) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto state = kMaterialize(*value.rhs);
        if (!state) return core::make_unexpected(state.error());
        if (value.kind == MirValueKind::CollectedGet) {
            auto result = b.emit_array_get(input.value(), state.value(), location);
            if (!result) return frontend_error(FrontendError::UnsupportedSyntax, span);
            return result.value();
        }
        checked_index_range<64> slots;
        if (value.args.len != 1 || !value.args[0] || value.int_value < 1 ||
            !decltype(slots)::try_make(value.int_value, &slots))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto array_type = rir_type_for_flat_shape(resolved_shape(mir, value),
                                                  variant_infos,
                                                  tuple_infos,
                                                  tuple_info_count,
                                                  user_struct_defs,
                                                  b,
                                                  span);
        if (!array_type || array_type.value()->kind != rir::TypeKind::Array)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto allocated =
            b.emit_array_new(array_type.value()->inner, slots.size().to<unsigned>(), location);
        if (!allocated) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto fail = b.create_block(b.cur_func, lit("collect.fail"));
        auto success = b.create_block(b.cur_func, lit("collect.success"));
        auto merge = b.create_block(b.cur_func, lit("collect.merge"));
        auto first = b.create_block(b.cur_func, lit("collect.first"));
        if (!fail || !success || !merge || !first)
            return frontend_error(FrontendError::OutOfMemory, span);
        auto missing = b.emit_opt_is_nil(allocated.value(), location);
        if (!missing || !b.emit_br(missing.value(), fail.value(), first.value(), location))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        b.set_insert_point(b.cur_func, first.value());
        auto array = b.emit_opt_unwrap(allocated.value(), array_type.value(), location);
        if (!array) return frontend_error(FrontendError::UnsupportedSyntax, span);
        const rir::Builder::ValueBinding input_binding{value.lhs, input.value(), b.value_bindings};
        const auto emit_step = [&](rir::ValueId cursor,
                                   rir::BlockId next) -> FrontendResult<rir::ValueId> {
            const rir::Builder::ValueBinding state_binding{value.rhs, cursor, &input_binding};
            const auto* previous = b.value_bindings;
            b.value_bindings = &state_binding;
            auto stepped = kMaterialize(*value.args[0]);
            b.value_bindings = previous;
            if (!stepped) return core::make_unexpected(stepped.error());
            const rir::Type* step_type = b.cur_func->values[stepped->id].type;
            rir::ValueId step = stepped.value();
            if (step_type && step_type->kind == rir::TypeKind::Optional) {
                auto present = b.create_block(b.cur_func, lit("collect.present"));
                auto absent = b.emit_opt_is_nil(step, location);
                if (!present || !absent ||
                    !b.emit_br(absent.value(), fail.value(), present.value(), location))
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                b.set_insert_point(b.cur_func, present.value());
                step_type = step_type->inner;
                auto unwrapped = b.emit_opt_unwrap(step, step_type, location);
                if (!unwrapped) return frontend_error(FrontendError::UnsupportedSyntax, span);
                step = unwrapped.value();
            }
            if (!step_type || step_type->kind != rir::TypeKind::Struct || !step_type->struct_def ||
                step_type->struct_def->field_count != 3)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            const auto* fields = step_type->struct_def->fields();
            auto next_state = b.emit_struct_field(step, fields[0].name, fields[0].type, location);
            auto item = b.emit_struct_field(step, fields[1].name, fields[1].type, location);
            auto done = b.emit_struct_field(step, fields[2].name, fields[2].type, location);
            if (!next_state || !item || !done)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto stored = b.emit_array_push(array.value(), item.value(), location);
            auto committed = b.create_block(b.cur_func, lit("collect.committed"));
            if (!stored || !committed ||
                !b.emit_br(stored.value(), committed.value(), fail.value(), location))
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            b.set_insert_point(b.cur_func, committed.value());
            if (!b.emit_br(done.value(), success.value(), next, location))
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            return next_state.value();
        };
        const auto* state_type = b.cur_func->values[state->id].type;
        if (slots.size() > 1 && b.cur_func->yield_count == 0 && state_type &&
            state_type->kind == rir::TypeKind::Struct) {
            // The verifier recognizes a zero-initialized, unit-stride counter
            // with a literal bound. Materialize the synchronous step once.
            auto header = b.create_block(b.cur_func, lit("collect.header"));
            auto body = b.create_block(b.cur_func, lit("collect.body"));
            auto latch = b.create_block(b.cur_func, lit("collect.latch"));
            auto zero = b.emit_const_i64(0, location);
            if (!header || !body || !latch || !zero || !b.emit_jmp(header.value(), location))
                return frontend_error(FrontendError::OutOfMemory, span);
            b.set_insert_point(b.cur_func, header.value());
            auto iteration =
                b.emit_phi(zero.value(), first.value(), zero.value(), latch.value(), location);
            auto cursor =
                b.emit_phi(state.value(), first.value(), state.value(), latch.value(), location);
            auto limit = b.emit_const_i64(slots.size().value(), location);
            if (!iteration || !cursor || !limit)
                return frontend_error(FrontendError::OutOfMemory, span);
            auto in_bounds =
                b.emit_cmp(rir::Opcode::CmpLt, iteration.value(), limit.value(), location);
            if (!in_bounds || !b.emit_br(in_bounds.value(), body.value(), fail.value(), location))
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            b.set_insert_point(b.cur_func, body.value());
            auto next_state = emit_step(cursor.value(), latch.value());
            if (!next_state) return core::make_unexpected(next_state.error());
            b.set_insert_point(b.cur_func, latch.value());
            auto one = b.emit_const_i64(1, location);
            if (!one) return frontend_error(FrontendError::OutOfMemory, span);
            auto increment =
                b.emit_arith(rir::Opcode::Add, iteration.value(), one.value(), location);
            if (!increment || !b.emit_jmp(header.value(), location))
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto& loop = b.cur_func->blocks[header->id];
            loop.insts[b.cur_func->values[iteration->id].def_inst].operands[1] = increment.value();
            loop.insts[b.cur_func->values[cursor->id].def_inst].operands[1] = next_state.value();
        } else {
            for (const auto slot : slots) {
                const bool final_step =
                    (slot + range_constant<1>()).value() == slots.size().value();
                auto next = final_step ? fail : b.create_block(b.cur_func, lit("collect.next"));
                if (!next) return frontend_error(FrontendError::OutOfMemory, span);
                auto next_state = emit_step(state.value(), next.value());
                if (!next_state) return core::make_unexpected(next_state.error());
                state = next_state.value();
                if (!final_step) b.set_insert_point(b.cur_func, next.value());
            }
        }
        b.set_insert_point(b.cur_func, fail.value());
        auto nil = b.emit_opt_nil(array_type.value(), location);
        if (!nil || !b.emit_jmp(merge.value(), location))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        b.set_insert_point(b.cur_func, success.value());
        auto wrapped = b.emit_opt_wrap(array.value(), location);
        if (!wrapped || !b.emit_jmp(merge.value(), location))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        b.set_insert_point(b.cur_func, merge.value());
        auto result =
            b.emit_phi(nil.value(), fail.value(), wrapped.value(), success.value(), location);
        if (!result) return frontend_error(FrontendError::UnsupportedSyntax, span);
        return result.value();
    }
    if (value.kind == MirValueKind::BoundValue) {
        if (value.lhs == nullptr || value.type != value.lhs->type ||
            value.may_nil != value.lhs->may_nil || value.may_error != value.lhs->may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        for (auto* binding = b.value_bindings; binding; binding = binding->parent)
            if (binding->key == value.lhs) return binding->value;
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    }
    if (value.kind == MirValueKind::LetIn) {
        if (value.lhs == nullptr || value.rhs == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto kInitialize = [&](const MirValue& initializer) -> FrontendResult<rir::ValueId> {
            MirLocal local{};
            local.span = span;
            local.type = initializer.type;
            local.shape_index = initializer.shape_index;
            local.may_nil = initializer.may_nil;
            local.may_error = initializer.may_error;
            local.has_int_range = initializer.has_int_range;
            local.int_range = initializer.int_range;
            local.variant_index = initializer.variant_index;
            local.struct_index = initializer.struct_index;
            local.error_struct_index = initializer.error_struct_index;
            local.error_variant_index = initializer.error_variant_index;
            local.tuple_len = initializer.tuple_len;
            if (local.tuple_len > kMaxMirTupleSlots)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < local.tuple_len; ++i) {
                local.tuple_types[i.index()] = initializer.tuple_types[i.index()];
                local.tuple_variant_indices[i.index()] =
                    initializer.tuple_variant_indices[i.index()];
                local.tuple_struct_indices[i.index()] = initializer.tuple_struct_indices[i.index()];
            }
            local.init = initializer;
            const auto* error_type = error_scalar_infos.canonical[1].error_type;
            if (error_type == nullptr)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            return materialize_local_init(local,
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          error_type->struct_def,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          b.cur_func->name,
                                          b.mod->name,
                                          race_ctx);
        };
        auto evaluated = kInitialize(*value.lhs);
        if (!evaluated) return core::make_unexpected(evaluated.error());
        const rir::Builder::ValueBinding kBinding{value.lhs, evaluated.value(), b.value_bindings};
        b.value_bindings = &kBinding;
        auto result = value.rhs->kind == MirValueKind::Nil || value.rhs->kind == MirValueKind::Error
                          ? kInitialize(*value.rhs)
                          : materialize_value(*value.rhs,
                                              mir,
                                              variant_infos,
                                              tuple_infos,
                                              tuple_info_count,
                                              error_scalar_infos,
                                              error_variant_infos,
                                              error_struct_infos,
                                              user_struct_defs,
                                              b,
                                              locals,
                                              local_count,
                                              span,
                                              race_ctx);
        b.value_bindings = kBinding.parent;
        return result;
    }
    if (value.kind == MirValueKind::BoolConst) {
        auto v = b.emit_const_bool(value.bool_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::IntConst) {
        if (value.type == MirTypeKind::ByteSize) {
            auto v = b.emit_const_bytesize(value.int_value, {span.line, span.col});
            if (!v) return frontend_error(FrontendError::OutOfMemory, span);
            return v.value();
        }
        if (value.has_int_range) {
            auto v =
                b.emit_integer(value.int_range, value.wide_value.value(), {span.line, span.col});
            if (!v) return frontend_error(FrontendError::OutOfMemory, span);
            return v.value();
        }
        auto v = value.type == MirTypeKind::I64
                     ? b.emit_const_i64(value.int_value, {span.line, span.col})
                 : value.type != MirTypeKind::I32
                     ? b.emit_integer(integer_kind<rir::TypeKind>(value.type),
                                      value.wide_value.value(),
                                      {span.line, span.col})
                     : b.emit_const_i32(low32_signed(value.int_value), {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::StrConst) {
        auto v = b.emit_const_str(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::StringConcat || value.kind == MirValueKind::StringPredicate ||
        value.kind == MirValueKind::StringTrim) {
        const bool kPredicate = value.kind == MirValueKind::StringPredicate;
        const bool kTrim = value.kind == MirValueKind::StringTrim;
        if (!value.lhs || !value.rhs || value.lhs->type != MirTypeKind::Str ||
            value.rhs->type != MirTypeKind::Str || value.lhs->may_nil || value.lhs->may_error ||
            value.rhs->may_nil || value.rhs->may_error || value.may_nil || value.may_error ||
            value.type != (kPredicate ? MirTypeKind::Bool : MirTypeKind::Str) ||
            (kPredicate && (value.int_value < 0 || value.int_value > 3)) ||
            (kTrim && (value.int_value < 0 || value.int_value > 2)))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto kOperand = [&](const MirValue& input) {
            return materialize_value(input,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        };
        auto lhs = kOperand(*value.lhs);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = kOperand(*value.rhs);
        if (!rhs) return core::make_unexpected(rhs.error());
        rir::ValueId parts[] = {lhs.value(), rhs.value()};
        auto result =
            kPredicate ? b.emit_str_predicate(
                             parts[0], parts[1], low32_bits(value.int_value), {span.line, span.col})
            : kTrim ? (value.int_value == 2 ? b.emit_str_trim_ascii(parts[0], {span.line, span.col})
                       : value.int_value == 0
                           ? b.emit_str_trim_prefix(parts[0], parts[1], {span.line, span.col})
                           : b.emit_str_trim_suffix(parts[0], parts[1], {span.line, span.col}))
                    : b.emit_str_interpolate(parts, 2, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::Fnv32 || value.kind == MirValueKind::Fnv64) {
        if (!value.lhs || value.lhs->type != MirTypeKind::Str || value.lhs->may_nil ||
            value.lhs->may_error || value.may_nil || value.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto text = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!text) return core::make_unexpected(text.error());
        auto result = value.kind == MirValueKind::Fnv64
                          ? b.emit_fnv64(text.value(), {span.line, span.col})
                          : b.emit_fnv32(text.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::IpParse) {
        if (!value.lhs || value.lhs->type != MirTypeKind::Str || value.lhs->may_nil ||
            value.lhs->may_error || value.type != MirTypeKind::IP || !value.may_nil ||
            value.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto text = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!text) return core::make_unexpected(text.error());
        auto result = b.emit_ip_parse(text.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::JweDecryptDirA256Gcm) {
        if (!value.lhs || value.lhs->type != MirTypeKind::Str || value.lhs->may_nil ||
            value.lhs->may_error || value.type != MirTypeKind::Str || !value.may_nil ||
            value.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto count = materialize_value(*value.lhs,
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       locals,
                                       local_count,
                                       span,
                                       race_ctx);
        if (!count) return core::make_unexpected(count.error());
        auto result = b.emit_jwe_decrypt_dir_a256gcm(count.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::RandomBytes) {
        if (!value.lhs || value.lhs->type != MirTypeKind::I32 || value.lhs->may_nil ||
            value.lhs->may_error || value.type != MirTypeKind::Str || !value.may_nil ||
            value.may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto count = materialize_value(*value.lhs,
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       locals,
                                       local_count,
                                       span,
                                       race_ctx);
        if (!count) return core::make_unexpected(count.error());
        auto result = b.emit_random_bytes(count.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::RegexMatch || value.kind == MirValueKind::RegexCapture) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto v = value.kind == MirValueKind::RegexCapture
                     ? b.emit_str_regex_capture(lhs.value(),
                                                value.str_value,
                                                low32_bits(value.int_value),
                                                {span.line, span.col})
                     : b.emit_str_regex_match(lhs.value(), value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::Tuple) {
        const auto tuple_shape = resolved_shape(mir, value);
        auto tuple_info = get_or_create_tuple_lowering(tuple_shape.tuple_len,
                                                       tuple_shape.tuple_types,
                                                       tuple_shape.tuple_variant_indices,
                                                       tuple_shape.tuple_struct_indices,
                                                       variant_infos,
                                                       user_struct_defs,
                                                       tuple_infos,
                                                       tuple_info_count,
                                                       b,
                                                       span,
                                                       tuple_shape.tuple_has_int_range,
                                                       tuple_shape.tuple_int_ranges);
        if (!tuple_info) return core::make_unexpected(tuple_info.error());
        rir::ValueId field_vals[kMaxMirTupleSlots]{};
        if (value.checked_arithmetic && value.checked_arithmetic_proven_safe &&
            !value.checked_arithmetic_folded) {
            if (value.args.len != 2 || value.tuple_len != 2)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto materialize_proven_operand =
                [&](const MirValue& operand) -> FrontendResult<rir::ValueId> {
                auto scalar = materialize_value(operand,
                                                mir,
                                                variant_infos,
                                                tuple_infos,
                                                tuple_info_count,
                                                error_scalar_infos,
                                                error_variant_infos,
                                                error_struct_infos,
                                                user_struct_defs,
                                                b,
                                                locals,
                                                local_count,
                                                span,
                                                race_ctx);
                if (!scalar) return core::make_unexpected(scalar.error());
                if (operand.type != MirTypeKind::Tuple || !operand.checked_arithmetic)
                    return scalar.value();
                Str field_name{};
                if (!build_tuple_field_name(*b.mod->arena, 0, &field_name))
                    return frontend_error(FrontendError::OutOfMemory, span);
                const auto shape = resolved_shape(mir, operand);
                if (shape.tuple_len == 0)
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                FlatMirShape field_shape{};
                field_shape.type = shape.tuple_types[0];
                field_shape.has_int_range = shape.tuple_has_int_range[0];
                field_shape.int_range = shape.tuple_int_ranges[0];
                field_shape.variant_index = shape.tuple_variant_indices[0]
                                                .range()
                                                .to<decltype(field_shape.variant_index)>();
                field_shape.struct_index =
                    shape.tuple_struct_indices[0].range().to<decltype(field_shape.struct_index)>();
                auto field_type = rir_type_for_flat_shape(field_shape,
                                                          variant_infos,
                                                          tuple_infos,
                                                          tuple_info_count,
                                                          user_struct_defs,
                                                          b,
                                                          span);
                if (!field_type) return core::make_unexpected(field_type.error());
                auto field = b.emit_struct_field(
                    scalar.value(), field_name, field_type.value(), {span.line, span.col});
                if (!field) return frontend_error(FrontendError::OutOfMemory, span);
                return field.value();
            };
            auto lhs = materialize_proven_operand(*value.args[0]);
            auto rhs = materialize_proven_operand(*value.args[1]);
            if (!lhs || !rhs) return frontend_error(FrontendError::OutOfMemory, span);
            const rir::Opcode op = value.int_value == 0   ? rir::Opcode::Add
                                   : value.int_value == 1 ? rir::Opcode::Sub
                                   : value.int_value == 2 ? rir::Opcode::Mul
                                   : value.int_value == 3 ? rir::Opcode::Div
                                                          : rir::Opcode::Mod;
            auto arithmetic = b.emit_arith(op,
                                           lhs.value(),
                                           rhs.value(),
                                           {span.line, span.col},
                                           false,
                                           true,
                                           false,
                                           value.compute_in_i64);
            if (!arithmetic) return frontend_error(FrontendError::OutOfMemory, span);
            const rir::Type* arith_type = b.cur_func->values[arithmetic.value().id].type;
            const rir::Type* field0_type = (*tuple_info)->struct_def->fields()[0].type;
            rir::ValueId result_val = arithmetic.value();
            if (!rir::Builder::types_equal(arith_type, field0_type)) {
                const IntRange field0_range = rir::resolved_int_range(field0_type);
                auto narrowed =
                    b.emit_integer_cast(field0_range, result_val, {span.line, span.col}, true);
                if (!narrowed) return frontend_error(FrontendError::OutOfMemory, span);
                result_val = narrowed.value();
            }
            auto failed = b.emit_const_bool(false, {span.line, span.col});
            if (!failed) return frontend_error(FrontendError::OutOfMemory, span);
            field_vals[0] = result_val;
            field_vals[1] = failed.value();
        }
        if (value.checked_arithmetic && !value.checked_arithmetic_folded &&
            !value.checked_arithmetic_proven_safe) {
            if (value.args.len != 2 || value.tuple_len != 2)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto materialize_operand =
                [&](const MirValue& operand) -> FrontendResult<CheckedOperandValues> {
                if (operand.type != MirTypeKind::Tuple || !operand.checked_arithmetic) {
                    auto scalar = materialize_value(operand,
                                                    mir,
                                                    variant_infos,
                                                    tuple_infos,
                                                    tuple_info_count,
                                                    error_scalar_infos,
                                                    error_variant_infos,
                                                    error_struct_infos,
                                                    user_struct_defs,
                                                    b,
                                                    locals,
                                                    local_count,
                                                    span,
                                                    race_ctx);
                    if (!scalar) return core::make_unexpected(scalar.error());
                    auto no_failure = b.emit_const_bool(false, {span.line, span.col});
                    if (!no_failure) return frontend_error(FrontendError::OutOfMemory, span);
                    return CheckedOperandValues{scalar.value(), no_failure.value()};
                }
                auto tuple = materialize_value(operand,
                                               mir,
                                               variant_infos,
                                               tuple_infos,
                                               tuple_info_count,
                                               error_scalar_infos,
                                               error_variant_infos,
                                               error_struct_infos,
                                               user_struct_defs,
                                               b,
                                               locals,
                                               local_count,
                                               span,
                                               race_ctx);
                if (!tuple) return core::make_unexpected(tuple.error());
                const auto emit_slot = [&](i64 slot) -> FrontendResult<rir::ValueId> {
                    Str field_name{};
                    if (!build_tuple_field_name(*b.mod->arena, slot, &field_name))
                        return frontend_error(FrontendError::OutOfMemory, span);
                    const auto tuple_shape = resolved_shape(mir, operand);
                    if (slot >= range_int{tuple_shape.tuple_len}.value())
                        return frontend_error(FrontendError::UnsupportedSyntax, span);
                    FlatMirShape field_shape{};
                    field_shape.type = tuple_shape.tuple_types[slot];
                    field_shape.has_int_range = tuple_shape.tuple_has_int_range[slot];
                    field_shape.int_range = tuple_shape.tuple_int_ranges[slot];
                    field_shape.variant_index = tuple_shape.tuple_variant_indices[slot]
                                                    .range()
                                                    .to<decltype(field_shape.variant_index)>();
                    field_shape.struct_index = tuple_shape.tuple_struct_indices[slot]
                                                   .range()
                                                   .to<decltype(field_shape.struct_index)>();
                    auto field_type = rir_type_for_flat_shape(field_shape,
                                                              variant_infos,
                                                              tuple_infos,
                                                              tuple_info_count,
                                                              user_struct_defs,
                                                              b,
                                                              span);
                    if (!field_type) return core::make_unexpected(field_type.error());
                    auto field = b.emit_struct_field(
                        tuple.value(), field_name, field_type.value(), {span.line, span.col});
                    if (!field) return frontend_error(FrontendError::OutOfMemory, span);
                    return field.value();
                };
                auto payload = emit_slot(0);
                auto failed = emit_slot(1);
                if (!payload || !failed) return frontend_error(FrontendError::OutOfMemory, span);
                return CheckedOperandValues{payload.value(), failed.value()};
            };
            auto lhs = materialize_operand(*value.args[0]);
            auto rhs = materialize_operand(*value.args[1]);
            if (!lhs || !rhs) return frontend_error(FrontendError::OutOfMemory, span);
            const rir::Opcode op = value.int_value == 0   ? rir::Opcode::Add
                                   : value.int_value == 1 ? rir::Opcode::Sub
                                   : value.int_value == 2 ? rir::Opcode::Mul
                                   : value.int_value == 3 ? rir::Opcode::Div
                                                          : rir::Opcode::Mod;
            auto arithmetic = b.emit_arith(op, lhs->value, rhs->value, {span.line, span.col}, true);
            if (!arithmetic) return frontend_error(FrontendError::OutOfMemory, span);
            auto failed = b.emit_arithmetic_overflow(arithmetic.value(), {span.line, span.col});
            if (!failed) return frontend_error(FrontendError::OutOfMemory, span);
            const rir::Type* arith_type = b.cur_func->values[arithmetic.value().id].type;
            const rir::Type* field0_type = (*tuple_info)->struct_def->fields()[0].type;
            rir::ValueId result_val = arithmetic.value();
            if (!rir::Builder::types_equal(arith_type, field0_type)) {
                const IntRange field0_range = rir::resolved_int_range(field0_type);
                auto narrowed =
                    b.emit_integer_cast(field0_range, result_val, {span.line, span.col}, true);
                if (!narrowed) return frontend_error(FrontendError::OutOfMemory, span);
                result_val = narrowed.value();
            }
            field_vals[0] = result_val;
            field_vals[1] = failed.value();
            if (value.args[0]->type == MirTypeKind::Tuple ||
                value.args[1]->type == MirTypeKind::Tuple) {
                auto yes = b.emit_const_bool(true, {span.line, span.col});
                if (!yes) return frontend_error(FrontendError::OutOfMemory, span);
                auto with_lhs =
                    b.emit_select(lhs->failed, yes.value(), field_vals[1], {span.line, span.col});
                if (!with_lhs) return frontend_error(FrontendError::OutOfMemory, span);
                auto with_rhs = b.emit_select(
                    rhs->failed, yes.value(), with_lhs.value(), {span.line, span.col});
                if (!with_rhs) return frontend_error(FrontendError::OutOfMemory, span);
                field_vals[1] = with_rhs.value();
            }
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.args.len; ++i) {
            if (value.checked_arithmetic &&
                (!value.checked_arithmetic_folded || value.checked_arithmetic_proven_safe))
                break;
            auto elem = materialize_value(*value.args[i.index()],
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          span,
                                          race_ctx);
            if (!elem) return core::make_unexpected(elem.error());
            field_vals[i.index()] = elem.value();
        }
        auto created = b.emit_struct_create(
            (*tuple_info)->struct_def, field_vals, value.tuple_len, {span.line, span.col});
        if (!created) return frontend_error(FrontendError::OutOfMemory, span);
        return created.value();
    }
    if (value.kind == MirValueKind::StructInit || value.kind == MirValueKind::JsonDecode) {
        const bool decoding = value.kind == MirValueKind::JsonDecode;
        rir::ValueId missing = rir::kNoValue;
        if (decoding) {
            auto object = materialize_value(*value.lhs,
                                            mir,
                                            variant_infos,
                                            tuple_infos,
                                            tuple_info_count,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos,
                                            user_struct_defs,
                                            b,
                                            locals,
                                            local_count,
                                            span,
                                            race_ctx);
            if (!object) return core::make_unexpected(object.error());
            auto absent = b.emit_opt_is_nil(object.value(), {span.line, span.col});
            if (!absent) return frontend_error(FrontendError::OutOfMemory, span);
            missing = absent.value();
        }
        const auto struct_shape = resolved_shape(mir, value);
        const u32 struct_index = struct_shape.struct_index;
        if (struct_index >= mir.structs.len || user_struct_defs[struct_index] == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
        rir::ValueId field_vals[MirStruct::kMaxFields]{};
        rir::ValueId field_init_vals[MirStruct::kMaxFields]{};
        if (value.field_inits.len > MirStruct::kMaxFields)
            return frontend_error(FrontendError::TooManyItems, span);
        for (::safecpp::range_int<0> ii; ii < range_int{value.field_inits.len}.value(); ++ii) {
            auto field_value = materialize_value(*value.field_inits[ii.index()].value,
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 locals,
                                                 local_count,
                                                 span,
                                                 race_ctx);
            if (!field_value) return core::make_unexpected(field_value.error());
            field_init_vals[ii.index()] = field_value.value();
        }
        for (::safecpp::range_int<0> fi;
             fi < range_int{mir.structs[struct_index].fields.len}.value();
             ++fi) {
            const auto& field = mir.structs[struct_index].fields[fi.index()];
            i64 init_index = value.field_inits.len;
            for (::safecpp::range_int<0> ii; ii < range_int{value.field_inits.len}.value(); ++ii) {
                if (value.field_inits[ii.index()].name.eq(field.name)) {
                    init_index = ii.value();
                    break;
                }
            }
            if (init_index == range_int{value.field_inits.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, span, field.name);
            field_vals[fi.index()] = field_init_vals[init_index];
            if (decoding) {
                auto absent = b.emit_opt_is_nil(field_vals[fi.index()], {span.line, span.col});
                auto yes = b.emit_const_bool(true, {span.line, span.col});
                if (!absent || !yes) return frontend_error(FrontendError::OutOfMemory, span);
                auto any_missing =
                    b.emit_select(absent.value(), yes.value(), missing, {span.line, span.col});
                if (!any_missing) return frontend_error(FrontendError::OutOfMemory, span);
                missing = any_missing.value();
                const auto* decoded_ty = b.cur_func->values[field_vals[fi.index()].id].type;
                const auto* expected_ty = user_struct_defs[struct_index]->fields()[fi.index()].type;
                if (!decoded_ty || decoded_ty->kind != rir::TypeKind::Optional ||
                    !decoded_ty->inner)
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                auto payload = b.emit_opt_unwrap(
                    field_vals[fi.index()], decoded_ty->inner, {span.line, span.col});
                if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
                if (!rir::Builder::types_equal(decoded_ty->inner, expected_ty)) {
                    if (!integer_bits(decoded_ty->inner->kind) || !integer_bits(expected_ty->kind))
                        return frontend_error(FrontendError::UnsupportedSyntax, span);
                    auto zero = b.emit_integer(decoded_ty->inner->kind, 0, {span.line, span.col});
                    if (!zero) return frontend_error(FrontendError::OutOfMemory, span);
                    auto safe_payload = b.emit_select(
                        absent.value(), zero.value(), payload.value(), {span.line, span.col});
                    if (!safe_payload) return frontend_error(FrontendError::OutOfMemory, span);
                    auto narrowed = b.emit_try_integer_cast(
                        expected_ty, safe_payload.value(), {span.line, span.col});
                    if (!narrowed) return frontend_error(FrontendError::OutOfMemory, span);
                    auto out_of_range = b.emit_opt_is_nil(narrowed.value(), {span.line, span.col});
                    if (!out_of_range) return frontend_error(FrontendError::OutOfMemory, span);
                    auto any_oob = b.emit_select(
                        out_of_range.value(), yes.value(), missing, {span.line, span.col});
                    if (!any_oob) return frontend_error(FrontendError::OutOfMemory, span);
                    missing = any_oob.value();
                    payload =
                        b.emit_opt_unwrap(narrowed.value(), expected_ty, {span.line, span.col});
                    if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
                }
                field_vals[fi.index()] = payload.value();
            }
        }
        auto created =
            b.emit_struct_create(const_cast<rir::StructDef*>(user_struct_defs[struct_index]),
                                 field_vals,
                                 mir.structs[struct_index].fields.len,
                                 {span.line, span.col});
        if (!created) return frontend_error(FrontendError::OutOfMemory, span);
        if (decoding) {
            auto wrapped = b.emit_opt_wrap(created.value(), {span.line, span.col});
            auto* type = b.cur_func->values[created->id].type;
            auto nil = b.emit_opt_nil(type, {span.line, span.col});
            if (!wrapped || !nil) return frontend_error(FrontendError::OutOfMemory, span);
            auto selected =
                b.emit_select(missing, nil.value(), wrapped.value(), {span.line, span.col});
            if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
            return selected.value();
        }
        return created.value();
    }
    if (value.kind == MirValueKind::VariantCase) {
        const auto variant_shape = resolved_shape(mir, value);
        const u32 variant_index = variant_shape.variant_index;
        const auto& variant = mir.variants[variant_index];
        bool has_any_payload = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < variant.cases.len; ++i) {
            if (variant.cases[i.index()].has_payload) {
                has_any_payload = true;
                break;
            }
        }
        if (!has_any_payload && variant_infos[variant_index].struct_type == nullptr) {
            auto v = b.emit_const_i32(low32_signed(value.int_value), {span.line, span.col});
            if (!v) return frontend_error(FrontendError::OutOfMemory, span);
            return v.value();
        }
        auto tag = b.emit_const_i32(low32_signed(value.int_value), {span.line, span.col});
        if (!tag) return frontend_error(FrontendError::OutOfMemory, span);
        rir::ValueId payload_bool{};
        rir::ValueId payload_i32{};
        rir::ValueId payload_str{};
        rir::ValueId payload_tuple{};
        auto nil_bool =
            b.emit_opt_nil(variant_infos[variant_index].payload_bool_type, {span.line, span.col});
        if (!nil_bool) return frontend_error(FrontendError::OutOfMemory, span);
        payload_bool = nil_bool.value();
        auto nil_i32 =
            b.emit_opt_nil(variant_infos[variant_index].payload_i32_type, {span.line, span.col});
        if (!nil_i32) return frontend_error(FrontendError::OutOfMemory, span);
        payload_i32 = nil_i32.value();
        payload_tuple = nil_i32.value();
        rir::ValueId payload_variant = nil_i32.value();
        rir::ValueId payload_struct = nil_i32.value();
        auto nil_str =
            b.emit_opt_nil(variant_infos[variant_index].payload_str_type, {span.line, span.col});
        if (!nil_str) return frontend_error(FrontendError::OutOfMemory, span);
        payload_str = nil_str.value();
        if (variant_infos[variant_index].payload_tuple_type != nullptr) {
            auto nil_tuple = b.emit_opt_nil(variant_infos[variant_index].payload_tuple_type,
                                            {span.line, span.col});
            if (!nil_tuple) return frontend_error(FrontendError::OutOfMemory, span);
            payload_tuple = nil_tuple.value();
        }
        if (variant_infos[variant_index].payload_variant_type != nullptr) {
            auto nil_variant = b.emit_opt_nil(variant_infos[variant_index].payload_variant_type,
                                              {span.line, span.col});
            if (!nil_variant) return frontend_error(FrontendError::OutOfMemory, span);
            payload_variant = nil_variant.value();
        }
        if (variant_infos[variant_index].payload_struct_type != nullptr) {
            auto nil_struct = b.emit_opt_nil(variant_infos[variant_index].payload_struct_type,
                                             {span.line, span.col});
            if (!nil_struct) return frontend_error(FrontendError::OutOfMemory, span);
            payload_struct = nil_struct.value();
        }

        if (variant.cases[value.case_index].has_payload && value.lhs != nullptr) {
            const auto payload_shape = resolved_shape(mir, variant.cases[value.case_index]);
            const auto payload_kind = payload_shape.type;
            auto payload_val = materialize_value(*value.lhs,
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 locals,
                                                 local_count,
                                                 span,
                                                 race_ctx);
            if (!payload_val) return core::make_unexpected(payload_val.error());
            auto wrapped = b.emit_opt_wrap(payload_val.value(), {span.line, span.col});
            if (!wrapped) return frontend_error(FrontendError::OutOfMemory, span);
            if (payload_kind == MirTypeKind::Bool)
                payload_bool = wrapped.value();
            else if (payload_kind == MirTypeKind::Str)
                payload_str = wrapped.value();
            else if (payload_kind == MirTypeKind::Tuple)
                payload_tuple = wrapped.value();
            else if (payload_kind == MirTypeKind::Variant)
                payload_variant = wrapped.value();
            else if (payload_kind == MirTypeKind::Struct)
                payload_struct = wrapped.value();
            else
                payload_i32 = wrapped.value();
        }
        rir::ValueId fields[] = {tag.value(),
                                 payload_bool,
                                 payload_i32,
                                 payload_str,
                                 payload_tuple,
                                 payload_variant,
                                 payload_struct};
        auto created = b.emit_struct_create(
            variant_infos[variant_index].struct_def, fields, 7, {span.line, span.col});
        if (!created) return frontend_error(FrontendError::OutOfMemory, span);
        return created.value();
    }
    if (value.kind == MirValueKind::TupleSlot) {
        auto subject = materialize_value(*value.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         span,
                                         race_ctx);
        if (!subject) return core::make_unexpected(subject.error());
        Str field_name{};
        if (!build_tuple_field_name(*b.mod->arena, low32_bits(value.int_value), &field_name))
            return frontend_error(FrontendError::OutOfMemory, span);
        const auto slot_shape = resolved_shape(mir, value);
        auto field_type = rir_type_for_flat_shape(
            slot_shape, variant_infos, tuple_infos, tuple_info_count, user_struct_defs, b, span);
        if (!field_type) return core::make_unexpected(field_type.error());
        auto field = b.emit_struct_field(
            subject.value(), field_name, field_type.value(), {span.line, span.col});
        if (!field) return frontend_error(FrontendError::OutOfMemory, span);
        return field.value();
    }
    if (value.kind == MirValueKind::StringTransform || value.kind == MirValueKind::RegexReplace) {
        if (value.args.len != 3 || value.type != MirTypeKind::Str || !value.may_nil ||
            value.may_error || value.int_value < 0 || value.int_value > 3 ||
            ((value.kind == MirValueKind::RegexReplace) != (value.int_value == 3)))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        rir::ValueId parts[3]{};
        for (::safecpp::range_int<0, 4> i; i < 3; ++i) {
            if (!value.args[i.index()] || value.args[i.index()]->type != MirTypeKind::Str ||
                value.args[i.index()]->may_nil || value.args[i.index()]->may_error)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto item = materialize_value(*value.args[i.index()],
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          span,
                                          race_ctx);
            if (!item) return core::make_unexpected(item.error());
            parts[i.index()] = item.value();
        }
        auto result = value.kind == MirValueKind::RegexReplace
                          ? b.emit_str_regex_replace(
                                parts[0], parts[2], value.str_value, {span.line, span.col})
                          : b.emit_str_transform(parts[0],
                                                 parts[1],
                                                 parts[2],
                                                 low32_bits(value.int_value),
                                                 {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::StringSplit) {
        if (!value.lhs || !value.rhs || value.type != MirTypeKind::Collected || !value.may_nil ||
            value.may_error || value.lhs->type != MirTypeKind::Str || value.lhs->may_nil ||
            value.lhs->may_error || value.rhs->type != MirTypeKind::Str || value.rhs->may_nil ||
            value.rhs->may_error)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto text = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!text) return core::make_unexpected(text.error());
        auto separator = materialize_value(*value.rhs,
                                           mir,
                                           variant_infos,
                                           tuple_infos,
                                           tuple_info_count,
                                           error_scalar_infos,
                                           error_variant_infos,
                                           error_struct_infos,
                                           user_struct_defs,
                                           b,
                                           locals,
                                           local_count,
                                           span,
                                           race_ctx);
        if (!separator) return core::make_unexpected(separator.error());
        auto result = b.emit_str_split(text.value(), separator.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::ReqHeaderAll || value.kind == MirValueKind::ReqQueryAll) {
        auto v = value.kind == MirValueKind::ReqQueryAll
                     ? b.emit_req_query_all(value.str_value, {span.line, span.col})
                     : b.emit_req_header_all(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHeaderCount || value.kind == MirValueKind::ReqQueryCount) {
        auto v = value.kind == MirValueKind::ReqQueryCount
                     ? b.emit_req_query_count(value.str_value, {span.line, span.col})
                     : b.emit_req_header_count(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHeaderAt || value.kind == MirValueKind::ReqQueryAt) {
        if (!value.lhs) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto index = materialize_value(*value.lhs,
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       locals,
                                       local_count,
                                       span,
                                       race_ctx);
        if (!index) return core::make_unexpected(index.error());
        auto v = value.kind == MirValueKind::ReqQueryAt
                     ? b.emit_req_query_at(value.str_value, index.value(), {span.line, span.col})
                     : b.emit_req_header_at(value.str_value, index.value(), {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHeader || value.kind == MirValueKind::ReqUniqueHeader) {
        auto v = value.kind == MirValueKind::ReqUniqueHeader
                     ? b.emit_req_unique_header(value.str_value, {span.line, span.col})
                     : b.emit_req_header(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqParam) {
        auto v = b.emit_req_param(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqCookie || value.kind == MirValueKind::ReqUniqueCookie) {
        auto v = b.emit_req_cookie(
            value.str_value, {span.line, span.col}, value.kind == MirValueKind::ReqUniqueCookie);
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqQuery) {
        auto v = b.emit_req_query(value.str_value, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqQueryString) {
        auto v = b.emit_req_query_string({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqRoutingString ||
        value.kind == MirValueKind::ReqConnectionScalar) {
        if (value.int_value < 0 || value.int_value > 2)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto v = b.emit_req_routing_property(value.kind == MirValueKind::ReqRoutingString,
                                             low32_signed(value.int_value),
                                             {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqTlsClientCertSha256) {
        auto v = b.emit_req_tls_client_cert_sha256({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqPath) {
        auto v = b.emit_req_path({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqPathOnly) {
        auto v = b.emit_req_path_only({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::WsForward || value.kind == MirValueKind::WsClose) {
        const bool kForward = value.kind == MirValueKind::WsForward;
        if (value.type != MirTypeKind::I32 || value.may_nil || value.may_error || !value.lhs ||
            value.lhs->may_nil || value.lhs->may_error ||
            (kForward
                 ? value.lhs->type != MirTypeKind::Str || value.rhs ||
                       (value.int_value != 1 && value.int_value != 2)
                 : (value.lhs->type != MirTypeKind::I32 && value.lhs->type != MirTypeKind::I64) ||
                       !value.rhs || value.rhs->type != MirTypeKind::Str || value.rhs->may_nil ||
                       value.rhs->may_error))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto materialize = [&](const MirValue& child) {
            return materialize_value(child,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        };
        auto lhs = materialize(*value.lhs);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (kForward) {
            auto result =
                b.emit_ws_forward(lhs.value(),
                                  bounded_remainder<256>(unsigned_bits(value.int_value)).to<u8>(),
                                  {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        auto rhs = materialize(*value.rhs);
        if (!rhs) return core::make_unexpected(rhs.error());
        auto result = b.emit_ws_close(lhs.value(), rhs.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::WsMessageField) {
        WsMessageFieldId field{};
        if (value.str_value.eq(lit_str("text")) || value.str_value.eq(lit_str("payload")))
            field = WsMessageFieldId::Payload;
        else if (value.str_value.eq(lit_str("len")))
            field = WsMessageFieldId::Length;
        else if (value.str_value.eq(lit_str("kind")))
            field = WsMessageFieldId::Kind;
        else if (value.str_value.eq(lit_str("direction")))
            field = WsMessageFieldId::Direction;
        else if (value.str_value.eq(lit_str("fromClient")))
            field = WsMessageFieldId::FromClient;
        else if (value.str_value.eq(lit_str("isText")))
            field = WsMessageFieldId::IsText;
        else if (value.str_value.eq(lit_str("isBinary")))
            field = WsMessageFieldId::IsBinary;
        else if (value.str_value.eq(lit_str("remoteAddr")))
            field = WsMessageFieldId::ConnectionRemoteAddr;
        else if (value.str_value.eq(lit_str("remotePort")))
            field = WsMessageFieldId::ConnectionRemotePort;
        else if (value.str_value.eq(lit_str("isTls")))
            field = WsMessageFieldId::ConnectionIsTls;
        else if (value.str_value.eq(lit_str("subprotocol")))
            field = WsMessageFieldId::ConnectionSubprotocol;
        else if (value.str_value.eq(lit_str("code")))
            field = WsMessageFieldId::CloseCode;
        else if (value.str_value.eq(lit_str("reason")))
            field = WsMessageFieldId::CloseReason;
        else if (value.str_value.eq(lit_str("upstreamCode")))
            field = WsMessageFieldId::CloseUpstreamCode;
        else if (value.str_value.eq(lit_str("upstreamReason")))
            field = WsMessageFieldId::CloseUpstreamReason;
        else if (value.str_value.eq(lit_str("wasClean")))
            field = WsMessageFieldId::CloseWasClean;
        else
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const bool kBool = ws_message_field_is_bool(field);
        const MirTypeKind kExpected = ws_message_field_is_string(field) ? MirTypeKind::Str
                                      : field == WsMessageFieldId::ConnectionRemoteAddr
                                          ? MirTypeKind::IP
                                      : kBool                             ? MirTypeKind::Bool
                                      : field == WsMessageFieldId::Length ? MirTypeKind::I64
                                                                          : MirTypeKind::I32;
        if (value.type != kExpected || value.may_nil || value.may_error || value.lhs != nullptr ||
            value.rhs != nullptr || value.args.len != 0 || value.field_inits.len != 0)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto result = b.emit_ws_message_field(field, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::ReqBody) {
        auto v = b.emit_req_body({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqKeepAlive) {
        auto v = b.emit_req_keep_alive({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqChunked) {
        auto v = b.emit_req_chunked({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHasContentLength) {
        auto v = b.emit_req_has_content_length({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHttp10) {
        auto v = b.emit_req_http10({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHttp11) {
        auto v = b.emit_req_http11({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqHttpVersion) {
        auto v = b.emit_req_http_version({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqContentLength) {
        auto v = b.emit_req_content_length({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::HttpCallFanout) {
        if (!race_ctx || !race_ctx->function)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        range_int<0, MirFunction::kMaxHttpFanouts> fanout_idx;
        if (!fanout_idx.try_set(value.int_value) ||
            fanout_idx.value() >= range_int{race_ctx->function->http_fanouts.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto& spec = race_ctx->function->http_fanouts[fanout_idx.index()];
        range_int<2, MirFunction::HttpFanoutSpec::kMaxArms + 1> arms;
        if (!arms.try_set(spec.arm_count))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        rir::ValueId operands[MirFunction::HttpFanoutSpec::kMaxArms * 3]{};
        for (::safecpp::range_int<0> a; a < arms.value(); ++a) {
            range_int<0, MirFunction::HttpFanoutSpec::kMaxArms> arm_idx;
            if (!arm_idx.try_set(a.value()))
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            const i64 indices[3] = {spec.policy_val[arm_idx.index()],
                                    spec.request_val[arm_idx.index()],
                                    spec.timeout_val[arm_idx.index()]};
            for (const auto k : ::safecpp::checked_index_range<3>::constant<3>()) {
                range_int<0, 3> arg_idx;
                if (!arg_idx.try_set(k.value()))
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                if (indices[arg_idx.index()] < 0 ||
                    indices[arg_idx.index()] >= range_int{race_ctx->function->values.len}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                auto lowered =
                    materialize_value(race_ctx->function->values[indices[arg_idx.index()]],
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
                if (!lowered) return core::make_unexpected(lowered.error());
                operands[(arm_idx.scaled_by<3>() + arg_idx).index()] = lowered.value();
            }
        }
        const auto type_slot = arms - range_constant<2>();
        const rir::Type* fanout_ty =
            race_ctx->fanout_types ? race_ctx->fanout_types[type_slot.index()] : nullptr;
        if (!fanout_ty) {
            auto str_ty = b.make_type(rir::TypeKind::Str);
            if (!str_ty) return frontend_error(FrontendError::OutOfMemory, span);
            auto opt_str_ty = b.make_type(rir::TypeKind::Optional, str_ty.value());
            if (!opt_str_ty) return frontend_error(FrontendError::OutOfMemory, span);
            rir::FieldDef fields[MirFunction::HttpFanoutSpec::kMaxArms]{};
            static constexpr Str kFieldNames[4] = {
                lit_str("r0"), lit_str("r1"), lit_str("r2"), lit_str("r3")};
            static constexpr Str kStructNames[3] = {lit_str("HttpFanoutResult2"),
                                                    lit_str("HttpFanoutResult3"),
                                                    lit_str("HttpFanoutResult4")};
            for (::safecpp::range_int<0> a; a < arms.value(); ++a) {
                range_int<0, MirFunction::HttpFanoutSpec::kMaxArms> arm_idx;
                if (!arm_idx.try_set(a.value()))
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                fields[arm_idx.index()] = {kFieldNames[arm_idx.index()], opt_str_ty.value()};
            }
            auto sdef = b.create_struct(kStructNames[type_slot.index()],
                                        fields,
                                        arms.to<decltype(rir::StructDef::field_count)>());
            if (!sdef) return frontend_error(FrontendError::OutOfMemory, span);
            auto sty = b.make_type(rir::TypeKind::Struct, nullptr, sdef.value());
            if (!sty) return frontend_error(FrontendError::OutOfMemory, span);
            fanout_ty = sty.value();
            if (race_ctx->fanout_types) race_ctx->fanout_types[type_slot.index()] = fanout_ty;
        }
        auto result = b.emit_http_fanout(fanout_ty, operands, arms.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::HttpCallFanoutSlot) {
        if (!value.lhs) return frontend_error(FrontendError::UnsupportedSyntax, span);
        range_int<0, MirFunction::HttpFanoutSpec::kMaxArms> slot_idx;
        if (!slot_idx.try_set(value.int_value))
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto base = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!base) return core::make_unexpected(base.error());
        auto str_ty = b.make_type(rir::TypeKind::Str);
        if (!str_ty) return frontend_error(FrontendError::OutOfMemory, span);
        auto opt_str_ty = b.make_type(rir::TypeKind::Optional, str_ty.value());
        if (!opt_str_ty) return frontend_error(FrontendError::OutOfMemory, span);
        static constexpr Str kFieldNames[4] = {
            lit_str("r0"), lit_str("r1"), lit_str("r2"), lit_str("r3")};
        auto result = b.emit_struct_field(
            base.value(), kFieldNames[slot_idx.index()], opt_str_ty.value(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::JsonOp || value.kind == MirValueKind::HashDigest) {
        rir::ValueId args[7]{};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.args.len; ++i) {
            auto child = materialize_value(*value.args[i.index()],
                                           mir,
                                           variant_infos,
                                           tuple_infos,
                                           tuple_info_count,
                                           error_scalar_infos,
                                           error_variant_infos,
                                           error_struct_infos,
                                           user_struct_defs,
                                           b,
                                           locals,
                                           local_count,
                                           span,
                                           race_ctx);
            if (!child) return core::make_unexpected(child.error());
            args[i.index()] = child.value();
        }
        if (value.kind == MirValueKind::HashDigest) {
            auto result = b.emit_hash_digest(
                low32_bits(value.int_value), args, value.args.len, {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        const auto type =
            value.int_value == range_int{u8(json::Op::AsInt)}.value()   ? rir::TypeKind::I64
            : value.int_value == range_int{u8(json::Op::AsI32)}.value() ? rir::TypeKind::I32
            : value.type == MirTypeKind::Bool                           ? rir::TypeKind::Bool
            : value.type == MirTypeKind::I64                            ? rir::TypeKind::I64
            : value.type == MirTypeKind::I32                            ? rir::TypeKind::I32
            : value.type == MirTypeKind::Int                            ? rir::TypeKind::Int
                                                                        : rir::TypeKind::Str;
        auto result = b.emit_json(low32_bits(value.int_value),
                                  type,
                                  value.may_nil,
                                  args,
                                  value.args.len,
                                  {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::Uuid) {
        auto result = b.emit_uuid({span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::TimerScheduled ||
        value.kind == MirValueKind::TimerScheduleError) {
        if (!value.lhs || value.lhs->may_nil || value.lhs->may_error ||
            value.lhs->type != MirTypeKind::I64)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto token = materialize_value(*value.lhs,
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       locals,
                                       local_count,
                                       span,
                                       race_ctx);
        if (!token) return core::make_unexpected(token.error());
        const rir::SourceLoc location{span.line, span.col};
        if (value.kind == MirValueKind::TimerScheduled) {
            auto zero = b.emit_const_i64(0, location);
            if (!zero) return frontend_error(FrontendError::OutOfMemory, span);
            auto valid = b.emit_cmp(rir::Opcode::CmpGt, token.value(), zero.value(), location);
            if (!valid) return frontend_error(FrontendError::UnsupportedSyntax, span);
            return valid.value();
        }
        auto result = b.emit_const_str(Str{}, location);
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        const TimerScheduleFailure reasons[] = {TimerScheduleFailure::Unavailable,
                                                TimerScheduleFailure::InvalidDelay,
                                                TimerScheduleFailure::Cancelled,
                                                TimerScheduleFailure::ShardMismatch,
                                                TimerScheduleFailure::Shutdown,
                                                TimerScheduleFailure::Capacity,
                                                TimerScheduleFailure::SequenceExhausted};
        for (auto reason : reasons) {
            auto code = b.emit_const_i64(timer_schedule_failure_code(reason), location);
            auto text = b.emit_const_str(timer_schedule_failure_name(reason), location);
            if (!code || !text) return frontend_error(FrontendError::OutOfMemory, span);
            auto match = b.emit_cmp(rir::Opcode::CmpEq, token.value(), code.value(), location);
            if (!match) return frontend_error(FrontendError::UnsupportedSyntax, span);
            result = b.emit_select(match.value(), text.value(), result.value(), location);
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        }
        return result.value();
    }
    if (value.kind == MirValueKind::TimerSchedule ||
        value.kind == MirValueKind::TimerHandleCancel ||
        value.kind == MirValueKind::TimerHandleReschedule) {
        rir::ValueId handle = rir::kNoValue;
        rir::ValueId delay = rir::kNoValue;
        const auto materialize = [&](const MirValue& operand) {
            return materialize_value(operand,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        };
        if (value.lhs) {
            auto result = materialize(*value.lhs);
            if (!result) return core::make_unexpected(result.error());
            handle = result.value();
        }
        if (value.rhs) {
            auto result = materialize(*value.rhs);
            if (!result) return core::make_unexpected(result.error());
            delay = result.value();
            if (value.rhs->type == MirTypeKind::I32) {
                auto wide = b.emit_sext_i64(delay, {span.line, span.col});
                if (!wide) return frontend_error(FrontendError::OutOfMemory, span);
                delay = wide.value();
            }
        }
        const auto op = value.kind == MirValueKind::TimerSchedule ? rir::Opcode::TimerSchedule
                        : value.kind == MirValueKind::TimerHandleCancel
                            ? rir::Opcode::TimerHandleCancel
                            : rir::Opcode::TimerHandleReschedule;
        auto result =
            b.emit_dynamic_timer(op, value.str_value, handle, delay, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::TimerCancel) {
        auto result = b.emit_timer_cancel(value.str_value, {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        return result.value();
    }
    if (value.kind == MirValueKind::TimeNowMicros) {
        auto out = b.emit_time_now_micros({span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::TimeNowUnix) {
        auto out = b.emit_time_now_unix({span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::ReqRemoteAddr) {
        auto v = b.emit_req_remote_addr({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ConstMethod) {
        auto v = b.emit_const_method(
            bounded_remainder<256>(unsigned_bits(value.int_value)).to<u8>(), {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::ReqMethod) {
        auto v = b.emit_req_method({span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::WaitResult) {
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    }
    if (value.kind == MirValueKind::WaitField) {
        WaitIndex wait_index;
        if (!wait_index.try_set(value.wait_index))
            return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
        if (race_ctx && race_ctx->function) {
            if (value.wait_index >= race_ctx->function->waits.len)
                return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
        }
        if (race_ctx && race_ctx->function &&
            race_ctx->function->waits[value.wait_index].kind == WaitKind::HttpRace) {
            const auto& race = race_ctx->waits[value.wait_index];
            if (!race.projected)
                return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
            if (value.str_value.eq({"outcome", 7})) {
                if (value.type != MirTypeKind::I32 || value.may_nil || value.may_error)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                if (race.outcome == rir::kNoValue)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                return race.outcome;
            }
            if (value.str_value.eq({"winner", 6})) {
                if (value.type != MirTypeKind::I32 || value.may_nil || value.may_error)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                if (race.winner == rir::kNoValue)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                return race.winner;
            }
            if (value.str_value.eq({"reply", 5})) {
                if (value.type != MirTypeKind::Str || !value.may_nil || value.may_error)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                if (race.reply == rir::kNoValue)
                    return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
                return race.reply;
            }
            return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
        }
        if (value.str_value.eq({"kind", 4})) {
            auto v = b.emit_ctx_load_slot_i32(
                wait_kind_slot(wait_index).to<decltype(value.wait_index)>(), {span.line, span.col});
            if (!v) return frontend_error(FrontendError::OutOfMemory, span);
            return v.value();
        }
        auto result = b.emit_ctx_load_slot_i32(
            wait_result_slot(wait_index).to<decltype(value.wait_index)>(), {span.line, span.col});
        if (!result) return frontend_error(FrontendError::OutOfMemory, span);
        if (value.str_value.eq({"result", 6})) return result.value();
        auto zero = b.emit_const_i32(0, {span.line, span.col});
        if (!zero) return frontend_error(FrontendError::OutOfMemory, span);
        if (value.str_value.eq({"ok", 2})) {
            auto cmp =
                b.emit_cmp(rir::Opcode::CmpGe, result.value(), zero.value(), {span.line, span.col});
            if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
            return cmp.value();
        }
        if (value.str_value.eq({"eof", 3})) {
            auto event_kind = b.emit_ctx_load_slot_i32(
                wait_kind_slot(wait_index).to<decltype(value.wait_index)>(), {span.line, span.col});
            if (!event_kind) return frontend_error(FrontendError::OutOfMemory, span);
            auto recv_kind =
                b.emit_const_i32(std::to_underlying(jit::YieldKind::Recv), {span.line, span.col});
            if (!recv_kind) return frontend_error(FrontendError::OutOfMemory, span);
            auto upstream_recv_kind = b.emit_const_i32(
                std::to_underlying(jit::YieldKind::UpstreamRecv), {span.line, span.col});
            if (!upstream_recv_kind) return frontend_error(FrontendError::OutOfMemory, span);
            auto recv_like = b.emit_cmp(
                rir::Opcode::CmpEq, event_kind.value(), recv_kind.value(), {span.line, span.col});
            if (!recv_like) return frontend_error(FrontendError::OutOfMemory, span);
            auto upstream_recv_like = b.emit_cmp(rir::Opcode::CmpEq,
                                                 event_kind.value(),
                                                 upstream_recv_kind.value(),
                                                 {span.line, span.col});
            if (!upstream_recv_like) return frontend_error(FrontendError::OutOfMemory, span);
            auto result_is_zero =
                b.emit_cmp(rir::Opcode::CmpEq, result.value(), zero.value(), {span.line, span.col});
            if (!result_is_zero) return frontend_error(FrontendError::OutOfMemory, span);
            auto false_v = b.emit_const_bool(false, {span.line, span.col});
            if (!false_v) return frontend_error(FrontendError::OutOfMemory, span);
            auto upstream_eof = b.emit_select(upstream_recv_like.value(),
                                              result_is_zero.value(),
                                              false_v.value(),
                                              {span.line, span.col});
            if (!upstream_eof) return frontend_error(FrontendError::OutOfMemory, span);
            auto eof = b.emit_select(recv_like.value(),
                                     result_is_zero.value(),
                                     upstream_eof.value(),
                                     {span.line, span.col});
            if (!eof) return frontend_error(FrontendError::OutOfMemory, span);
            return eof.value();
        }
        u32 wanted = 0xffffffffu;
        if (value.str_value.eq({"timer", 5}))
            wanted = std::to_underlying(jit::YieldKind::Timer);
        else if (value.str_value.eq({"recv", 4}))
            wanted = std::to_underlying(jit::YieldKind::Recv);
        else if (value.str_value.eq({"send", 4}))
            wanted = std::to_underlying(jit::YieldKind::Send);
        else if (value.str_value.eq({"upstream_connect", 16}))
            wanted = std::to_underlying(jit::YieldKind::UpstreamConnect);
        else if (value.str_value.eq({"upstream_recv", 13}))
            wanted = std::to_underlying(jit::YieldKind::UpstreamRecv);
        else if (value.str_value.eq({"upstream_send", 13}))
            wanted = std::to_underlying(jit::YieldKind::UpstreamSend);
        if (wanted != 0xffffffffu) {
            auto event_kind = b.emit_ctx_load_slot_i32(
                wait_kind_slot(wait_index).to<decltype(value.wait_index)>(), {span.line, span.col});
            if (!event_kind) return frontend_error(FrontendError::OutOfMemory, span);
            auto kind_const =
                b.emit_const_i32(bounded_remainder<256>(wanted).to<int>(), {span.line, span.col});
            if (!kind_const) return frontend_error(FrontendError::OutOfMemory, span);
            auto cmp = b.emit_cmp(
                rir::Opcode::CmpEq, event_kind.value(), kind_const.value(), {span.line, span.col});
            if (!cmp) return frontend_error(FrontendError::OutOfMemory, span);
            return cmp.value();
        }
        return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
    }
    if (value.kind == MirValueKind::Nil) {
        auto v = b.emit_const_i32(0, {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::Error) {
        // The error tag is the carrier value, but named error fields are
        // ordinary eager initializers.  Materialize them even when the
        // caller only observes the fallback/error state; otherwise checked
        // arithmetic hidden in an unused field disappears.
        for (::safecpp::range_int<0> i; i < range_int{value.field_inits.len}.value(); ++i) {
            auto field = materialize_value(*value.field_inits[i.index()].value,
                                           mir,
                                           variant_infos,
                                           tuple_infos,
                                           tuple_info_count,
                                           error_scalar_infos,
                                           error_variant_infos,
                                           error_struct_infos,
                                           user_struct_defs,
                                           b,
                                           locals,
                                           local_count,
                                           span,
                                           race_ctx);
            if (!field) return core::make_unexpected(field.error());
        }
        auto v = b.emit_const_i32(low32_signed(value.int_value), {span.line, span.col});
        if (!v) return frontend_error(FrontendError::OutOfMemory, span);
        return v.value();
    }
    if (value.kind == MirValueKind::Field) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        const auto lhs_shape = resolved_shape(mir, *value.lhs);
        ErrorLoweringInfo* err_info = nullptr;
        if (value.lhs->may_error) {
            err_info = error_info_for(lhs_shape,
                                      value.lhs->error_struct_index,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
        }
        if (value.lhs->may_error && (value.str_value.eq(error_code_field_name()) ||
                                     value.str_value.eq(error_msg_field_name()) ||
                                     value.str_value.eq(error_file_field_name()) ||
                                     value.str_value.eq(error_func_field_name()) ||
                                     value.str_value.eq(error_line_field_name()))) {
            auto err = b.emit_struct_field(
                lhs.value(), error_field_name(), err_info->error_opt_type, {span.line, span.col});
            if (!err) return frontend_error(FrontendError::OutOfMemory, span);
            auto err_value =
                b.emit_opt_unwrap(err.value(), err_info->error_type, {span.line, span.col});
            if (!err_value) return frontend_error(FrontendError::OutOfMemory, span);
            const auto field_shape = resolved_shape(mir, value);
            auto field_type = rir_type_for_flat_shape(field_shape,
                                                      variant_infos,
                                                      tuple_infos,
                                                      tuple_info_count,
                                                      user_struct_defs,
                                                      b,
                                                      span);
            if (!field_type) return core::make_unexpected(field_type.error());
            auto field = b.emit_struct_field(
                err_value.value(), value.str_value, field_type.value(), {span.line, span.col});
            if (!field) return frontend_error(FrontendError::OutOfMemory, span);
            return field.value();
        }
        if (value.lhs->may_error && value.lhs->error_struct_index != 0xffffffffu &&
            value.lhs->error_struct_index < mir.structs.len) {
            const auto* custom = user_struct_defs[value.lhs->error_struct_index];
            if (custom == nullptr)
                return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
            i64 field_index = custom->field_count;
            for (::safecpp::range_int<0> i; i < range_int{custom->field_count}.value(); ++i) {
                if (custom->fields()[i.index()].name.eq(value.str_value)) {
                    field_index = i.value();
                    break;
                }
            }
            if (field_index == range_int{custom->field_count}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
            auto payload = b.emit_struct_field(lhs.value(),
                                               error_payload_field_name(),
                                               err_info->payload_opt_type,
                                               {span.line, span.col});
            if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_value = b.emit_opt_unwrap(
                payload.value(), err_info->payload_inner_type, {span.line, span.col});
            if (!payload_value) return frontend_error(FrontendError::OutOfMemory, span);
            auto field = b.emit_struct_field(payload_value.value(),
                                             custom->fields()[field_index].name,
                                             custom->fields()[field_index].type,
                                             {span.line, span.col});
            if (!field) return frontend_error(FrontendError::OutOfMemory, span);
            return field.value();
        }
        if (lhs_shape.type == MirTypeKind::Struct && lhs_shape.struct_index < mir.structs.len) {
            const auto& st = mir.structs[lhs_shape.struct_index];
            u32 field_index = st.fields.len;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < st.fields.len; ++i) {
                if (st.fields[i.index()].name.eq(value.str_value)) {
                    field_index = i.to<unsigned>();
                    break;
                }
            }
            if (field_index == st.fields.len)
                return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
            const auto& field = st.fields[field_index];
            const auto field_shape = resolved_shape(mir, field);
            const rir::Type* field_type = nullptr;
            if (field.is_error_type)
                field_type = err_info->error_type;
            else {
                auto ty = rir_type_for_flat_shape(field_shape,
                                                  variant_infos,
                                                  tuple_infos,
                                                  tuple_info_count,
                                                  user_struct_defs,
                                                  b,
                                                  span);
                if (!ty) return core::make_unexpected(ty.error());
                field_type = ty.value();
            }
            auto field_v = b.emit_struct_field(
                lhs.value(), value.str_value, field_type, {span.line, span.col});
            if (!field_v) return frontend_error(FrontendError::OutOfMemory, span);
            return field_v.value();
        }
        return frontend_error(FrontendError::UnsupportedSyntax, span, value.str_value);
    }
    if (value.kind == MirValueKind::Or) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = materialize_value(*value.rhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        if (value.lhs->kind == MirValueKind::Nil || value.lhs->kind == MirValueKind::Error)
            return rhs.value();
        if (!value.lhs->may_error && !value.lhs->may_nil) {
            // Never-missing lhs: the select is decided at compile time. The
            // analyze fold keeps this shape only when the fallback contains
            // a presence test that must still evaluate (it consumes its
            // carrier's runtime error) — rhs is already materialized above,
            // so just yield the lhs.
            return lhs.value();
        }
        const auto value_shape = resolved_shape(mir, value);
        auto inner = make_inner_type(value_shape);
        if (!inner) return core::make_unexpected(inner.error());
        if (value.lhs->may_error) {
            const auto lhs_shape = resolved_shape(mir, *value.lhs);
            auto* err_info = error_info_for(lhs_shape,
                                            value.lhs->error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto err = b.emit_struct_field(
                lhs.value(), error_field_name(), err_info->error_opt_type, {span.line, span.col});
            if (!err) return frontend_error(FrontendError::OutOfMemory, span);
            auto err_is_nil = b.emit_opt_is_nil(err.value(), {span.line, span.col});
            if (!err_is_nil) return frontend_error(FrontendError::OutOfMemory, span);
            auto false_v = b.emit_const_bool(false, {span.line, span.col});
            if (!false_v) return frontend_error(FrontendError::OutOfMemory, span);
            auto error_missing = b.emit_cmp(
                rir::Opcode::CmpEq, err_is_nil.value(), false_v.value(), {span.line, span.col});
            if (!error_missing) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload = b.emit_struct_field(lhs.value(),
                                               error_payload_field_name(),
                                               err_info->payload_opt_type,
                                               {span.line, span.col});
            if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_nil = b.emit_opt_is_nil(payload.value(), {span.line, span.col});
            if (!payload_nil) return frontend_error(FrontendError::OutOfMemory, span);
            auto missing = b.emit_select(error_missing.value(),
                                         error_missing.value(),
                                         payload_nil.value(),
                                         {span.line, span.col});
            if (!missing) return frontend_error(FrontendError::OutOfMemory, span);
            auto unwrapped =
                b.emit_opt_unwrap(payload.value(), inner.value(), {span.line, span.col});
            if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, span);
            auto selected = b.emit_select(
                missing.value(), rhs.value(), unwrapped.value(), {span.line, span.col});
            if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
            return selected.value();
        }
        auto is_nil = b.emit_opt_is_nil(lhs.value(), {span.line, span.col});
        if (!is_nil) return frontend_error(FrontendError::OutOfMemory, span);
        auto unwrapped = b.emit_opt_unwrap(lhs.value(), inner.value(), {span.line, span.col});
        if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, span);
        auto selected =
            b.emit_select(is_nil.value(), rhs.value(), unwrapped.value(), {span.line, span.col});
        if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
        return selected.value();
    }
    if (value.kind == MirValueKind::RespondGuardThen) {
        if (value.lhs == nullptr || value.rhs == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        if (value.respond_metadata == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto& metadata = *value.respond_metadata;
        auto cond = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!cond) return core::make_unexpected(cond.error());
        auto success = b.create_block(b.cur_func, {"respond.guard.success", 20});
        auto failure = b.create_block(b.cur_func, {"respond.guard.failure", 20});
        if (!success || !failure ||
            !b.emit_br(cond.value(), success.value(), failure.value(), {span.line, span.col}))
            return frontend_error(FrontendError::OutOfMemory, span);
        b.set_insert_point(b.cur_func, failure.value());
        u16 body_idx = 0;
        if (metadata.body.ptr != nullptr && metadata.body.len.value() > 0) {
            body_idx = b.intern_response_body(metadata.body);
            if (body_idx == 0) return frontend_error(FrontendError::OutOfMemory, span);
        }
        u16 headers_idx = 0;
        if (metadata.headers.len > 0) {
            struct HeaderPair {
                Str key{};
                Str value{};
            } pairs[16]{};
            for (::safecpp::range_int<0> hi; hi < range_int{metadata.headers.len}.value(); ++hi)
                pairs[hi.index()] = {metadata.headers[hi.index()].key,
                                     metadata.headers[hi.index()].value};
            headers_idx = b.intern_response_headers(pairs, metadata.headers.len);
            if (headers_idx == 0) return frontend_error(FrontendError::OutOfMemory, span);
        }
        if (!b.emit_ret_status(metadata.status_code, {span.line, span.col}, body_idx, headers_idx))
            return frontend_error(FrontendError::OutOfMemory, span);
        b.set_insert_point(b.cur_func, success.value());
        return materialize_value(*value.rhs,
                                 mir,
                                 variant_infos,
                                 tuple_infos,
                                 tuple_info_count,
                                 error_scalar_infos,
                                 error_variant_infos,
                                 error_struct_infos,
                                 user_struct_defs,
                                 b,
                                 locals,
                                 local_count,
                                 span,
                                 race_ctx);
    }
    if (value.kind == MirValueKind::IfElse) {
        if (value.lhs == nullptr || value.rhs == nullptr || value.args.len != 1 ||
            value.args[0] == nullptr)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto cond = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!cond) return core::make_unexpected(cond.error());
        const auto kValueShape = resolved_shape(mir, value);
        auto adapt_branch = [&](const MirValue& branch,
                                rir::ValueId branch_id) -> FrontendResult<rir::ValueId> {
            if (!value.may_error) {
                if (!value.may_nil) return branch_id;
                auto inner = make_inner_type(kValueShape);
                if (!inner) return core::make_unexpected(inner.error());
                if (branch.may_nil) {
                    if (branch.kind != MirValueKind::Nil) return branch_id;
                    auto nil = b.emit_opt_nil(inner.value(), {span.line, span.col});
                    if (!nil) return frontend_error(FrontendError::OutOfMemory, span);
                    return nil.value();
                }
                auto wrapped = b.emit_opt_wrap(branch_id, {span.line, span.col});
                if (!wrapped) return frontend_error(FrontendError::OutOfMemory, span);
                return wrapped.value();
            }
            auto* err_info = error_info_for(kValueShape,
                                            value.error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            if (branch.may_error) {
                if (branch.kind != MirValueKind::Error) return branch_id;
                const auto kTagValue = branch.error_variant_index != 0xffffffffu
                                           ? low32_signed(branch.error_case_index)
                                           : low32_signed(branch.int_value);
                auto code = b.emit_const_i32(kTagValue, {span.line, span.col});
                if (!code) return frontend_error(FrontendError::OutOfMemory, span);
                auto msg = b.emit_const_str(branch.msg, {span.line, span.col});
                if (!msg) return frontend_error(FrontendError::OutOfMemory, span);
                auto file = b.emit_const_str(Str{}, {span.line, span.col});
                if (!file) return frontend_error(FrontendError::OutOfMemory, span);
                auto func = b.emit_const_str(Str{}, {span.line, span.col});
                if (!func) return frontend_error(FrontendError::OutOfMemory, span);
                auto line = b.emit_const_i32(low32_signed(span.line), {span.line, span.col});
                if (!line) return frontend_error(FrontendError::OutOfMemory, span);
                rir::ValueId error_fields[] = {
                    code.value(), msg.value(), file.value(), func.value(), line.value()};
                auto error_val = b.emit_struct_create(
                    const_cast<rir::StructDef*>(err_info->error_type->struct_def),
                    error_fields,
                    5,
                    {span.line, span.col});
                if (!error_val) return frontend_error(FrontendError::OutOfMemory, span);
                auto wrapped_err = b.emit_opt_wrap(error_val.value(), {span.line, span.col});
                if (!wrapped_err) return frontend_error(FrontendError::OutOfMemory, span);
                auto nil_payload =
                    b.emit_opt_nil(err_info->payload_inner_type, {span.line, span.col});
                if (!nil_payload) return frontend_error(FrontendError::OutOfMemory, span);
                rir::ValueId fields[] = {wrapped_err.value(), nil_payload.value()};
                auto created =
                    b.emit_struct_create(err_info->struct_def, fields, 2, {span.line, span.col});
                if (!created) return frontend_error(FrontendError::OutOfMemory, span);
                return created.value();
            }
            rir::ValueId err{};
            auto nil_err = b.emit_opt_nil(err_info->error_type, {span.line, span.col});
            if (!nil_err) return frontend_error(FrontendError::OutOfMemory, span);
            err = nil_err.value();
            rir::ValueId payload{};
            if (branch.may_nil) {
                if (branch.kind == MirValueKind::Nil) {
                    auto nil_payload =
                        b.emit_opt_nil(err_info->payload_inner_type, {span.line, span.col});
                    if (!nil_payload) return frontend_error(FrontendError::OutOfMemory, span);
                    payload = nil_payload.value();
                } else {
                    payload = branch_id;
                }
            } else {
                auto wrapped = b.emit_opt_wrap(branch_id, {span.line, span.col});
                if (!wrapped) return frontend_error(FrontendError::OutOfMemory, span);
                payload = wrapped.value();
            }
            rir::ValueId fields[] = {err, payload};
            auto created =
                b.emit_struct_create(err_info->struct_def, fields, 2, {span.line, span.col});
            if (!created) return frontend_error(FrontendError::OutOfMemory, span);
            return created.value();
        };
        if (value.is_branch_conditional) {
            if (value.is_eager_fallback || value.rhs == nullptr || value.args.len != 1 ||
                value.args[0] == nullptr)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto then_block = b.create_block(b.cur_func, {"value.then", 10});
            auto else_block = b.create_block(b.cur_func, {"value.else", 10});
            auto merge_block = b.create_block(b.cur_func, {"value.merge", 11});
            if (!then_block || !else_block || !merge_block)
                return frontend_error(FrontendError::OutOfMemory, span);
            if (!b.emit_br(
                    cond.value(), then_block.value(), else_block.value(), {span.line, span.col}))
                return frontend_error(FrontendError::OutOfMemory, span);
            auto arm = [&](const MirValue& branch,
                           rir::BlockId block) -> FrontendResult<rir::ValueId> {
                b.set_insert_point(b.cur_func, block);
                auto raw = materialize_value(branch,
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             span,
                                             race_ctx);
                if (!raw) return core::make_unexpected(raw.error());
                return adapt_branch(branch, raw.value());
            };
            auto selected_then = arm(*value.rhs, then_block.value());
            if (!selected_then) return core::make_unexpected(selected_then.error());
            const rir::BlockId kThenEdge = b.cur_block_id;
            if (!b.emit_jmp(merge_block.value(), {span.line, span.col}))
                return frontend_error(FrontendError::OutOfMemory, span);
            auto selected_else = arm(*value.args[0], else_block.value());
            if (!selected_else) return core::make_unexpected(selected_else.error());
            const rir::BlockId kElseEdge = b.cur_block_id;
            if (!b.emit_jmp(merge_block.value(), {span.line, span.col}))
                return frontend_error(FrontendError::OutOfMemory, span);
            b.set_insert_point(b.cur_func, merge_block.value());
            auto selected = b.emit_phi(selected_then.value(),
                                       kThenEdge,
                                       selected_else.value(),
                                       kElseEdge,
                                       {span.line, span.col});
            if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
            return selected.value();
        }
        auto then_v = materialize_value(*value.rhs,
                                        mir,
                                        variant_infos,
                                        tuple_infos,
                                        tuple_info_count,
                                        error_scalar_infos,
                                        error_variant_infos,
                                        error_struct_infos,
                                        user_struct_defs,
                                        b,
                                        locals,
                                        local_count,
                                        span,
                                        race_ctx);
        if (!then_v) return core::make_unexpected(then_v.error());
        auto else_v = materialize_value(*value.args[0],
                                        mir,
                                        variant_infos,
                                        tuple_infos,
                                        tuple_info_count,
                                        error_scalar_infos,
                                        error_variant_infos,
                                        error_struct_infos,
                                        user_struct_defs,
                                        b,
                                        locals,
                                        local_count,
                                        span,
                                        race_ctx);
        if (!else_v) return core::make_unexpected(else_v.error());
        if (value.may_error) {
            auto* err_info = error_info_for(kValueShape,
                                            value.error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            const bool kEagerMissingFallback =
                value.lhs != nullptr && !value.is_pipe_conditional &&
                (value.lhs->kind == MirValueKind::HasValue ||
                 (value.is_eager_fallback && value.lhs->kind == MirValueKind::BoolConst &&
                  value.lhs->bool_value));
            auto then_wrapped = adapt_branch(*value.rhs, then_v.value());
            if (!then_wrapped) return core::make_unexpected(then_wrapped.error());
            auto else_wrapped = adapt_branch(*value.args[0], else_v.value());
            if (!else_wrapped) return core::make_unexpected(else_wrapped.error());
            auto selected = b.emit_select(
                cond.value(), then_wrapped.value(), else_wrapped.value(), {span.line, span.col});
            if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
            if (!kEagerMissingFallback) return selected.value();
            auto branch_has_error = [&](rir::ValueId branch_id) -> FrontendResult<rir::ValueId> {
                auto err = b.emit_struct_field(
                    branch_id, error_field_name(), err_info->error_opt_type, {span.line, span.col});
                if (!err) return frontend_error(FrontendError::OutOfMemory, span);
                auto err_is_nil = b.emit_opt_is_nil(err.value(), {span.line, span.col});
                if (!err_is_nil) return frontend_error(FrontendError::OutOfMemory, span);
                auto false_v = b.emit_const_bool(false, {span.line, span.col});
                if (!false_v) return frontend_error(FrontendError::OutOfMemory, span);
                auto has_error = b.emit_cmp(
                    rir::Opcode::CmpEq, err_is_nil.value(), false_v.value(), {span.line, span.col});
                if (!has_error) return frontend_error(FrontendError::OutOfMemory, span);
                return has_error.value();
            };
            auto then_has_error = branch_has_error(then_wrapped.value());
            if (!then_has_error) return core::make_unexpected(then_has_error.error());
            auto else_has_error = branch_has_error(else_wrapped.value());
            if (!else_has_error) return core::make_unexpected(else_has_error.error());
            auto selected_or_else_error = b.emit_select(else_has_error.value(),
                                                        else_wrapped.value(),
                                                        selected.value(),
                                                        {span.line, span.col});
            if (!selected_or_else_error) return frontend_error(FrontendError::OutOfMemory, span);
            auto selected_or_error = b.emit_select(then_has_error.value(),
                                                   then_wrapped.value(),
                                                   selected_or_else_error.value(),
                                                   {span.line, span.col});
            if (!selected_or_error) return frontend_error(FrontendError::OutOfMemory, span);
            return selected_or_error.value();
        }
        if (value.may_nil) {
            auto then_wrapped = adapt_branch(*value.rhs, then_v.value());
            if (!then_wrapped) return core::make_unexpected(then_wrapped.error());
            auto else_wrapped = adapt_branch(*value.args[0], else_v.value());
            if (!else_wrapped) return core::make_unexpected(else_wrapped.error());
            auto selected = b.emit_select(
                cond.value(), then_wrapped.value(), else_wrapped.value(), {span.line, span.col});
            if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
            return selected.value();
        }
        auto selected =
            b.emit_select(cond.value(), then_v.value(), else_v.value(), {span.line, span.col});
        if (!selected) return frontend_error(FrontendError::OutOfMemory, span);
        return selected.value();
    }
    if (value.kind == MirValueKind::NoError) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        const auto lhs_shape = resolved_shape(mir, *value.lhs);
        auto* err_info = error_info_for(lhs_shape,
                                        value.lhs->error_struct_index,
                                        error_scalar_infos,
                                        error_variant_infos,
                                        error_struct_infos);
        if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto err = b.emit_struct_field(
            lhs.value(), error_field_name(), err_info->error_opt_type, {span.line, span.col});
        if (!err) return frontend_error(FrontendError::OutOfMemory, span);
        auto is_nil = b.emit_opt_is_nil(err.value(), {span.line, span.col});
        if (!is_nil) return frontend_error(FrontendError::OutOfMemory, span);
        return is_nil.value();
    }
    if (value.kind == MirValueKind::HasValue) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (value.lhs->may_error) {
            const auto lhs_shape = resolved_shape(mir, *value.lhs);
            auto* err_info = error_info_for(lhs_shape,
                                            value.lhs->error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto err = b.emit_struct_field(
                lhs.value(), error_field_name(), err_info->error_opt_type, {span.line, span.col});
            if (!err) return frontend_error(FrontendError::OutOfMemory, span);
            auto err_is_nil = b.emit_opt_is_nil(err.value(), {span.line, span.col});
            if (!err_is_nil) return frontend_error(FrontendError::OutOfMemory, span);
            if (!value.lhs->may_nil) return err_is_nil.value();
            auto payload = b.emit_struct_field(lhs.value(),
                                               error_payload_field_name(),
                                               err_info->payload_opt_type,
                                               {span.line, span.col});
            if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto payload_is_nil = b.emit_opt_is_nil(payload.value(), {span.line, span.col});
            if (!payload_is_nil) return frontend_error(FrontendError::OutOfMemory, span);
            auto false_v = b.emit_const_bool(false, {span.line, span.col});
            if (!false_v) return frontend_error(FrontendError::OutOfMemory, span);
            auto has_payload = b.emit_cmp(
                rir::Opcode::CmpEq, payload_is_nil.value(), false_v.value(), {span.line, span.col});
            if (!has_payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto has_value = b.emit_select(
                err_is_nil.value(), has_payload.value(), false_v.value(), {span.line, span.col});
            if (!has_value) return frontend_error(FrontendError::OutOfMemory, span);
            return has_value.value();
        }
        auto is_nil = b.emit_opt_is_nil(lhs.value(), {span.line, span.col});
        if (!is_nil) return frontend_error(FrontendError::OutOfMemory, span);
        auto false_v = b.emit_const_bool(false, {span.line, span.col});
        if (!false_v) return frontend_error(FrontendError::OutOfMemory, span);
        auto has_value =
            b.emit_cmp(rir::Opcode::CmpEq, is_nil.value(), false_v.value(), {span.line, span.col});
        if (!has_value) return frontend_error(FrontendError::OutOfMemory, span);
        return has_value.value();
    }
    if (value.kind == MirValueKind::ValueOf) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        if (value.lhs->may_error) {
            const auto lhs_shape = resolved_shape(mir, *value.lhs);
            auto* err_info = error_info_for(lhs_shape,
                                            value.lhs->error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto payload = b.emit_struct_field(lhs.value(),
                                               error_payload_field_name(),
                                               err_info->payload_opt_type,
                                               {span.line, span.col});
            if (!payload) return frontend_error(FrontendError::OutOfMemory, span);
            auto inner = make_inner_type(resolved_shape(mir, value));
            if (!inner) return core::make_unexpected(inner.error());
            auto unwrapped =
                b.emit_opt_unwrap(payload.value(), inner.value(), {span.line, span.col});
            if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, span);
            return unwrapped.value();
        }
        auto inner = make_inner_type(resolved_shape(mir, value));
        if (!inner) return core::make_unexpected(inner.error());
        auto unwrapped = b.emit_opt_unwrap(lhs.value(), inner.value(), {span.line, span.col});
        if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, span);
        return unwrapped.value();
    }
    if (value.kind == MirValueKind::MissingOf) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto inner = make_inner_type(resolved_shape(mir, value));
        if (!inner) return core::make_unexpected(inner.error());
        if (value.may_error) {
            const auto value_shape = resolved_shape(mir, value);
            auto* err_info = error_info_for(value_shape,
                                            value.error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, span);
            rir::ValueId err{};
            if (value.lhs->may_error) {
                auto lhs_err = b.emit_struct_field(lhs.value(),
                                                   error_field_name(),
                                                   err_info->error_opt_type,
                                                   {span.line, span.col});
                if (!lhs_err) return frontend_error(FrontendError::OutOfMemory, span);
                err = lhs_err.value();
            } else {
                auto nil_err = b.emit_opt_nil(err_info->error_type, {span.line, span.col});
                if (!nil_err) return frontend_error(FrontendError::OutOfMemory, span);
                err = nil_err.value();
            }
            auto nil_payload = b.emit_opt_nil(inner.value(), {span.line, span.col});
            if (!nil_payload) return frontend_error(FrontendError::OutOfMemory, span);
            rir::ValueId fields[] = {err, nil_payload.value()};
            auto created =
                b.emit_struct_create(err_info->struct_def, fields, 2, {span.line, span.col});
            if (!created) return frontend_error(FrontendError::OutOfMemory, span);
            return created.value();
        }
        auto nil = b.emit_opt_nil(inner.value(), {span.line, span.col});
        if (!nil) return frontend_error(FrontendError::OutOfMemory, span);
        return nil.value();
    }
    if (value.kind == MirValueKind::MatchPayload) {
        auto subject = materialize_value(*value.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         span,
                                         race_ctx);
        if (!subject) return core::make_unexpected(subject.error());
        const auto subject_shape = resolved_shape(mir, *value.lhs);
        const u32 subject_variant_index = subject_shape.variant_index;
        if (subject_shape.type != MirTypeKind::Variant || subject_variant_index >= mir.variants.len)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        const auto& payload_case = mir.variants[subject_variant_index].cases[value.case_index];
        const auto payload_shape = resolved_shape(mir, payload_case);
        const auto payload_kind = payload_shape.type;
        const rir::Type* payload_opt_ty =
            payload_opt_type(variant_infos[subject_variant_index], payload_kind);
        const rir::Type* payload_inner_ty =
            payload_inner_type(variant_infos[subject_variant_index], payload_kind);
        if (payload_opt_ty == nullptr || payload_inner_ty == nullptr) {
            auto ty = rir_type_for_flat_shape(payload_shape,
                                              variant_infos,
                                              tuple_infos,
                                              tuple_info_count,
                                              user_struct_defs,
                                              b,
                                              span);
            if (!ty) return core::make_unexpected(ty.error());
            payload_inner_ty = ty.value();
            auto opt_ty = b.make_type(rir::TypeKind::Optional, payload_inner_ty);
            if (!opt_ty) return frontend_error(FrontendError::OutOfMemory, span);
            payload_opt_ty = opt_ty.value();
        }
        auto payload_opt = b.emit_struct_field(subject.value(),
                                               payload_field_name(payload_kind),
                                               payload_opt_ty,
                                               {span.line, span.col});
        if (!payload_opt) return frontend_error(FrontendError::OutOfMemory, span);
        auto unwrapped =
            b.emit_opt_unwrap(payload_opt.value(), payload_inner_ty, {span.line, span.col});
        if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, span);
        return unwrapped.value();
    }
    if (value.kind == MirValueKind::VariantTag) {
        auto subject = materialize_value(*value.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         span,
                                         race_ctx);
        if (!subject) return core::make_unexpected(subject.error());
        const auto subject_shape = resolved_shape(mir, *value.lhs);
        if (subject_shape.type != MirTypeKind::Variant ||
            subject_shape.variant_index >= mir.variants.len)
            return frontend_error(FrontendError::UnsupportedSyntax, span);
        if (variant_infos[subject_shape.variant_index].struct_type == nullptr)
            return subject.value();
        auto i32_ty = b.make_type(rir::TypeKind::I32);
        if (!i32_ty) return frontend_error(FrontendError::OutOfMemory, span);
        auto tag =
            b.emit_struct_field(subject.value(), lit("tag"), i32_ty.value(), {span.line, span.col});
        if (!tag) return frontend_error(FrontendError::OutOfMemory, span);
        return tag.value();
    }
    if (value.kind == MirValueKind::BitAnd || value.kind == MirValueKind::BitOr ||
        value.kind == MirValueKind::BitXor || value.kind == MirValueKind::BitShl ||
        value.kind == MirValueKind::BitShr || value.kind == MirValueKind::Add ||
        value.kind == MirValueKind::Sub || value.kind == MirValueKind::Mul ||
        value.kind == MirValueKind::Div || value.kind == MirValueKind::Mod ||
        value.kind == MirValueKind::MaxInt || value.kind == MirValueKind::MinInt) {
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = materialize_value(*value.rhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        rir::Opcode op = rir::Opcode::BitAnd;
        if (value.kind == MirValueKind::BitOr)
            op = rir::Opcode::BitOr;
        else if (value.kind == MirValueKind::BitXor)
            op = rir::Opcode::BitXor;
        else if (value.kind == MirValueKind::BitShl)
            op = rir::Opcode::BitShl;
        else if (value.kind == MirValueKind::BitShr)
            op = rir::Opcode::BitShr;
        else if (value.kind == MirValueKind::Add)
            op = rir::Opcode::Add;
        else if (value.kind == MirValueKind::Sub)
            op = rir::Opcode::Sub;
        else if (value.kind == MirValueKind::Mul)
            op = rir::Opcode::Mul;
        else if (value.kind == MirValueKind::Div)
            op = rir::Opcode::Div;
        else if (value.kind == MirValueKind::Mod)
            op = rir::Opcode::Mod;
        else if (value.kind == MirValueKind::MaxInt)
            op = rir::Opcode::MaxInt;
        else if (value.kind == MirValueKind::MinInt)
            op = rir::Opcode::MinInt;
        auto out = rir::Builder::is_arith_opcode(op)
                       ? b.emit_arith(op,
                                      lhs.value(),
                                      rhs.value(),
                                      {span.line, span.col},
                                      false,
                                      value.proven_safe_arithmetic,
                                      value.wrapping_arithmetic,
                                      value.compute_in_i64)
                       : b.emit_bit(op, lhs.value(), rhs.value(), {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::CacheGet || value.kind == MirValueKind::CacheSet ||
        value.kind == MirValueKind::CacheNotify) {
        rir::ValueId target_shard = rir::kNoValue;
        if (value.kind == MirValueKind::CacheNotify) {
            if (value.args.len != 1 || !value.args[0])
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            const auto& target = *value.args[0];
            auto selector = materialize_value(target,
                                              mir,
                                              variant_infos,
                                              tuple_infos,
                                              tuple_info_count,
                                              error_scalar_infos,
                                              error_variant_infos,
                                              error_struct_infos,
                                              user_struct_defs,
                                              b,
                                              locals,
                                              local_count,
                                              span,
                                              race_ctx);
            if (!selector) return core::make_unexpected(selector.error());
            target_shard = selector.value();
            if (target.type == MirTypeKind::I32) {
                auto wide = b.emit_sext_i64(target_shard, {span.line, span.col});
                if (!wide) return frontend_error(FrontendError::OutOfMemory, span);
                target_shard = wide.value();
            }
        }
        auto key = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!key) return core::make_unexpected(key.error());
        if (value.kind == MirValueKind::CacheGet) {
            auto out = b.emit_cache_get(value.cache_index, key.value(), {span.line, span.col});
            if (!out) return frontend_error(FrontendError::OutOfMemory, span);
            return out.value();
        }
        auto val = materialize_value(*value.rhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!val) return core::make_unexpected(val.error());
        auto out = value.kind == MirValueKind::CacheNotify
                       ? b.emit_cache_notify(value.cache_index,
                                             key.value(),
                                             val.value(),
                                             target_shard,
                                             {span.line, span.col})
                       : b.emit_cache_set(
                             value.cache_index, key.value(), val.value(), {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::HashCount) {
        auto out = b.emit_hash_count(value.cache_index, {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::HashGet || value.kind == MirValueKind::HashSet ||
        value.kind == MirValueKind::HashDelete) {
        auto key = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!key) return core::make_unexpected(key.error());
        if (value.kind == MirValueKind::HashGet) {
            auto out = b.emit_hash_get(value.cache_index, key.value(), {span.line, span.col});
            if (!out) return frontend_error(FrontendError::OutOfMemory, span);
            return out.value();
        }
        if (value.kind == MirValueKind::HashDelete) {
            auto out = b.emit_hash_delete(value.cache_index, key.value(), {span.line, span.col});
            if (!out) return frontend_error(FrontendError::OutOfMemory, span);
            return out.value();
        }
        auto val = materialize_value(*value.rhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!val) return core::make_unexpected(val.error());
        auto out =
            b.emit_hash_set(value.cache_index, key.value(), val.value(), {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::GaugeCapacity) {
        auto out = b.emit_gauge_capacity(value.cache_index, {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::GaugeGet || value.kind == MirValueKind::GaugeAcquire) {
        auto slot = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!slot) return core::make_unexpected(slot.error());
        if (value.kind == MirValueKind::GaugeGet) {
            auto out = b.emit_gauge_get(value.cache_index, slot.value(), {span.line, span.col});
            if (!out) return frontend_error(FrontendError::OutOfMemory, span);
            return out.value();
        }
        auto limit = materialize_value(*value.rhs,
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       locals,
                                       local_count,
                                       span,
                                       race_ctx);
        if (!limit) return core::make_unexpected(limit.error());
        auto out = b.emit_gauge_acquire(
            value.cache_index, slot.value(), limit.value(), {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::SetCount) {
        auto out = b.emit_set_count(value.cache_index, {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::SetContains || value.kind == MirValueKind::SetAdd ||
        value.kind == MirValueKind::SetRemove) {
        auto elem = materialize_value(*value.lhs,
                                      mir,
                                      variant_infos,
                                      tuple_infos,
                                      tuple_info_count,
                                      error_scalar_infos,
                                      error_variant_infos,
                                      error_struct_infos,
                                      user_struct_defs,
                                      b,
                                      locals,
                                      local_count,
                                      span,
                                      race_ctx);
        if (!elem) return core::make_unexpected(elem.error());
        auto out =
            value.kind == MirValueKind::SetContains
                ? b.emit_set_contains(value.cache_index, elem.value(), {span.line, span.col})
                : (value.kind == MirValueKind::SetAdd
                       ? b.emit_set_add(value.cache_index, elem.value(), {span.line, span.col})
                       : b.emit_set_remove(value.cache_index, elem.value(), {span.line, span.col}));
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::ReqSetHeader || value.kind == MirValueKind::ReqAddHeader ||
        value.kind == MirValueKind::ReqRemoveHeader) {
        if (value.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto val = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!val) return core::make_unexpected(val.error());
        bool emitted = false;
        const auto loc = rir::SourceLoc{span.line, span.col};
        if (value.kind == MirValueKind::ReqRemoveHeader) {
            emitted = static_cast<bool>(b.emit_req_remove_header(value.str_value, loc));
        } else if (value.kind == MirValueKind::ReqAddHeader) {
            emitted =
                value.lhs->kind == MirValueKind::StrConst
                    ? static_cast<bool>(b.emit_req_add_header(value.str_value, val.value(), loc))
                    : static_cast<bool>(
                          b.emit_req_add_owned_header(value.str_value, val.value(), loc));
        } else {
            emitted =
                value.lhs->kind == MirValueKind::StrConst
                    ? static_cast<bool>(b.emit_req_set_header(value.str_value, val.value(), loc))
                    : static_cast<bool>(
                          b.emit_req_set_owned_header(value.str_value, val.value(), loc));
        }
        if (!emitted) return frontend_error(FrontendError::OutOfMemory, span);
        return val.value();
    }
    if (value.kind == MirValueKind::RespHeader) {
        if (value.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto str_ty_result = b.make_type(rir::TypeKind::Str);
        if (!str_ty_result) return frontend_error(FrontendError::OutOfMemory, span);
        auto* str_ty = str_ty_result.value();
        rir::ValueId fallback{};
        if (value.lhs->kind == MirValueKind::Nil) {
            auto nil = b.emit_opt_nil(str_ty, {span.line, span.col});
            if (!nil) return frontend_error(FrontendError::OutOfMemory, span);
            fallback = nil.value();
        } else {
            auto raw = materialize_value(*value.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         span,
                                         race_ctx);
            if (!raw) return core::make_unexpected(raw.error());
            auto wrapped = b.emit_opt_wrap(raw.value(), {span.line, span.col});
            if (!wrapped) return frontend_error(FrontendError::OutOfMemory, span);
            fallback = wrapped.value();
        }
        auto out = b.emit_resp_header(value.str_value, fallback, {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::RespSetHeader || value.kind == MirValueKind::RespAddHeader) {
        if (value.lhs == nullptr) return frontend_error(FrontendError::UnsupportedSyntax, span);
        auto val = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!val) return core::make_unexpected(val.error());
        const bool emitted = value.kind == MirValueKind::RespAddHeader
                                 ? static_cast<bool>(b.emit_resp_add_header(
                                       value.str_value, val.value(), {span.line, span.col}))
                                 : static_cast<bool>(b.emit_resp_set_header(
                                       value.str_value, val.value(), {span.line, span.col}));
        if (!emitted) return frontend_error(FrontendError::OutOfMemory, span);
        // Header effects carry a dummy string local; optional payloads are never
        // exposed as the effect's result.
        if (value.lhs->may_nil) {
            auto empty = b.emit_const_str({}, {span.line, span.col});
            if (!empty) return frontend_error(FrontendError::OutOfMemory, span);
            return empty.value();
        }
        return val.value();
    }
    if (value.kind == MirValueKind::RespRemoveHeader) {
        if (!b.emit_resp_remove_header(value.str_value, {span.line, span.col}))
            return frontend_error(FrontendError::OutOfMemory, span);
        auto zero = b.emit_const_str({"", 0}, {span.line, span.col});
        if (!zero) return frontend_error(FrontendError::OutOfMemory, span);
        return zero.value();
    }
    if (value.kind == MirValueKind::WidenI64 || value.kind == MirValueKind::IntegerCast ||
        value.kind == MirValueKind::TryIntegerCast || value.kind == MirValueKind::BytesCount) {
        auto operand = materialize_value(*value.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         span,
                                         race_ctx);
        if (!operand) return core::make_unexpected(operand.error());
        const auto target_shape = resolved_shape(mir, value);
        auto out = value.kind == MirValueKind::BytesCount
                       ? b.emit_str_length(operand.value(), {span.line, span.col})
                   : value.kind == MirValueKind::IntegerCast
                       ? (target_shape.has_int_range
                              ? b.emit_integer_cast(target_shape.int_range,
                                                    operand.value(),
                                                    {span.line, span.col},
                                                    value.proven_safe_arithmetic)
                              : b.emit_integer_cast(integer_kind<rir::TypeKind>(target_shape.type),
                                                    operand.value(),
                                                    {span.line, span.col},
                                                    value.proven_safe_arithmetic))
                   : value.kind == MirValueKind::TryIntegerCast
                       ? b.emit_try_integer_cast(resolved_mir_int_range(target_shape),
                                                 operand.value(),
                                                 {span.line, span.col},
                                                 value.skip_lower_bound_check,
                                                 value.skip_upper_bound_check)
                       : b.emit_sext_i64(operand.value(), {span.line, span.col});
        if (!out) return frontend_error(FrontendError::OutOfMemory, span);
        return out.value();
    }
    if (value.kind == MirValueKind::HttpOriginListAllows ||
        value.kind == MirValueKind::HttpTokenListAllows ||
        value.kind == MirValueKind::StandardWebhookValid ||
        value.kind == MirValueKind::SignedRequestValid ||
        value.kind == MirValueKind::JwtClaimsValidWithLifetime ||
        value.kind == MirValueKind::HmacSha256Matches ||
        value.kind == MirValueKind::BearerMatches || value.kind == MirValueKind::BasicMatches ||
        value.kind == MirValueKind::ConstantTimeEqual || value.kind == MirValueKind::IpInCidr ||
        value.kind == MirValueKind::Eq || value.kind == MirValueKind::Lt ||
        value.kind == MirValueKind::Gt) {
        const MirValue& lhs_expr = *value.lhs;
        const auto lhs_shape = resolved_shape(mir, lhs_expr);
        auto lhs = materialize_value(*value.lhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!lhs) return core::make_unexpected(lhs.error());
        auto rhs = materialize_value(*value.rhs,
                                     mir,
                                     variant_infos,
                                     tuple_infos,
                                     tuple_info_count,
                                     error_scalar_infos,
                                     error_variant_infos,
                                     error_struct_infos,
                                     user_struct_defs,
                                     b,
                                     locals,
                                     local_count,
                                     span,
                                     race_ctx);
        if (!rhs) return core::make_unexpected(rhs.error());
        if (value.kind == MirValueKind::HttpTokenListAllows ||
            value.kind == MirValueKind::HttpOriginListAllows) {
            auto sensitive = materialize_value(*value.args[0],
                                               mir,
                                               variant_infos,
                                               tuple_infos,
                                               tuple_info_count,
                                               error_scalar_infos,
                                               error_variant_infos,
                                               error_struct_infos,
                                               user_struct_defs,
                                               b,
                                               locals,
                                               local_count,
                                               span,
                                               race_ctx);
            if (!sensitive) return core::make_unexpected(sensitive.error());
            auto result =
                value.kind == MirValueKind::HttpOriginListAllows
                    ? b.emit_http_origin_list_allows(
                          lhs.value(), rhs.value(), sensitive.value(), {span.line, span.col})
                    : b.emit_http_token_list_allows(
                          lhs.value(), rhs.value(), sensitive.value(), {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::HmacSha256Matches) {
            rir::ValueId extra[2];
            for (::safecpp::range_int<0, 3> i; i < 2; ++i) {
                auto arg = materialize_value(*value.args[i.index()],
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             span,
                                             race_ctx);
                if (!arg) return core::make_unexpected(arg.error());
                extra[i.index()] = arg.value();
            }
            auto result = b.emit_hmac_sha256_matches(
                lhs.value(), rhs.value(), extra[0], extra[1], {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::StandardWebhookValid) {
            rir::ValueId extra[3];
            for (::safecpp::range_int<0, 4> i; i < 3; ++i) {
                auto arg = materialize_value(*value.args[i.index()],
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             span,
                                             race_ctx);
                if (!arg) return core::make_unexpected(arg.error());
                extra[i.index()] = arg.value();
            }
            auto result = b.emit_standard_webhook_valid(
                lhs.value(), rhs.value(), extra[0], extra[1], extra[2], {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::SignedRequestValid) {
            rir::ValueId extra[6];
            for (::safecpp::range_int<0, 7> i; i < 6; ++i) {
                auto arg = materialize_value(*value.args[i.index()],
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             span,
                                             race_ctx);
                if (!arg) return core::make_unexpected(arg.error());
                extra[i.index()] = arg.value();
            }
            auto result = b.emit_signed_request_valid(lhs.value(),
                                                      rhs.value(),
                                                      extra[0],
                                                      extra[1],
                                                      extra[2],
                                                      extra[3],
                                                      extra[4],
                                                      extra[5],
                                                      {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::JwtClaimsValidWithLifetime) {
            rir::ValueId extra[3];
            for (::safecpp::range_int<0, 4> i; i < 3; ++i) {
                auto arg = materialize_value(*value.args[i.index()],
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             span,
                                             race_ctx);
                if (!arg) return core::make_unexpected(arg.error());
                extra[i.index()] = arg.value();
            }
            auto result = b.emit_jwt_claims_valid_with_lifetime(
                lhs.value(), rhs.value(), extra[0], extra[1], extra[2], {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::BearerMatches || value.kind == MirValueKind::BasicMatches ||
            value.kind == MirValueKind::ConstantTimeEqual || value.kind == MirValueKind::IpInCidr) {
            auto result =
                value.kind == MirValueKind::BearerMatches
                    ? b.emit_bearer_matches(lhs.value(), rhs.value(), {span.line, span.col})
                : value.kind == MirValueKind::BasicMatches
                    ? b.emit_basic_matches(lhs.value(), rhs.value(), {span.line, span.col})
                : value.kind == MirValueKind::IpInCidr
                    ? b.emit_ip_in_cidr(lhs.value(), rhs.value(), {span.line, span.col})
                    : b.emit_str_constant_time_equal(
                          lhs.value(), rhs.value(), {span.line, span.col});
            if (!result) return frontend_error(FrontendError::OutOfMemory, span);
            return result.value();
        }
        if (value.kind == MirValueKind::Eq)
            return emit_eq_for_flat_shape(lhs_shape,
                                          lhs.value(),
                                          rhs.value(),
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          span);
        return emit_ord_for_flat_shape(lhs_shape,
                                       lhs.value(),
                                       rhs.value(),
                                       mir,
                                       variant_infos,
                                       tuple_infos,
                                       tuple_info_count,
                                       error_scalar_infos,
                                       error_variant_infos,
                                       error_struct_infos,
                                       user_struct_defs,
                                       b,
                                       span,
                                       value.kind == MirValueKind::Lt);
    }
    if (range_int{value.local_index}.value() >= local_count)
        return frontend_error(FrontendError::UnsupportedSyntax, span);
    return locals[value.local_index];
}

[[nodiscard]]
static FrontendResult<rir::ValueId> materialize_local_init(
    const MirLocal& local,
    const MirModule& mir RUT_NOESCAPE,
    const VariantLoweringInfo* variant_infos,
    TupleLoweringInfo* tuple_infos,
    i64* tuple_info_count,
    ScalarErrorLowering& error_scalar_infos,
    ErrorLoweringInfo* error_variant_infos,
    ErrorLoweringInfo* error_struct_infos,
    const rir::StructDef* error_struct_def,
    const rir::StructDef* const* user_struct_defs,
    rir::Builder& b,
    const rir::ValueId* locals,
    i64 local_count,
    Str func_name,
    Str source_name,
    RaceLoweringContext* race_ctx) {
    if (local_count < 0 || local_count > range_constant<MirFunction::kMaxLocals>().value())
        return frontend_error(FrontendError::UnsupportedSyntax, local.span);
    const auto local_shape = resolved_shape(mir, local);
    auto make_inner_type = [&](const FlatMirShape& shape,
                               Span span) -> FrontendResult<const rir::Type*> {
        if (shape.type == MirTypeKind::Variant) {
            if (shape.variant_index < mir.variants.len &&
                variant_infos[shape.variant_index].struct_type)
                return variant_infos[shape.variant_index].struct_type;
            auto inner = b.make_type(rir::TypeKind::I32);
            if (!inner) return frontend_error(FrontendError::OutOfMemory, span);
            return inner.value();
        }
        if (shape.type == MirTypeKind::Struct) {
            if (shape.struct_index >= mir.structs.len ||
                user_struct_defs[shape.struct_index] == nullptr)
                return frontend_error(FrontendError::UnsupportedSyntax, span);
            auto inner =
                b.make_type(rir::TypeKind::Struct,
                            nullptr,
                            const_cast<rir::StructDef*>(user_struct_defs[shape.struct_index]));
            if (!inner) return frontend_error(FrontendError::OutOfMemory, span);
            return inner.value();
        }
        if (integer_bits(shape.type)) {
            auto inner = shape.has_int_range ? b.make_range_type(shape.int_range)
                                             : b.make_type(integer_kind<rir::TypeKind>(shape.type));
            if (!inner) return frontend_error(FrontendError::OutOfMemory, span);
            return inner.value();
        }
        const rir::TypeKind inner_kind = shape.type == MirTypeKind::Bool  ? rir::TypeKind::Bool
                                         : shape.type == MirTypeKind::Str ? rir::TypeKind::Str
                                         : shape.type == MirTypeKind::IP  ? rir::TypeKind::IP
                                                                          : rir::TypeKind::I32;
        auto inner = b.make_type(inner_kind);
        if (!inner) return frontend_error(FrontendError::OutOfMemory, span);
        return inner.value();
    };

    if (local.may_error) {
        // I64 is deliberately NOT admitted here: the __error_unknown scalar
        // carrier's payload field is Optional<i32>, so a fallible i64 local
        // would fail deep in emit_struct_create. Analysis rejects every
        // fallible-i64 producer (kI64FallibleDetail); this is the
        // defense-in-depth backstop — when an i64 error carrier exists, add
        // I64 back alongside it. (may_nil I64 IS supported — the Optional
        // carrier is width-generic.)
        if (local_shape.type != MirTypeKind::Bool && local_shape.type != MirTypeKind::I32 &&
            local_shape.type != MirTypeKind::Int && local_shape.type != MirTypeKind::Str &&
            local_shape.type != MirTypeKind::Variant && local_shape.type != MirTypeKind::Struct &&
            local_shape.type != MirTypeKind::Unknown)
            return frontend_error(FrontendError::UnsupportedSyntax, local.span);
        auto inner = make_inner_type(local_shape, local.span);
        if (!inner) return core::make_unexpected(inner.error());
        auto payload_opt = b.make_type(rir::TypeKind::Optional, inner.value());
        if (!payload_opt) return frontend_error(FrontendError::OutOfMemory, local.span);
        auto* err_info = error_info_for(local_shape,
                                        local.error_struct_index,
                                        error_scalar_infos,
                                        error_variant_infos,
                                        error_struct_infos);
        if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, local.span);

        if (local.init.may_error && local.init.kind != MirValueKind::Error) {
            auto init = materialize_value(local.init,
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          local.span,
                                          race_ctx);
            if (!init) return core::make_unexpected(init.error());
            return init.value();
        }

        rir::ValueId err{};
        rir::ValueId payload{};
        if (local.init.kind == MirValueKind::Error) {
            const auto tag_value = local.init.error_variant_index != 0xffffffffu
                                       ? low32_signed(local.init.error_case_index)
                                       : low32_signed(local.init.int_value);
            auto code = b.emit_const_i32(tag_value, {local.span.line, local.span.col});
            if (!code) return frontend_error(FrontendError::OutOfMemory, local.span);
            auto msg = b.emit_const_str(local.init.msg, {local.span.line, local.span.col});
            if (!msg) return frontend_error(FrontendError::OutOfMemory, local.span);
            auto file = b.emit_const_str(source_name, {local.span.line, local.span.col});
            if (!file) return frontend_error(FrontendError::OutOfMemory, local.span);
            auto func = b.emit_const_str(func_name, {local.span.line, local.span.col});
            if (!func) return frontend_error(FrontendError::OutOfMemory, local.span);
            auto line =
                b.emit_const_i32(low32_signed(local.span.line), {local.span.line, local.span.col});
            if (!line) return frontend_error(FrontendError::OutOfMemory, local.span);
            rir::ValueId error_fields[] = {
                code.value(), msg.value(), file.value(), func.value(), line.value()};
            auto error_val = b.emit_struct_create(const_cast<rir::StructDef*>(error_struct_def),
                                                  error_fields,
                                                  5,
                                                  {local.span.line, local.span.col});
            if (!error_val) return frontend_error(FrontendError::OutOfMemory, local.span);
            rir::ValueId err_value = error_val.value();
            if (local.init.error_struct_index != 0xffffffffu) {
                if (local.init.error_struct_index >= mir.structs.len)
                    return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                auto* custom_struct_def =
                    const_cast<rir::StructDef*>(user_struct_defs[local.init.error_struct_index]);
                if (!custom_struct_def)
                    return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                rir::ValueId custom_fields[MirStruct::kMaxFields]{};
                bool field_set[MirStruct::kMaxFields]{};
                for (::safecpp::range_int<0> fi;
                     fi < range_int{mir.structs[local.init.error_struct_index].fields.len}.value();
                     ++fi) {
                    const auto& field =
                        mir.structs[local.init.error_struct_index].fields[fi.index()];
                    if (field.name.eq({"err", 3}) && field.is_error_type) {
                        custom_fields[fi.index()] = error_val.value();
                        field_set[fi.index()] = true;
                        break;
                    }
                }
                // Evaluate user fields in source order, then pack them into
                // the declaration-order ABI layout below.  This matters for
                // checked conversions and other observable initializers.
                for (::safecpp::range_int<0> ii; ii < range_int{local.init.field_inits.len}.value();
                     ++ii) {
                    const auto& init = local.init.field_inits[ii.index()];
                    i64 field_index = -1;
                    for (::safecpp::range_int<0> fi;
                         fi <
                         range_int{mir.structs[local.init.error_struct_index].fields.len}.value();
                         ++fi) {
                        if (mir.structs[local.init.error_struct_index].fields[fi.index()].name.eq(
                                init.name)) {
                            field_index = fi.value();
                            break;
                        }
                    }
                    if (field_index < 0)
                        return frontend_error(
                            FrontendError::UnsupportedSyntax, local.span, init.name);
                    const auto& field =
                        mir.structs[local.init.error_struct_index].fields[field_index];
                    if (field.name.eq({"err", 3}) && field.is_error_type) {
                        custom_fields[field_index] = error_val.value();
                        field_set[field_index] = true;
                        continue;
                    }
                    auto field_value = materialize_value(*init.value,
                                                         mir,
                                                         variant_infos,
                                                         tuple_infos,
                                                         tuple_info_count,
                                                         error_scalar_infos,
                                                         error_variant_infos,
                                                         error_struct_infos,
                                                         user_struct_defs,
                                                         b,
                                                         locals,
                                                         local_count,
                                                         local.span,
                                                         race_ctx);
                    if (!field_value) return core::make_unexpected(field_value.error());
                    custom_fields[field_index] = field_value.value();
                    field_set[field_index] = true;
                }
                for (::safecpp::range_int<0> fi;
                     fi < range_int{mir.structs[local.init.error_struct_index].fields.len}.value();
                     ++fi)
                    if (!field_set[fi.index()])
                        return frontend_error(
                            FrontendError::UnsupportedSyntax,
                            local.span,
                            mir.structs[local.init.error_struct_index].fields[fi.index()].name);
                auto custom_error =
                    b.emit_struct_create(custom_struct_def,
                                         custom_fields,
                                         mir.structs[local.init.error_struct_index].fields.len,
                                         {local.span.line, local.span.col});
                if (!custom_error) return frontend_error(FrontendError::OutOfMemory, local.span);
                auto custom_payload =
                    b.emit_opt_wrap(custom_error.value(), {local.span.line, local.span.col});
                if (!custom_payload) return frontend_error(FrontendError::OutOfMemory, local.span);
                payload = custom_payload.value();
                auto extracted_err = b.emit_struct_field(custom_error.value(),
                                                         error_field_name(),
                                                         err_info->error_type,
                                                         {local.span.line, local.span.col});
                if (!extracted_err) return frontend_error(FrontendError::OutOfMemory, local.span);
                err_value = extracted_err.value();
            }
            auto wrapped_err = b.emit_opt_wrap(err_value, {local.span.line, local.span.col});
            if (!wrapped_err) return frontend_error(FrontendError::OutOfMemory, local.span);
            err = wrapped_err.value();
            if (payload.id == 0) {
                auto nil_payload =
                    b.emit_opt_nil(err_info->payload_inner_type, {local.span.line, local.span.col});
                if (!nil_payload) return frontend_error(FrontendError::OutOfMemory, local.span);
                payload = nil_payload.value();
            }
        } else {
            auto nil_err = b.emit_opt_nil(err_info->error_type, {local.span.line, local.span.col});
            if (!nil_err) return frontend_error(FrontendError::OutOfMemory, local.span);
            err = nil_err.value();
            if (local.init.kind == MirValueKind::Nil) {
                auto nil_payload = b.emit_opt_nil(inner.value(), {local.span.line, local.span.col});
                if (!nil_payload) return frontend_error(FrontendError::OutOfMemory, local.span);
                payload = nil_payload.value();
            } else {
                auto init = materialize_value(local.init,
                                              mir,
                                              variant_infos,
                                              tuple_infos,
                                              tuple_info_count,
                                              error_scalar_infos,
                                              error_variant_infos,
                                              error_struct_infos,
                                              user_struct_defs,
                                              b,
                                              locals,
                                              local_count,
                                              local.span,
                                              race_ctx);
                if (!init) return core::make_unexpected(init.error());
                if (local.init.may_nil) {
                    payload = init.value();
                } else {
                    auto wrapped = b.emit_opt_wrap(init.value(), {local.span.line, local.span.col});
                    if (!wrapped) return frontend_error(FrontendError::OutOfMemory, local.span);
                    payload = wrapped.value();
                }
            }
        }

        rir::ValueId fields[] = {err, payload};
        auto created = b.emit_struct_create(
            err_info->struct_def, fields, 2, {local.span.line, local.span.col});
        if (!created) return frontend_error(FrontendError::OutOfMemory, local.span);
        return created.value();
    }
    if (!local.may_nil)
        return materialize_value(local.init,
                                 mir,
                                 variant_infos,
                                 tuple_infos,
                                 tuple_info_count,
                                 error_scalar_infos,
                                 error_variant_infos,
                                 error_struct_infos,
                                 user_struct_defs,
                                 b,
                                 locals,
                                 local_count,
                                 local.span,
                                 race_ctx);

    if (local_shape.type != MirTypeKind::Bool && !integer_bits(local_shape.type) &&
        local_shape.type != MirTypeKind::Str && local_shape.type != MirTypeKind::Variant &&
        local_shape.type != MirTypeKind::Struct && local_shape.type != MirTypeKind::Collected &&
        local_shape.type != MirTypeKind::IP)
        return frontend_error(FrontendError::UnsupportedSyntax, local.span);

    auto inner = make_inner_type(local_shape, local.span);
    if (!inner) return core::make_unexpected(inner.error());
    if (local.init.kind == MirValueKind::Nil) {
        auto nil = b.emit_opt_nil(inner.value(), {local.span.line, local.span.col});
        if (!nil) return frontend_error(FrontendError::OutOfMemory, local.span);
        return nil.value();
    }

    auto init = materialize_value(local.init,
                                  mir,
                                  variant_infos,
                                  tuple_infos,
                                  tuple_info_count,
                                  error_scalar_infos,
                                  error_variant_infos,
                                  error_struct_infos,
                                  user_struct_defs,
                                  b,
                                  locals,
                                  local_count,
                                  local.span,
                                  race_ctx);
    if (!init) return core::make_unexpected(init.error());
    if (local.init.may_nil) return init.value();

    auto wrapped = b.emit_opt_wrap(init.value(), {local.span.line, local.span.col});
    if (!wrapped) return frontend_error(FrontendError::OutOfMemory, local.span);
    return wrapped.value();
}

[[nodiscard]]
static FrontendResult<void> emit_term(const MirTerminator& term,
                                      const MirFunction& function,
                                      const MirModule& mir RUT_NOESCAPE,
                                      const VariantLoweringInfo* variant_infos,
                                      TupleLoweringInfo* tuple_infos,
                                      i64* tuple_info_count,
                                      ScalarErrorLowering& error_scalar_infos,
                                      ErrorLoweringInfo* error_variant_infos,
                                      ErrorLoweringInfo* error_struct_infos,
                                      const rir::StructDef* const* user_struct_defs,
                                      rir::Builder& b,
                                      rir::Function* fn,
                                      const rir::BlockId* block_ids,
                                      const rir::ValueId* locals,
                                      i64 local_count,
                                      RaceLoweringContext* race_ctx,
                                      rir::ValueId* race_aggregate_out) {
    if (local_count < 0 || local_count > range_constant<MirFunction::kMaxLocals>().value())
        return frontend_error(FrontendError::UnsupportedSyntax, term.span);
    if (term.commit_response_mutations) {
        using Effects = checked_index_range<MirTerminator::kMaxHeaders>;
        Effects effects;
        if (!Effects::try_make(function.response_commit_effects.len, &effects))
            return frontend_error(FrontendError::TooManyItems, term.span);
        for (const auto slot : effects) {
            const i64 index = function.response_commit_effects[slot.index()];
            if (index < 0 || index >= range_int{function.values.len}.value())
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            const auto& effect = function.values[index];
            if (effect.kind != MirValueKind::RespSetHeader &&
                effect.kind != MirValueKind::RespAddHeader &&
                effect.kind != MirValueKind::RespRemoveHeader)
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            auto emitted = materialize_value(effect,
                                             mir,
                                             variant_infos,
                                             tuple_infos,
                                             tuple_info_count,
                                             error_scalar_infos,
                                             error_variant_infos,
                                             error_struct_infos,
                                             user_struct_defs,
                                             b,
                                             locals,
                                             local_count,
                                             term.span,
                                             race_ctx);
            if (!emitted) return core::make_unexpected(emitted.error());
        }
    }
    if (term.kind == MirTerminatorKind::Jump) {
        if (term.then_block >= fn->block_count)
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        if (!b.emit_jmp(block_ids[term.then_block], {term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        return {};
    }
    if (term.kind == MirTerminatorKind::Branch) {
        rir::ValueId cond_id{};
        if (term.use_cmp) {
            const auto lhs_shape = resolved_shape(mir, term.lhs);
            const auto rhs_shape = resolved_shape(mir, term.rhs);
            auto lhs = materialize_value(term.lhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         term.span,
                                         race_ctx);
            if (!lhs) return core::make_unexpected(lhs.error());
            auto rhs = materialize_value(term.rhs,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         term.span,
                                         race_ctx);
            if (!rhs) return core::make_unexpected(rhs.error());
            if (term.lhs.kind == MirValueKind::Error &&
                term.lhs.error_variant_index != 0xffffffffu) {
                auto i32_ty_result = b.make_type(rir::TypeKind::I32);
                if (!i32_ty_result) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto* i32_ty = i32_ty_result.value();
                rir::ValueId rhs_tag = rhs.value();
                if (rhs_shape.type == MirTypeKind::Variant &&
                    rhs_shape.variant_index < mir.variants.len &&
                    variant_infos[rhs_shape.variant_index].struct_type != nullptr) {
                    auto rhs_tag_field = b.emit_struct_field(
                        rhs.value(), lit("tag"), i32_ty, {term.span.line, term.span.col});
                    if (!rhs_tag_field)
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    rhs_tag = rhs_tag_field.value();
                }
                auto cmp = b.emit_cmp(
                    rir::Opcode::CmpEq, lhs.value(), rhs_tag, {term.span.line, term.span.col});
                if (!cmp) return frontend_error(FrontendError::OutOfMemory, term.span);
                cond_id = cmp.value();
            } else if (term.lhs.may_error && term.lhs.error_variant_index != 0xffffffffu) {
                auto* err_info = error_info_for(lhs_shape,
                                                term.lhs.error_struct_index,
                                                error_scalar_infos,
                                                error_variant_infos,
                                                error_struct_infos);
                if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                auto err = b.emit_struct_field(lhs.value(),
                                               error_field_name(),
                                               err_info->error_opt_type,
                                               {term.span.line, term.span.col});
                if (!err) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto err_is_nil = b.emit_opt_is_nil(err.value(), {term.span.line, term.span.col});
                if (!err_is_nil) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto false_v = b.emit_const_bool(false, {term.span.line, term.span.col});
                if (!false_v) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto has_error = b.emit_cmp(rir::Opcode::CmpEq,
                                            err_is_nil.value(),
                                            false_v.value(),
                                            {term.span.line, term.span.col});
                if (!has_error) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto err_value = b.emit_opt_unwrap(
                    err.value(), err_info->error_type, {term.span.line, term.span.col});
                if (!err_value) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto i32_ty = b.make_type(rir::TypeKind::I32);
                if (!i32_ty) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto tag_value = b.emit_struct_field(err_value.value(),
                                                     error_code_field_name(),
                                                     i32_ty.value(),
                                                     {term.span.line, term.span.col});
                if (!tag_value) return frontend_error(FrontendError::OutOfMemory, term.span);
                rir::ValueId rhs_tag = rhs.value();
                if (rhs_shape.type == MirTypeKind::Variant &&
                    rhs_shape.variant_index < mir.variants.len &&
                    variant_infos[rhs_shape.variant_index].struct_type != nullptr) {
                    auto rhs_tag_field = b.emit_struct_field(
                        rhs.value(), lit("tag"), i32_ty.value(), {term.span.line, term.span.col});
                    if (!rhs_tag_field)
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    rhs_tag = rhs_tag_field.value();
                }
                auto cmp = b.emit_cmp(rir::Opcode::CmpEq,
                                      tag_value.value(),
                                      rhs_tag,
                                      {term.span.line, term.span.col});
                if (!cmp) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto cond = b.emit_select(has_error.value(),
                                          cmp.value(),
                                          false_v.value(),
                                          {term.span.line, term.span.col});
                if (!cond) return frontend_error(FrontendError::OutOfMemory, term.span);
                cond_id = cond.value();
            } else if (lhs_shape.type == MirTypeKind::Variant &&
                       lhs_shape.variant_index < mir.variants.len &&
                       variant_infos[lhs_shape.variant_index].struct_type != nullptr) {
                auto* i32_ty = b.make_type(rir::TypeKind::I32).value();
                auto lhs_tag = b.emit_struct_field(
                    lhs.value(), lit("tag"), i32_ty, {term.span.line, term.span.col});
                if (!lhs_tag) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto rhs_tag = b.emit_struct_field(
                    rhs.value(), lit("tag"), i32_ty, {term.span.line, term.span.col});
                if (!rhs_tag) return frontend_error(FrontendError::OutOfMemory, term.span);
                lhs = lhs_tag.value();
                rhs = rhs_tag.value();
                auto cmp = b.emit_cmp(
                    rir::Opcode::CmpEq, lhs.value(), rhs.value(), {term.span.line, term.span.col});
                if (!cmp) return frontend_error(FrontendError::OutOfMemory, term.span);
                cond_id = cmp.value();
            } else {
                auto cmp = b.emit_cmp(
                    rir::Opcode::CmpEq, lhs.value(), rhs.value(), {term.span.line, term.span.col});
                if (!cmp) return frontend_error(FrontendError::OutOfMemory, term.span);
                cond_id = cmp.value();
            }
        } else {
            auto cond = materialize_value(term.cond,
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          term.span,
                                          race_ctx);
            if (!cond) return core::make_unexpected(cond.error());
            if (term.cond.may_error) {
                const auto cond_shape = resolved_shape(mir, term.cond);
                auto* err_info = error_info_for(cond_shape,
                                                term.cond.error_struct_index,
                                                error_scalar_infos,
                                                error_variant_infos,
                                                error_struct_infos);
                if (!err_info) return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                auto err = b.emit_struct_field(cond.value(),
                                               error_field_name(),
                                               err_info->error_opt_type,
                                               {term.span.line, term.span.col});
                if (!err) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto err_is_nil = b.emit_opt_is_nil(err.value(), {term.span.line, term.span.col});
                if (!err_is_nil) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto payload = b.emit_struct_field(cond.value(),
                                                   error_payload_field_name(),
                                                   err_info->payload_opt_type,
                                                   {term.span.line, term.span.col});
                if (!payload) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto payload_block = b.create_block(fn, branch_cond_payload_label());
                if (!payload_block) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto error_block = b.create_block(fn, error_return_label());
                if (!error_block) return frontend_error(FrontendError::OutOfMemory, term.span);
                if (!b.emit_br(err_is_nil.value(),
                               payload_block.value(),
                               error_block.value(),
                               {term.span.line, term.span.col}))
                    return frontend_error(FrontendError::OutOfMemory, term.span);

                b.set_insert_point(fn, error_block.value());
                if (!b.emit_ret_status(500, {term.span.line, term.span.col}))
                    return frontend_error(FrontendError::OutOfMemory, term.span);

                b.set_insert_point(fn, payload_block.value());
                auto bool_ty = b.make_type(rir::TypeKind::Bool);
                if (!bool_ty) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto unwrapped = b.emit_opt_unwrap(
                    payload.value(), bool_ty.value(), {term.span.line, term.span.col});
                if (!unwrapped) return frontend_error(FrontendError::OutOfMemory, term.span);
                cond_id = unwrapped.value();
            } else {
                cond_id = cond.value();
            }
        }
        if (!b.emit_br(cond_id,
                       block_ids[term.then_block],
                       block_ids[term.else_block],
                       {term.span.line, term.span.col})) {
            return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        return {};
    }
    if (term.kind == MirTerminatorKind::ReturnStatus) {
        if (term.commit_response_mutations &&
            !b.emit_resp_commit_headers({term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        if (term.source_kind == MirTerminatorSourceKind::LocalRef) {
            if (range_int{term.local_ref_index}.value() >= local_count)
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            // Runtime-value status doesn't carry a body literal today
            // (source syntax is `return <local>`, no response()
            // builder form on this path). Body plumbing on that path
            // can follow when response(localVar) becomes valid.
            const auto code_id = locals[term.local_ref_index];
            if (!b.emit_ret_status(code_id, {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
            return {};
        }
        // Literal form: intern the body (if any) into the module table
        // and pack the 1-based idx into RetStatus's immediate. Empty /
        // missing body ⇒ idx = 0 ⇒ runtime uses default status-reason.
        u16 body_idx = 0;
        if (term.response_body_local_index != 0xffffffffu) {
            if (range_int{term.response_body_local_index}.value() >= local_count)
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            if (!b.emit_resp_body(locals[term.response_body_local_index],
                                  {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
            body_idx = 0xffffu;
        }
        if (term.response_body.ptr != nullptr && term.response_body.len.value() > 0) {
            body_idx = b.intern_response_body(term.response_body);
            if (body_idx == 0) {
                // intern returns 0 for both "table full" and "arena
                // OOM for the body-bytes copy". Distinguish here so
                // the diagnostic isn't misleading: if the count is
                // still under the cap, the arena must have failed.
                const auto err = b.mod->response_body_count < rir::Module::kMaxResponseBodies
                                     ? FrontendError::OutOfMemory
                                     : FrontendError::TooManyItems;
                return frontend_error(err, term.span);
            }
        }
        // Intern the header set (if any) into the module's flat pool
        // and pack its 1-based idx into the same RetStatus imm slot.
        // Missing kwarg ⇒ idx = 0 ⇒ runtime emits no custom headers.
        u16 headers_idx = 0;
        if (term.response_headers.len > 0) {
            headers_idx =
                b.intern_response_headers(&term.response_headers[0], term.response_headers.len);
            if (headers_idx == 0) {
                // Same failure disambiguation as intern_response_body:
                // distinguish "sets table full" or "pool full" from
                // "arena OOM mid-copy".
                const bool sets_full = b.mod->header_set_count >= rir::Module::kMaxHeaderSets;
                const bool pool_full = range_int{term.response_headers.len}.value() >
                                       (range_constant<rir::Module::kMaxHeaderPoolEntries>() -
                                        range_int{b.mod->header_pool_used})
                                           .value();
                const auto err = (sets_full || pool_full) ? FrontendError::TooManyItems
                                                          : FrontendError::OutOfMemory;
                return frontend_error(err, term.span);
            }
        }
        if (!b.emit_ret_status(
                term.status_code, {term.span.line, term.span.col}, body_idx, headers_idx))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        return {};
    }
    if (term.kind == MirTerminatorKind::Redirect) {
        if (term.commit_response_mutations || term.redirect_policy_id == 0 ||
            term.redirect_policy_id > mir.redirect_policies.len ||
            !redirect_policy_spec_valid(
                mir.redirect_policies[one_based_index(term.redirect_policy_id)]))
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        if (!b.emit_ret_redirect(term.redirect_policy_id, {term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        return {};
    }
    if (term.kind == MirTerminatorKind::ForwardUpstream) {
        if (term.upstream_index >= mir.upstreams.len ||
            (term.forward_load_balance.policy == LoadBalancePolicy::ConsistentHash &&
             !mir.upstreams[term.upstream_index].failover_mask.empty()))
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        u32 load_balance = 0;
        if (term.forward_load_balance.policy != LoadBalancePolicy::None) {
            range_int<0, kMaxForwardSites> previous;
            if (!previous.try_set(b.mod->forward_site_count))
                return frontend_error(FrontendError::TooManyItems, term.span);
            const auto site = previous + range_constant<1>();
            b.mod->forward_site_count = site.to<decltype(b.mod->forward_site_count)>();
            load_balance = site.scaled_by<256>().to<decltype(load_balance)>() |
                           u8(term.forward_load_balance.policy);
        }
        if (term.forward_response_read_timeout_seconds != 0 &&
            !response_read_timeout_seconds_valid(term.forward_response_read_timeout_seconds))
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        if (term.forward_response_read_timeout_seconds != 0 &&
            !response_read_deadline_request_policy_is_admitted_for_term(mir, fn->http_method, term))
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        if (!forward_response_buffering_mode_valid(term.forward_response_buffering))
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        if (term.forward_response_buffering != ForwardResponseBufferingMode::None) {
            if (!forward_response_buffering_uses_content_length_machinery(
                    term.forward_response_buffering) ||
                term.forward_response_read_timeout_seconds == 0 ||
                !complete_content_length_request_policy_is_admitted_for_term(fn->http_method,
                                                                             term) ||
                term.forward_response_policy_id == 0 || term.forward_failure_policy_id == 0 ||
                term.forward_timeout_failure_policy_id == 0 ||
                term.forward_response_policy_id > b.mod->response_policy_count ||
                term.forward_failure_policy_id > b.mod->failure_policy_count ||
                term.forward_timeout_failure_policy_id > b.mod->failure_policy_count ||
                !complete_content_length_buffering_policies_valid(
                    b.mod->response_policies[one_based_index(term.forward_response_policy_id)],
                    b.mod->failure_policies[one_based_index(term.forward_failure_policy_id)],
                    b.mod->failure_policies[one_based_index(
                        term.forward_timeout_failure_policy_id)]))
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        }
        if (term.forward_load_balance.policy == LoadBalancePolicy::ConsistentHash) {
            if (!term.forward_hash_value)
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            auto key = materialize_value(*term.forward_hash_value,
                                         mir,
                                         variant_infos,
                                         tuple_infos,
                                         tuple_info_count,
                                         error_scalar_infos,
                                         error_variant_infos,
                                         error_struct_infos,
                                         user_struct_defs,
                                         b,
                                         locals,
                                         local_count,
                                         term.span,
                                         race_ctx);
            auto seed = b.emit_const_str(term.forward_hash_seed, {term.span.line, term.span.col});
            if (!key) return core::make_unexpected(key.error());
            if (!seed ||
                !b.emit_req_set_hash(key.value(), seed.value(), {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        // forward(set_path: "..."): emit ReqSetPath(const-str) before the
        // terminator so the handler records the path override at runtime.
        if (term.forward_set_path.ptr != nullptr) {
            auto path = b.emit_const_str(term.forward_set_path, {term.span.line, term.span.col});
            if (!path || !b.emit_req_set_path(path.value(), {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        if (term.forward_path_value != nullptr) {
            auto path = materialize_value(*term.forward_path_value,
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          term.span,
                                          race_ctx);
            if (!path) return core::make_unexpected(path.error());
            if (!b.emit_req_set_path(path.value(), {term.span.line, term.span.col}, true))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        // ReqSetBody rewrites recv_buf eagerly, so publish response mutations
        // before it: a borrowed value such as resp.set("X", req.path) would
        // otherwise be committed after the bytes it points into shifted. Every
        // other forward keeps the later commit point below.
        const bool kSetBody =
            term.forward_set_body.ptr != nullptr || term.forward_body_value != nullptr;
        if (term.commit_response_mutations && kSetBody &&
            !b.emit_resp_commit_headers({term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        // forward(set_body: ...): emit ReqSetBody before the terminator. The
        // runtime helper replaces the buffered Content-Length body in place and
        // fails closed for chunked/partial requests.
        if (term.forward_set_body.ptr != nullptr) {
            auto body = b.emit_const_str(term.forward_set_body, {term.span.line, term.span.col});
            if (!body || !b.emit_req_set_body(body.value(), {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        if (term.forward_body_value != nullptr) {
            auto body = materialize_value(*term.forward_body_value,
                                          mir,
                                          variant_infos,
                                          tuple_infos,
                                          tuple_info_count,
                                          error_scalar_infos,
                                          error_variant_infos,
                                          error_struct_infos,
                                          user_struct_defs,
                                          b,
                                          locals,
                                          local_count,
                                          term.span,
                                          race_ctx);
            if (!body) return core::make_unexpected(body.error());
            if (!b.emit_req_set_body(body.value(), {term.span.line, term.span.col}, true))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        // forward(set_header: {...}): one ReqSetHeader(name, const-str value) per
        // entry before the terminator (name is the op immediate, value a register).
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < term.forward_set_headers.len; ++i) {
            const auto& kv = term.forward_set_headers[i.index()];
            auto val = b.emit_const_str(kv.value, {term.span.line, term.span.col});
            if (!val ||
                !b.emit_req_set_header(kv.key, val.value(), {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
        }
        const u16 upstream_id = mir.upstreams[term.upstream_index].id;
        auto upstream = b.emit_const_i32(upstream_id, {term.span.line, term.span.col});
        if (!upstream) return frontend_error(FrontendError::OutOfMemory, term.span);
        rir::ValueId policy = rir::kNoValue;
        if (term.forward_request_policy_id != 0) {
            auto p =
                b.emit_const_i32(term.forward_request_policy_id, {term.span.line, term.span.col});
            if (!p) return frontend_error(FrontendError::OutOfMemory, term.span);
            policy = p.value();
        }
        if (term.forward_failure_policy_id != 0 || term.forward_timeout_failure_policy_id != 0 ||
            term.forward_response_read_timeout_seconds != 0 ||
            term.forward_response_buffering != ForwardResponseBufferingMode::None) {
            if (term.forward_response_policy_id > b.mod->response_policy_count ||
                term.forward_failure_policy_id > b.mod->failure_policy_count ||
                term.forward_timeout_failure_policy_id > b.mod->failure_policy_count)
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            if (term.forward_failure_policy_id != 0 &&
                !forward_failure_policy_spec_valid(
                    b.mod->failure_policies[one_based_index(term.forward_failure_policy_id)]))
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            if (term.forward_timeout_failure_policy_id != 0 &&
                (term.forward_response_policy_id == 0 || term.forward_failure_policy_id == 0 ||
                 !forward_timeout_failure_policy_spec_valid(b.mod->failure_policies[one_based_index(
                     term.forward_timeout_failure_policy_id)])))
                return frontend_error(FrontendError::UnsupportedSyntax, term.span);
            u16 bundle_id = 0;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < b.mod->policy_bundle_count; ++i) {
                const auto& existing = b.mod->policy_bundles[i.index()];
                if (existing.response_policy_id == term.forward_response_policy_id &&
                    existing.failure_policy_id == term.forward_failure_policy_id &&
                    existing.timeout_failure_policy_id == term.forward_timeout_failure_policy_id &&
                    existing.response_read_timeout_seconds ==
                        term.forward_response_read_timeout_seconds &&
                    existing.response_buffering == term.forward_response_buffering) {
                    range_int<0, kMaxForwardFailurePolicies> id;
                    if (id.try_set(i.to<unsigned>()))
                        bundle_id = (id + range_constant<1>()).to<u16>();
                    break;
                }
            }
            if (bundle_id == 0) {
                range_int<0, kMaxForwardFailurePolicies> slot;
                if (!slot.try_set(b.mod->policy_bundle_count))
                    return frontend_error(FrontendError::TooManyItems, term.span);
                const auto next_count = slot + range_constant<1>();
                b.mod->policy_bundle_count = next_count.to<decltype(b.mod->policy_bundle_count)>();
                bundle_id = next_count.to<decltype(bundle_id)>();
                slot.at(b.mod->policy_bundles) = {term.forward_response_policy_id,
                                                  term.forward_failure_policy_id,
                                                  term.forward_timeout_failure_policy_id,
                                                  term.forward_response_read_timeout_seconds,
                                                  term.forward_response_buffering};
            }
            auto bundle = b.emit_const_i32(bundle_id, {term.span.line, term.span.col});
            if (!bundle) return frontend_error(FrontendError::OutOfMemory, term.span);
            if (policy == rir::kNoValue) {
                auto p0 = b.emit_const_i32(0, {term.span.line, term.span.col});
                if (!p0) return frontend_error(FrontendError::OutOfMemory, term.span);
                policy = p0.value();
            }
            u16 target_transform_id = 0;
            if (term.has_forward_target_transform) {
                auto transform =
                    intern_target_transform(*b.mod, term.forward_target_transform, term.span);
                if (!transform) return core::make_unexpected(transform.error());
                target_transform_id = transform.value();
            }
            if (term.commit_response_mutations && !kSetBody &&
                !b.emit_resp_commit_headers({term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
            if (target_transform_id != 0 &&
                !b.emit_req_set_target_transform(target_transform_id,
                                                 {term.span.line, term.span.col}))
                return frontend_error(FrontendError::OutOfMemory, term.span);
            if (term.forward_response_read_timeout_seconds != 0 ||
                term.forward_response_buffering != ForwardResponseBufferingMode::None) {
                if (fn == nullptr ||
                    !forward_preflight_mode_can_own_runtime_deadline(fn->forward_preflight_mode) ||
                    (fn->preflight_forward_policy_bundle_id != 0 &&
                     (fn->forward_preflight_mode !=
                          ForwardPreflightMode::AfterRequestFramingSelection ||
                      fn->preflight_forward_policy_bundle_id != bundle_id)))
                    return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                fn->preflight_forward_policy_bundle_id = bundle_id;
            }
            if (!b.emit_ret_forward_bundle(upstream.value(),
                                           policy,
                                           bundle.value(),
                                           {term.span.line, term.span.col},
                                           load_balance))
                return frontend_error(FrontendError::OutOfMemory, term.span);
            return {};
        }
        rir::ValueId response_policy = rir::kNoValue;
        if (term.forward_response_policy_id != 0) {
            if (policy == rir::kNoValue) {
                auto p0 = b.emit_const_i32(0, {term.span.line, term.span.col});
                if (!p0) return frontend_error(FrontendError::OutOfMemory, term.span);
                policy = p0.value();
            }
            auto p =
                b.emit_const_i32(term.forward_response_policy_id, {term.span.line, term.span.col});
            if (!p) return frontend_error(FrontendError::OutOfMemory, term.span);
            response_policy = p.value();
        }
        u16 target_transform_id = 0;
        if (term.has_forward_target_transform) {
            auto transform =
                intern_target_transform(*b.mod, term.forward_target_transform, term.span);
            if (!transform) return core::make_unexpected(transform.error());
            target_transform_id = transform.value();
        }
        if (term.commit_response_mutations && !kSetBody &&
            !b.emit_resp_commit_headers({term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        if (target_transform_id != 0 &&
            !b.emit_req_set_target_transform(target_transform_id, {term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        if (!b.emit_ret_forward(upstream.value(),
                                policy,
                                response_policy,
                                {term.span.line, term.span.col},
                                load_balance))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        return {};
    }
    if (term.kind == MirTerminatorKind::YieldTimer) {
        if (!b.emit_yield_event(yield_kind_abi(term.yield_event_kind),
                                term.yield_ms,
                                term.yield_next_state,
                                {term.span.line, term.span.col}))
            return frontend_error(FrontendError::OutOfMemory, term.span);
        return {};
    }
    if (term.kind == MirTerminatorKind::YieldHttpRace) {
        if (term.yield_wait_index >= range_int{function.waits.len}.value())
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        const auto& wait = function.waits[term.yield_wait_index];
        if (wait.kind != WaitKind::HttpRace || wait.arm_count != 2)
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        const rir::Type* race_result_type =
            race_ctx && race_ctx->result_type ? *race_ctx->result_type : nullptr;
        if (!race_result_type) {
            auto outcome_type = b.make_type(rir::TypeKind::I32);
            auto str_type = b.make_type(rir::TypeKind::Str);
            if (!outcome_type || !str_type)
                return frontend_error(FrontendError::OutOfMemory, term.span);
            auto reply_type = b.make_type(rir::TypeKind::Optional, str_type.value());
            if (!reply_type) return frontend_error(FrontendError::OutOfMemory, term.span);
            const rir::FieldDef fields[3] = {{lit_str("outcome"), outcome_type.value()},
                                             {lit_str("winner"), outcome_type.value()},
                                             {lit_str("reply"), reply_type.value()}};
            auto result_def = b.create_struct(lit_str("HttpRaceResult"), fields, 3);
            if (!result_def) return frontend_error(FrontendError::OutOfMemory, term.span);
            auto made_type = b.make_type(rir::TypeKind::Struct, nullptr, result_def.value());
            if (!made_type) return frontend_error(FrontendError::OutOfMemory, term.span);
            race_result_type = made_type.value();
            if (race_ctx && race_ctx->result_type) *race_ctx->result_type = race_result_type;
        }
        rir::ValueId operands[6]{};
        range_int<0, 7> operand_count;
        for (const auto arm : ::safecpp::checked_index_range<2>::constant<2>()) {
            if (wait.arms[arm.index()].kind == WaitArmKind::Timer) continue;
            const i64 ids[3] = {wait.arms[arm.index()].policy_value_index,
                                wait.arms[arm.index()].request_value_index,
                                wait.arms[arm.index()].timeout_value_index};
            for (const auto value : ::safecpp::checked_index_range<3>::constant<3>()) {
                if (ids[value.index()] >= range_int{function.values.len}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                auto materialized = materialize_value(function.values[ids[value.index()]],
                                                      mir,
                                                      variant_infos,
                                                      tuple_infos,
                                                      tuple_info_count,
                                                      error_scalar_infos,
                                                      error_variant_infos,
                                                      error_struct_infos,
                                                      user_struct_defs,
                                                      b,
                                                      locals,
                                                      local_count,
                                                      term.span,
                                                      race_ctx);
                if (!materialized) return core::make_unexpected(materialized.error());
                range_int<0, 6> slot;
                if (!slot.try_set(operand_count.value()))
                    return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                operand_count = slot + range_constant<1>();
                slot.at(operands) = materialized.value();
            }
        }
        if (operand_count != 6 && operand_count != 3)
            return frontend_error(FrontendError::UnsupportedSyntax, term.span);
        u8 timer_arm = 0xff;
        i64 timer_ms = 0;
        for (const auto arm : ::safecpp::checked_index_range<2>::constant<2>())
            if (wait.arms[arm.index()].kind == WaitArmKind::Timer) {
                if (!range_int{arm.value()}.to(&timer_arm))
                    return frontend_error(FrontendError::UnsupportedSyntax, term.span);
                timer_ms = wait.arms[arm.index()].payload;
            }
        auto race_result = b.emit_yield_http_race(race_result_type,
                                                  operands,
                                                  operand_count.value(),
                                                  timer_arm,
                                                  timer_ms,
                                                  term.yield_next_state,
                                                  {term.span.line, term.span.col});
        if (!race_result) return frontend_error(FrontendError::OutOfMemory, term.span);
        if (race_aggregate_out) *race_aggregate_out = race_result.value();
        return {};
    }
    return frontend_error(FrontendError::UnsupportedSyntax, term.span);
}

}  // namespace

bool FrontendRirModule::init(i64 func_cap, i64 struct_cap) {
    range_int<0, UINT32_MAX + 1LL> function_count, struct_count;
    if (!function_count.try_set(func_cap) || !struct_count.try_set(struct_cap)) return false;
    destroy();
    if (!arena.init(4096)) return false;
    module.name = source_name.len.value() != 0 ? source_name : lit("frontend.rut");
    module.arena = &arena;
    module.functions = arena.alloc_array<rir::Function>(function_count);
    if (!module.functions) {
        destroy();
        return false;
    }
    module.func_count = 0;
    module.func_cap = function_count.to<decltype(module.func_cap)>();
    module.struct_defs = arena.alloc_array<rir::StructDef*>(struct_count);
    if (!module.struct_defs) {
        destroy();
        return false;
    }
    module.struct_count = 0;
    module.struct_cap = struct_count.to<decltype(module.struct_cap)>();
    return true;
}

void FrontendRirModule::destroy() {
    arena.destroy();
    auto saved_source_name = source_name;
    module = rir::Module{};
    source_name = saved_source_name;
}

// MIR -> RIR trust boundary for forward-preflight timing. Keep this validator
// independent from HIR -> MIR so forged MIR cannot inherit authorization from
// an upstream marker.
[[nodiscard]] static bool mir_forward_preflight_lowering_shape_valid(
    const MirModule& module RUT_NOESCAPE, const MirFunction& function) {
    if (!forward_preflight_mode_valid(function.forward_preflight_mode)) return false;
    checked_index_range<MirFunction::kMaxBlocks> block_slots;
    if (!checked_index_range<MirFunction::kMaxBlocks>::try_make(function.blocks.len, &block_slots))
        return false;
    const MirTerminator* timeout_term = nullptr;
    range_int<0, MirFunction::kMaxBlocks + 1> timeout_count;
    for (const auto block_slot : block_slots) {
        const auto& term = function.blocks[block_slot.index()].term;
        if (term.forward_response_read_timeout_seconds == 0 &&
            term.forward_response_buffering == ForwardResponseBufferingMode::None)
            continue;
        const auto next_timeout_count = timeout_count + range_constant<1>();
        if (!timeout_count.try_set(next_timeout_count.value())) return false;
        if (timeout_term == nullptr) timeout_term = &term;
    }
    if (timeout_term == nullptr)
        return function.forward_preflight_mode == ForwardPreflightMode::None;
    const bool framing_selection =
        function.forward_preflight_mode == ForwardPreflightMode::AfterRequestFramingSelection;
    if (timeout_count != (framing_selection ? 2u : 1u)) return false;
    if (!response_read_deadline_request_policy_is_admitted_for_term(
            module, function.method, *timeout_term))
        return false;
    const bool common = function.locals.len == 0 && function.waits.len == 0 &&
                        !function.state_zero_enters_entry && !function.has_explicit_resume_blocks &&
                        function.rate_limit.count == 0 && function.throttle_down_bps == 0 &&
                        function.request_body_limit == 0 && function.http_cache_ttl == 0 &&
                        !function.is_timer;
    if (function.forward_preflight_mode == ForwardPreflightMode::EagerDirect) {
        const bool complete = forward_response_buffering_uses_content_length_machinery(
            timeout_term->forward_response_buffering);
        return common && function.blocks.len == 1 && function.values.len == 0 &&
               &function.blocks[0].term == timeout_term && function.blocks[0].effects.len == 0 &&
               timeout_term->kind == MirTerminatorKind::ForwardUpstream &&
               !timeout_term->has_forward_path() &&
               timeout_term->forward_load_balance.policy != LoadBalancePolicy::ConsistentHash &&
               timeout_term->forward_set_headers.len == 0 &&
               !timeout_term->has_forward_target_transform &&
               !timeout_term->commit_response_mutations &&
               (!complete || (complete_content_length_route_method_is_admitted(function.method) &&
                              complete_content_length_request_policy_is_admitted_for_term(
                                  function.method, *timeout_term)));
    }
    if (framing_selection) {
        const bool head_framing = function.method == kRouteMethodHead;
        const bool get_framing = function.method == kRouteMethodGet;
        if (!common || (!head_framing && !get_framing) || function.blocks.len != 3 ||
            function.values.len != 0)
            return false;
        const auto& entry = function.blocks[0];
        const auto& after_host = function.blocks[1].term;
        const auto& legacy = function.blocks[2].term;
        if (entry.effects.len != 0 || function.blocks[1].effects.len != 0 ||
            function.blocks[2].effects.len != 0 || entry.term.kind != MirTerminatorKind::Branch ||
            entry.term.then_block != 1 || entry.term.else_block != 2 ||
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
                       module, function.method, term) &&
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
    const auto& redirect = function.blocks[1].term;
    const auto& forward = function.blocks[2].term;
    const auto& cond = entry.term.cond;
    auto value_is_owned = [&](const MirValue* value) {
        if (value == nullptr) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < function.values.len; ++i) {
            if (value == &function.values[i.index()]) return true;
        }
        return false;
    };
    const bool owned = value_is_owned(cond.lhs) && value_is_owned(cond.rhs) && cond.lhs != cond.rhs;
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
    return entry.effects.len == 0 && function.blocks[1].effects.len == 0 &&
           function.blocks[2].effects.len == 0 && entry.term.kind == MirTerminatorKind::Branch &&
           entry.term.then_block == 1 && entry.term.else_block == 2 && owned &&
           cond.kind == MirValueKind::Eq && cond.type == MirTypeKind::Bool &&
           cond.lhs->kind == MirValueKind::ReqPathOnly && cond.lhs->type == MirTypeKind::Str &&
           cond.rhs->kind == MirValueKind::StrConst && cond.rhs->type == MirTypeKind::Str &&
           (cond.rhs->str_value.len.value() == 0 || cond.rhs->str_value.ptr != nullptr) &&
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
               module.redirect_policies[one_based_index(redirect.redirect_policy_id)]) &&
           &forward == timeout_term && forward.kind == MirTerminatorKind::ForwardUpstream &&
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
           complete_content_length_request_policy_is_admitted_for_term(function.method, forward) &&
           policy_bundle_valid;
}

constexpr auto kMirOperationDepthLimit = range_constant<128>();
using MirOperationDepth = range_int<0, kMirOperationDepthLimit.value() + 2>;

template <typename Predicate>
[[nodiscard]] static bool mir_has_operation(const MirValue& value,
                                            Predicate includes,
                                            MirOperationDepth depth = {}) {
    if (depth > kMirOperationDepthLimit.value()) return true;
    if (value.kind == MirValueKind::BoundValue) return false;
    if (includes(value)) return true;
    const auto next_depth = depth.min(kMirOperationDepthLimit) + range_constant<1>();
    if (value.lhs && mir_has_operation(*value.lhs, includes, next_depth)) return true;
    if (value.rhs && mir_has_operation(*value.rhs, includes, next_depth)) return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.args.len; ++i)
        if (value.args[i.index()] &&
            mir_has_operation(*value.args[i.index()], includes, next_depth))
            return true;
    for (::safecpp::range_int<0> i; i < range_int{value.field_inits.len}.value(); ++i) {
        auto field = value.field_inits[i.index()].value;
        if (field && mir_has_operation(*field, includes, next_depth)) return true;
    }
    return false;
}

[[nodiscard]] static bool mir_has_http_call(const MirValue& value) {
    return mir_has_operation(value, [](const MirValue& node) {
        if (node.kind == MirValueKind::HttpCallFanout) return true;
        return node.kind == MirValueKind::JsonOp &&
               ((node.int_value == range_int{u8(json::Op::HttpCall)}.value() ||
                 node.int_value == range_int{u8(json::Op::JwtIssueRs256Async)}.value() ||
                 node.int_value == range_int{u8(json::Op::JwtReissueRs256Async)}.value()) ||
                (node.int_value >= range_int{u8(json::Op::NetTcp)}.value() &&
                 node.int_value <= range_int{u8(json::Op::NetClose)}.value()) ||
                node.int_value == range_int{u8(json::Op::NetRelease)}.value());
    });
}

[[nodiscard]] static bool mir_has_timer_operation(const MirValue& value) {
    return mir_has_operation(value, [](const MirValue& node) {
        return node.kind == MirValueKind::TimerSchedule ||
               node.kind == MirValueKind::TimerHandleCancel ||
               node.kind == MirValueKind::TimerHandleReschedule;
    });
}

[[nodiscard]] static bool mir_has_checked_arithmetic(const MirValue& value) {
    return mir_has_operation(value, [](const MirValue& node) {
        if (node.checked_arithmetic && !node.checked_arithmetic_folded) return true;
        return !node.wrapping_arithmetic &&
               (node.kind == MirValueKind::Add || node.kind == MirValueKind::Sub ||
                node.kind == MirValueKind::Mul || node.kind == MirValueKind::Div ||
                node.kind == MirValueKind::Mod || node.kind == MirValueKind::IntegerCast);
    });
}

[[nodiscard]] static bool mir_value_uses_local(const MirValue& value, i64 ref_index) {
    return mir_has_operation(value, [ref_index](const MirValue& node) {
        return node.kind == MirValueKind::LocalRef &&
               range_int{node.local_index}.value() == ref_index;
    });
}

[[nodiscard]] static FrontendResult<void> lower_to_rir_impl(
    const MirModule& mir RUT_NOESCAPE,
    FrontendRirModule& out,
    bool internal_strict_local_response_propagation) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.functions.len; ++i)
        if (!mir.functions[i.index()].values.ok())
            return frontend_error(FrontendError::OutOfMemory);
    // Reserve space for user types, tuple carriers, and scalar error carriers.
    // A local can add its initializer shape, and each block has up to three
    // inline terminator values that need not have entries in function.values.
    i64 scalar_error_carrier_cap = mir.type_shapes.len;
    range_int<0, MirModule::kMaxFunctions + 1> fn_count;
    if (!fn_count.try_set(mir.functions.len)) return frontend_error(FrontendError::TooManyItems);
    const i64 function_count = fn_count.value();
    for (::safecpp::range_int<0> i; i < function_count; ++i) {
        i64 local_slots = 0;
        i64 terminator_slots = 0;
        if (mul_overflow(mir.functions[i.index()].locals.len, 2, &local_slots) ||
            mul_overflow(mir.functions[i.index()].blocks.len, 3, &terminator_slots) ||
            !try_add_to(&scalar_error_carrier_cap, mir.functions[i.index()].values.len) ||
            !try_add_to(&scalar_error_carrier_cap, local_slots) ||
            !try_add_to(&scalar_error_carrier_cap, terminator_slots) ||
            !try_add_to(&scalar_error_carrier_cap, 1))
            return frontend_error(FrontendError::TooManyItems);
    }
    i64 variant_carrier_cap = 0;
    i64 user_struct_carrier_cap = 0;
    if (mul_overflow(mir.variants.len, 2, &variant_carrier_cap) ||
        mul_overflow(mir.structs.len, 2, &user_struct_carrier_cap))
        return frontend_error(FrontendError::TooManyItems);
    i64 struct_cap_value = scalar_error_carrier_cap;
    if (!try_add_to(&struct_cap_value, variant_carrier_cap) ||
        !try_add_to(&struct_cap_value, user_struct_carrier_cap) ||
        !try_add_to(&struct_cap_value, 64) || !try_add_to(&struct_cap_value, 8))
        return frontend_error(FrontendError::TooManyItems);
    range_int<0, 0x1'0000'0000LL> struct_cap;
    if (!struct_cap.try_set(struct_cap_value)) return frontend_error(FrontendError::TooManyItems);
    using FuncCap = decltype(out.module.func_count);
    const auto init_func_cap =
        fn_count.value() == 0 ? range_constant<1>().to<FuncCap>() : fn_count.to<FuncCap>();
    if (!out.init(init_func_cap, struct_cap.value()))
        return frontend_error(FrontendError::OutOfMemory);

    rir::Builder b{};
    b.init(&out.module);

    // Carry upstream declarations (name + optional address) verbatim
    // into the RIR module so a compile→config helper can translate
    // them into RouteConfig::add_upstream calls without re-parsing.
    // Names must be copied into the RIR arena — MIR's name Str points
    // at the caller's (possibly transient) source buffer; when that
    // goes away before populate_route_config runs, the pointer would
    // dangle. Response bodies and header sets already do this copy
    // via intern_response_body / intern_response_headers.
    if (mir.upstreams.len > rir::Module::kMaxUpstreams) {
        return frontend_error(FrontendError::TooManyItems,
                              mir.upstreams.len > 0 ? mir.upstreams[0].span : Span{});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.upstreams.len; ++i) {
        const auto& source_upstream = mir.upstreams[i.index()];
        range_int<0, kMaxStaticBackends> extra_count;
        if (!extra_count.try_set(source_upstream.extra_count) ||
            range_int{source_upstream.weight_count} > kMaxStaticBackends ||
            (!source_upstream.has_address &&
             (source_upstream.extra_count || !source_upstream.failover_mask.empty())) ||
            (source_upstream.weight_count &&
             (!source_upstream.has_address || range_int{source_upstream.weight_count} !=
                                                  (extra_count + range_constant<1>()).value())))
            return frontend_error(FrontendError::UnsupportedSyntax, source_upstream.span);
        const Str src_name = source_upstream.name;
        char* name_buf = nullptr;
        if (src_name.len.value() > 0) {
            name_buf = alloc_string_bytes(*out.module.arena, src_name);
            if (!name_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.upstreams[i.index()].span);
            for (::safecpp::range_int<0> k; k < src_name.len.value(); ++k)
                name_buf[k.index()] = src_name.ptr[k.index()];
        }
        out.module.upstreams[i.index()].name = {name_buf, src_name.len.value()};
        out.module.upstreams[i.index()].has_address = mir.upstreams[i.index()].has_address;
        out.module.upstreams[i.index()].ip = mir.upstreams[i.index()].ip;
        out.module.upstreams[i.index()].port = mir.upstreams[i.index()].port;
        const Str dns_host = mir.upstreams[i.index()].dns_host;
        if (dns_host.len.value() != 0) {
            char* copy = alloc_string_bytes(*out.module.arena, dns_host);
            if (!copy)
                return frontend_error(FrontendError::OutOfMemory, mir.upstreams[i.index()].span);
            for (::safecpp::range_int<0> k; k < dns_host.len.value(); ++k)
                copy[k.index()] = dns_host.ptr[k.index()];
            out.module.upstreams[i.index()].dns_host = {copy, dns_host.len.value()};
        }
        out.module.upstreams[i.index()].extra_count = mir.upstreams[i.index()].extra_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < mir.upstreams[i.index()].extra_count;
             ++b) {
            out.module.upstreams[i.index()].extra_ips[b.index()] =
                mir.upstreams[i.index()].extra_ips[b.index()];
            out.module.upstreams[i.index()].extra_ports[b.index()] =
                mir.upstreams[i.index()].extra_ports[b.index()];
        }
        // Active health-check config. hc_path is copied into arena memory (like
        // name) so the RIR module owns it independently of the AST/HIR/MIR.
        out.module.upstreams[i.index()].tls = mir.upstreams[i.index()].tls;
        out.module.upstreams[i.index()].http2 = mir.upstreams[i.index()].http2;
        out.module.upstreams[i.index()].hc_enabled = mir.upstreams[i.index()].hc_enabled;
        out.module.upstreams[i.index()].hc_headers = mir.upstreams[i.index()].hc_headers;
        const Str src_hc_sni = mir.upstreams[i.index()].hc_https_sni;
        char* hc_sni_buf = nullptr;
        if (src_hc_sni.len.value()) {
            hc_sni_buf = alloc_string_bytes(*out.module.arena, src_hc_sni);
            if (!hc_sni_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.upstreams[i.index()].span);
            for (::safecpp::range_int<0> k; k < src_hc_sni.len.value(); ++k)
                hc_sni_buf[k.index()] = src_hc_sni.ptr[k.index()];
        }
        out.module.upstreams[i.index()].hc_https_sni = {hc_sni_buf, src_hc_sni.len.value()};
        const Str src_hc_host = mir.upstreams[i.index()].hc_host;
        char* hc_host_buf = nullptr;
        if (src_hc_host.len.value() > 0) {
            hc_host_buf = alloc_string_bytes(*out.module.arena, src_hc_host);
            if (!hc_host_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.upstreams[i.index()].span);
            for (::safecpp::range_int<0> k; k < src_hc_host.len.value(); ++k)
                hc_host_buf[k.index()] = src_hc_host.ptr[k.index()];
        }
        out.module.upstreams[i.index()].hc_host = {hc_host_buf, src_hc_host.len.value()};
        const Str src_hc_path = mir.upstreams[i.index()].hc_path;
        char* hc_path_buf = nullptr;
        if (src_hc_path.len.value() > 0) {
            hc_path_buf = alloc_string_bytes(*out.module.arena, src_hc_path);
            if (!hc_path_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.upstreams[i.index()].span);
            for (::safecpp::range_int<0> k; k < src_hc_path.len.value(); ++k)
                hc_path_buf[k.index()] = src_hc_path.ptr[k.index()];
        }
        out.module.upstreams[i.index()].hc_path = {hc_path_buf, src_hc_path.len.value()};
        out.module.upstreams[i.index()].hc_interval_ms = mir.upstreams[i.index()].hc_interval_ms;
        out.module.upstreams[i.index()].hc_unhealthy_interval_ms =
            mir.upstreams[i.index()].hc_unhealthy_interval_ms;
        out.module.upstreams[i.index()].hc_concurrency = mir.upstreams[i.index()].hc_concurrency;
        out.module.upstreams[i.index()].hc_expected_status =
            mir.upstreams[i.index()].hc_expected_status;
        out.module.upstreams[i.index()].hc_healthy_statuses =
            mir.upstreams[i.index()].hc_healthy_statuses;
        out.module.upstreams[i.index()].hc_unhealthy_statuses =
            mir.upstreams[i.index()].hc_unhealthy_statuses;
        out.module.upstreams[i.index()].hc_thresholds = mir.upstreams[i.index()].hc_thresholds;
        out.module.upstreams[i.index()].passive_health = mir.upstreams[i.index()].passive_health;
        out.module.upstreams[i.index()].hc_require_initial_success =
            mir.upstreams[i.index()].hc_require_initial_success;
        out.module.upstreams[i.index()].hc_type = mir.upstreams[i.index()].hc_type;
        out.module.upstreams[i.index()].hc_timeout_ms = mir.upstreams[i.index()].hc_timeout_ms;
        out.module.upstreams[i.index()].failover_mask = mir.upstreams[i.index()].failover_mask;
        out.module.upstreams[i.index()].minimum_healthy_weight_percent =
            mir.upstreams[i.index()].minimum_healthy_weight_percent;
        out.module.upstreams[i.index()].connect_attempts =
            mir.upstreams[i.index()].connect_attempts;
        out.module.upstreams[i.index()].connect_timeout_seconds =
            mir.upstreams[i.index()].connect_timeout_seconds;
        out.module.upstreams[i.index()].response_header_timeout_seconds =
            mir.upstreams[i.index()].response_header_timeout_seconds;
        out.module.upstreams[i.index()].response_body_idle_timeout_seconds =
            mir.upstreams[i.index()].response_body_idle_timeout_seconds;
        out.module.upstreams[i.index()].write_timeout_seconds =
            mir.upstreams[i.index()].write_timeout_seconds;
        out.module.upstreams[i.index()].weight_count = mir.upstreams[i.index()].weight_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < mir.upstreams[i.index()].weight_count;
             ++b)
            out.module.upstreams[i.index()].backend_weights[b.index()] =
                mir.upstreams[i.index()].backend_weights[b.index()];
    }
    out.module.upstream_count = mir.upstreams.len;

    // Copy validated response-policy metadata into the RIR arena. The
    // compiler's source/HIR/MIR storage may be temporary; the RIR module is
    // the owner that survives until RouteConfig activation.
    if (mir.response_policies.len > kMaxResponsePolicies)
        return frontend_error(FrontendError::TooManyItems, {});
    auto copy_policy_str = [&](Str src, Str& dst) {
        if (src.len.value() > 0 && src.ptr == nullptr) return false;
        char* buf = nullptr;
        if (src.len.value() > 0) {
            buf = alloc_string_bytes(*out.module.arena, src);
            if (!buf) return false;
            for (::safecpp::range_int<0> k; k < src.len.value(); ++k)
                buf[k.index()] = src.ptr[k.index()];
        }
        dst = {buf, src.len.value()};
        return true;
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.response_policies.len; ++i) {
        const auto& src = mir.response_policies[i.index()];
        if (!response_policy_spec_valid(src))
            return frontend_error(FrontendError::UnsupportedSyntax);
        auto& dst = out.module.response_policies[i.index()];
        dst.version = src.version;
        dst.framing = src.framing;
        dst.connection = src.connection;
        dst.date = src.date;
        dst.head_mode = src.head_mode;
        dst.header_order = src.header_order;
        dst.header_names = src.header_names;
        dst.connection_header = src.connection_header;
        dst.status_reason = src.status_reason;
        if (!copy_policy_str(src.server, dst.server))
            return frontend_error(FrontendError::OutOfMemory);
        dst.hide_header_count = src.hide_header_count;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> h; h < src.hide_header_count; ++h) {
            if (!copy_policy_str(src.hide_headers[h.index()], dst.hide_headers[h.index()]))
                return frontend_error(FrontendError::OutOfMemory);
        }
    }
    out.module.response_policy_count = mir.response_policies.len;

    if (mir.failure_policies.len > kMaxForwardFailurePolicies)
        return frontend_error(FrontendError::TooManyItems);
    auto copy_failure_str = [&](Str src, Str& dst) {
        if (src.len.value() > 0 && src.ptr == nullptr) return false;
        char* buf = nullptr;
        if (src.len.value() > 0) {
            buf = alloc_string_bytes(*out.module.arena, src);
            if (!buf) return false;
            for (::safecpp::range_int<0> k; k < src.len.value(); ++k)
                buf[k.index()] = src.ptr[k.index()];
        }
        dst = {buf, src.len.value()};
        return true;
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.failure_policies.len; ++i) {
        const auto& src = mir.failure_policies[i.index()];
        if (!forward_failure_policy_table_spec_valid(src))
            return frontend_error(FrontendError::UnsupportedSyntax);
        auto& dst = out.module.failure_policies[i.index()];
        dst.version = src.version;
        dst.status_code = src.status_code;
        dst.date = src.date;
        dst.connection = src.connection;
        dst.head_mode = src.head_mode;
        dst.header_order = src.header_order;
        if (!copy_failure_str(src.reason, dst.reason) ||
            !copy_failure_str(src.content_type, dst.content_type) ||
            !copy_failure_str(src.server, dst.server) || !copy_failure_str(src.body, dst.body))
            return frontend_error(FrontendError::OutOfMemory);
    }
    out.module.failure_policy_count = mir.failure_policies.len;

    const bool strict_table_valid =
        internal_strict_local_response_propagation
            ? strict_local_response_source_table_valid_for_internal_propagation(
                  mir.strict_local_response_policies.data,
                  mir.strict_local_response_policies.len,
                  mir.pre_route_policy_ids,
                  mir.unmatched_policy_ids,
                  mir.exact_strict_local_response_bindings.data,
                  mir.exact_strict_local_response_bindings.len,
                  kMaxExactStrictLocalResponseBindings)
            : strict_local_response_source_table_valid(
                  mir.strict_local_response_policies.data,
                  mir.strict_local_response_policies.len,
                  mir.pre_route_policy_ids,
                  mir.unmatched_policy_ids,
                  mir.exact_strict_local_response_bindings.data,
                  mir.exact_strict_local_response_bindings.len,
                  kMaxExactStrictLocalResponseBindings);
    if (!strict_table_valid) return frontend_error(FrontendError::UnsupportedSyntax);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.strict_local_response_policies.len;
         ++i) {
        const auto& src = mir.strict_local_response_policies[i.index()];
        auto& dst = out.module.strict_local_response_policies[i.index()];
        dst.version = src.version;
        dst.reserved0 = src.reserved0;
        dst.status_code = src.status_code;
        dst.date = src.date;
        dst.connection = src.connection;
        dst.head_mode = src.head_mode;
        dst.header_order = src.header_order;
        if (!copy_policy_str(src.reason, dst.reason) ||
            !copy_policy_str(src.content_type, dst.content_type) ||
            !copy_policy_str(src.server, dst.server) || !copy_policy_str(src.body, dst.body))
            return frontend_error(FrontendError::OutOfMemory);
    }
    out.module.strict_local_response_policy_count = mir.strict_local_response_policies.len;
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
         i < kStrictLocalResponseMethodSlots;
         ++i) {
        out.module.pre_route_policy_ids[i.index()] = mir.pre_route_policy_ids[i.index()];
        out.module.unmatched_policy_ids[i.index()] = mir.unmatched_policy_ids[i.index()];
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < mir.exact_strict_local_response_bindings.len;
         ++i)
        out.module.exact_strict_local_response_bindings[i.index()] =
            mir.exact_strict_local_response_bindings[i.index()];
    out.module.exact_strict_local_response_binding_count =
        mir.exact_strict_local_response_bindings.len;

    if (mir.redirect_policies.len > kMaxRedirectPolicies)
        return frontend_error(FrontendError::TooManyItems);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.redirect_policies.len; ++i) {
        const auto& src = mir.redirect_policies[i.index()];
        if (!redirect_policy_spec_valid(src))
            return frontend_error(FrontendError::UnsupportedSyntax);
        auto& dst = out.module.redirect_policies[i.index()];
        dst = src;
        auto copy_redirect_str = [&](Str value, Str& out_str) {
            if (value.len.value() > 0 && value.ptr == nullptr) return false;
            char* ptr = nullptr;
            if (value.len.value() > 0) {
                ptr = alloc_string_bytes(*out.module.arena, value);
                if (!ptr) return false;
                for (::safecpp::range_int<0> j; j < value.len.value(); ++j)
                    ptr[j.index()] = value.ptr[j.index()];
            }
            out_str = {ptr, value.len.value()};
            return true;
        };
        if (!copy_redirect_str(src.reason, dst.reason) ||
            !copy_redirect_str(src.server, dst.server) ||
            !copy_redirect_str(src.content_type, dst.content_type) ||
            !copy_redirect_str(src.static_authority, dst.static_authority) ||
            !copy_redirect_str(src.target_path, dst.target_path) ||
            !copy_redirect_str(src.body, dst.body))
            return frontend_error(FrontendError::OutOfMemory);
    }
    out.module.redirect_policy_count = mir.redirect_policies.len;

    // Cache instance descriptors, names arena-copied like upstream names.
    if (mir.caches.len > rir::Module::kMaxCacheInstances) {
        return frontend_error(FrontendError::TooManyItems,
                              mir.caches.len > 0 ? mir.caches[0].span : Span{});
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mir.caches.len; ++i) {
        const Str src_name = mir.caches[i.index()].name;
        char* name_buf = nullptr;
        if (src_name.len.value() > 0) {
            name_buf = alloc_string_bytes(*out.module.arena, src_name);
            if (!name_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.caches[i.index()].span);
            for (::safecpp::range_int<0> k; k < src_name.len.value(); ++k)
                name_buf[k.index()] = src_name.ptr[k.index()];
        }
        out.module.cache_instances[i.index()].name = {name_buf, src_name.len.value()};
        out.module.cache_instances[i.index()].capacity = mir.caches[i.index()].capacity;
    }
    out.module.cache_instance_count = mir.caches.len;

    using HashCount = range_int<0, rir::Module::kMaxHashInstances + 1>;
    using HashSlot = range_int<0, rir::Module::kMaxHashInstances>;
    HashCount hash_count;
    if (!hash_count.try_set(mir.hashes.len)) {
        return frontend_error(FrontendError::TooManyItems,
                              mir.hashes.len > 0 ? mir.hashes[0].span : Span{});
    }
    for (HashCount i; i < hash_count.value(); ++i) {
        HashSlot slot;
        if (!slot.try_set(i.value())) break;
        const auto& src = mir.hashes[slot.index()];
        const Str src_name = src.name;
        char* name_buf = nullptr;
        if (src_name.len.value() > 0) {
            name_buf = alloc_string_bytes(*out.module.arena, src_name);
            if (!name_buf) return frontend_error(FrontendError::OutOfMemory, src.span);
            range_int<0, kI64ExclusiveEnd> name_len;
            if (!name_len.try_set(src_name.len.value()))
                return frontend_error(FrontendError::TooManyItems, src.span);
            for (range_int<0, kI64ExclusiveEnd> k; k < name_len.value(); ++k)
                name_buf[k.index()] = src_name.ptr[k.index()];
        }
        auto& dst = slot.at(out.module.hash_instances);
        dst.name = {name_buf, src_name.len.value()};
        dst.key_kind = src.key_kind;
        dst.capacity = src.capacity;
        dst.max_key_bytes = src.max_key_bytes;
    }
    out.module.hash_instance_count = mir.hashes.len;

    using GaugeCount = range_int<0, rir::Module::kMaxGaugeInstances + 1>;
    using GaugeSlot = range_int<0, rir::Module::kMaxGaugeInstances>;
    GaugeCount gauge_count;
    if (!gauge_count.try_set(mir.gauges.len)) {
        return frontend_error(FrontendError::TooManyItems,
                              mir.gauges.len > 0 ? mir.gauges[0].span : Span{});
    }
    for (GaugeCount i; i.value() < gauge_count.value(); ++i) {
        GaugeSlot slot;
        if (!slot.try_set(i.value())) return frontend_error(FrontendError::TooManyItems, Span{});
        const Str src_name = mir.gauges[slot.index()].name;
        char* name_buf = nullptr;
        if (src_name.len.value() > 0) {
            name_buf = alloc_string_bytes(*out.module.arena, src_name);
            if (!name_buf)
                return frontend_error(FrontendError::OutOfMemory, mir.gauges[slot.index()].span);
            for (range_int<0, __int128_t{INT64_MAX} + 1> k; k.value() < src_name.len.value(); ++k)
                name_buf[k.index()] = src_name.ptr[k.index()];
        }
        slot.at(out.module.gauge_instances).name = {name_buf, src_name.len.value()};
        slot.at(out.module.gauge_instances).capacity = mir.gauges[slot.index()].capacity;
    }
    out.module.gauge_instance_count = gauge_count.value();

    range_int<0, rir::Module::kMaxSetInstances + 1> set_count;
    if (!set_count.try_set(mir.sets.len)) {
        return frontend_error(FrontendError::TooManyItems,
                              mir.sets.len > 0 ? mir.sets[0].span : Span{});
    }
    for (range_int<0, rir::Module::kMaxSetInstances + 1> i; i < set_count.value(); ++i) {
        range_int<0, rir::Module::kMaxSetInstances> slot;
        if (!slot.try_set(i.value())) break;
        const auto& src_set = mir.sets[slot.index()];
        const Str src_name = src_set.name;
        char* name_buf = nullptr;
        if (src_name.len.value() > 0) {
            name_buf = alloc_string_bytes(*out.module.arena, src_name);
            if (!name_buf) return frontend_error(FrontendError::OutOfMemory, src_set.span);
            range_int<0, kI64ExclusiveEnd> name_len;
            if (!name_len.try_set(src_name.len.value()))
                return frontend_error(FrontendError::TooManyItems, src_set.span);
            for (range_int<0, kI64ExclusiveEnd> k; k < name_len.value(); ++k)
                name_buf[k.index()] = src_name.ptr[k.index()];
        }
        auto& dst = slot.at(out.module.set_instances);
        dst.name = {name_buf, src_name.len.value()};
        dst.kind = src_set.kind;
        dst.capacity = src_set.capacity;
    }
    out.module.set_instance_count = set_count.to<decltype(out.module.set_instance_count)>();

    VariantLoweringInfo variant_infos[MirModule::kMaxVariants]{};
    TupleLoweringInfo tuple_infos[64]{};
    i64 tuple_info_count = 0;
    ScalarErrorLowering error_scalar_infos{};
    error_scalar_infos.builder = &b;
    ErrorLoweringInfo error_variant_infos[MirModule::kMaxVariants]{};
    ErrorLoweringInfo error_struct_infos[MirModule::kMaxStructs]{};
    const rir::StructDef* user_struct_defs[MirModule::kMaxStructs]{};

    auto i32_ty = b.make_type(rir::TypeKind::I32);
    if (!i32_ty) return frontend_error(FrontendError::OutOfMemory);
    auto str_ty = b.make_type(rir::TypeKind::Str);
    if (!str_ty) return frontend_error(FrontendError::OutOfMemory);
    rir::FieldDef error_fields[5] = {
        {error_code_field_name(), i32_ty.value()},
        {error_msg_field_name(), str_ty.value()},
        {error_file_field_name(), str_ty.value()},
        {error_func_field_name(), str_ty.value()},
        {error_line_field_name(), i32_ty.value()},
    };
    auto error_struct_def = b.create_struct(lit("Error"), error_fields, 5);
    if (!error_struct_def) return frontend_error(FrontendError::OutOfMemory);
    auto error_struct_ty = b.make_type(rir::TypeKind::Struct, nullptr, error_struct_def.value());
    if (!error_struct_ty) return frontend_error(FrontendError::OutOfMemory);

    bool variant_has_tuple_payload[MirModule::kMaxVariants]{};
    bool variant_has_variant_payload[MirModule::kMaxVariants]{};
    bool variant_has_struct_payload[MirModule::kMaxVariants]{};
    bool variant_built[MirModule::kMaxVariants]{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> vi; vi < mir.variants.len; ++vi) {
        const bool unresolved_generic_instance =
            !instance_fully_concrete(mir,
                                     mir.variants[vi.index()].instance_type_arg_count,
                                     mir.variants[vi.index()].instance_type_args,
                                     mir.variants[vi.index()].instance_shape_indices);
        if (is_open_generic_variant_decl(mir.variants[vi.index()])) {
            variant_built[vi.index()] = true;
            continue;
        }
        if (unresolved_generic_instance) {
            variant_built[vi.index()] = true;
            continue;
        }
        bool has_tuple_payload = false;
        bool has_variant_payload = false;
        bool has_struct_payload = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ci; ci < mir.variants[vi.index()].cases.len;
             ++ci) {
            const auto payload_shape =
                resolved_shape(mir, mir.variants[vi.index()].cases[ci.index()]);
            if (!mir.variants[vi.index()].cases[ci.index()].has_payload) continue;
            if (payload_shape.type == MirTypeKind::Tuple) {
                if (!has_tuple_payload) {
                    has_tuple_payload = true;
                    variant_infos[vi.index()].payload_shape_index =
                        mir.variants[vi.index()].cases[ci.index()].payload_shape_index;
                    variant_infos[vi.index()].payload_tuple_len = payload_shape.tuple_len;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ti; ti < payload_shape.tuple_len;
                         ++ti) {
                        variant_infos[vi.index()].payload_tuple_types[ti.index()] =
                            payload_shape.tuple_types[ti.index()];
                        variant_infos[vi.index()].payload_tuple_variant_indices[ti.index()] =
                            payload_shape.tuple_variant_indices[ti.index()];
                        variant_infos[vi.index()].payload_tuple_struct_indices[ti.index()] =
                            payload_shape.tuple_struct_indices[ti.index()];
                    }
                } else if (!same_tuple_shape(variant_infos[vi.index()],
                                             payload_shape.tuple_len,
                                             payload_shape.tuple_types,
                                             payload_shape.tuple_variant_indices,
                                             payload_shape.tuple_struct_indices)) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.variants[vi.index()].span);
                }
            } else if (payload_shape.type == MirTypeKind::Variant) {
                if (!has_variant_payload) {
                    has_variant_payload = true;
                    variant_infos[vi.index()].payload_shape_index =
                        mir.variants[vi.index()].cases[ci.index()].payload_shape_index;
                    variant_infos[vi.index()].payload_variant_index = payload_shape.variant_index;
                } else if (variant_infos[vi.index()].payload_variant_index !=
                           payload_shape.variant_index) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.variants[vi.index()].span);
                }
            } else if (payload_shape.type == MirTypeKind::Struct) {
                if (!has_struct_payload) {
                    has_struct_payload = true;
                    variant_infos[vi.index()].payload_shape_index =
                        mir.variants[vi.index()].cases[ci.index()].payload_shape_index;
                    variant_infos[vi.index()].payload_struct_index = payload_shape.struct_index;
                } else if (variant_infos[vi.index()].payload_struct_index !=
                           payload_shape.struct_index) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.variants[vi.index()].span);
                }
            }
        }
        variant_has_tuple_payload[vi.index()] = has_tuple_payload;
        variant_has_variant_payload[vi.index()] = has_variant_payload;
        variant_has_struct_payload[vi.index()] = has_struct_payload;
    }

    bool struct_built[MirModule::kMaxStructs]{};
    auto build_user_struct = [&](i64 si) -> FrontendResult<bool> {
        range_int<0, range_constant<MirModule::kMaxStructs>().value()> index;
        if (!index.try_set(si) || si >= range_int{mir.structs.len}.value()) return false;
        if (struct_built[index.index()]) return true;
        if (!instance_fully_concrete(mir,
                                     mir.structs[index.index()].instance_type_arg_count,
                                     mir.structs[index.index()].instance_type_args,
                                     mir.structs[index.index()].instance_shape_indices)) {
            struct_built[index.index()] = true;
            return true;
        }
        if (is_open_generic_struct_decl(mir.structs[index.index()])) {
            struct_built[index.index()] = true;
            return true;
        }
        rir::FieldDef fields[MirStruct::kMaxFields]{};
        for (::safecpp::range_int<0> fi;
             fi < range_int{mir.structs[index.index()].fields.len}.value();
             ++fi) {
            const auto& field = mir.structs[index.index()].fields[fi.index()];
            const rir::Type* field_ty = nullptr;
            if (field.is_error_type) {
                field_ty = error_struct_ty.value();
            } else {
                const auto field_shape = resolved_shape(mir, field);
                if (field_shape.type == MirTypeKind::Bool) {
                    auto ty = b.make_type(rir::TypeKind::Bool);
                    if (!ty)
                        return frontend_error(FrontendError::OutOfMemory,
                                              mir.structs[index.index()].span);
                    field_ty = ty.value();
                } else if (integer_bits(field_shape.type)) {
                    auto ty = field_shape.has_int_range
                                  ? b.make_range_type(field_shape.int_range)
                                  : b.make_type(integer_kind<rir::TypeKind>(field_shape.type));
                    if (!ty)
                        return frontend_error(FrontendError::OutOfMemory,
                                              mir.structs[index.index()].span);
                    field_ty = ty.value();
                } else if (field_shape.type == MirTypeKind::Str) {
                    field_ty = str_ty.value();
                } else if (field_shape.type == MirTypeKind::Variant) {
                    if (field_shape.variant_index >= mir.variants.len ||
                        variant_infos[field_shape.variant_index].struct_type == nullptr)
                        return false;
                    field_ty = variant_infos[field_shape.variant_index].struct_type;
                } else if (field_shape.type == MirTypeKind::Struct) {
                    if (field_shape.struct_index >= mir.structs.len ||
                        user_struct_defs[field_shape.struct_index] == nullptr)
                        return false;
                    auto ty = b.make_type(
                        rir::TypeKind::Struct,
                        nullptr,
                        const_cast<rir::StructDef*>(user_struct_defs[field_shape.struct_index]));
                    if (!ty)
                        return frontend_error(FrontendError::OutOfMemory,
                                              mir.structs[index.index()].span);
                    field_ty = ty.value();
                } else if (field_shape.type == MirTypeKind::Tuple) {
                    auto tuple_info =
                        get_or_create_tuple_lowering(field_shape.tuple_len,
                                                     field_shape.tuple_types,
                                                     field_shape.tuple_variant_indices,
                                                     field_shape.tuple_struct_indices,
                                                     variant_infos,
                                                     user_struct_defs,
                                                     tuple_infos,
                                                     &tuple_info_count,
                                                     b,
                                                     mir.structs[index.index()].span,
                                                     field_shape.tuple_has_int_range,
                                                     field_shape.tuple_int_ranges);
                    if (!tuple_info) return core::make_unexpected(tuple_info.error());
                    field_ty = tuple_info.value()->struct_type;
                } else {
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.structs[index.index()].span,
                                          field.type_name);
                }
            }
            fields[fi.index()] = {field.name, field_ty};
        }
        auto sd = b.create_struct(
            mir.structs[index.index()].name, fields, mir.structs[index.index()].fields.len);
        if (!sd) return frontend_error(FrontendError::OutOfMemory, mir.structs[index.index()].span);
        user_struct_defs[index.index()] = sd.value();
        struct_built[index.index()] = true;
        return true;
    };

    auto build_variant_carrier = [&](i64 vi) -> FrontendResult<bool> {
        range_int<0, range_constant<MirModule::kMaxVariants>().value()> index;
        if (!index.try_set(vi) || vi >= range_int{mir.variants.len}.value()) return false;
        if (variant_built[index.index()]) return true;
        const bool has_tuple_payload = variant_has_tuple_payload[index.index()];
        const bool has_variant_payload = variant_has_variant_payload[index.index()];
        const bool has_struct_payload = variant_has_struct_payload[index.index()];
        const auto payload_shape = resolved_payload_shape(mir, variant_infos[index.index()]);
        u32 payload_variant_index = payload_shape.variant_index;
        u32 payload_struct_index = payload_shape.struct_index;
        if (has_variant_payload) {
            if (payload_variant_index >= mir.variants.len ||
                !variant_built[payload_variant_index] ||
                variant_infos[payload_variant_index].struct_type == nullptr) {
                return false;
            }
        }
        if (has_struct_payload) {
            if (payload_struct_index >= mir.structs.len ||
                user_struct_defs[payload_struct_index] == nullptr) {
                return false;
            }
        }
        auto bool_ty = b.make_type(rir::TypeKind::Bool);
        if (!bool_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto i32_ty = b.make_type(rir::TypeKind::I32);
        if (!i32_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto str_ty = b.make_type(rir::TypeKind::Str);
        if (!str_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto bool_opt_ty = b.make_type(rir::TypeKind::Optional, bool_ty.value());
        if (!bool_opt_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto i32_opt_ty = b.make_type(rir::TypeKind::Optional, i32_ty.value());
        if (!i32_opt_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto str_opt_ty = b.make_type(rir::TypeKind::Optional, str_ty.value());
        if (!str_opt_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        const rir::Type* tuple_ty = nullptr;
        const rir::Type* tuple_opt_ty = nullptr;
        const rir::Type* variant_ty = nullptr;
        const rir::Type* variant_opt_ty = nullptr;
        const rir::Type* struct_ty_payload = nullptr;
        const rir::Type* struct_opt_ty = nullptr;
        if (has_tuple_payload) {
            auto tuple_info = get_or_create_tuple_lowering(payload_shape.tuple_len,
                                                           payload_shape.tuple_types,
                                                           payload_shape.tuple_variant_indices,
                                                           payload_shape.tuple_struct_indices,
                                                           variant_infos,
                                                           user_struct_defs,
                                                           tuple_infos,
                                                           &tuple_info_count,
                                                           b,
                                                           mir.variants[index.index()].span,
                                                           payload_shape.tuple_has_int_range,
                                                           payload_shape.tuple_int_ranges);
            if (!tuple_info) {
                out.destroy();
                return core::make_unexpected(tuple_info.error());
            }
            auto tuple_optional_ty =
                b.make_type(rir::TypeKind::Optional, tuple_info.value()->struct_type);
            if (!tuple_optional_ty) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
            }
            variant_infos[index.index()].payload_tuple_struct_def = tuple_info.value()->struct_def;
            variant_infos[index.index()].payload_tuple_type = tuple_info.value()->struct_type;
            variant_infos[index.index()].payload_tuple_opt_type = tuple_optional_ty.value();
            tuple_ty = tuple_info.value()->struct_type;
            tuple_opt_ty = tuple_optional_ty.value();
        }
        if (has_variant_payload) {
            variant_ty = variant_infos[payload_variant_index].struct_type;
            auto opt_ty = b.make_type(rir::TypeKind::Optional, variant_ty);
            if (!opt_ty) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
            }
            variant_opt_ty = opt_ty.value();
        }
        if (has_struct_payload) {
            auto ty =
                b.make_type(rir::TypeKind::Struct,
                            nullptr,
                            const_cast<rir::StructDef*>(user_struct_defs[payload_struct_index]));
            if (!ty) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
            }
            struct_ty_payload = ty.value();
            auto opt_ty = b.make_type(rir::TypeKind::Optional, struct_ty_payload);
            if (!opt_ty) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
            }
            struct_opt_ty = opt_ty.value();
        }
        rir::FieldDef fields[7] = {
            {lit("tag"), i32_ty.value()},
            {lit("payload_bool"), bool_opt_ty.value()},
            {lit("payload_i32"), i32_opt_ty.value()},
            {lit("payload_str"), str_opt_ty.value()},
            {lit("payload_tuple"), has_tuple_payload ? tuple_opt_ty : i32_opt_ty.value()},
            {lit("payload_variant"), has_variant_payload ? variant_opt_ty : i32_opt_ty.value()},
            {lit("payload_struct"), has_struct_payload ? struct_opt_ty : i32_opt_ty.value()},
        };
        auto sd = b.create_struct(mir.variants[index.index()].name, fields, 7);
        if (!sd) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        auto struct_ty = b.make_type(rir::TypeKind::Struct, nullptr, sd.value());
        if (!struct_ty) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.variants[index.index()].span);
        }
        variant_infos[index.index()].payload_bool_type = bool_ty.value();
        variant_infos[index.index()].payload_i32_type = i32_ty.value();
        variant_infos[index.index()].payload_str_type = str_ty.value();
        variant_infos[index.index()].payload_bool_opt_type = bool_opt_ty.value();
        variant_infos[index.index()].payload_i32_opt_type = i32_opt_ty.value();
        variant_infos[index.index()].payload_str_opt_type = str_opt_ty.value();
        if (has_tuple_payload) {
            variant_infos[index.index()].payload_tuple_type = tuple_ty;
            variant_infos[index.index()].payload_tuple_opt_type = tuple_opt_ty;
        }
        if (has_variant_payload) {
            variant_infos[index.index()].payload_variant_type = variant_ty;
            variant_infos[index.index()].payload_variant_opt_type = variant_opt_ty;
        }
        if (has_struct_payload) {
            variant_infos[index.index()].payload_struct_type = struct_ty_payload;
            variant_infos[index.index()].payload_struct_opt_type = struct_opt_ty;
        }
        variant_infos[index.index()].struct_type = struct_ty.value();
        variant_infos[index.index()].struct_def = sd.value();
        variant_built[index.index()] = true;
        return true;
    };

    for (;;) {
        bool progress = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < mir.structs.len; ++si) {
            if (struct_built[si.index()]) continue;
            auto built = build_user_struct(si.to<unsigned>());
            if (!built) return core::make_unexpected(built.error());
            if (built.value()) progress = true;
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> vi; vi < mir.variants.len; ++vi) {
            if (variant_built[vi.index()]) continue;
            auto built = build_variant_carrier(vi.to<unsigned>());
            if (!built) return core::make_unexpected(built.error());
            if (built.value()) progress = true;
        }
        if (!progress) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < mir.structs.len; ++si) {
                if (!struct_built[si.index()]) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.structs[si.index()].span);
                }
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> vi; vi < mir.variants.len; ++vi) {
                if (!variant_built[vi.index()]) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          mir.variants[vi.index()].span);
                }
            }
            break;
        }
    }

    auto make_scalar_error_info = [&](Str name, const rir::Type* payload_inner) {
        return make_error_info(b, name, error_struct_ty.value(), payload_inner);
    };

    {
        auto bool_ty = b.make_type(rir::TypeKind::Bool);
        if (!bool_ty) return frontend_error(FrontendError::OutOfMemory);
        auto err_bool = make_scalar_error_info(lit("__error_bool"), bool_ty.value());
        if (!err_bool) return core::make_unexpected(err_bool.error());
        error_scalar_infos.canonical[0] = err_bool.value();
        auto err_i32 = make_scalar_error_info(lit("__error_i32"), i32_ty.value());
        if (!err_i32) return core::make_unexpected(err_i32.error());
        error_scalar_infos.canonical[1] = err_i32.value();
        auto err_str = make_scalar_error_info(lit("__error_str"), str_ty.value());
        if (!err_str) return core::make_unexpected(err_str.error());
        error_scalar_infos.canonical[2] = err_str.value();
        auto err_unknown = make_scalar_error_info(lit("__error_unknown"), i32_ty.value());
        if (!err_unknown) return core::make_unexpected(err_unknown.error());
        error_scalar_infos.canonical[3] = err_unknown.value();
        auto int_ty = b.make_type(rir::TypeKind::Int);
        if (!int_ty) return frontend_error(FrontendError::OutOfMemory);
        auto err_int = make_scalar_error_info(lit("__error_int"), int_ty.value());
        if (!err_int) return core::make_unexpected(err_int.error());
        error_scalar_infos.canonical[4] = err_int.value();
    }
    checked_index_range<MirModule::kMaxVariants> variant_indices;
    if (!checked_index_range<MirModule::kMaxVariants>::try_make(mir.variants.len,
                                                                &variant_indices)) {
        out.destroy();
        return frontend_error(FrontendError::UnsupportedSyntax, Span{});
    }
    for (const auto variant_slot : variant_indices) {
        const auto vi = variant_slot.index();
        const rir::Type* payload_inner = variant_infos[vi].struct_type;
        if (!payload_inner) {
            auto i32_ty = b.make_type(rir::TypeKind::I32);
            if (!i32_ty) return frontend_error(FrontendError::OutOfMemory);
            payload_inner = i32_ty.value();
        }
        char buf[32];
        constexpr Str kPrefix = lit_str("__error_variant_");
        __builtin_memcpy(buf, kPrefix.ptr, kPrefix.len.index());
        range_int<0, sizeof(buf) + 1> pos = range_constant<kPrefix.len.value()>();
        char tmp[10];
        range_int<0, sizeof(tmp) + 1> n{};
        auto value = variant_slot;
        do {
            range_int<0, sizeof(tmp)> slot;
            if (!slot.try_set(n.value())) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.variants[vi].span);
            }
            tmp[slot.index()] =
                (range_constant<'0'>() + bounded_remainder<10>(value.to_u64())).to<char>();
            n = slot + range_constant<1>();
            const auto quotient = value.divided_by<10>();
            if (!value.try_set(quotient.value())) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.variants[vi].span);
            }
        } while (value != 0);
        while (n.value() > 0) {
            range_int<0, sizeof(buf)> out_index;
            range_int<0, sizeof(tmp)> tmp_index;
            if (!out_index.try_set(pos.value()) ||
                !tmp_index.try_set((n - range_constant<1>()).value())) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.variants[vi].span);
            }
            buf[out_index.index()] = tmp[tmp_index.index()];
            n = tmp_index;
            pos = out_index + range_constant<1>();
        }
        auto err_variant = make_scalar_error_info({buf, pos.value()}, payload_inner);
        if (!err_variant) return core::make_unexpected(err_variant.error());
        error_variant_infos[vi] = err_variant.value();
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> si; si < mir.structs.len; ++si) {
        if (!mir.structs[si.index()].conforms_error) continue;
        auto struct_ty = b.make_type(rir::TypeKind::Struct,
                                     nullptr,
                                     const_cast<rir::StructDef*>(user_struct_defs[si.index()]));
        if (!struct_ty)
            return frontend_error(FrontendError::OutOfMemory, mir.structs[si.index()].span);
        char buf[64];
        constexpr Str kPrefix = lit_str("__error_struct_");
        for (::safecpp::range_int<0> i; i < kPrefix.len.value(); ++i)
            buf[i.index()] = kPrefix.ptr[i.index()];
        range_int<0, sizeof(buf) + 1> pos = range_constant<kPrefix.len.value()>();
        for (::safecpp::range_int<0> i; i < mir.structs[si.index()].name.len.value(); ++i) {
            range_int<0, sizeof(buf)> out_index;
            if (!out_index.try_set(pos.value())) break;
            buf[out_index.index()] = mir.structs[si.index()].name.ptr[i.index()];
            pos = out_index + range_constant<1>();
        }
        auto err_struct = make_scalar_error_info({buf, pos.value()}, struct_ty.value());
        if (!err_struct) return core::make_unexpected(err_struct.error());
        error_struct_infos[si.index()] = err_struct.value();
    }

    const rir::Type* http_race_result_type = nullptr;
    const rir::Type* http_fanout_result_types[3]{};
    for (range_int<0, __int128_t{UINT32_MAX} + 1> function_index;
         function_index < mir.functions.len;
         ++function_index) {
        const auto i = function_index.to<decltype(mir.functions.len)>();
        if (mir.functions[i].is_ws_callback) {
            const auto& fn = mir.functions[i];
            checked_index_range<UINT32_MAX> values;
            checked_index_range<MirFunction::kMaxLocals> locals;
            if (!decltype(values)::try_make(fn.values.len, &values) ||
                !decltype(locals)::try_make(fn.locals.len, &locals))
                return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            for (const auto index : values)
                if (fn.values[index.index()].kind == MirValueKind::JweDecryptDirA256Gcm)
                    return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
            for (const auto index : locals)
                if (fn.locals[index.index()].init.kind == MirValueKind::JweDecryptDirA256Gcm)
                    return frontend_error(FrontendError::UnsupportedSyntax, fn.span);
        }
        if (mir.functions[i].is_ws_callback &&
            (mir.functions[i].blocks.len != 1 || mir.functions[i].waits.len != 0 ||
             mir.functions[i].is_timer || mir.functions[i].has_explicit_resume_blocks))
            return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
        if (!mir_forward_preflight_lowering_shape_valid(mir, mir.functions[i])) {
            out.destroy();
            return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
        }
        Str name{};
        Str path{};
        if (!build_route_name(out.arena, i, &name) ||
            !copy_str(out.arena, mir.functions[i].path, &path)) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
        }

        // Effect results remain available to later dominated blocks, unlike the
        // temporary expression-only binding scopes used by LetIn.
        constexpr auto kMaxEffectBindings =
            (range_constant<MirFunction::kMaxBlocks>() * range_constant<MirBlock::kMaxEffects>())
                .to<int>();
        rir::Builder::ValueBinding effect_bindings[kMaxEffectBindings]{};
        range_int<0, kMaxEffectBindings + 1> effect_binding_count;
        b.value_bindings = nullptr;
        auto fn = b.create_function(name, path, mir.functions[i].method);
        if (!fn) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
        }
        if (!copy_str(out.arena, mir.functions[i].host, &fn.value()->route_host)) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
        }
        fn.value()->rate_limit = mir.functions[i].rate_limit;
        fn.value()->forward_preflight_mode = mir.functions[i].forward_preflight_mode;
        fn.value()->throttle_down_bps = mir.functions[i].throttle_down_bps;
        fn.value()->request_body_limit = mir.functions[i].request_body_limit;
        fn.value()->forward_post_to_put = mir.functions[i].forward_post_to_put;
        fn.value()->http_cache_ttl = mir.functions[i].http_cache_ttl;
        fn.value()->compress = mir.functions[i].compress;
        fn.value()->is_timer = mir.functions[i].is_timer;
        fn.value()->timer_interval_ms = mir.functions[i].timer_interval_ms;
        fn.value()->timer_one_shot = mir.functions[i].timer_one_shot;
        fn.value()->timer_shard = mir.functions[i].timer_shard;
        using WaitSlots = checked_index_range<MirFunction::kMaxWaits>;
        using ResumeSlots = checked_index_range<MirFunction::kMaxWaits + 1>;
        WaitSlots wait_slots;
        ResumeSlots resume_slots;
        if (!WaitSlots::try_make(mir.functions[i].waits.len, &wait_slots) ||
            !ResumeSlots::try_make((wait_slots.size() + range_constant<1>()).value(),
                                   &resume_slots)) {
            out.destroy();
            return frontend_error(FrontendError::TooManyItems, mir.functions[i].span);
        }
        if (wait_slots.size() != 0) {
            u32 ms_list[MirFunction::kMaxWaits]{};
            u8 kind_list[MirFunction::kMaxWaits]{};
            u8 arm_mask_list[MirFunction::kMaxWaits]{};
            for (const auto slot : wait_slots) {
                const auto& wait = mir.functions[i].waits.data[slot.index()];
                slot.at(ms_list) = wait.kind == WaitKind::HttpRace ? 0 : wait.ms;
                slot.at(kind_list) = wait.kind == WaitKind::HttpRace
                                         ? rir::kUnloweredHttpRaceYieldKind
                                         : yield_kind_abi(wait.event_kind);
                slot.at(arm_mask_list) = wait.kind == WaitKind::HttpRace ? 0 : wait.arm_mask;
            }
            if (!b.set_yield_payload(fn.value(),
                                     ms_list,
                                     wait_slots.size().to<decltype(fn.value()->yield_count)>(),
                                     kind_list,
                                     arm_mask_list)) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
        }
        struct RecoveryScan {
            // The carrier local plus everything statically derived from it.
            // alias[k]: local k IS the carrier — a bare `let alias = value`
            // copy materializes to the same RIR value, so a presence test on
            // the alias observes the same error field as one on the carrier.
            // presence_bool[k]: bool local whose init folds to a known value
            // once the carrier is absent (`let missing = value == nil`), the
            // folded value in presence_outcome[k] — branching on it routes an
            // error exactly like branching on the presence test directly.
            struct CarrierInfo {
                bool alias[MirFunction::kMaxLocals]{};
                bool presence_bool[MirFunction::kMaxLocals]{};
                bool presence_outcome[MirFunction::kMaxLocals]{};
            };

            static bool local_ref_matches(const MirValue* value, const CarrierInfo& ci) {
                return value != nullptr && value->kind == MirValueKind::LocalRef &&
                       value->local_index < MirFunction::kMaxLocals && ci.alias[value->local_index];
            }

            // A pure rename of the carrier (`let alias = value`) — joins the
            // alias set and is NOT an observing use (nothing is read; the
            // alias materializes to the same RIR value).
            static bool is_alias_copy_init(const MirValue& init, const CarrierInfo& ci) {
                return init.kind == MirValueKind::LocalRef &&
                       init.local_index < MirFunction::kMaxLocals && ci.alias[init.local_index];
            }

            // The analyze-emitted presence test `local == nil` / `local != nil`:
            // one or more Eq wraps whose other side is a bool literal, ending
            // at HasValue(local). Its value is ABOUT presence — error uniformly
            // reads as "absent" — so like a coalescing use it consumes the
            // error in any position (a stored `let missing = x == nil`
            // included). At least one Eq wrap is required so the equality
            // lowering's internal bare HasValue shapes never match.
            static bool is_presence_test_use(const MirValue* value, const CarrierInfo& ci) {
                if (value == nullptr || value->kind != MirValueKind::Eq) return false;
                while (value != nullptr && value->kind == MirValueKind::Eq) {
                    if (value->rhs != nullptr && value->rhs->kind == MirValueKind::BoolConst)
                        value = value->lhs;
                    else if (value->lhs != nullptr && value->lhs->kind == MirValueKind::BoolConst)
                        value = value->rhs;
                    else
                        return false;
                }
                return value != nullptr && value->kind == MirValueKind::HasValue &&
                       local_ref_matches(value->lhs, ci);
            }

            // Coalescing shapes that consume the local's error inline (`x || y`,
            // `x.has ? x.value : ...`). These genuinely recover the error no
            // matter how deeply they are nested, so they are matched anywhere.
            static bool is_coalescing_use(const MirValue* value, const CarrierInfo& ci) {
                if (value == nullptr) return false;
                if (value->kind == MirValueKind::Or && local_ref_matches(value->lhs, ci))
                    return true;
                if (value->kind == MirValueKind::IfElse && value->lhs != nullptr &&
                    value->lhs->kind == MirValueKind::HasValue &&
                    local_ref_matches(value->lhs->lhs, ci) && value->rhs != nullptr &&
                    value->rhs->kind == MirValueKind::ValueOf &&
                    local_ref_matches(value->rhs->lhs, ci))
                    return true;
                return false;
            }

            // A bare usable-value test — the guard-let condition shape. It only
            // recovers the error when it IS the guard branch's condition (the
            // guard's else branch consumes the error, so the state-0 error
            // prelude must not intercept it with a generic 500). It must be
            // matched only at the top level of a branch terminator's condition:
            // equality lowering emits its own nested `HasValue(local)` to decide
            // whether to compare a fallible payload, and that internal test is
            // NOT a recovering use — treating it as one would wrongly suppress
            // the error prelude for a compare-only fallible local.
            static bool is_guard_condition(const MirValue* value, const CarrierInfo& ci) {
                // The bare guard-let shape, plus the presence-test shape
                // `local == nil` / `local != nil`: Eq nodes whose other side is
                // a bool literal only negate the bare HasValue guard, so as a
                // top-level condition they consume the error exactly the same
                // way (both branch arms know the presence outcome; nothing
                // escapes). An Eq whose sides are VALUES (an optional compare)
                // does not match — its nested HasValue stays error-masking.
                while (value != nullptr && value->kind == MirValueKind::Eq) {
                    if (value->rhs != nullptr && value->rhs->kind == MirValueKind::BoolConst)
                        value = value->lhs;
                    else if (value->lhs != nullptr && value->lhs->kind == MirValueKind::BoolConst)
                        value = value->rhs;
                    else
                        return false;
                }
                return value != nullptr && value->kind == MirValueKind::HasValue &&
                       local_ref_matches(value->lhs, ci);
            }

            // Try to fold `value` to a compile-time constant under the ERROR
            // outcome (the carrier reads as absent): HasValue(carrier/alias)
            // is false, a stored presence bool has its recorded outcome, bool
            // literals are themselves, and an Eq folds when both sides fold.
            // Returns false when the value is not determined by the carrier's
            // absence alone (then nothing may be assumed about it).
            static bool fold_error_outcome(const MirValue* value,
                                           const CarrierInfo& ci,
                                           bool* out) {
                if (value == nullptr) return false;
                if (value->kind == MirValueKind::BoolConst) {
                    *out = value->bool_value;
                    return true;
                }
                if (value->kind == MirValueKind::HasValue && local_ref_matches(value->lhs, ci)) {
                    *out = false;
                    return true;
                }
                if (value->kind == MirValueKind::LocalRef &&
                    value->local_index < MirFunction::kMaxLocals &&
                    ci.presence_bool[value->local_index]) {
                    *out = ci.presence_outcome[value->local_index];
                    return true;
                }
                if (value->kind == MirValueKind::Eq) {
                    bool lhs_value = false;
                    bool rhs_value = false;
                    if (fold_error_outcome(value->lhs, ci, &lhs_value) &&
                        fold_error_outcome(value->rhs, ci, &rhs_value)) {
                        *out = lhs_value == rhs_value;
                        return true;
                    }
                }
                // Conditional selections fold through their condition
                // (`a && b` is IfElse(a, b, false)) — and even with an
                // unknown condition, the result is known when BOTH arms fold
                // to the same value: `(a && x == nil) || x == nil` reads true
                // under the error outcome whichever way `a` went. Sound for
                // eager shapes too — select still picks one of two equal
                // values.
                if (value->kind == MirValueKind::IfElse && value->args.len == 1) {
                    bool cond_value = false;
                    if (fold_error_outcome(value->lhs, ci, &cond_value))
                        return fold_error_outcome(
                            cond_value ? value->rhs : value->args[0], ci, out);
                    bool then_value = false;
                    bool else_value = false;
                    if (fold_error_outcome(value->rhs, ci, &then_value) &&
                        fold_error_outcome(value->args[0], ci, &else_value) &&
                        then_value == else_value) {
                        *out = then_value;
                        return true;
                    }
                }
                // Coalescing `carrier || fallback` (the EAGER any/.or form —
                // both operands materialize, then select on presence): under
                // the error outcome the carrier reads absent, so the result
                // is the fallback's.
                if (value->kind == MirValueKind::Or && local_ref_matches(value->lhs, ci))
                    return fold_error_outcome(value->rhs, ci, out);
                return false;
            }

            // Result-path recovery: rec_true = every evaluation path of
            // `value` that ends with result TRUE has evaluated a construct
            // that consumes the carrier's error (presence test / coalescing
            // use); rec_false the same for FALSE results. Tracking the two
            // outcomes separately credits a test on exactly the paths that
            // ran it: in `(a && x == nil) || x == nil` the || RHS only runs
            // on paths where the LHS came out false WITHOUT having evaluated
            // the test, and those are exactly the paths the RHS then covers.
            static void recovers_on_paths(const MirValue* value,
                                          const CarrierInfo& ci,
                                          bool* rec_true,
                                          bool* rec_false) {
                *rec_true = false;
                *rec_false = false;
                if (value == nullptr) return;
                if (is_presence_test_use(value, ci) || is_coalescing_use(value, ci)) {
                    *rec_true = true;
                    *rec_false = true;
                    return;
                }
                if (value->kind == MirValueKind::BoolConst) {
                    // The impossible result side is vacuously covered.
                    *rec_true = !value->bool_value;
                    *rec_false = value->bool_value;
                    return;
                }
                if (value->kind == MirValueKind::Eq) {
                    // Bool-literal wraps only relabel the result sides.
                    if (value->rhs != nullptr && value->rhs->kind == MirValueKind::BoolConst) {
                        bool wrapped_true = false;
                        bool wrapped_false = false;
                        recovers_on_paths(value->lhs, ci, &wrapped_true, &wrapped_false);
                        *rec_true = value->rhs->bool_value ? wrapped_true : wrapped_false;
                        *rec_false = value->rhs->bool_value ? wrapped_false : wrapped_true;
                        return;
                    }
                    if (value->lhs != nullptr && value->lhs->kind == MirValueKind::BoolConst) {
                        bool wrapped_true = false;
                        bool wrapped_false = false;
                        recovers_on_paths(value->rhs, ci, &wrapped_true, &wrapped_false);
                        *rec_true = value->lhs->bool_value ? wrapped_true : wrapped_false;
                        *rec_false = value->lhs->bool_value ? wrapped_false : wrapped_true;
                        return;
                    }
                }
                if (value->kind == MirValueKind::IfElse && value->args.len == 1 &&
                    !value->is_eager_fallback && !value->is_pipe_conditional) {
                    bool cond_true = false;
                    bool cond_false = false;
                    bool then_true = false;
                    bool then_false = false;
                    bool else_true = false;
                    bool else_false = false;
                    recovers_on_paths(value->lhs, ci, &cond_true, &cond_false);
                    recovers_on_paths(value->rhs, ci, &then_true, &then_false);
                    recovers_on_paths(value->args[0], ci, &else_true, &else_false);
                    *rec_true = (cond_true || then_true) && (cond_false || else_true);
                    *rec_false = (cond_true || then_false) && (cond_false || else_false);
                    return;
                }
                // Any other node — including the EAGER Or (any/.or fallback:
                // both operands materialize before the select) — evaluates
                // its children unconditionally: a child covered on both
                // result sides covers every path.
                //
                // KNOWN PRECISION LIMIT: coverage split across SIBLING
                // children under complementary predicates — e.g.
                // `(a && x == nil) == (!a && x == nil)`, where one operand
                // recovers when `a` and the other when `!a` — is not
                // recognized: the per-child (rec_true, rec_false) pair
                // cannot express correlation through an unrelated condition;
                // that needs predicate-domain dataflow. The miss is in the
                // conservative direction only (the prelude stays: a generic
                // 500 instead of the programmed branch, never an error
                // escaping as success).
                bool child_true = false;
                bool child_false = false;
                recovers_on_paths(value->lhs, ci, &child_true, &child_false);
                if (child_true && child_false) {
                    *rec_true = true;
                    *rec_false = true;
                    return;
                }
                recovers_on_paths(value->rhs, ci, &child_true, &child_false);
                if (child_true && child_false) {
                    *rec_true = true;
                    *rec_false = true;
                    return;
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < value->args.len; ++ai) {
                    recovers_on_paths(value->args[ai.index()], ci, &child_true, &child_false);
                    if (child_true && child_false) {
                        *rec_true = true;
                        *rec_false = true;
                        return;
                    }
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < value->field_inits.len;
                     ++fi) {
                    recovers_on_paths(
                        value->field_inits[fi.index()].value, ci, &child_true, &child_false);
                    if (child_true && child_false) {
                        *rec_true = true;
                        *rec_false = true;
                        return;
                    }
                }
            }

            static bool recovers_on_all_paths(const MirValue* value, const CarrierInfo& ci) {
                bool rec_true = false;
                bool rec_false = false;
                recovers_on_paths(value, ci, &rec_true, &rec_false);
                return rec_true && rec_false;
            }

            // `match_presence` gates the presence-test match on whether this
            // value is guaranteed to evaluate. Local inits materialize eagerly
            // at state 0, so a presence test there always consumes the error
            // (match_presence=true). A terminator slot only evaluates if its
            // block runs — a presence test reached through a conditional
            // branch does NOT recover the error on the sibling path (the
            // sibling could return success with the error unobserved), so
            // callers pass linearly_dominated[bi] there. Coalescing keeps its
            // established match-anywhere stance.
            static bool contains_recovering_use(const MirValue* value,
                                                const CarrierInfo& ci,
                                                bool match_presence) {
                if (value == nullptr) return false;
                if (is_coalescing_use(value, ci)) return true;
                if (match_presence && is_presence_test_use(value, ci)) return true;
                // Short-circuit conditionals evaluate only their FIRST
                // operand unconditionally: `a && b` / `a || b` lower to
                // IfElse(a, ..). A presence test inside a conditionally-
                // evaluated arm is not guaranteed to run — the untaken path
                // could return success with the error live — so it must not
                // count as recovering there. The eager shapes are exempt:
                // eager-fallback IfElse and Or (any/.or) materialize every
                // operand before selecting, so a presence test in any
                // operand always runs and genuinely consumes the error.
                // Pipe-conditional stays gated (conditional evaluation).
                const bool operand_presence =
                    (value->kind == MirValueKind::IfElse && !value->is_eager_fallback)
                        ? false
                        : match_presence;
                if (contains_recovering_use(value->lhs, ci, match_presence)) return true;
                if (contains_recovering_use(value->rhs, ci, operand_presence)) return true;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < value->args.len; ++ai) {
                    if (contains_recovering_use(value->args[ai.index()], ci, operand_presence))
                        return true;
                }
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < value->field_inits.len;
                     ++fi) {
                    if (contains_recovering_use(
                            value->field_inits[fi.index()].value, ci, match_presence))
                        return true;
                }
                return false;
            }

            // A use that OBSERVES the local's error without recovering it: a
            // nested `HasValue(local)` (an equality/optional test that masks the
            // error as a default value) or a bare `LocalRef(local)` reached
            // outside any recovery construct. Such a use needs the state-0 error
            // prelude so the carrier's error cannot masquerade as success — even
            // when a SIBLING branch recovers the same local via guard-let (the
            // prelude is emitted once per local, so it must be kept whenever any
            // path fails to recover). The recovery constructs — coalescing
            // `Or`/`IfElse`, the guard-narrowing `ValueOf(local)` success-path
            // unwrap, and the top-level guard condition — are NOT observing uses
            // and are skipped without descending into the recovered operands.
            static bool contains_non_recovering_use(const MirValue* value,
                                                    const CarrierInfo& ci,
                                                    bool top_level_cond) {
                if (value == nullptr) return false;
                // Coalescing `local || fallback`: the local is recovered; only
                // the fallback arm can carry a fresh observing use.
                if (value->kind == MirValueKind::Or && local_ref_matches(value->lhs, ci)) {
                    if (contains_non_recovering_use(value->rhs, ci, false)) return true;
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < value->args.len; ++ai)
                        if (contains_non_recovering_use(value->args[ai.index()], ci, false))
                            return true;
                    return false;
                }
                // Coalescing `local.has ? local.value : fallback`: recovered.
                if (value->kind == MirValueKind::IfElse && value->lhs != nullptr &&
                    value->lhs->kind == MirValueKind::HasValue &&
                    local_ref_matches(value->lhs->lhs, ci) && value->rhs != nullptr &&
                    value->rhs->kind == MirValueKind::ValueOf &&
                    local_ref_matches(value->rhs->lhs, ci)) {
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < value->args.len; ++ai)
                        if (contains_non_recovering_use(value->args[ai.index()], ci, false))
                            return true;
                    return false;
                }
                // Short-circuit operand the error path cannot evaluate:
                // `value != nil && value == 200` lowers to
                // IfElse(presence, compare, false) — under the error outcome
                // the condition folds false, the compare never runs, and the
                // else branch handles the error, so the compare must not
                // force the prelude (it cannot mask what it never sees). The
                // condition operand itself is still scanned — an equality
                // lowering's IfElse has the masking HasValue as its
                // CONDITION, so plain optional compares keep observing.
                // (Analyzer note: optional payload compares as `&&`/`||`
                // operands are rejected today, so this branch is latent
                // hardening for when they land.) Eager-fallback / pipe
                // IfElse shapes evaluate BOTH arms at runtime — the skip
                // only applies to genuine short-circuit conditionals.
                if (value->kind == MirValueKind::IfElse && value->args.len == 1 &&
                    !value->is_eager_fallback && !value->is_pipe_conditional) {
                    bool cond_value = false;
                    if (fold_error_outcome(value->lhs, ci, &cond_value)) {
                        if (contains_non_recovering_use(value->lhs, ci, false)) return true;
                        return contains_non_recovering_use(
                            cond_value ? value->rhs : value->args[0], ci, false);
                    }
                }
                // (Or gets no such skip: it is the EAGER any/.or fallback —
                // both operands materialize before the select, so every
                // operand must be scanned. The coalescing case above already
                // handled Or over this carrier.)
                // Top-level guard condition (bare HasValue or the bool-literal
                // presence-test wrap): the guard's else consumes the error.
                if (top_level_cond && is_guard_condition(value, ci)) return false;
                // A presence test in VALUE position (`let missing = x == nil`,
                // `(x == nil) == flag`) also consumes the error: its result is
                // about presence only — error reads as "absent" — and the
                // shape cannot leak the carrier's value. Nothing to descend
                // into (operands are HasValue(local) and bool literals only).
                if (is_presence_test_use(value, ci)) return false;
                // Guard-narrowing / success-path unwrap: only reached once the
                // error is already handled, so not an observing use.
                if (value->kind == MirValueKind::ValueOf && local_ref_matches(value->lhs, ci))
                    return false;
                // A nested usable-value test masks the error as a default value
                // (equality/optional compare) — that path needs the prelude.
                if (value->kind == MirValueKind::HasValue && local_ref_matches(value->lhs, ci))
                    return true;
                // A bare reference propagates/observes the error.
                if (local_ref_matches(value, ci)) return true;
                if (contains_non_recovering_use(value->lhs, ci, false)) return true;
                if (contains_non_recovering_use(value->rhs, ci, false)) return true;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai; ai < value->args.len; ++ai)
                    if (contains_non_recovering_use(value->args[ai.index()], ci, false))
                        return true;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> fi; fi < value->field_inits.len;
                     ++fi)
                    if (contains_non_recovering_use(
                            value->field_inits[fi.index()].value, ci, false))
                        return true;
                return false;
            }
        };
        // Cheap dominance set for unconditional entry continuations. The full
        // per-local exit analysis below additionally handles conditional paths
        // that either recover the carrier or terminate fail-closed.
        bool linearly_dominated[MirFunction::kMaxBlocks]{};
        if (mir.functions[i].blocks.len != 0) {
            linearly_dominated[0] = true;
            u32 cur = 0;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> walk; walk < mir.functions[i].blocks.len;
                 ++walk) {
                const auto& term = mir.functions[i].blocks[cur].term;
                u32 next = 0;
                bool has_next = false;
                if (is_mir_yield(term.kind) && mir.functions[i].has_explicit_resume_blocks &&
                    term.yield_next_state <= mir.functions[i].waits.len) {
                    // A `wait` yields, then resumes unconditionally at the
                    // recorded continuation block — a linear transfer.
                    next = mir.functions[i].resume_blocks[term.yield_next_state];
                    has_next = true;
                } else if (term.kind == MirTerminatorKind::Branch &&
                           term.then_block == term.else_block) {
                    // Both arms land on the same block: unconditional.
                    next = term.then_block;
                    has_next = true;
                }
                // Single-continuation conditional branches are intentionally
                // excluded here: their terminating sibling may return success.
                // The exit-aware walk below distinguishes that case from a
                // fail-closed pre-reject before a later recovery.
                if (!has_next || next >= mir.functions[i].blocks.len || linearly_dominated[next])
                    break;
                linearly_dominated[next] = true;
                cur = next;
            }
        }
        // A guard-let / if-let condition whose false/else arm consumes the
        // local's error, in a block that dominates the local's exits. Two
        // lowered shapes recover: the plain branch condition
        // (`term.cond = HasValue(local)`, from guard-let / simple if-let) and
        // the complex if-let form lowered to a match, whose usable-value test
        // lands in the match SUBJECT (`use_cmp && term.lhs = HasValue(local)`,
        // not term.cond). Both recover only at a linearly-dominated block; a
        // condition reached through a conditional branch does not (its sibling
        // arm could escape with the error unrecovered).
        // Locals derived from the carrier, in declaration order (an alias or
        // presence bool can only reference locals declared before it, so one
        // forward pass closes the sets — including chains like an alias of an
        // alias or a bool derived from a stored presence bool).
        auto build_carrier_info = [&](i64 local_index) -> RecoveryScan::CarrierInfo {
            RecoveryScan::CarrierInfo ci{};
            range_int<0, range_constant<MirFunction::kMaxLocals>().value()> index;
            if (index.try_set(local_index)) ci.alias[index.index()] = true;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len;
                 ++li) {
                const auto& lc = mir.functions[i].locals[li.index()];
                if (lc.ref_index >= MirFunction::kMaxLocals ||
                    range_int{lc.ref_index}.value() == local_index)
                    continue;
                if (RecoveryScan::is_alias_copy_init(lc.init, ci)) {
                    ci.alias[lc.ref_index] = true;
                    continue;
                }
                bool outcome = false;
                if (RecoveryScan::fold_error_outcome(&lc.init, ci, &outcome)) {
                    ci.presence_bool[lc.ref_index] = true;
                    ci.presence_outcome[lc.ref_index] = outcome;
                }
            }
            return ci;
        };
        auto is_dominating_recovery = [&](i64 bi, const RecoveryScan::CarrierInfo& ci) -> bool {
            range_int<0, range_constant<MirFunction::kMaxBlocks>().value()> index;
            if (!index.try_set(bi) || bi >= range_int{mir.functions[i].blocks.len}.value() ||
                !linearly_dominated[index.index()])
                return false;
            const auto& term = mir.functions[i].blocks[index.index()].term;
            if (RecoveryScan::is_guard_condition(&term.cond, ci)) return true;
            if (term.use_cmp && RecoveryScan::is_guard_condition(&term.lhs, ci)) return true;
            return false;
        };
        // Per-local exit-dominance: every control path from entry must either
        // recover the carrier or terminate with a literal fail-closed HTTP
        // response. A 4xx/5xx pre-reject is safe without observing the carrier;
        // a 2xx/3xx, dynamic status, forward, or unknown exit is not — accepting
        // it would let an error masquerade as a successful/redirected request.
        // This subsumes the single-dominating-branch rule and recognizes split
        // recovery across sibling paths.
        auto all_error_paths_safe = [&](const RecoveryScan::CarrierInfo& ci) -> bool {
            i8 memo[MirFunction::kMaxBlocks];
            constexpr i64 kMaxBlocks = MirFunction::kMaxBlocks;
            for (::safecpp::range_int<0, __int128_t{kMaxBlocks} + 1> bi; bi < kMaxBlocks; ++bi)
                memo[bi.index()] = -1;
            auto rec = [&](auto&& self RUT_NOESCAPE, i64 bi) -> bool {
                range_int<0, range_constant<MirFunction::kMaxBlocks>().value()> index;
                if (!index.try_set(bi) || bi >= range_int{mir.functions[i].blocks.len}.value())
                    return false;
                if (memo[index.index()] != -1) return memo[index.index()] == 1;
                memo[index.index()] = 0;  // revisit-while-computing reads as false
                const auto& block = mir.functions[i].blocks[index.index()];
                const auto& term = block.term;
                bool covered = false;
                // Effects execute whenever their owning block is selected. A
                // recovering effect therefore covers this path before the
                // terminator; sibling blocks are handled independently by the
                // recursive all-paths check.
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ei; ei < block.effects.len; ++ei) {
                    const auto value_index = block.effects[ei.index()].value_index;
                    if (value_index >= mir.functions[i].values.len) continue;
                    const auto* effect = &mir.functions[i].values[value_index];
                    if (RecoveryScan::contains_recovering_use(
                            effect, ci, /*match_presence=*/true) ||
                        RecoveryScan::recovers_on_all_paths(effect, ci)) {
                        covered = true;
                        break;
                    }
                }
                if (!covered && term.kind == MirTerminatorKind::ReturnStatus &&
                    term.source_kind == MirTerminatorSourceKind::Literal &&
                    term.status_code >= 400 && term.status_code <= 599)
                    covered = true;
                if (!covered && term.kind == MirTerminatorKind::Branch) {
                    // A match/use_cmp SUBJECT recovers the same way a plain
                    // condition does — directly guard-shaped or covered on
                    // every evaluation path.
                    if (RecoveryScan::is_guard_condition(&term.cond, ci) ||
                        RecoveryScan::recovers_on_all_paths(&term.cond, ci) ||
                        (term.use_cmp && (RecoveryScan::is_guard_condition(&term.lhs, ci) ||
                                          RecoveryScan::recovers_on_all_paths(&term.lhs, ci))))
                        covered = true;
                    else
                        covered = self(self, term.then_block) && self(self, term.else_block);
                } else if (!covered && is_mir_yield(term.kind) &&
                           mir.functions[i].has_explicit_resume_blocks &&
                           term.yield_next_state <= mir.functions[i].waits.len) {
                    covered = self(self, mir.functions[i].resume_blocks[term.yield_next_state]);
                }
                memo[index.index()] = covered ? 1 : 0;
                return covered;
            };
            return mir.functions[i].blocks.len > 0 && rec(rec, 0);
        };
        auto has_recovering_or_use = [&](const RecoveryScan::CarrierInfo& ci) -> bool {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len;
                 ++li) {
                // Local inits evaluate eagerly at state 0, so a presence test
                // here always runs and consumes the error (match_presence).
                if (RecoveryScan::contains_recovering_use(
                        &mir.functions[i].locals[li.index()].init, ci, /*match_presence=*/true))
                    return true;
                // A stored path-complete expression (`let covered = a && x ==
                // nil || x == nil`) also recovers: the init evaluates eagerly
                // and every one of its evaluation paths runs a presence test,
                // even though no single unconditional operand does.
                if (RecoveryScan::recovers_on_all_paths(&mir.functions[i].locals[li.index()].init,
                                                        ci))
                    return true;
            }
            if (all_error_paths_safe(ci)) return true;
            for (range_int<0, __int128_t{UINT32_MAX} + 1> block_index;
                 block_index < mir.functions[i].blocks.len;
                 ++block_index) {
                const auto bi = block_index.to<decltype(mir.functions[i].blocks.len)>();
                const auto& term = mir.functions[i].blocks[bi].term;
                // A top-level guard/if-let condition (plain-branch cond OR match
                // subject) counts as an unconditional recovery only when its
                // block dominates every path out of the local (linearly_dominated
                // — block 0, or a linear `wait` continuation). A condition nested
                // inside a conditional branch (`if c { guard let x = value } else
                // { ... }`) lives in a non-dominated block, so it does NOT recover
                // the error on the sibling path — keep the prelude there
                // (conservative over-keep: a spurious prelude just returns the
                // default error, a missing one lets an error masquerade as
                // success). The condition must be at the top level of its slot,
                // not nested inside an equality comparison's internal HasValue.
                if (is_dominating_recovery(bi, ci)) return true;
                // A terminator only evaluates if its block runs. A presence
                // test in a NON-dominated block (reached through a conditional
                // branch) does not recover: the sibling arm can return success
                // with the error unobserved, so it needs the same dominance
                // restriction as guard-let recovery (match_presence gates it).
                const bool presence_dominates = linearly_dominated[bi];
                if (RecoveryScan::contains_recovering_use(&term.cond, ci, presence_dominates) ||
                    RecoveryScan::contains_recovering_use(&term.lhs, ci, presence_dominates) ||
                    RecoveryScan::contains_recovering_use(&term.rhs, ci, presence_dominates))
                    return true;
            }
            return false;
        };
        // The state-0 error prelude is emitted once per local (all-or-nothing).
        // Suppress it ONLY when EVERY use of the local recovers its error;
        // if any path merely observes/masks the error (compare, bare use), the
        // prelude must stay so that path cannot fall through as success — even
        // if a sibling branch recovers the same local. Erring toward keeping is
        // safe: a spurious prelude returns the default error; a missing one lets
        // an error masquerade as success.
        auto has_non_recovering_use = [&](const RecoveryScan::CarrierInfo& ci) -> bool {
            // Blocks that may execute while the carrier still holds an
            // unhandled error (assuming the state-0 prelude were suppressed).
            // The error is live from block 0. At ANY branch the flood visits,
            // the error is live by construction — so whenever the branch
            // condition folds under the error outcome (a presence test on the
            // carrier or an alias, a stored presence bool, a guard HasValue),
            // the error provably enters exactly one arm and only that arm is
            // followed; no dominance requirement is needed for reachability
            // narrowing (unlike recovery RECOGNITION, which needs it). An
            // observing use in a block the error can never reach (an optional
            // compare in the present arm below a `x == nil` branch, say)
            // cannot mask anything and must not force the prelude back —
            // that would turn the programmed absent-arm response into a
            // generic 500. Uses in the arm the error DOES enter still count
            // (a compare there masks the error as a plain value — the
            // masquerade the prelude exists to stop), as do eager local
            // inits: both evaluate with the error live.
            using BlockSlots = checked_index_range<MirFunction::kMaxBlocks>;
            using BlockSlot = BlockSlots::index_type;
            const auto& function = mir.functions[i];
            BlockSlots slots;
            if (!BlockSlots::try_make(function.blocks.len, &slots)) return true;
            bool error_reachable[MirFunction::kMaxBlocks]{};
            BlockSlot stack[MirFunction::kMaxBlocks]{};
            BlockSlots::count_type pending;
            auto enqueue = [&](i64 id) {
                if (id >= slots.size().value()) return true;
                BlockSlot node;
                if (!node.try_set(id)) return false;
                if (node.at(error_reachable)) return true;
                BlockSlot slot;
                if (!slot.try_set(pending.value())) return false;
                node.at(error_reachable) = true;
                slot.at(stack) = node;
                pending = slot + range_constant<1>();
                return true;
            };
            if (!enqueue(0)) return true;
            while (pending != 0) {
                const auto slot = pending.max(range_constant<1>()) - range_constant<1>();
                pending = slot;
                const auto bi = slot.at(stack);
                const auto& term = function.blocks.data[bi.index()].term;
                if (term.kind == MirTerminatorKind::Jump) {
                    if (!enqueue(term.then_block)) return true;
                } else if (term.kind == MirTerminatorKind::LoopHeader) {
                    if (!enqueue(term.then_block) || !enqueue(term.else_block)) return true;
                } else if (term.kind == MirTerminatorKind::Branch) {
                    bool err_then = true;
                    bool err_else = true;
                    bool outcome = false;
                    if (!term.use_cmp &&
                        RecoveryScan::fold_error_outcome(&term.cond, ci, &outcome)) {
                        err_then = outcome;
                        err_else = !outcome;
                    } else if (term.use_cmp && term.rhs.kind == MirValueKind::BoolConst &&
                               RecoveryScan::fold_error_outcome(&term.lhs, ci, &outcome)) {
                        // Match-subject form: branch taken when the folded
                        // subject equals the arm's pattern.
                        err_then = outcome == term.rhs.bool_value;
                        err_else = !err_then;
                    }
                    if ((err_then && !enqueue(term.then_block)) ||
                        (err_else && !enqueue(term.else_block)))
                        return true;
                } else if (is_mir_yield(term.kind)) {
                    if (function.has_explicit_resume_blocks &&
                        term.yield_next_state <= function.waits.len) {
                        if (!enqueue(function.resume_blocks[term.yield_next_state])) return true;
                    } else {
                        // Resume target unknown — conservatively treat
                        // every block as error-reachable.
                        for (const auto all : slots) all.at(error_reachable) = true;
                        break;
                    }
                }
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len;
                 ++li) {
                // A pure alias copy is a rename, not an observation — the
                // alias set already tracks every use made through it.
                if (RecoveryScan::is_alias_copy_init(mir.functions[i].locals[li.index()].init, ci))
                    continue;
                if (RecoveryScan::contains_non_recovering_use(
                        &mir.functions[i].locals[li.index()].init, ci, /*top_level_cond=*/false))
                    return true;
            }
            for (const auto bi : slots) {
                if (!bi.at(error_reachable)) continue;
                const auto& block = function.blocks.data[bi.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ei; ei < block.effects.len; ++ei) {
                    const auto value_index = block.effects[ei.index()].value_index;
                    if (value_index >= mir.functions[i].values.len) continue;
                    if (RecoveryScan::contains_non_recovering_use(
                            &mir.functions[i].values[value_index],
                            ci,
                            /*top_level_cond=*/false))
                        return true;
                }
                const auto& term = block.term;
                // The complex if-let form lowers to a match whose usable-value
                // test is the match SUBJECT (`use_cmp && term.lhs =
                // HasValue(local)`). Like a plain guard condition, that subject
                // RECOVERS the error (its false arm is the if-let else) — it is
                // not an error-masking compare — so scan term.lhs as a top-level
                // guard condition there, exactly as term.cond is treated. Any
                // genuinely observing use nested deeper is still caught (the
                // top-level skip does not propagate into operands).
                const bool lhs_is_match_subject =
                    term.use_cmp && RecoveryScan::is_guard_condition(&term.lhs, ci);
                if (RecoveryScan::contains_non_recovering_use(
                        &term.cond, ci, /*top_level_cond=*/true) ||
                    RecoveryScan::contains_non_recovering_use(
                        &term.lhs, ci, /*top_level_cond=*/lhs_is_match_subject) ||
                    RecoveryScan::contains_non_recovering_use(
                        &term.rhs, ci, /*top_level_cond=*/false))
                    return true;
            }
            return false;
        };
        auto local_needs_error_prelude = [&](const MirLocal& local) -> bool {
            if (!(local.may_error && local.init.kind == MirValueKind::IfElse &&
                  local.init.lhs != nullptr &&
                  (local.init.lhs->kind == MirValueKind::HasValue ||
                   (local.init.is_eager_fallback &&
                    local.init.lhs->kind == MirValueKind::BoolConst &&
                    local.init.lhs->bool_value)) &&
                  !local.init.is_pipe_conditional))
                return false;
            const RecoveryScan::CarrierInfo ci = build_carrier_info(local.ref_index);
            return !has_recovering_or_use(ci) || has_non_recovering_use(ci);
        };

        using ErrorLocalSlots = checked_index_range<MirFunction::kMaxLocals>;
        ErrorLocalSlots error_local_slots;
        if (!ErrorLocalSlots::try_make(mir.functions[i].locals.len, &error_local_slots)) {
            out.destroy();
            return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
        }
        ErrorLocalSlots::count_type error_local_count;
        for (const auto slot : error_local_slots) {
            if (local_needs_error_prelude(mir.functions[i].locals.data[slot.index()]) &&
                !error_local_count.try_set_at_most(error_local_count + range_constant<1>(),
                                                   error_local_slots.size())) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            }
        }
        bool checked_locals = false;
        const bool kEventWait =
            mir.functions[i].waits.len != 0 && mir.functions[i].waits[0].kind == WaitKind::Event;
        // A cache read captures the value at its source position. Preserve
        // it across suspension, and never replay a leading write. HTTP races
        // have their own frame but need the same lexical ordering for cache ops.
        const auto needs_frame = [kEventWait](const MirValue& node) {
            return node.kind == MirValueKind::CacheGet || node.kind == MirValueKind::CacheSet ||
                   node.kind == MirValueKind::HashGet || node.kind == MirValueKind::HashSet ||
                   node.kind == MirValueKind::HashDelete || node.kind == MirValueKind::HashCount ||
                   node.kind == MirValueKind::GaugeGet || node.kind == MirValueKind::GaugeAcquire ||
                   node.kind == MirValueKind::GaugeCapacity ||
                   node.kind == MirValueKind::SetContains || node.kind == MirValueKind::SetAdd ||
                   node.kind == MirValueKind::SetRemove || node.kind == MirValueKind::SetCount ||
                   (kEventWait &&
                    (node.kind == MirValueKind::Uuid || node.kind == MirValueKind::HashDigest));
        };
        bool needs_wait_frame = false;
        bool has_hash_op = false;
        const auto is_hash_op = [](const MirValue& node) {
            return node.kind == MirValueKind::HashGet || node.kind == MirValueKind::HashSet ||
                   node.kind == MirValueKind::HashDelete || node.kind == MirValueKind::HashCount ||
                   node.kind == MirValueKind::GaugeGet || node.kind == MirValueKind::GaugeAcquire ||
                   node.kind == MirValueKind::GaugeCapacity ||
                   node.kind == MirValueKind::SetContains || node.kind == MirValueKind::SetAdd ||
                   node.kind == MirValueKind::SetRemove || node.kind == MirValueKind::SetCount;
        };
        for (const auto kSlot : error_local_slots) {
            const auto& init = mir.functions[i].locals.data[kSlot.index()].init;
            checked_locals |= mir_has_checked_arithmetic(init);
            if (!has_hash_op) has_hash_op = mir_has_operation(init, is_hash_op);
            if (wait_slots.size() != 0 && !needs_wait_frame)
                needs_wait_frame = mir_has_operation(init, needs_frame);
        }
        // A guard or terminal expression can perform the first lookup after
        // a wait and still depend on a key computed before the wait.
        if ((wait_slots.size() != 0 && !needs_wait_frame) || !has_hash_op) {
            using Values = checked_index_range<UINT32_MAX>;
            Values values;
            if (!Values::try_make(mir.functions[i].values.len, &values))
                return frontend_error(FrontendError::TooManyItems, mir.functions[i].span);
            for (const auto kValue : values) {
                const auto& node = mir.functions[i].values[kValue.index()];
                if (!has_hash_op && is_hash_op(node)) has_hash_op = true;
                if (wait_slots.size() != 0 && !needs_wait_frame && needs_frame(node))
                    needs_wait_frame = true;
                if (has_hash_op && (wait_slots.size() == 0 || needs_wait_frame)) break;
            }
        }
        const bool kEventFrame = kEventWait && needs_wait_frame;
        fn.value()->uses_event_frame = kEventFrame;
        const bool checked_wait_locals = checked_locals && mir.functions[i].waits.len != 0;
        const bool lexical_checks = checked_locals || needs_wait_frame || has_hash_op;
        const bool has_error_prelude = error_local_count != 0 && !lexical_checks;
        bool has_action_managed_local = false;
        bool action_managed_local_ref[MirFunction::kMaxLocals]{};
        for (::safecpp::range_int<0> abi; abi < range_int{mir.functions[i].blocks.len}.value();
             ++abi) {
            for (::safecpp::range_int<0> xi;
                 xi < range_int{mir.functions[i].blocks[abi.index()].actions.len}.value();
                 ++xi) {
                const auto& action = mir.functions[i].blocks[abi.index()].actions[xi.index()];
                if (action.kind == MirBlock::Action::Kind::Bind && action.local_slot >= 0) {
                    has_action_managed_local = true;
                    if (action.local_ref_index >= 0 &&
                        action.local_ref_index < range_constant<MirFunction::kMaxLocals>().value())
                        action_managed_local_ref[action.local_ref_index] = true;
                }
            }
        }
        if (has_error_prelude && has_action_managed_local) {
            out.destroy();
            return frontend_error(
                FrontendError::UnsupportedSyntax,
                mir.functions[i].span,
                lit_str("runtime-ordered local bindings cannot use implicit error "
                        "prelude; bind and recover explicitly"));
        }
        bool callout_locals = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < mir.functions[i].locals.len; ++j)
            callout_locals |= mir_has_http_call(mir.functions[i].locals[j.index()].init);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < mir.functions[i].values.len; ++j)
            callout_locals |= mir_has_http_call(mir.functions[i].values[j.index()]);
        bool timer_locals = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < mir.functions[i].locals.len; ++j)
            timer_locals |= mir_has_timer_operation(mir.functions[i].locals[j.index()].init);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < mir.functions[i].values.len; ++j)
            timer_locals |= mir_has_timer_operation(mir.functions[i].values[j.index()]);
        if (timer_locals && (has_error_prelude || mir.functions[i].is_ws_callback))
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  mir.functions[i].span,
                                  lit_str("timer operations require explicit error recovery "
                                          "outside WebSocket callbacks"));
        if (kEventFrame && timer_locals)
            return frontend_error(FrontendError::UnsupportedSyntax,
                                  mir.functions[i].span,
                                  lit_str("dynamic timer handles require scalar wait locals"));
        const bool persistent_frame_locals = !kEventFrame &&
                                             (timer_locals || checked_wait_locals) &&
                                             mir.functions[i].waits.len != 0;
        const bool persistent_timer_locals = timer_locals && mir.functions[i].waits.len != 0;
        i64 frame_slots[MirFunction::kMaxLocals]{};
        i64 frame_overflow_slots[MirFunction::kMaxLocals]{};
        bool frame_slot_compact[MirFunction::kMaxLocals]{};
        auto is_checked_frame_local = [](const MirLocal& local) {
            return local.type == MirTypeKind::Tuple && local.init.checked_arithmetic &&
                   local.init.tuple_len == 2 && integer_bits(local.init.tuple_types[0]) &&
                   local.init.tuple_types[1] == MirTypeKind::Bool;
        };
        auto mir_range_fits_i64 = [](const IntRange& range) -> bool {
            if (range.storage == IntStorage::U64) {
                return range.max.value() >= 0 && range.max.value() <= INT64_MAX;
            }
            if (range.storage != IntStorage::Int) return true;
            const __int128 lo = range.min.value();
            const __int128 hi = range.max.value();
            return lo >= INT64_MIN && hi <= INT64_MAX;
        };
        auto mir_value_fits_i64 = [&](auto&& self,
                                      const MirValue& val,
                                      const MirFunction& fn,
                                      range_int<0, 9> depth) -> bool {
            if (depth >= 8) return false;
            if (val.type != MirTypeKind::Int) {
                return val.type != MirTypeKind::U64 && integer_bits(val.type) != 0;
            }
            if (val.wrapping_arithmetic || val.checked_arithmetic) return false;
            range_int<0, 9> next_depth;
            if (!next_depth.try_set((depth + range_constant<1>()).value())) return false;
            switch (val.kind) {
                case MirValueKind::IntConst: {
                    const __int128 kVal = val.wide_value.value();
                    return kVal >= INT64_MIN && kVal <= INT64_MAX;
                }
                case MirValueKind::IntegerCast:
                    return val.lhs != nullptr && self(self, *val.lhs, fn, next_depth);
                case MirValueKind::LocalRef: {
                    using LocalIdx = range_int<0, __int128_t{MirFunction::kMaxLocals} + 1>;
                    for (LocalIdx idx; idx < fn.locals.len;) {
                        const auto& ref_local = fn.locals[idx.index()];
                        if (ref_local.ref_index == val.local_index) {
                            if (ref_local.may_nil || ref_local.may_error) return false;
                            if (ref_local.type != MirTypeKind::Int) {
                                return ref_local.type != MirTypeKind::U64 &&
                                       integer_bits(ref_local.type) != 0;
                            }
                            return frame_slot_compact[idx.index()] ||
                                   (ref_local.has_int_range &&
                                    mir_range_fits_i64(ref_local.int_range));
                        }
                        if (!idx.try_set((idx + range_constant<1>()).value())) break;
                    }
                    return false;
                }
                case MirValueKind::IfElse:
                case MirValueKind::MinInt:
                case MirValueKind::MaxInt:
                    return val.lhs != nullptr && val.rhs != nullptr &&
                           self(self, *val.lhs, fn, next_depth) &&
                           self(self, *val.rhs, fn, next_depth);
                case MirValueKind::Add:
                case MirValueKind::Sub:
                case MirValueKind::Mul:
                case MirValueKind::Div:
                case MirValueKind::Mod:
                    return val.compute_in_i64 ||
                           (val.has_int_range && mir_range_fits_i64(val.int_range));
                default:
                    return val.has_int_range && mir_range_fits_i64(val.int_range);
            }
        };
        auto mir_local_fits_compact_i64 = [&](const MirFunction& fn,
                                              range_int<0, MirFunction::kMaxLocals> li) -> bool {
            const auto& local = fn.locals[li.index()];
            if (local.type != MirTypeKind::Int || local.may_nil || local.may_error) return false;
            if (local.has_int_range && mir_range_fits_i64(local.int_range)) return true;
            if (!mir_value_fits_i64(mir_value_fits_i64, local.init, fn, range_int<0, 9>{}))
                return false;
            using BlockIdx = range_int<0, __int128_t{UINT32_MAX} + 1>;
            using ElemIdx = range_int<0, __int128_t{UINT32_MAX} + 1>;
            for (BlockIdx bi; bi < fn.blocks.len;) {
                const auto& block = fn.blocks[bi.index()];
                for (ElemIdx xi; xi < block.actions.len;) {
                    const auto& action = block.actions[xi.index()];
                    const bool targets_local =
                        (action.local_slot >= 0 && action.local_slot == li.value()) ||
                        action.local_ref_index == range_int{local.ref_index}.value();
                    if (targets_local && action.kind != MirBlock::Action::Kind::Bind) {
                        if (action.value_index < 0 ||
                            action.value_index >= range_int{fn.values.len}.value())
                            return false;
                        range_int<0, __int128_t{UINT32_MAX} + 1> val_idx;
                        if (!val_idx.try_set(action.value_index)) return false;
                        if (!mir_value_fits_i64(mir_value_fits_i64,
                                                fn.values[val_idx.index()],
                                                fn,
                                                range_int<0, 9>{}))
                            return false;
                    }
                    if (!xi.try_set((xi + range_constant<1>()).value())) break;
                }
                for (ElemIdx ai; ai < block.assigns.len;) {
                    const auto& assign = block.assigns[ai.index()];
                    if (assign.local_ref_index == range_int{local.ref_index}.value()) {
                        if (assign.value_index < 0 ||
                            assign.value_index >= range_int{fn.values.len}.value())
                            return false;
                        range_int<0, __int128_t{UINT32_MAX} + 1> val_idx;
                        if (!val_idx.try_set(assign.value_index)) return false;
                        if (!mir_value_fits_i64(mir_value_fits_i64,
                                                fn.values[val_idx.index()],
                                                fn,
                                                range_int<0, 9>{}))
                            return false;
                    }
                    if (!ai.try_set((ai + range_constant<1>()).value())) break;
                }
                if (!bi.try_set((bi + range_constant<1>()).value())) break;
            }
            return true;
        };
        if (persistent_frame_locals) {
            using FrameCursor =
                range_int<kPersistentLocalSlotBase, __int128_t{kMaxJitHandlerSlots} + 1>;
            using ScalarWidth = range_int<1, 3>;
            using OverflowWidth = range_int<0, 2>;
            FrameCursor next_slot;
            static_assert(MirFunction::kMaxLocals <= kMaxPersistentScalarLocals);
            using LocalCursor = range_int<0, __int128_t{MirFunction::kMaxLocals} + 1>;
            for (LocalCursor li; li < mir.functions[i].locals.len;) {
                range_int<0, MirFunction::kMaxLocals> local_idx;
                if (!local_idx.try_set(li.value())) break;
                const auto& local = mir.functions[i].locals[local_idx.index()];
                const bool scalar = !local.may_nil && !local.may_error &&
                                    (local.type == MirTypeKind::Bool || integer_bits(local.type));
                const bool checked_result = is_checked_frame_local(local);
                if (timer_locals &&
                    (local.ref_index >= kMaxPersistentScalarLocals || (!scalar && !checked_result)))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax,
                        local.span,
                        lit_str("timer wait routes preserve only nonoptional "
                                "Bool, integer, checked result and timer-handle locals"));
                if (scalar || checked_result) {
                    const auto type = checked_result ? local.init.tuple_types[0] : local.type;
                    const bool compact_i64 =
                        !checked_result && type == MirTypeKind::Int &&
                        mir_local_fits_compact_i64(mir.functions[i], local_idx);
                    const auto scalar_slots = (type == MirTypeKind::Int && !compact_i64)
                                                  ? ScalarWidth::constant<2>()
                                                  : ScalarWidth::constant<1>();
                    const auto overflow_slots = checked_result ? OverflowWidth::constant<1>()
                                                               : OverflowWidth::constant<0>();
                    const auto scalar_end = next_slot + scalar_slots;
                    FrameCursor end;
                    if (!end.try_set((scalar_end + overflow_slots).value()))
                        return frontend_error(
                            FrontendError::TooManyItems,
                            local.span,
                            lit_str("timer wait locals exceed the handler frame"));
                    frame_slots[local_idx.index()] = next_slot.value();
                    frame_slot_compact[local_idx.index()] = compact_i64;
                    if (checked_result)
                        frame_overflow_slots[local_idx.index()] = scalar_end.value();
                    next_slot = end;
                }
                if (!li.try_set((li + range_constant<1>()).value())) break;
            }
        }
        const bool lexical_locals = callout_locals || timer_locals || lexical_checks;
        u32 local_blocks[MirFunction::kMaxLocals]{};
        i64 local_order_start[MirFunction::kMaxLocals]{};
        const i64 local_count_i = range_int{mir.functions[i].locals.len}.value();
        for (::safecpp::range_int<0> li; li < local_count_i; ++li) {
            local_order_start[li.index()] =
                range_int{mir.functions[i].locals[li.index()].span.start}.value();
        }
        if (callout_locals) {
            constexpr auto detail = lit_str(
                "httpCall requires a let binding before optional guards; explicit waits, implicit "
                "error propagation and non-HTTP callbacks are outside this callout profile");
            if (has_error_prelude || mir.functions[i].waits.len || mir.functions[i].is_timer ||
                mir.functions[i].is_ws_callback)
                return frontend_error(
                    FrontendError::UnsupportedSyntax, mir.functions[i].span, detail);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < mir.functions[i].blocks.len;
                 ++j) {
                const auto& block = mir.functions[i].blocks[j.index()];
                if (mir_has_http_call(block.term.cond) || mir_has_http_call(block.term.lhs) ||
                    mir_has_http_call(block.term.rhs))
                    return frontend_error(
                        FrontendError::UnsupportedSyntax, block.term.span, detail);
            }
        }
        if (lexical_locals) {
            // Pure routes historically hoist their locals. Calls and timers have effects:
            // bind each local at the next lexical control boundary instead, so a
            // failed guard cannot run later calls or their request construction.
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len;
                 ++li) {
                const auto start = mir.functions[i].locals[li.index()].span.start;
                u32 nearest = 0xffffffffu;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < mir.functions[i].blocks.len;
                     ++bi) {
                    const auto at = mir.functions[i].blocks[bi.index()].term.span.start;
                    if (at >= start && at < nearest) {
                        nearest = at;
                        local_blocks[li.index()] = bi.to<unsigned>();
                    }
                }
            }
            const i64 block_count_i = range_int{mir.functions[i].blocks.len}.value();
            const i64 value_count_i = range_int{mir.functions[i].values.len}.value();
            for (::safecpp::range_int<0> li; li < local_count_i; ++li) {
                const auto& local = mir.functions[i].locals[li.index()];
                if (local.name.len.value() != 0) continue;
                const i64 ref = range_int{local.ref_index}.value();
                for (::safecpp::range_int<0> bi; bi < block_count_i; ++bi) {
                    const auto& block = mir.functions[i].blocks[bi.index()];
                    const i64 assign_count_i = range_int{block.assigns.len}.value();
                    const i64 effect_count_i = range_int{block.effects.len}.value();
                    i64 use_start = -1;
                    for (::safecpp::range_int<0> ai; ai < assign_count_i; ++ai) {
                        const i64 vi = block.assigns[ai.index()].value_index;
                        if (vi >= 0 && vi < value_count_i &&
                            mir_value_uses_local(mir.functions[i].values[vi], ref)) {
                            use_start = 0;
                            break;
                        }
                    }
                    if (use_start < 0) {
                        for (::safecpp::range_int<0> ei; ei < effect_count_i; ++ei) {
                            const i64 vi = range_int{block.effects[ei.index()].value_index}.value();
                            if (vi >= 0 && vi < value_count_i &&
                                mir_value_uses_local(mir.functions[i].values[vi], ref)) {
                                use_start = range_int{block.effects[ei.index()].span.start}.value();
                                break;
                            }
                        }
                    }
                    if (use_start < 0 &&
                        (mir_value_uses_local(block.term.cond, ref) ||
                         mir_value_uses_local(block.term.lhs, ref) ||
                         mir_value_uses_local(block.term.rhs, ref) ||
                         (block.term.forward_path_value &&
                          mir_value_uses_local(*block.term.forward_path_value, ref)) ||
                         (block.term.forward_body_value &&
                          mir_value_uses_local(*block.term.forward_body_value, ref)) ||
                         (block.term.forward_hash_value &&
                          mir_value_uses_local(*block.term.forward_hash_value, ref)) ||
                         range_int{block.term.local_ref_index}.value() == ref ||
                         range_int{block.term.response_body_local_index}.value() == ref)) {
                        use_start = range_int{block.term.span.start}.value();
                    }
                    if (use_start < 0) continue;
                    const i64 cur_block_idx = range_int{local_blocks[li.index()]}.value();
                    if (bi <= cur_block_idx) {
                        if (bi < cur_block_idx &&
                            !range_int{bi}.try_to_unsigned(&local_blocks[li.index()]))
                            return frontend_error(FrontendError::TooManyItems, local.span);
                        if (use_start < local_order_start[li.index()])
                            local_order_start[li.index()] = use_start;
                    }
                }
            }
            for (::safecpp::range_int<0> pass; pass < local_count_i; ++pass) {
                bool changed = false;
                for (::safecpp::range_int<0> li; li < local_count_i; ++li) {
                    if (mir.functions[i].locals[li.index()].name.len.value() != 0) continue;
                    const i64 ref =
                        range_int{mir.functions[i].locals[li.index()].ref_index}.value();
                    for (::safecpp::range_int<0> lj; lj < local_count_i; ++lj) {
                        if (li == lj.value()) continue;
                        if (!mir_value_uses_local(mir.functions[i].locals[lj.index()].init, ref))
                            continue;
                        if (local_blocks[lj.index()] < local_blocks[li.index()]) {
                            local_blocks[li.index()] = local_blocks[lj.index()];
                            changed = true;
                        }
                        if (local_order_start[lj.index()] < local_order_start[li.index()]) {
                            local_order_start[li.index()] = local_order_start[lj.index()];
                            changed = true;
                        }
                    }
                }
                if (!changed) break;
            }
        }
        if (mir.functions[i].is_ws_callback && has_error_prelude)
            return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
        rir::BlockId prelude_block{};
        if (has_error_prelude) {
            auto block = b.create_block(fn.value(), prelude_label());
            if (!block) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
            prelude_block = block.value();
        }

        rir::BlockId frame_gate[rir::Function::kMaxResumeBlocks]{};
        rir::BlockId frame_failure{};
        if (persistent_frame_locals) {
            if (!mir.functions[i].has_explicit_resume_blocks)
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            for (const auto state : resume_slots) {
                auto gate = b.create_block(fn.value(), lit("frame.check"));
                if (!gate) return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
                state.at(frame_gate) = gate.value();
            }
            auto failure = b.create_block(fn.value(), lit("frame.missing"));
            if (!failure) return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            frame_failure = failure.value();
        }
        rir::BlockId block_ids[MirFunction::kMaxBlocks]{};
        RaceLoweringContext race_ctx{};
        race_ctx.function = &mir.functions[i];
        race_ctx.result_type = &http_race_result_type;
        race_ctx.fanout_types = http_fanout_result_types;
        for (range_int<0, __int128_t{UINT32_MAX} + 1> block_index;
             block_index < mir.functions[i].blocks.len;
             ++block_index) {
            const auto bi = block_index.to<decltype(mir.functions[i].blocks.len)>();
            auto block = b.create_block(fn.value(), mir.functions[i].blocks[bi].label);
            if (!block) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
            block_ids[bi] = block.value();
        }
        for (const auto slot : wait_slots) {
            if (mir.functions[i].waits.data[slot.index()].kind != WaitKind::HttpRace) continue;
            const auto state = slot + range_constant<1>();
            const auto continuation = mir.functions[i].resume_blocks[state.index()];
            if (continuation >= mir.functions[i].blocks.len)
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            auto gate = b.create_block(fn.value(), lit("http.race.resume"));
            if (!gate) return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            auto& race = slot.at(race_ctx.waits);
            race.resume_gate = gate.value();
            race.continuation =
                persistent_frame_locals ? state.at(frame_gate) : block_ids[continuation];
        }
        if (mir.functions[i].blocks.len == 0) {
            out.destroy();
            return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
        }
        if (mir.functions[i].has_explicit_resume_blocks) {
            rir::BlockId resume_blocks[rir::Function::kMaxResumeBlocks]{};
            for (const auto state : resume_slots) {
                const auto continuation = mir.functions[i].resume_blocks[state.index()];
                if (continuation >= mir.functions[i].blocks.len) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
                }
                const auto wait_slot = state.max(range_constant<1>()) - range_constant<1>();
                state.at(resume_blocks) =
                    state != 0 && mir.functions[i].waits.data[wait_slot.index()].kind ==
                                      WaitKind::HttpRace
                        ? wait_slot.at(race_ctx.waits).resume_gate
                        : (persistent_frame_locals ? state.at(frame_gate)
                                                   : block_ids[continuation]);
            }
            if (has_error_prelude) range_constant<0>().at(resume_blocks) = prelude_block;
            if (!b.set_explicit_resume_blocks(
                    fn.value(),
                    resume_blocks,
                    resume_slots.size().to<decltype(fn.value()->yield_count)>())) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            }
        } else if (mir.functions[i].state_zero_enters_entry) {
            if (mir.functions[i].resume_terminal_block >= mir.functions[i].blocks.len ||
                !b.set_state_zero_entry_resume(fn.value(),
                                               block_ids[mir.functions[i].resume_terminal_block],
                                               has_error_prelude ? prelude_block : block_ids[0])) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            }
        }
        if (persistent_frame_locals) {
            const rir::SourceLoc location{mir.functions[i].span.line, mir.functions[i].span.col};
            b.set_insert_point(fn.value(), frame_failure);
            if (!b.emit_ret_status(503, location))
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            for (const auto state : resume_slots) {
                b.set_insert_point(fn.value(), state.at(frame_gate));
                auto count = b.emit_ctx_slot_count(location);
                auto required =
                    b.emit_const_i32(range_constant<kMaxJitHandlerSlots>().to<int>(), location);
                if (!count || !required)
                    return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
                auto enough =
                    b.emit_cmp(rir::Opcode::CmpGe, count.value(), required.value(), location);
                if (!enough || !b.emit_br(enough.value(),
                                          block_ids[mir.functions[i].resume_blocks[state.index()]],
                                          frame_failure,
                                          location))
                    return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
        }
        rir::BlockId error_return_block{};
        rir::BlockId error_check_blocks[MirFunction::kMaxLocals]{};
        ErrorLocalSlots error_check_slots;
        const auto extra_checks = error_local_count.max(range_constant<1>()) - range_constant<1>();
        if (has_error_prelude &&
            !ErrorLocalSlots::try_make(extra_checks.value(), &error_check_slots)) {
            out.destroy();
            return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
        }
        if (error_local_count != 0) {
            auto error_block = b.create_block(fn.value(), error_return_label());
            if (!error_block) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
            error_return_block = error_block.value();
            for (const auto slot : error_check_slots) {
                auto check_block = b.create_block(fn.value(), error_check_label());
                if (!check_block) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
                }
                slot.at(error_check_blocks) = check_block.value();
            }
        }

        b.set_insert_point(fn.value(), has_error_prelude ? prelude_block : block_ids[0]);

        rir::ValueId local_vals[MirFunction::kMaxLocals]{};
        for (const auto li : ::safecpp::checked_index_range<MirFunction::kMaxLocals>::constant<
                 MirFunction::kMaxLocals>())
            if (action_managed_local_ref[li.index()]) local_vals[li.index()] = rir::kNoValue;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len; ++li) {
            if (lexical_locals) continue;
            bool action_managed = false;
            for (::safecpp::range_int<0> abi;
                 abi < range_int{mir.functions[i].blocks.len}.value() && !action_managed;
                 ++abi)
                for (::safecpp::range_int<0> xi;
                     xi < range_int{mir.functions[i].blocks[abi.index()].actions.len}.value();
                     ++xi)
                    if (mir.functions[i].blocks[abi.index()].actions[xi.index()].kind ==
                            MirBlock::Action::Kind::Bind &&
                        mir.functions[i].blocks[abi.index()].actions[xi.index()].local_slot ==
                            range_int{li}.value())
                        action_managed = true;
            if (action_managed) continue;
            auto val = materialize_local_init(mir.functions[i].locals[li.index()],
                                              mir,
                                              variant_infos,
                                              tuple_infos,
                                              &tuple_info_count,
                                              error_scalar_infos,
                                              error_variant_infos,
                                              error_struct_infos,
                                              error_struct_def.value(),
                                              user_struct_defs,
                                              b,
                                              local_vals,
                                              MirFunction::kMaxLocals,
                                              mir.functions[i].name,
                                              out.module.name,
                                              &race_ctx);
            if (!val) {
                out.destroy();
                return core::make_unexpected(val.error());
            }
            local_vals[mir.functions[i].locals[li.index()].ref_index] = val.value();
        }

        bool has_cfg_state = false;
        for (::safecpp::range_int<0> li; li < range_int{mir.functions[i].locals.len}.value();
             ++li) {
            if (mir.functions[i].locals[li.index()].is_mutable) has_cfg_state = true;
        }
        for (::safecpp::range_int<0> bi; bi < range_int{mir.functions[i].blocks.len}.value();
             ++bi) {
            const auto& blk = mir.functions[i].blocks[bi.index()];
            if (blk.assigns.len != 0 || blk.term.kind == MirTerminatorKind::Jump ||
                blk.term.kind == MirTerminatorKind::LoopHeader)
                has_cfg_state = true;
        }

        rir::ValueId cfg_zero_i32 = rir::kNoValue;
        rir::ValueId cfg_zero_i64 = rir::kNoValue;
        rir::ValueId cfg_zero_int = rir::kNoValue;
        if (has_cfg_state) {
            const rir::SourceLoc floc{mir.functions[i].span.line, mir.functions[i].span.col};
            auto z32 = b.emit_const_i32(0, floc);
            auto z64 = b.emit_const_i64(0, floc);
            auto zi = b.emit_integer(rir::TypeKind::Int, 0, floc);
            if (!z32 || !z64 || !zi) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
            cfg_zero_i32 = z32.value();
            cfg_zero_i64 = z64.value();
            cfg_zero_int = zi.value();
        }

        auto check_local_error = [&](const MirLocal& local,
                                     rir::BlockId next_block) -> FrontendResult<void> {
            const auto local_shape = resolved_shape(mir, local);
            auto* err_info = error_info_for(local_shape,
                                            local.error_struct_index,
                                            error_scalar_infos,
                                            error_variant_infos,
                                            error_struct_infos);
            if (!err_info) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, local.span);
            }
            auto err = b.emit_struct_field(local_vals[local.ref_index],
                                           error_field_name(),
                                           err_info->error_opt_type,
                                           {local.span.line, local.span.col});
            if (!err) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, local.span);
            }
            auto no_error = b.emit_opt_is_nil(err.value(), {local.span.line, local.span.col});
            if (!no_error) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, local.span);
            }
            if (!b.emit_br(no_error.value(),
                           next_block,
                           error_return_block,
                           {local.span.line, local.span.col})) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, local.span);
            }
            return {};
        };
        const rir::BlockId kLocalContinuation = b.cur_block_id;
        if (has_error_prelude) {
            ErrorLocalSlots::count_type emitted;
            for (const auto slot : error_local_slots) {
                const auto& local = mir.functions[i].locals.data[slot.index()];
                if (!local_needs_error_prelude(local)) continue;
                if (local.ref_index >= MirFunction::kMaxLocals) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                }
                ErrorLocalSlots::index_type ordinal;
                if (!ordinal.try_set(emitted.value()) || ordinal >= error_local_count.value()) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, local.span);
                }
                const auto next = ordinal + range_constant<1>();
                const bool more = next < error_local_count.value();
                const rir::BlockId next_block =
                    more ? ordinal.at(error_check_blocks) : block_ids[0];
                auto checked = check_local_error(local, next_block);
                if (!checked) return checked;
                emitted = next;
                if (more) b.set_insert_point(fn.value(), next_block);
            }
            if (emitted != error_local_count.value()) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            }
        }
        if (error_local_count != 0) {
            b.set_insert_point(fn.value(), error_return_block);
            if (!b.emit_ret_status(500, {mir.functions[i].span.line, mir.functions[i].span.col})) {
                out.destroy();
                return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
            }
        }

        rir::ValueId block_end_locals[MirFunction::kMaxBlocks][MirFunction::kMaxLocals]{};
        rir::BlockId rir_exit_block[MirFunction::kMaxBlocks]{};
        for (::safecpp::range_int<0> bi; bi < range_int{mir.functions[i].blocks.len}.value(); ++bi)
            for (const auto li : ::safecpp::checked_index_range<MirFunction::kMaxLocals>::constant<
                     MirFunction::kMaxLocals>())
                if (action_managed_local_ref[li.index()])
                    block_end_locals[bi.index()][li.index()] = rir::kNoValue;
        for (::safecpp::range_int<0> bi; bi < range_int{mir.functions[i].blocks.len}.value(); ++bi)
            rir_exit_block[bi.index()] = block_ids[bi.index()];

        using CfgSlots = checked_index_range<MirFunction::kMaxBlocks>;
        using CfgSlot = CfgSlots::index_type;
        using CfgCount = CfgSlots::count_type;
        CfgSlots cfg_blocks;
        if (!CfgSlots::try_make(mir.functions[i].blocks.len, &cfg_blocks)) {
            out.destroy();
            return frontend_error(FrontendError::TooManyItems, mir.functions[i].span);
        }
        struct CfgPreds {
            CfgSlot list[MirFunction::kMaxBlocks]{};
            CfgCount count;

            [[nodiscard]] bool append(CfgSlot from) {
                CfgSlot slot;
                if (!slot.try_set(count.value())) return false;
                slot.at(list) = from;
                count = slot + range_constant<1>();
                return true;
            }
        };
        CfgPreds preds[MirFunction::kMaxBlocks]{};
        rir::BlockId edge_target[MirFunction::kMaxBlocks][MirFunction::kMaxBlocks]{};
        for (::safecpp::range_int<0> a; a < range_int{mir.functions[i].blocks.len}.value(); ++a)
            for (::safecpp::range_int<0> c; c < range_int{mir.functions[i].blocks.len}.value(); ++c)
                edge_target[a.index()][c.index()] = block_ids[c.index()];

        rir::ValueId loop_iter_phi[MirFunction::kMaxBlocks]{};
        i64 loop_iter_phi_inst[MirFunction::kMaxBlocks]{};
        bool loop_is_i64[MirFunction::kMaxBlocks]{};
        bool loop_is_int[MirFunction::kMaxBlocks]{};
        rir::ValueId loop_start_snapshot[MirFunction::kMaxBlocks]{};
        rir::ValueId loop_end_snapshot[MirFunction::kMaxBlocks]{};
        bool loop_bounds_snapshotted[MirFunction::kMaxBlocks]{};
        rir::ValueId loop_var_phi[MirFunction::kMaxBlocks][MirFunction::kMaxLocals]{};
        i64 loop_var_phi_inst[MirFunction::kMaxBlocks][MirFunction::kMaxLocals]{};
        for (const auto hi : ::safecpp::checked_index_range<MirFunction::kMaxBlocks>::constant<
                 MirFunction::kMaxBlocks>()) {
            loop_iter_phi[hi.index()] = rir::kNoValue;
            loop_iter_phi_inst[hi.index()] = -1;
            for (const auto li : ::safecpp::checked_index_range<MirFunction::kMaxLocals>::constant<
                     MirFunction::kMaxLocals>()) {
                loop_var_phi[hi.index()][li.index()] = rir::kNoValue;
                loop_var_phi_inst[hi.index()][li.index()] = -1;
            }
        }

        struct Trampoline {
            rir::BlockId blk{};
            CfgSlot pred_a_idx;
            CfgSlot pred_b_idx;
            bool pred_a_is_trampoline = false;
            CfgSlot pred_a_trampoline;
            rir::BlockId next_blk{};
        };
        using JoinOffsets = checked_index_range<MirFunction::kMaxBlocks - 2>;
        struct TrampolineRange {
            CfgCount start;
            JoinOffsets offsets;
            CfgSlot last;

            [[nodiscard]] CfgSlot slot_at(JoinOffsets::index_type offset) const {
                CfgSlot slot;
                if (!slot.try_set_at_most(start + offset, last))
                    RUT_TRAP("RIR trampoline index exceeded the admitted join range");
                return slot;
            }
        };
        Trampoline trampolines[MirFunction::kMaxBlocks]{};
        TrampolineRange joins[MirFunction::kMaxBlocks]{};

        if (has_cfg_state) {
            using MirBlockTarget = range_int<0, __int128_t{UINT32_MAX} + 1>;
            const auto append_pred = [&] [[nodiscard]] (MirBlockTarget raw_target, CfgSlot from) {
                if (raw_target >= cfg_blocks.size().value()) return true;
                CfgSlot target;
                return target.try_set(raw_target.value()) && target.at(preds).append(from);
            };
            for (const auto bi : cfg_blocks) {
                const auto& t = mir.functions[i].blocks.data[bi.index()].term;
                const bool branch =
                    t.kind == MirTerminatorKind::Branch || t.kind == MirTerminatorKind::LoopHeader;
                if ((branch || t.kind == MirTerminatorKind::Jump) &&
                    (!append_pred(range_int{t.then_block}, bi) ||
                     (branch && !append_pred(range_int{t.else_block}, bi)))) {
                    out.destroy();
                    return frontend_error(
                        FrontendError::TooManyItems, t.span, lit_str("too many CFG predecessors"));
                }
            }

            // All joins share the same fixed trampoline storage.
            CfgCount total_trampolines;
            for (const auto bi : cfg_blocks) {
                const auto& term = mir.functions[i].blocks.data[bi.index()].term;
                const auto predecessors = bi.at(preds).count;
                if (term.kind == MirTerminatorKind::LoopHeader || predecessors <= 2) continue;
                auto& join = bi.at(joins);
                join.start = total_trampolines;
                if (!JoinOffsets::try_make((predecessors - range_constant<2>()).value(),
                                           &join.offsets) ||
                    !total_trampolines.try_set((join.start + join.offsets.size()).value())) {
                    out.destroy();
                    return frontend_error(FrontendError::TooManyItems,
                                          term.span,
                                          lit_str("too many CFG join trampolines"));
                }
                join.last = total_trampolines.max(range_constant<1>()) - range_constant<1>();
            }

            for (const auto bi : cfg_blocks) {
                const auto& join = bi.at(joins);
                for (const auto offset : join.offsets) {
                    auto tb = b.create_block(fn.value(), lit("loop"));
                    if (!tb) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
                    }
                    join.slot_at(offset).at(trampolines).blk = tb.value();
                }
                const auto& predecessors = bi.at(preds).list;
                for (const auto offset : join.offsets) {
                    const auto slot = join.slot_at(offset);
                    auto& tr = slot.at(trampolines);
                    CfgSlot next;
                    tr.next_blk = next.try_set_at_most(slot + range_constant<1>(), join.last)
                                      ? next.at(trampolines).blk
                                      : bi.at(block_ids);
                    tr.pred_b_idx = (offset + range_constant<1>()).at(predecessors);
                    if (offset == 0) {
                        tr.pred_a_idx = predecessors[0];
                        bi.at(tr.pred_a_idx.at(edge_target)) = tr.blk;
                    } else {
                        tr.pred_a_is_trampoline = true;
                        tr.pred_a_trampoline = slot.max(range_constant<1>()) - range_constant<1>();
                    }
                    bi.at(tr.pred_b_idx.at(edge_target)) = tr.blk;
                }
            }
        }

        auto restore_cfg_state = [&](i64 bi) -> FrontendResult<void> {
            if (preds[bi].count == 1) {
                const auto p0 = preds[bi].list[0];
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    local_vals[li.index()] = p0.at(block_end_locals)[li.index()];
            } else if (preds[bi].count == 2) {
                const auto p0 = preds[bi].list[0];
                const auto p1 = preds[bi].list[1];
                const rir::SourceLoc loc{mir.functions[i].blocks[bi].term.span.line,
                                         mir.functions[i].blocks[bi].term.span.col};
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    local_vals[li.index()] = p0.at(block_end_locals)[li.index()];
                for (::safecpp::range_int<0> li;
                     li < range_int{mir.functions[i].locals.len}.value();
                     ++li) {
                    if (!mir.functions[i].locals[li.index()].is_mutable) continue;
                    const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                    const rir::ValueId v0 = p0.at(block_end_locals)[ref];
                    const rir::ValueId v1 = p1.at(block_end_locals)[ref];
                    if (v0 != v1) {
                        auto pv =
                            b.emit_phi(v0, p0.at(rir_exit_block), v1, p1.at(rir_exit_block), loc);
                        if (!pv) {
                            return frontend_error(FrontendError::OutOfMemory,
                                                  mir.functions[i].blocks[bi].term.span);
                        }
                        local_vals[ref] = pv.value();
                    }
                }
            } else if (preds[bi].count > 2) {
                const rir::SourceLoc loc{mir.functions[i].blocks[bi].term.span.line,
                                         mir.functions[i].blocks[bi].term.span.col};
                rir::ValueId tramp_locals[MirFunction::kMaxBlocks][MirFunction::kMaxLocals]{};
                const auto& join = joins[bi];
                const rir::BlockId saved_blk = b.cur_block_id;
                for (const auto offset : join.offsets) {
                    const auto slot = join.slot_at(offset);
                    const auto& tr = slot.at(trampolines);
                    b.set_insert_point(fn.value(), tr.blk);
                    const rir::BlockId blk_a = tr.pred_a_is_trampoline
                                                   ? tr.pred_a_trampoline.at(trampolines).blk
                                                   : tr.pred_a_idx.at(rir_exit_block);
                    const rir::BlockId blk_b = tr.pred_b_idx.at(rir_exit_block);
                    const rir::ValueId* vals_a = tr.pred_a_is_trampoline
                                                     ? tr.pred_a_trampoline.at(tramp_locals)
                                                     : tr.pred_a_idx.at(block_end_locals);
                    const rir::ValueId* vals_b = tr.pred_b_idx.at(block_end_locals);
                    auto& slot_locals = slot.at(tramp_locals);
                    for (::safecpp::range_int<0> li;
                         li < range_constant<MirFunction::kMaxLocals>().value();
                         ++li)
                        slot_locals[li.index()] = vals_a[li.index()];
                    for (::safecpp::range_int<0> li;
                         li < range_int{mir.functions[i].locals.len}.value();
                         ++li) {
                        if (!mir.functions[i].locals[li.index()].is_mutable) continue;
                        const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                        if (vals_a[ref] != vals_b[ref]) {
                            auto pv = b.emit_phi(vals_a[ref], blk_a, vals_b[ref], blk_b, loc);
                            if (!pv) {
                                return frontend_error(FrontendError::OutOfMemory,
                                                      mir.functions[i].blocks[bi].term.span);
                            }
                            slot_locals[ref] = pv.value();
                        }
                    }
                    if (!b.emit_jmp(tr.next_blk, loc)) {
                        return frontend_error(FrontendError::OutOfMemory,
                                              mir.functions[i].blocks[bi].term.span);
                    }
                }
                b.set_insert_point(fn.value(), saved_blk);
                const rir::BlockId last_blk = join.last.at(trampolines).blk;
                const auto last_pred_slot =
                    preds[bi].count.max(range_constant<1>()) - range_constant<1>();
                const auto last_pred = last_pred_slot.at(preds[bi].list);
                const rir::ValueId* vals_a = join.last.at(tramp_locals);
                const rir::ValueId* vals_b = last_pred.at(block_end_locals);
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    local_vals[li.index()] = vals_a[li.index()];
                for (::safecpp::range_int<0> li;
                     li < range_int{mir.functions[i].locals.len}.value();
                     ++li) {
                    if (!mir.functions[i].locals[li.index()].is_mutable) continue;
                    const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                    if (vals_a[ref] != vals_b[ref]) {
                        auto pv = b.emit_phi(
                            vals_a[ref], last_blk, vals_b[ref], last_pred.at(rir_exit_block), loc);
                        if (!pv) {
                            return frontend_error(FrontendError::OutOfMemory,
                                                  mir.functions[i].blocks[bi].term.span);
                        }
                        local_vals[ref] = pv.value();
                    }
                }
            }

            return {};
        };

        auto record_rir_exit_block = [&](i64 bi) {
            rir_exit_block[bi] = b.cur_block_id;
            if (!has_cfg_state) return;
            for (::safecpp::range_int<0> hi; hi < range_int{mir.functions[i].blocks.len}.value();
                 ++hi) {
                const auto& header_term = mir.functions[i].blocks[hi.index()].term;
                if (header_term.kind != MirTerminatorKind::LoopHeader ||
                    header_term.latch_block != bi)
                    continue;
                auto& header_block = fn.value()->blocks[block_ids[hi.index()].id];
                if (loop_iter_phi_inst[hi.index()] >= 0)
                    header_block.insts[loop_iter_phi_inst[hi.index()]].imm.block_targets[1] =
                        rir_exit_block[bi];
                for (::safecpp::range_int<0> li;
                     li < range_int{mir.functions[i].locals.len}.value();
                     ++li) {
                    const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                    if (loop_var_phi_inst[hi.index()][ref] >= 0)
                        header_block.insts[loop_var_phi_inst[hi.index()][ref]]
                            .imm.block_targets[1] = rir_exit_block[bi];
                }
            }
        };

        auto persist_local = [&](i64 li, rir::ValueId value) -> FrontendResult<void> {
            const auto& local = mir.functions[i].locals[li];
            if (!persistent_frame_locals || frame_slots[li] == 0) return {};
            const rir::SourceLoc location{local.span.line, local.span.col};
            range_int<0, kMaxJitHandlerSlots> slot;
            if (!slot.try_set(frame_slots[li]))
                return frontend_error(FrontendError::OutOfMemory, local.span);
            if (!is_checked_frame_local(local)) {
                if (!b.emit_ctx_store_scalar(
                        slot.to<unsigned>(), value, location, frame_slot_compact[li]))
                    return frontend_error(FrontendError::OutOfMemory, local.span);
                return {};
            }
            const auto* tuple_type = fn.value()->values[value.id].type;
            if (tuple_type->kind != rir::TypeKind::Struct || tuple_type->struct_def == nullptr ||
                tuple_type->struct_def->field_count != 2)
                return frontend_error(FrontendError::UnsupportedSyntax, local.span);
            const auto* fields = tuple_type->struct_def->fields();
            auto payload = b.emit_struct_field(value, fields[0].name, fields[0].type, location);
            auto flag = b.emit_struct_field(value, fields[1].name, fields[1].type, location);
            if (!payload || !flag) return frontend_error(FrontendError::OutOfMemory, local.span);
            range_int<0, kMaxJitHandlerSlots> overflow_slot;
            if (!overflow_slot.try_set(frame_overflow_slots[li]) ||
                !b.emit_ctx_store_scalar(slot.to<unsigned>(), payload.value(), location) ||
                !b.emit_ctx_store_scalar(overflow_slot.to<unsigned>(), flag.value(), location))
                return frontend_error(FrontendError::OutOfMemory, local.span);
            return {};
        };

        for (range_int<0, __int128_t{UINT32_MAX} + 1> block_index;
             block_index < mir.functions[i].blocks.len;
             ++block_index) {
            const auto bi = block_index.to<decltype(mir.functions[i].blocks.len)>();
            b.set_insert_point(fn.value(),
                               bi == 0 && !has_error_prelude && mir.functions[i].waits.len == 0 &&
                                       !mir.functions[i].has_explicit_resume_blocks
                                   ? kLocalContinuation
                                   : block_ids[bi]);
            if (mir.functions[i].has_explicit_resume_blocks) {
                const Span store_span = mir.functions[i].blocks[bi].term.span;
                for (const auto wait_index : wait_slots) {
                    const auto state = wait_index + range_constant<1>();
                    if (mir.functions[i].resume_blocks[state.index()] != bi) continue;
                    if (mir.functions[i].waits.data[wait_index.index()].kind == WaitKind::HttpRace)
                        continue;
                    // Slot persistence is optional at runtime: some callers run
                    // handlers without frame slots by leaving ctx.slot_count==0.
                    // Codegen defends against this by guarding slot writes with
                    // the stored slot_count.
                    using HandlerSlot = decltype(jit::HandlerCtx::slot_count);
                    auto kind = b.emit_resume_event_kind({store_span.line, store_span.col});
                    if (!kind ||
                        !b.emit_ctx_store_slot_i32(wait_kind_slot(wait_index).to<HandlerSlot>(),
                                                   kind.value(),
                                                   {store_span.line, store_span.col})) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, store_span);
                    }
                    auto result = b.emit_resume_event_result({store_span.line, store_span.col});
                    if (!result ||
                        !b.emit_ctx_store_slot_i32(wait_result_slot(wait_index).to<HandlerSlot>(),
                                                   result.value(),
                                                   {store_span.line, store_span.col})) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, store_span);
                    }
                }
            }
            if (persistent_frame_locals) {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < mir.functions[i].locals.len;
                     ++li) {
                    const auto& local = mir.functions[i].locals[li.index()];
                    if (frame_slots[li.index()] == 0) continue;
                    const bool checked_result = is_checked_frame_local(local);
                    const rir::SourceLoc location{local.span.line, local.span.col};
                    const rir::Type* scalar_ty = nullptr;
                    const TupleLoweringInfo* tuple_info = nullptr;
                    if (checked_result) {
                        const auto shape = resolved_shape(mir, local.init);
                        auto tuple = get_or_create_tuple_lowering(shape.tuple_len,
                                                                  shape.tuple_types,
                                                                  shape.tuple_variant_indices,
                                                                  shape.tuple_struct_indices,
                                                                  variant_infos,
                                                                  user_struct_defs,
                                                                  tuple_infos,
                                                                  &tuple_info_count,
                                                                  b,
                                                                  local.span,
                                                                  shape.tuple_has_int_range,
                                                                  shape.tuple_int_ranges);
                        if (!tuple) return core::make_unexpected(tuple.error());
                        tuple_info = tuple.value();
                        scalar_ty = tuple_info->struct_def->fields()[0].type;
                    } else {
                        auto ty = rir_type_for_flat_shape(resolved_shape(mir, local),
                                                          variant_infos,
                                                          tuple_infos,
                                                          &tuple_info_count,
                                                          user_struct_defs,
                                                          b,
                                                          local.span);
                        if (!ty) return core::make_unexpected(ty.error());
                        scalar_ty = ty.value();
                    }
                    auto restored = b.emit_ctx_load_scalar(frame_slots[li.index()],
                                                           scalar_ty,
                                                           location,
                                                           frame_slot_compact[li.index()]);
                    if (!restored) return frontend_error(FrontendError::OutOfMemory, local.span);
                    local_vals[local.ref_index] = restored.value();
                    if (checked_result) {
                        range_int<0, kMaxJitHandlerSlots> overflow_slot;
                        if (!overflow_slot.try_set(frame_overflow_slots[li.index()]))
                            return frontend_error(FrontendError::OutOfMemory, local.span);
                        auto flag = b.emit_ctx_load_scalar(
                            overflow_slot.to<unsigned>(), rir::TypeKind::Bool, location);
                        if (!flag) return frontend_error(FrontendError::OutOfMemory, local.span);
                        rir::ValueId fields[] = {restored.value(), flag.value()};
                        auto record =
                            b.emit_struct_create(tuple_info->struct_def, fields, 2, location);
                        if (!record) return frontend_error(FrontendError::OutOfMemory, local.span);
                        local_vals[local.ref_index] = record.value();
                    }
                }
            }
            if (has_cfg_state && bi > 0 && !persistent_timer_locals &&
                mir.functions[i].blocks[bi].term.kind != MirTerminatorKind::LoopHeader) {
                auto restored = restore_cfg_state(bi);
                if (!restored) {
                    out.destroy();
                    return core::make_unexpected(restored.error());
                }
            }
            if (persistent_frame_locals && checked_wait_locals && bi != 0) {
                bool is_resume_block = false;
                Span current_wait{};
                for (const auto slot : wait_slots) {
                    const auto state = slot + range_constant<1>();
                    if (mir.functions[i].resume_blocks[state.index()] != bi) continue;
                    const auto& wait = mir.functions[i].waits.data[slot.index()];
                    // HTTP call liveness already preserves every value used by the
                    // continuation. Replaying local initializers here would change
                    // a request ID and charge the arena twice for digest results.
                    if (wait.kind == WaitKind::HttpRace) break;
                    is_resume_block = true;
                    current_wait = wait.span;
                    break;
                }
                if (is_resume_block) {
                    for (::safecpp::range_int<0> li;
                         li < range_int{mir.functions[i].locals.len}.value();
                         ++li) {
                        const auto& local = mir.functions[i].locals[li.index()];
                        const bool declared_before_wait = local.span.start < current_wait.start;
                        if (frame_slots[li.index()] != 0 || !declared_before_wait ||
                            mir_has_http_call(local.init) || mir_has_timer_operation(local.init))
                            continue;
                        auto val = materialize_local_init(mir.functions[i].locals[li.index()],
                                                          mir,
                                                          variant_infos,
                                                          tuple_infos,
                                                          &tuple_info_count,
                                                          error_scalar_infos,
                                                          error_variant_infos,
                                                          error_struct_infos,
                                                          error_struct_def.value(),
                                                          user_struct_defs,
                                                          b,
                                                          local_vals,
                                                          MirFunction::kMaxLocals,
                                                          mir.functions[i].name,
                                                          out.module.name,
                                                          &race_ctx);
                        if (!val) return core::make_unexpected(val.error());
                        local_vals[mir.functions[i].locals[li.index()].ref_index] = val.value();
                    }
                }
            }
            range_int<0, __int128_t{UINT32_MAX} + 1> next_local;
            auto emit_locals_before = [&](i64 start) -> FrontendResult<void> {
                if (!lexical_locals) return {};
                for (; next_local < mir.functions[i].locals.len; ++next_local) {
                    const auto li = next_local;
                    if (local_blocks[li.index()] != bi) continue;
                    bool action_managed = false;
                    for (::safecpp::range_int<0> abi;
                         abi < range_int{mir.functions[i].blocks.len}.value() && !action_managed;
                         ++abi)
                        for (::safecpp::range_int<0> xi;
                             xi <
                             range_int{mir.functions[i].blocks[abi.index()].actions.len}.value();
                             ++xi)
                            if (mir.functions[i].blocks[abi.index()].actions[xi.index()].kind ==
                                    MirBlock::Action::Kind::Bind &&
                                mir.functions[i]
                                        .blocks[abi.index()]
                                        .actions[xi.index()]
                                        .local_slot == li)
                                action_managed = true;
                    if (action_managed) continue;
                    const auto& local = mir.functions[i].locals[li.index()];
                    if (local_order_start[li.index()] > start) break;
                    auto val = materialize_local_init(local,
                                                      mir,
                                                      variant_infos,
                                                      tuple_infos,
                                                      &tuple_info_count,
                                                      error_scalar_infos,
                                                      error_variant_infos,
                                                      error_struct_infos,
                                                      error_struct_def.value(),
                                                      user_struct_defs,
                                                      b,
                                                      local_vals,
                                                      MirFunction::kMaxLocals,
                                                      mir.functions[i].name,
                                                      out.module.name,
                                                      &race_ctx);
                    if (!val) {
                        out.destroy();
                        return core::make_unexpected(val.error());
                    }
                    local_vals[local.ref_index] = val.value();
                    if (lexical_checks && error_local_count != 0 &&
                        local_needs_error_prelude(local)) {
                        auto next = b.create_block(fn.value(), error_check_label());
                        if (!next) return frontend_error(FrontendError::OutOfMemory, local.span);
                        auto checked = check_local_error(local, next.value());
                        if (!checked) return checked;
                        b.set_insert_point(fn.value(), next.value());
                    }
                    auto persisted = persist_local(li.value(), val.value());
                    if (!persisted) return persisted;
                }
                return {};
            };
            if (has_cfg_state && bi > 0 && persistent_timer_locals &&
                mir.functions[i].blocks[bi].term.kind != MirTerminatorKind::LoopHeader) {
                auto restored = restore_cfg_state(bi);
                if (!restored) {
                    out.destroy();
                    return core::make_unexpected(restored.error());
                }
            }
            if (has_cfg_state &&
                mir.functions[i].blocks[bi].term.kind == MirTerminatorKind::LoopHeader) {
                const auto& term = mir.functions[i].blocks[bi].term;
                const auto& predecessors = preds[bi].list;
                const auto pre_idx =
                    predecessors[0] != term.latch_block ? predecessors[0] : predecessors[1];
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    local_vals[li.index()] = pre_idx.at(block_end_locals)[li.index()];
                const bool is_int =
                    term.lhs.type == MirTypeKind::Int || term.rhs.type == MirTypeKind::Int;
                const bool is_i64 = !is_int && (term.lhs.type == MirTypeKind::I64 ||
                                                term.rhs.type == MirTypeKind::I64);
                const rir::SourceLoc loc{term.span.line, term.span.col};
                const rir::ValueId zero_val = is_int   ? cfg_zero_int
                                              : is_i64 ? cfg_zero_i64
                                                       : cfg_zero_i32;
                auto iter_phi_res = b.emit_phi(zero_val,
                                               pre_idx.at(rir_exit_block),
                                               zero_val,
                                               block_ids[term.latch_block],
                                               loc);
                if (!iter_phi_res) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                loop_iter_phi[bi] = iter_phi_res.value();
                // emit_phi publishes this exact instruction index with the value.
                loop_iter_phi_inst[bi] = b.cur_func->values[iter_phi_res.value().id].def_inst;
                loop_is_i64[bi] = is_i64;
                loop_is_int[bi] = is_int;
                for (::safecpp::range_int<0> li;
                     li < range_int{mir.functions[i].locals.len}.value();
                     ++li) {
                    if (!mir.functions[i].locals[li.index()].is_mutable) continue;
                    const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                    if (local_vals[ref] == rir::kNoValue) continue;
                    auto vphi = b.emit_phi(local_vals[ref],
                                           pre_idx.at(rir_exit_block),
                                           local_vals[ref],
                                           block_ids[term.latch_block],
                                           loc);
                    if (!vphi) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    }
                    loop_var_phi[bi][ref] = vphi.value();
                    loop_var_phi_inst[bi][ref] = b.cur_func->values[vphi.value().id].def_inst;
                    local_vals[ref] = vphi.value();
                }
                auto bound_res =
                    is_int   ? b.emit_integer(rir::TypeKind::Int, rir::kMaxVerifiedLoopBound, loc)
                    : is_i64 ? b.emit_const_i64(rir::kMaxVerifiedLoopBound, loc)
                             : b.emit_const_i32(
                                   range_constant<rir::kMaxVerifiedLoopBound>()
                                       .to<decltype(rir::Instruction::Immediate{}.i32_val)>(),
                                   loc);
                auto cond_bound =
                    bound_res
                        ? b.emit_cmp(
                              rir::Opcode::CmpLt, iter_phi_res.value(), bound_res.value(), loc)
                        : rir::Result<rir::ValueId>{};
                auto check_trip_blk = b.create_block(fn.value(), lit("loop"));
                auto bound_exit_blk = b.create_block(fn.value(), lit("loop"));
                auto trip_exit_blk = b.create_block(fn.value(), lit("loop"));
                auto normal_exit_blk = b.create_block(fn.value(), lit("loop"));
                if (!bound_res || !cond_bound || !check_trip_blk || !bound_exit_blk ||
                    !trip_exit_blk || !normal_exit_blk) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                b.set_insert_point(fn.value(), block_ids[bi]);
                if (!b.emit_br(
                        cond_bound.value(), check_trip_blk.value(), bound_exit_blk.value(), loc)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }

                b.set_insert_point(fn.value(), check_trip_blk.value());
                if (!loop_bounds_snapshotted[bi]) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax,
                                          term.span,
                                          lit_str("loop bounds were not captured in preheader"));
                }
                const rir::ValueId start_v = loop_start_snapshot[bi];
                const rir::ValueId end_v = loop_end_snapshot[bi];
                const i64 max_span =
                    term.use_cmp ? rir::kMaxVerifiedLoopBound - 1 : rir::kMaxVerifiedLoopBound;
                auto max_span_v =
                    term.use_cmp
                        ? (is_int ? b.emit_integer(rir::TypeKind::Int, max_span, loc)
                           : is_i64
                               ? b.emit_const_i64(max_span, loc)
                               : b.emit_const_i32(
                                     range_constant<rir::kMaxVerifiedLoopBound - 1>()
                                         .to<decltype(rir::Instruction::Immediate{}.i32_val)>(),
                                     loc))
                        : bound_res;
                rir::ValueId safe_start = start_v;
                rir::ValueId safe_end = end_v;
                if (!unsigned_integer(term.lhs.type)) {
                    auto neg_start = b.emit_cmp(rir::Opcode::CmpLt, start_v, zero_val, loc);
                    auto pos_end = b.emit_cmp(rir::Opcode::CmpGe, end_v, zero_val, loc);
                    auto false_v = b.emit_const_bool(false, loc);
                    auto true_v = b.emit_const_bool(true, loc);
                    auto crossing =
                        neg_start && pos_end
                            ? b.emit_select(
                                  neg_start.value(), pos_end.value(), false_v.value(), loc)
                            : rir::Result<rir::ValueId>{};
                    const i64 neg_max_span = term.use_cmp ? -(rir::kMaxVerifiedLoopBound - 1)
                                                          : -rir::kMaxVerifiedLoopBound;
                    auto neg_limit =
                        is_int ? b.emit_integer(rir::TypeKind::Int, neg_max_span, loc)
                        : is_i64
                            ? b.emit_const_i64(neg_max_span, loc)
                            : (term.use_cmp
                                   ? b.emit_const_i32(
                                         range_constant<-(rir::kMaxVerifiedLoopBound - 1)>()
                                             .to<decltype(rir::Instruction::Immediate{}.i32_val)>(),
                                         loc)
                                   : b.emit_const_i32(
                                         range_constant<-rir::kMaxVerifiedLoopBound>()
                                             .to<decltype(rir::Instruction::Immediate{}.i32_val)>(),
                                         loc));
                    auto too_negative =
                        neg_limit ? b.emit_cmp(rir::Opcode::CmpLt, start_v, neg_limit.value(), loc)
                                  : rir::Result<rir::ValueId>{};
                    auto too_positive =
                        max_span_v ? b.emit_cmp(rir::Opcode::CmpGt, end_v, max_span_v.value(), loc)
                                   : rir::Result<rir::ValueId>{};
                    auto crossing_large =
                        too_negative && too_positive
                            ? b.emit_select(
                                  too_negative.value(), true_v.value(), too_positive.value(), loc)
                            : rir::Result<rir::ValueId>{};
                    auto overflow =
                        crossing && crossing_large
                            ? b.emit_select(
                                  crossing.value(), crossing_large.value(), false_v.value(), loc)
                            : rir::Result<rir::ValueId>{};
                    if (!neg_start || !pos_end || !false_v || !true_v || !crossing || !neg_limit ||
                        !too_negative || !too_positive || !crossing_large || !overflow)
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    auto clamped_start = b.emit_select(overflow.value(), zero_val, start_v, loc);
                    auto clamped_end =
                        b.emit_select(overflow.value(), max_span_v.value(), end_v, loc);
                    if (!clamped_start || !clamped_end)
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    safe_start = clamped_start.value();
                    safe_end = clamped_end.value();
                }
                auto reversed = b.emit_cmp(rir::Opcode::CmpLe, safe_end, safe_start, loc);
                if (!reversed) return frontend_error(FrontendError::OutOfMemory, term.span);
                auto nonnegative_end = b.emit_select(reversed.value(), safe_start, safe_end, loc);
                if (!nonnegative_end) return frontend_error(FrontendError::OutOfMemory, term.span);
                safe_end = nonnegative_end.value();
                auto diff_v = b.emit_arith(rir::Opcode::Sub, safe_end, safe_start, loc);
                if (!diff_v) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                auto too_many =
                    max_span_v
                        ? b.emit_cmp(rir::Opcode::CmpGe, diff_v.value(), max_span_v.value(), loc)
                        : rir::Result<rir::ValueId>{};
                auto negative = b.emit_cmp(rir::Opcode::CmpLt, diff_v.value(), zero_val, loc);
                auto capped_span =
                    too_many
                        ? b.emit_select(too_many.value(), max_span_v.value(), diff_v.value(), loc)
                        : rir::Result<rir::ValueId>{};
                auto safe_span =
                    capped_span
                        ? b.emit_select(
                              negative.value(), max_span_v.value(), capped_span.value(), loc)
                        : rir::Result<rir::ValueId>{};
                if (!max_span_v || !too_many || !negative || !capped_span || !safe_span) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                rir::ValueId span_v = safe_span.value();
                if (term.use_cmp) {
                    auto one_v = is_int   ? b.emit_integer(rir::TypeKind::Int, 1, loc)
                                 : is_i64 ? b.emit_const_i64(1, loc)
                                          : b.emit_const_i32(1, loc);
                    auto sum_v = one_v ? b.emit_arith(rir::Opcode::Add, span_v, one_v.value(), loc)
                                       : rir::Result<rir::ValueId>{};
                    if (!one_v || !sum_v) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, term.span);
                    }
                    span_v = sum_v.value();
                }
                auto pos_v = b.emit_cmp(
                    term.use_cmp ? rir::Opcode::CmpGe : rir::Opcode::CmpGt, end_v, start_v, loc);
                auto trip_v = pos_v ? b.emit_select(pos_v.value(), span_v, zero_val, loc)
                                    : rir::Result<rir::ValueId>{};
                auto cond_trip =
                    trip_v
                        ? b.emit_cmp(rir::Opcode::CmpLt, iter_phi_res.value(), trip_v.value(), loc)
                        : rir::Result<rir::ValueId>{};
                auto safe_iter =
                    cond_trip
                        ? b.emit_select(cond_trip.value(), iter_phi_res.value(), zero_val, loc)
                        : rir::Result<rir::ValueId>{};
                auto loop_var_v =
                    safe_iter ? b.emit_arith(rir::Opcode::Add, start_v, safe_iter.value(), loc)
                              : rir::Result<rir::ValueId>{};
                if (!pos_v || !trip_v || !cond_trip || !safe_iter || !loop_var_v ||
                    !b.emit_br(cond_trip.value(),
                               edge_target[bi][term.then_block],
                               trip_exit_blk.value(),
                               loc)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                local_vals[term.local_ref_index] = loop_var_v.value();

                b.set_insert_point(fn.value(), bound_exit_blk.value());
                if (!b.emit_jmp(normal_exit_blk.value(), loc)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                b.set_insert_point(fn.value(), trip_exit_blk.value());
                if (!b.emit_jmp(normal_exit_blk.value(), loc)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                b.set_insert_point(fn.value(), normal_exit_blk.value());
                if (!b.emit_jmp(edge_target[bi][term.else_block], loc)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, term.span);
                }
                record_rir_exit_block(bi);
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    block_end_locals[bi][li.index()] = local_vals[li.index()];
                continue;
            }

            const auto emit_assignment = [&](i64 local_ref,
                                             const MirLocal* target,
                                             i64 value_index,
                                             Span span) -> FrontendResult<void> {
                if (value_index < 0 ||
                    value_index >= range_int{mir.functions[i].values.len}.value())
                    return frontend_error(FrontendError::UnsupportedSyntax, span);
                const auto& rhs = mir.functions[i].values[value_index];
                FrontendResult<rir::ValueId> emitted = [&]() -> FrontendResult<rir::ValueId> {
                    if (!target || (!target->may_nil && !target->may_error))
                        return materialize_value(rhs,
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 &tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 local_vals,
                                                 MirFunction::kMaxLocals,
                                                 span,
                                                 &race_ctx);
                    MirLocal assignment_local = *target;
                    assignment_local.init = rhs;
                    assignment_local.span = span;
                    return materialize_local_init(assignment_local,
                                                  mir,
                                                  variant_infos,
                                                  tuple_infos,
                                                  &tuple_info_count,
                                                  error_scalar_infos,
                                                  error_variant_infos,
                                                  error_struct_infos,
                                                  error_struct_def.value(),
                                                  user_struct_defs,
                                                  b,
                                                  local_vals,
                                                  MirFunction::kMaxLocals,
                                                  mir.functions[i].name,
                                                  out.module.name,
                                                  &race_ctx);
                }();
                if (!emitted) return core::make_unexpected(emitted.error());
                local_vals[local_ref] = emitted.value();
                if (target) {
                    const i64 local_slot = target - mir.functions[i].locals.data;
                    return persist_local(local_slot, emitted.value());
                }
                return {};
            };
            for (::safecpp::range_int<0> xi;
                 xi < range_int{mir.functions[i].blocks[bi].actions.len}.value();
                 ++xi) {
                const auto& action = mir.functions[i].blocks[bi].actions[xi.index()];
                if (action.local_ref_index < 0 ||
                    action.local_ref_index >= range_constant<MirFunction::kMaxLocals>().value() ||
                    action.local_slot < -1 ||
                    action.local_slot >= range_int{mir.functions[i].locals.len}.value() ||
                    (action.local_slot < 0 &&
                     (action.value_index < 0 ||
                      action.value_index >= range_int{mir.functions[i].values.len}.value()))) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, action.span);
                }
                const MirLocal* target =
                    action.local_slot >= 0 ? &mir.functions[i].locals[action.local_slot] : nullptr;
                if (target && range_int{target->ref_index}.value() != action.local_ref_index) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, action.span);
                }
                if (action.kind == MirBlock::Action::Kind::Bind) {
                    MirLocal race_local{};
                    const MirLocal* init_local = target;
                    if (!init_local) {
                        const auto& init = mir.functions[i].values[action.value_index];
                        race_local.span = action.span;
                        if (!range_int{action.local_ref_index}.to(&race_local.ref_index)) {
                            out.destroy();
                            return frontend_error(FrontendError::UnsupportedSyntax, action.span);
                        }
                        race_local.type = init.type;
                        race_local.shape_index = init.shape_index;
                        race_local.may_nil = init.may_nil;
                        race_local.may_error = init.may_error;
                        race_local.variant_index = init.variant_index;
                        race_local.struct_index = init.struct_index;
                        race_local.tuple_len = init.tuple_len;
                        for (::safecpp::range_int<0> ti; ti < range_int{init.tuple_len}.value();
                             ++ti) {
                            race_local.tuple_types[ti.index()] = init.tuple_types[ti.index()];
                            race_local.tuple_variant_indices[ti.index()] =
                                init.tuple_variant_indices[ti.index()];
                            race_local.tuple_struct_indices[ti.index()] =
                                init.tuple_struct_indices[ti.index()];
                        }
                        race_local.error_struct_index = init.error_struct_index;
                        race_local.error_variant_index = init.error_variant_index;
                        race_local.is_wait_result = init.is_wait_result;
                        race_local.is_mutable = init.is_mutable;
                        race_local.wait_event_kind = init.wait_event_kind;
                        race_local.wait_payload = init.wait_payload;
                        race_local.wait_arm_mask = init.wait_arm_mask;
                        race_local.wait_index = init.wait_index;
                        race_local.init = init;
                        init_local = &race_local;
                    }
                    FrontendResult<rir::ValueId> result =
                        materialize_local_init(*init_local,
                                               mir,
                                               variant_infos,
                                               tuple_infos,
                                               &tuple_info_count,
                                               error_scalar_infos,
                                               error_variant_infos,
                                               error_struct_infos,
                                               error_struct_def.value(),
                                               user_struct_defs,
                                               b,
                                               local_vals,
                                               MirFunction::kMaxLocals,
                                               mir.functions[i].name,
                                               out.module.name,
                                               &race_ctx);
                    if (!result) {
                        out.destroy();
                        return core::make_unexpected(result.error());
                    }
                    local_vals[action.local_ref_index] = result.value();
                    if (target) {
                        auto persisted = persist_local(action.local_slot, result.value());
                        if (!persisted) return persisted;
                    }
                } else {
                    auto result = emit_assignment(
                        action.local_ref_index, target, action.value_index, action.span);
                    if (!result) {
                        out.destroy();
                        return core::make_unexpected(result.error());
                    }
                }
            }
            for (::safecpp::range_int<0> ai;
                 mir.functions[i].blocks[bi].actions.len == 0 &&
                 ai < range_int{mir.functions[i].blocks[bi].assigns.len}.value();
                 ++ai) {
                const auto& assign = mir.functions[i].blocks[bi].assigns[ai.index()];
                if (assign.value_index >= range_int{mir.functions[i].values.len}.value() ||
                    assign.local_ref_index >= range_constant<MirFunction::kMaxLocals>().value()) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, assign.span);
                }
                const MirLocal* target = nullptr;
                for (::safecpp::range_int<0> li;
                     li < range_int{mir.functions[i].locals.len}.value();
                     ++li) {
                    if (range_int{mir.functions[i].locals[li.index()].ref_index}.value() ==
                        assign.local_ref_index) {
                        target = &mir.functions[i].locals[li.index()];
                        break;
                    }
                }
                const auto& rhs = mir.functions[i].values[assign.value_index];
                FrontendResult<rir::ValueId> emitted = [&]() -> FrontendResult<rir::ValueId> {
                    if (!target || !target->may_nil)
                        return materialize_value(rhs,
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 &tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 local_vals,
                                                 MirFunction::kMaxLocals,
                                                 assign.span,
                                                 &race_ctx);
                    MirLocal assignment_local = *target;
                    assignment_local.init = rhs;
                    assignment_local.span = assign.span;
                    return materialize_local_init(assignment_local,
                                                  mir,
                                                  variant_infos,
                                                  tuple_infos,
                                                  &tuple_info_count,
                                                  error_scalar_infos,
                                                  error_variant_infos,
                                                  error_struct_infos,
                                                  error_struct_def.value(),
                                                  user_struct_defs,
                                                  b,
                                                  local_vals,
                                                  MirFunction::kMaxLocals,
                                                  mir.functions[i].name,
                                                  out.module.name,
                                                  &race_ctx);
                }();
                if (!emitted) {
                    out.destroy();
                    return core::make_unexpected(emitted.error());
                }
                local_vals[assign.local_ref_index] = emitted.value();
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ei;
                 ei < mir.functions[i].blocks[bi].effects.len;
                 ++ei) {
                const auto& effect = mir.functions[i].blocks[bi].effects[ei.index()];
                auto ready = emit_locals_before(effect.span.start);
                if (!ready) return ready;
                if (effect.value_index >= mir.functions[i].values.len) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, effect.span);
                }
                auto emitted = materialize_value(mir.functions[i].values[effect.value_index],
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 &tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 local_vals,
                                                 MirFunction::kMaxLocals,
                                                 effect.span,
                                                 &race_ctx);
                if (!emitted) {
                    out.destroy();
                    return core::make_unexpected(emitted.error());
                }
                if (effect.binds_value) {
                    range_int<0, kMaxEffectBindings> slot;
                    if (!slot.try_set(effect_binding_count.value()) ||
                        emitted.value() == rir::kNoValue)
                        return frontend_error(FrontendError::TooManyItems, effect.span);
                    auto& binding = effect_bindings[slot.index()];
                    effect_binding_count = slot + range_constant<1>();
                    binding.key = &mir.functions[i].values[effect.value_index];
                    binding.value = emitted.value();
                    binding.parent = b.value_bindings;
                    b.value_bindings = &binding;
                }
            }
            auto ready = emit_locals_before(UINT32_MAX);
            if (!ready) return ready;
            if (has_cfg_state) {
                const auto& bterm = mir.functions[i].blocks[bi].term;
                if (bterm.kind == MirTerminatorKind::Jump &&
                    bterm.then_block < mir.functions[i].blocks.len &&
                    mir.functions[i].blocks[bterm.then_block].term.kind ==
                        MirTerminatorKind::LoopHeader &&
                    mir.functions[i].blocks[bterm.then_block].term.latch_block !=
                        range_int{bi}.value()) {
                    const i64 header = bterm.then_block;
                    const auto& loop = mir.functions[i].blocks[header].term;
                    auto start = materialize_value(loop.lhs,
                                                   mir,
                                                   variant_infos,
                                                   tuple_infos,
                                                   &tuple_info_count,
                                                   error_scalar_infos,
                                                   error_variant_infos,
                                                   error_struct_infos,
                                                   user_struct_defs,
                                                   b,
                                                   local_vals,
                                                   MirFunction::kMaxLocals,
                                                   loop.span,
                                                   &race_ctx);
                    auto end = materialize_value(loop.rhs,
                                                 mir,
                                                 variant_infos,
                                                 tuple_infos,
                                                 &tuple_info_count,
                                                 error_scalar_infos,
                                                 error_variant_infos,
                                                 error_struct_infos,
                                                 user_struct_defs,
                                                 b,
                                                 local_vals,
                                                 MirFunction::kMaxLocals,
                                                 loop.span,
                                                 &race_ctx);
                    if (!start || !end) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, loop.span);
                    }
                    const bool loop_is_int_type =
                        loop.lhs.type == MirTypeKind::Int || loop.rhs.type == MirTypeKind::Int;
                    const bool loop_is_i64_type =
                        !loop_is_int_type &&
                        (loop.lhs.type == MirTypeKind::I64 || loop.rhs.type == MirTypeKind::I64);
                    const rir::TypeKind loop_storage = loop_is_int_type   ? rir::TypeKind::Int
                                                       : loop_is_i64_type ? rir::TypeKind::I64
                                                                          : rir::TypeKind::I32;
                    const auto* start_type = fn.value()->values[start.value().id].type;
                    const auto* end_type = fn.value()->values[end.value().id].type;
                    auto canonical_start =
                        start_type->kind == loop_storage && !start_type->has_int_range
                            ? rir::Result<rir::ValueId>{start.value()}
                            : b.emit_integer_cast(loop_storage,
                                                  start.value(),
                                                  {loop.span.line, loop.span.col},
                                                  true);
                    auto canonical_end =
                        end_type->kind == loop_storage && !end_type->has_int_range
                            ? rir::Result<rir::ValueId>{end.value()}
                            : b.emit_integer_cast(
                                  loop_storage, end.value(), {loop.span.line, loop.span.col}, true);
                    if (!canonical_start || !canonical_end) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, loop.span);
                    }
                    loop_start_snapshot[header] = canonical_start.value();
                    loop_end_snapshot[header] = canonical_end.value();
                    loop_bounds_snapshotted[header] = true;
                }
                for (::safecpp::range_int<0> li;
                     li < range_constant<MirFunction::kMaxLocals>().value();
                     ++li)
                    block_end_locals[bi][li.index()] = local_vals[li.index()];
                if (bterm.kind == MirTerminatorKind::Jump &&
                    bterm.then_block < mir.functions[i].blocks.len &&
                    mir.functions[i].blocks[bterm.then_block].term.kind ==
                        MirTerminatorKind::LoopHeader &&
                    mir.functions[i].blocks[bterm.then_block].term.latch_block ==
                        range_int{bi}.value()) {
                    const i64 h = bterm.then_block;
                    const rir::SourceLoc loc{bterm.span.line, bterm.span.col};
                    auto one_c = loop_is_int[h]   ? b.emit_integer(rir::TypeKind::Int, 1, loc)
                                 : loop_is_i64[h] ? b.emit_const_i64(1, loc)
                                                  : b.emit_const_i32(1, loc);
                    auto iter_next =
                        one_c ? b.emit_arith(rir::Opcode::Add, loop_iter_phi[h], one_c.value(), loc)
                              : rir::Result<rir::ValueId>{};
                    if (!one_c || !iter_next) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, bterm.span);
                    }
                    fn.value()->blocks[block_ids[h].id].insts[loop_iter_phi_inst[h]].operands[1] =
                        iter_next.value();
                    for (::safecpp::range_int<0> li;
                         li < range_int{mir.functions[i].locals.len}.value();
                         ++li) {
                        if (!mir.functions[i].locals[li.index()].is_mutable) continue;
                        const i64 ref = mir.functions[i].locals[li.index()].ref_index;
                        if (loop_var_phi_inst[h][ref] < 0) continue;
                        auto& phi =
                            fn.value()->blocks[block_ids[h].id].insts[loop_var_phi_inst[h][ref]];
                        const rir::ValueId latch_value = local_vals[ref];
                        fn.value()
                            ->blocks[block_ids[h].id]
                            .insts[loop_var_phi_inst[h][ref]]
                            .operands[1] =
                            latch_value == loop_var_phi[h][ref] ? phi.operands[0] : latch_value;
                    }
                    if (!b.emit_jmp(block_ids[h], loc)) {
                        out.destroy();
                        return frontend_error(FrontendError::OutOfMemory, bterm.span);
                    }
                    record_rir_exit_block(bi);
                    continue;
                }
            }
            auto emitted = emit_term(
                mir.functions[i].blocks[bi].term,
                mir.functions[i],
                mir,
                variant_infos,
                tuple_infos,
                &tuple_info_count,
                error_scalar_infos,
                error_variant_infos,
                error_struct_infos,
                user_struct_defs,
                b,
                fn.value(),
                has_cfg_state ? edge_target[bi] : block_ids,
                local_vals,
                MirFunction::kMaxLocals,
                &race_ctx,
                mir.functions[i].blocks[bi].term.kind == MirTerminatorKind::YieldHttpRace &&
                        mir.functions[i].blocks[bi].term.yield_wait_index <
                            range_constant<MirFunction::kMaxWaits>().value()
                    ? &race_ctx.waits[mir.functions[i].blocks[bi].term.yield_wait_index].aggregate
                    : nullptr);
            if (!emitted) {
                out.destroy();
                return core::make_unexpected(emitted.error());
            }
            const auto& lowered_term = mir.functions[i].blocks[bi].term;
            if (lowered_term.kind == MirTerminatorKind::YieldHttpRace &&
                lowered_term.yield_wait_index < range_int{mir.functions[i].waits.len}.value() &&
                race_ctx.waits[lowered_term.yield_wait_index].resume_gate != rir::kNoBlock) {
                auto& race = race_ctx.waits[lowered_term.yield_wait_index];
                if (race.aggregate == rir::kNoValue || race.continuation == rir::kNoBlock) {
                    out.destroy();
                    return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
                }
                const rir::BlockId source_block = b.cur_block_id;
                b.set_insert_point(fn.value(), race.resume_gate);
                const auto* race_def = fn.value()->values[race.aggregate.id].type->struct_def;
                auto outcome = b.emit_struct_field(
                    race.aggregate, lit_str("outcome"), race_def->fields()[0].type);
                auto winner = b.emit_struct_field(
                    race.aggregate, lit_str("winner"), race_def->fields()[1].type);
                auto reply = b.emit_struct_field(
                    race.aggregate, lit_str("reply"), race_def->fields()[2].type);
                if (!outcome || !winner || !reply || !b.emit_jmp(race.continuation)) {
                    out.destroy();
                    return frontend_error(FrontendError::OutOfMemory, mir.functions[i].span);
                }
                race.outcome = outcome.value();
                race.winner = winner.value();
                race.reply = reply.value();
                race.projected = true;
                b.set_insert_point(fn.value(), source_block);
            }
            if (mir.functions[i].blocks[bi].term.kind == MirTerminatorKind::Branch ||
                mir.functions[i].blocks[bi].term.kind == MirTerminatorKind::Jump)
                record_rir_exit_block(bi);
        }
        for (::safecpp::range_int<0> wi; wi < range_int{mir.functions[i].waits.len}.value(); ++wi) {
            auto& race = race_ctx.waits[wi.index()];
            if (race.resume_gate == rir::kNoBlock) continue;
            if (race.aggregate == rir::kNoValue || race.continuation == rir::kNoBlock ||
                !race.projected) {
                out.destroy();
                return frontend_error(FrontendError::UnsupportedSyntax, mir.functions[i].span);
            }
        }
        b.value_bindings = nullptr;
    }

    return {};
}

[[nodiscard]] FrontendResult<void> lower_to_rir(const MirModule& mir RUT_NOESCAPE,
                                                FrontendRirModule& out) {
    return lower_to_rir_impl(mir, out, false);
}

[[nodiscard]] FrontendResult<void> lower_to_rir_for_internal_propagation(
    const MirModule& mir RUT_NOESCAPE, FrontendRirModule& out) {
    return lower_to_rir_impl(mir, out, true);
}

}  // namespace rut
