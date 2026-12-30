#include "rut/runtime/trace_context.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <openssl/rand.h>

namespace rut {
namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr i64 kMaxRandomAttempts = 8;
constexpr i64 kMaxTenantIdBytes = 241;
constexpr i64 kMaxSystemIdBytes = 14;

static_assert(kTraceIdBytes == 16);
static_assert(kParentIdBytes == 8);

using TraceStatePos = range_int<0, kMaxTraceStateBytes + 1>;
using TraceStateMemberCount = range_int<0, kMaxTraceStateMembers + 1>;

struct TraceStateKeySlice {
    const char* ptr = nullptr;
    TraceStatePos len;
};

[[nodiscard]] bool parse_hex_nibble(char c, range_int<0, 16>& out) noexcept {
    if (c >= '0' && c <= '9') {
        return out.try_set((range_int{c} - range_constant<'0'>()).value());
    }
    if (c >= 'a' && c <= 'f') {
        return out.try_set((range_int{c} - range_constant<'a'>() + range_constant<10>()).value());
    }
    return false;
}

[[nodiscard]] bool parse_hex_byte(const char* pair, u8* out) noexcept {
    if (out == nullptr) return false;
    range_int<0, 16> high;
    range_int<0, 16> low;
    if (!parse_hex_nibble(pair[0], high) || !parse_hex_nibble(pair[1], low)) return false;
    *out = (high.scaled_by<16>() + low).to<u8>();
    return true;
}

void write_hex_byte(u8 byte, char* pair) noexcept {
    const auto high = range_int{byte}.divided_by<16>();
    const auto low = bounded_remainder<16>(byte);
    pair[0] = high.at(kHexDigits);
    pair[1] = low.at(kHexDigits);
}

template <i64 N>
[[nodiscard]] bool is_all_zero(const u8 (&bytes)[N]) noexcept {
    u8 acc = 0;
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        acc |= i.at(bytes);
    }
    return acc == 0;
}

template <i64 N>
[[nodiscard]] bool bytes_equal(const u8 (&a)[N], const u8 (&b)[N]) noexcept {
    ModularBits<u8> diff{0};
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        diff |= ModularBits<u8>{i.at(a)} ^ ModularBits<u8>{i.at(b)};
    }
    return diff.bits() == 0;
}

template <i64 N>
void copy_bytes(const u8 (&src)[N], u8 (&dst)[N]) noexcept {
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        i.at(dst) = i.at(src);
    }
}

[[nodiscard]] bool is_valid_traceparent(const TraceParent& tp) noexcept {
    if (tp.version == kTraceVersionInvalid) return false;
    if (is_all_zero(tp.trace_id)) return false;
    if (is_all_zero(tp.parent_id)) return false;
    return true;
}

[[nodiscard]] bool generate_nonzero_trace_id(u8 (&out)[kTraceIdBytes]) noexcept {
    for ([[maybe_unused]] const auto attempt :
         checked_index_range<kMaxRandomAttempts>::constant<kMaxRandomAttempts>()) {
        if (RAND_bytes(out, 16) != 1) return false;
        if (!is_all_zero(out)) return true;
    }
    return false;
}

[[nodiscard]] bool generate_nonzero_parent_id(u8 (&out)[kParentIdBytes],
                                              const u8 (*exclude)[kParentIdBytes]) noexcept {
    for ([[maybe_unused]] const auto attempt :
         checked_index_range<kMaxRandomAttempts>::constant<kMaxRandomAttempts>()) {
        if (RAND_bytes(out, 8) != 1) return false;
        if (is_all_zero(out)) continue;
        if (exclude != nullptr && bytes_equal(out, *exclude)) continue;
        return true;
    }
    return false;
}

[[nodiscard]] bool is_lcalpha(char c) noexcept {
    return c >= 'a' && c <= 'z';
}

[[nodiscard]] bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] bool is_key_char(char c) noexcept {
    return is_lcalpha(c) || is_digit(c) || c == '_' || c == '-' || c == '*' || c == '/';
}

[[nodiscard]] bool is_ows(char c) noexcept {
    return c == ' ' || c == '\t';
}

[[nodiscard]] bool is_value_char(char c) noexcept {
    const u8 code = byte_value(c);
    return code >= 0x20u && code <= 0x7eu && c != ',' && c != '=';
}

[[nodiscard]] bool is_value_nblk_char(char c) noexcept {
    return c != ' ' && is_value_char(c);
}

[[nodiscard]] bool validate_tracestate_key(const char* key, TraceStatePos key_len) noexcept {
    if (key_len == 0 || key_len > kMaxTraceStateKeyBytes) return false;

    checked_index_range<kMaxTraceStateKeyBytes> key_range;
    if (!checked_index_range<kMaxTraceStateKeyBytes>::try_make(key_len.value(), &key_range)) {
        return false;
    }

    bool has_at = false;
    range_int<0, kMaxTraceStateKeyBytes> at_pos;
    for (const auto i : key_range) {
        const char c = key[i.index()];
        if (c == '@') {
            if (has_at) return false;
            has_at = true;
            at_pos = i;
        } else if (!is_key_char(c)) {
            return false;
        }
    }

    if (!has_at) {
        return is_lcalpha(key[0]);
    }

    const auto system_start = at_pos + range_constant<1>();
    const auto system_len = key_len - system_start;
    if (at_pos < 1 || at_pos > kMaxTenantIdBytes) return false;
    if (system_len < 1 || system_len > kMaxSystemIdBytes) return false;

    if (!is_lcalpha(key[0]) && !is_digit(key[0])) return false;
    return is_lcalpha(key[system_start.index()]);
}

[[nodiscard]] bool validate_tracestate_value(const char* val, TraceStatePos val_len) noexcept {
    if (val_len == 0 || val_len > kMaxTraceStateValueBytes) return false;

    checked_index_range<kMaxTraceStateValueBytes> val_range;
    if (!checked_index_range<kMaxTraceStateValueBytes>::try_make(val_len.value(), &val_range)) {
        return false;
    }

    for (const auto i : val_range) {
        if (!is_value_char(val[i.index()])) return false;
    }

    range_int<1, kMaxTraceStateValueBytes + 1> nonzero_len;
    if (!nonzero_len.try_set(val_len.value())) return false;
    const auto last_idx = nonzero_len - range_constant<1>();
    return is_value_nblk_char(val[last_idx.index()]);
}

[[nodiscard]] bool keys_equal(TraceStateKeySlice a, TraceStateKeySlice b) noexcept {
    if (a.len.value() != b.len.value()) return false;
    checked_index_range<kMaxTraceStateKeyBytes> key_range;
    if (!checked_index_range<kMaxTraceStateKeyBytes>::try_make(a.len.value(), &key_range)) {
        return false;
    }
    for (const auto i : key_range) {
        if (a.ptr[i.index()] != b.ptr[i.index()]) return false;
    }
    return true;
}

}  // namespace

bool parse_traceparent(const char* input, i64 len, TraceParent& out) noexcept {
    if (input == nullptr || len < kTraceParentLength) return false;
    if (input[2] != '-' || input[35] != '-' || input[52] != '-') return false;

    TraceParent parsed{};
    if (!parse_hex_byte(input, &parsed.version)) return false;
    if (parsed.version == kTraceVersionInvalid) return false;
    if (parsed.version == kTraceVersionV0) {
        if (len != kTraceParentLength) return false;
    } else if (len > kTraceParentLength && input[kTraceParentLength] != '-') {
        return false;
    }

    for (const auto i : checked_index_range<kTraceIdBytes>::constant<kTraceIdBytes>()) {
        const auto offset = range_constant<3>() + i.scaled_by<2>();
        if (!parse_hex_byte(input + offset.index(), &i.at(parsed.trace_id))) return false;
    }
    if (is_all_zero(parsed.trace_id)) return false;

    for (const auto i : checked_index_range<kParentIdBytes>::constant<kParentIdBytes>()) {
        const auto offset = range_constant<36>() + i.scaled_by<2>();
        if (!parse_hex_byte(input + offset.index(), &i.at(parsed.parent_id))) return false;
    }
    if (is_all_zero(parsed.parent_id)) return false;

    if (!parse_hex_byte(input + 53, &parsed.trace_flags)) return false;

    out = parsed;
    return true;
}

i64 format_traceparent(const TraceParent& tp, char out[kTraceParentBufferSize]) noexcept {
    if (out == nullptr || !is_valid_traceparent(tp)) return 0;

    write_hex_byte(tp.version, out);
    out[2] = '-';
    for (const auto i : checked_index_range<kTraceIdBytes>::constant<kTraceIdBytes>()) {
        const auto offset = range_constant<3>() + i.scaled_by<2>();
        write_hex_byte(i.at(tp.trace_id), out + offset.index());
    }
    out[35] = '-';
    for (const auto i : checked_index_range<kParentIdBytes>::constant<kParentIdBytes>()) {
        const auto offset = range_constant<36>() + i.scaled_by<2>();
        write_hex_byte(i.at(tp.parent_id), out + offset.index());
    }
    out[52] = '-';
    write_hex_byte(tp.trace_flags, out + 53);
    out[55] = '\0';
    return kTraceParentLength;
}

bool generate_root_traceparent(bool sampled, TraceParent& out) noexcept {
    TraceParent generated{};
    generated.version = kTraceVersionV0;
    generated.trace_flags = sampled ? kTraceFlagSampled : 0x00u;
    if (!generate_nonzero_trace_id(generated.trace_id)) return false;
    if (!generate_nonzero_parent_id(generated.parent_id, nullptr)) return false;
    out = generated;
    return true;
}

bool derive_child_traceparent(const TraceParent& incoming, TraceParent& out) noexcept {
    if (!is_valid_traceparent(incoming)) return false;

    TraceParent derived{};
    derived.version = kTraceVersionV0;
    copy_bytes(incoming.trace_id, derived.trace_id);
    derived.trace_flags =
        (ModularBits<u8>{incoming.trace_flags} & ModularBits<u8>{kTraceFlagSampled}).bits();
    if (!generate_nonzero_parent_id(derived.parent_id, &incoming.parent_id)) return false;
    out = derived;
    return true;
}

bool propagate_or_generate_traceparent(const char* incoming_header,
                                       i64 incoming_len,
                                       bool default_sampled,
                                       TraceParent& out) noexcept {
    TraceParent incoming{};
    if (parse_traceparent(incoming_header, incoming_len, incoming)) {
        return derive_child_traceparent(incoming, out);
    }
    return generate_root_traceparent(default_sampled, out);
}

bool validate_tracestate(const char* input, i64 len) noexcept {
    TraceStatePos total_len;
    if (!total_len.try_set(len)) return false;
    if (total_len == 0) return true;
    if (input == nullptr) return false;

    TraceStateKeySlice seen_keys[kMaxTraceStateMembers]{};
    TraceStateMemberCount member_count{};
    TraceStatePos cursor{};

    while (cursor < total_len.value()) {
        TraceStatePos seg_end = cursor;
        while (seg_end < total_len.value() && input[seg_end.index()] != ',') {
            if (!seg_end.try_set((seg_end + range_constant<1>()).value())) return false;
        }

        TraceStatePos trim_start = cursor;
        while (trim_start < seg_end.value() && is_ows(input[trim_start.index()])) {
            if (!trim_start.try_set((trim_start + range_constant<1>()).value())) return false;
        }

        TraceStatePos trim_end = seg_end;
        while (trim_end > trim_start.value()) {
            const auto prev = trim_end.max(range_constant<1>()) - range_constant<1>();
            if (!is_ows(input[prev.index()])) break;
            trim_end = prev;
        }

        if (trim_start < trim_end.value()) {
            range_int<0, kMaxTraceStateMembers> slot;
            if (!slot.try_set(member_count.value())) return false;

            TraceStatePos eq_pos = trim_start;
            while (eq_pos < trim_end.value() && input[eq_pos.index()] != '=') {
                if (!eq_pos.try_set((eq_pos + range_constant<1>()).value())) return false;
            }
            if (eq_pos == trim_end.value()) return false;

            TraceStatePos key_len;
            if (!key_len.try_set((eq_pos - trim_start).value())) return false;
            const auto val_start = eq_pos + range_constant<1>();
            TraceStatePos val_len;
            if (!val_len.try_set((trim_end - val_start).value())) return false;

            const char* key_ptr = input + trim_start.index();
            const char* val_ptr = input + val_start.index();
            if (!validate_tracestate_key(key_ptr, key_len)) return false;
            if (!validate_tracestate_value(val_ptr, val_len)) return false;

            const TraceStateKeySlice current_key{key_ptr, key_len};
            checked_index_range<kMaxTraceStateMembers> seen_range;
            if (!checked_index_range<kMaxTraceStateMembers>::try_make(member_count.value(),
                                                                      &seen_range)) {
                return false;
            }
            for (const auto k : seen_range) {
                if (keys_equal(k.at(seen_keys), current_key)) return false;
            }

            slot.at(seen_keys) = current_key;
            member_count = slot + range_constant<1>();
        }

        if (seg_end == total_len.value()) break;
        if (!cursor.try_set((seg_end + range_constant<1>()).value())) return false;
    }

    return true;
}

}  // namespace rut
