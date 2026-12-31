#include "rut/runtime/otlp_span.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"

namespace rut {
namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr Str kBatchSuffix = lit_str("]}]}]}");

static_assert(kOtlpTraceIdBytes == 16);
static_assert(kOtlpSpanIdBytes == 8);
static_assert(kOtlpSpanNameCap == 64);
static_assert(kOtlpHttpMethodCap == 16);
static_assert(kOtlpUpstreamNameCap == 64);

template <i64 N>
[[nodiscard]] bool is_all_zero(const u8 (&bytes)[N]) noexcept {
    u8 acc = 0;
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        acc |= i.at(bytes);
    }
    return acc == 0;
}

[[nodiscard]] char span_kind_digit(OtlpSpanKind kind) noexcept {
    switch (kind) {
        case OtlpSpanKind::Internal:
            return '1';
        case OtlpSpanKind::Server:
            return '2';
        case OtlpSpanKind::Client:
            return '3';
    }
    return '\0';
}

[[nodiscard]] char status_code_digit(OtlpStatusCode status) noexcept {
    switch (status) {
        case OtlpStatusCode::Unset:
            return '0';
        case OtlpStatusCode::Ok:
            return '1';
        case OtlpStatusCode::Error:
            return '2';
    }
    return '\0';
}

void saturating_increment(i64* counter) noexcept {
    if (counter == nullptr) return;
    range_int<0, INT64_MAX> current;
    if (current.try_set(*counter)) {
        *counter = (current + range_constant<1>()).value();
    }
}

struct JsonBufWriter {
    char* data = nullptr;
    range_int<0, kI64ExclusiveEnd> cap{};
    range_int<0, kI64ExclusiveEnd> len{};
    bool ok = true;

    [[nodiscard]] bool put(char c) noexcept {
        if (!ok || data == nullptr || len.value() >= cap.value()) {
            ok = false;
            return false;
        }
        range_int<0, INT64_MAX> idx;
        if (!idx.try_set(len.value())) {
            ok = false;
            return false;
        }
        data[idx.index()] = c;
        len = idx + range_constant<1>();
        return true;
    }

    [[nodiscard]] bool put_bytes(const char* src, i64 n) noexcept {
        if (!ok || n < 0) {
            ok = false;
            return false;
        }
        if (n == 0) return true;
        if (src == nullptr || data == nullptr) {
            ok = false;
            return false;
        }
        range_int<0, kI64ExclusiveEnd> count;
        if (!count.try_set(n) || count.value() > (cap - len).value()) {
            ok = false;
            return false;
        }
        checked_index_range<INT64_MAX> range;
        if (!checked_index_range<INT64_MAX>::try_make(count.value(), &range)) {
            ok = false;
            return false;
        }
        for (const auto i : range) {
            if (!put(src[i.index()])) return false;
        }
        return true;
    }

    [[nodiscard]] bool put_str(Str s) noexcept { return put_bytes(s.ptr, s.len.value()); }
};

template <i64 N>
[[nodiscard]] bool write_hex_bytes(const u8 (&bytes)[N], JsonBufWriter* w) noexcept {
    for (const auto i : checked_index_range<N>::template constant<N>()) {
        const u8 byte = i.at(bytes);
        const auto high = range_int{byte}.divided_by<16>();
        const auto low = bounded_remainder<16>(byte);
        if (!w->put(high.at(kHexDigits)) || !w->put(low.at(kHexDigits))) return false;
    }
    return true;
}

[[nodiscard]] bool is_valid_utf8(const char* data, i64 len) noexcept {
    if (len == 0) return true;
    if (data == nullptr || len < 0) return false;

    range_int<0, kI64ExclusiveEnd> total_len;
    if (!total_len.try_set(len)) return false;

    range_int<0, kI64ExclusiveEnd> cursor{};
    while (cursor.value() < total_len.value()) {
        range_int<0, INT64_MAX> lead_idx;
        if (!lead_idx.try_set(cursor.value())) return false;
        const u8 b0 = byte_value(data[lead_idx.index()]);
        cursor = lead_idx + range_constant<1>();

        if (b0 < 0x80u) continue;

        range_int<1, 4> extra{};
        range_int<0, 0x110000> min_cp{};
        i64 cp = 0;
        if (b0 >= 0xc2u && b0 <= 0xdfu) {
            extra = range_int<1, 4>::constant<1>();
            min_cp = range_int<0, 0x110000>::constant<0x80>();
            cp = bounded_remainder<0x20>(b0).value();
        } else if (b0 >= 0xe0u && b0 <= 0xefu) {
            extra = range_int<1, 4>::constant<2>();
            min_cp = range_int<0, 0x110000>::constant<0x800>();
            cp = bounded_remainder<0x10>(b0).value();
        } else if (b0 >= 0xf0u && b0 <= 0xf4u) {
            extra = range_int<1, 4>::constant<3>();
            min_cp = range_int<0, 0x110000>::constant<0x10000>();
            cp = bounded_remainder<0x08>(b0).value();
        } else {
            return false;
        }

        if ((total_len - cursor).value() < extra.value()) return false;

        checked_index_range<3> cont_slots;
        if (!checked_index_range<3>::try_make(extra.value(), &cont_slots)) return false;
        for ([[maybe_unused]] const auto slot : cont_slots) {
            range_int<0, INT64_MAX> cont_idx;
            if (!cont_idx.try_set(cursor.value())) return false;
            const u8 cont = byte_value(data[cont_idx.index()]);
            cursor = cont_idx + range_constant<1>();
            if ((cont & 0xc0u) != 0x80u) return false;

            range_int<0, 0x40000> prev;
            range_int<0, 64> payload;
            if (!prev.try_set(cp) || !payload.try_set(bounded_remainder<0x40>(cont).value())) {
                return false;
            }
            cp = (prev.scaled_by<64>() + payload).value();
        }

        if (cp < min_cp.value() || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
}

[[nodiscard]] bool write_json_escaped_string(const char* s, i64 len, JsonBufWriter* w) noexcept {
    if (len < 0 || (len > 0 && s == nullptr)) return false;
    if (!w->put('"')) return false;
    checked_index_range<INT64_MAX> range;
    if (!checked_index_range<INT64_MAX>::try_make(len, &range)) return false;
    for (const auto i : range) {
        const char c = s[i.index()];
        const u8 code = byte_value(c);
        if (c == '"' || c == '\\') {
            if (!w->put('\\') || !w->put(c)) return false;
        } else if (code < 0x20u) {
            const auto high = range_int{code}.divided_by<16>();
            const auto low = bounded_remainder<16>(code);
            if (!w->put_str(lit_str("\\u00")) || !w->put(high.at(kHexDigits)) ||
                !w->put(low.at(kHexDigits))) {
                return false;
            }
        } else {
            if (!w->put(c)) return false;
        }
    }
    return w->put('"');
}

[[nodiscard]] bool write_u64_decimal(u64 value, JsonBufWriter* w) noexcept {
    char buf[kFormatIntegerBufferSize]{};
    const Str formatted = format_unsigned_integer(value, buf);
    return w->put_str(formatted);
}

[[nodiscard]] bool write_i64_decimal(i64 value, JsonBufWriter* w) noexcept {
    char buf[kFormatIntegerBufferSize]{};
    const Str formatted = format_integer(value, buf);
    if (formatted.empty()) return false;
    return w->put_str(formatted);
}

[[nodiscard]] bool write_batch_prefix(const char* service_name,
                                      i64 service_name_len,
                                      JsonBufWriter* w) noexcept {
    if (!w->put_str(lit_str("{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":"
                            "\"service.name\",\"value\":{\"stringValue\":"))) {
        return false;
    }
    if (!write_json_escaped_string(service_name, service_name_len, w)) return false;
    return w->put_str(lit_str("}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"rut\"},\"spans\":["));
}

[[nodiscard]] bool write_span_object(const OtlpSpanRecord& span, JsonBufWriter* w) noexcept {
    if (!span.valid()) return false;

    const char kind_ch = span_kind_digit(span.kind);
    const char status_ch = status_code_digit(span.status);
    if (kind_ch == '\0' || status_ch == '\0') return false;

    if (!w->put_str(lit_str("{\"traceId\":\"")) || !write_hex_bytes(span.trace_id, w) ||
        !w->put_str(lit_str("\",\"spanId\":\"")) || !write_hex_bytes(span.span_id, w) ||
        !w->put('"')) {
        return false;
    }

    if (span.has_parent) {
        if (!w->put_str(lit_str(",\"parentSpanId\":\"")) ||
            !write_hex_bytes(span.parent_span_id, w) || !w->put('"')) {
            return false;
        }
    }

    if (!w->put_str(lit_str(",\"name\":")) ||
        !write_json_escaped_string(span.name, span.name_len, w)) {
        return false;
    }

    if (!w->put_str(lit_str(",\"kind\":")) || !w->put(kind_ch)) return false;

    if (!w->put_str(lit_str(",\"startTimeUnixNano\":\"")) ||
        !write_u64_decimal(span.start_time_unix_ns, w) ||
        !w->put_str(lit_str("\",\"endTimeUnixNano\":\"")) ||
        !write_u64_decimal(span.end_time_unix_ns, w) || !w->put('"')) {
        return false;
    }

    if (!w->put_str(lit_str(",\"attributes\":["))) return false;
    bool has_attr = false;
    if (span.http_method_len > 0) {
        if (!w->put_str(lit_str("{\"key\":\"http.request.method\",\"value\":{\"stringValue\":")) ||
            !write_json_escaped_string(span.http_method, span.http_method_len, w) ||
            !w->put_str(lit_str("}}"))) {
            return false;
        }
        has_attr = true;
    }
    if (span.http_status_code > 0) {
        if (has_attr && !w->put(',')) return false;
        if (!w->put_str(
                lit_str("{\"key\":\"http.response.status_code\",\"value\":{\"intValue\":\"")) ||
            !write_i64_decimal(span.http_status_code, w) || !w->put_str(lit_str("\"}}"))) {
            return false;
        }
        has_attr = true;
    }
    if (span.upstream_name_len > 0) {
        if (has_attr && !w->put(',')) return false;
        if (!w->put_str(lit_str("{\"key\":\"rut.upstream\",\"value\":{\"stringValue\":")) ||
            !write_json_escaped_string(span.upstream_name, span.upstream_name_len, w) ||
            !w->put_str(lit_str("}}"))) {
            return false;
        }
    }

    return w->put_str(lit_str("],\"status\":{\"code\":")) && w->put(status_ch) &&
           w->put_str(lit_str("}}"));
}

}  // namespace

bool OtlpSpanRecord::valid() const noexcept {
    if (is_all_zero(trace_id)) return false;
    if (is_all_zero(span_id)) return false;
    if (has_parent && is_all_zero(parent_span_id)) return false;
    if (end_time_unix_ns < start_time_unix_ns) return false;
    if (http_status_code != 0 && (http_status_code < 100 || http_status_code > 599)) return false;
    if (name_len < 0 || name_len > kOtlpSpanNameCap) return false;
    if (http_method_len < 0 || http_method_len > kOtlpHttpMethodCap) return false;
    if (upstream_name_len < 0 || upstream_name_len > kOtlpUpstreamNameCap) return false;
    if (!is_valid_utf8(name, name_len)) return false;
    if (!is_valid_utf8(http_method, http_method_len)) return false;
    if (!is_valid_utf8(upstream_name, upstream_name_len)) return false;
    if (span_kind_digit(kind) == '\0') return false;
    if (status_code_digit(status) == '\0') return false;
    return true;
}

bool OtlpSpanRing::push(const OtlpSpanRecord& span) noexcept {
    if (!span.valid()) {
        saturating_increment(&invalid_dropped_total_);
        return false;
    }
    range_int<0, kMaxBufferedSpans> current_count;
    if (!current_count.try_set(count_.value())) {
        saturating_increment(&backpressure_dropped_total_);
        return false;
    }
    const auto tail = bounded_remainder<kMaxBufferedSpans>((head_ + current_count).to_u64());
    tail.at(slots_) = span;
    count_ = current_count + range_constant<1>();
    saturating_increment(&accepted_total_);
    return true;
}

bool OtlpSpanRing::pop(OtlpSpanRecord* out) noexcept {
    if (out == nullptr) return false;
    range_int<1, kMaxBufferedSpans + 1> current_count;
    if (!current_count.try_set(count_.value())) return false;
    *out = head_.at(slots_);
    head_ = bounded_remainder<kMaxBufferedSpans>((head_ + range_constant<1>()).to_u64());
    count_ = current_count - range_constant<1>();
    return true;
}

bool OtlpSpanRing::peek_at(i64 offset, OtlpSpanRecord* out) const noexcept {
    if (out == nullptr || offset < 0 || offset >= count_.value()) return false;
    range_int<0, kMaxBufferedSpans> checked_offset;
    if (!checked_offset.try_set(offset)) return false;
    const auto slot = bounded_remainder<kMaxBufferedSpans>((head_ + checked_offset).to_u64());
    *out = slot.at(slots_);
    return true;
}

i64 encode_otlp_traces_json(const char* service_name,
                            i64 service_name_len,
                            const OtlpSpanRecord* spans,
                            i64 span_count,
                            char* out,
                            i64 out_cap) noexcept {
    if (out == nullptr || out_cap <= 0) return 0;
    if (service_name_len < 0 || (service_name_len > 0 && service_name == nullptr)) return 0;
    if (!is_valid_utf8(service_name, service_name_len)) return 0;
    if (span_count < 0 || (span_count > 0 && spans == nullptr)) return 0;

    range_int<0, kI64ExclusiveEnd> capacity;
    if (!capacity.try_set(out_cap)) return 0;

    JsonBufWriter writer{};
    writer.data = out;
    writer.cap = capacity;

    if (!write_batch_prefix(service_name, service_name_len, &writer)) return 0;

    checked_index_range<INT64_MAX> span_range;
    if (!checked_index_range<INT64_MAX>::try_make(span_count, &span_range)) return 0;
    for (const auto i : span_range) {
        if (i.value() > 0 && !writer.put(',')) return 0;
        if (!write_span_object(spans[i.index()], &writer)) return 0;
    }

    if (!writer.put_str(kBatchSuffix)) return 0;
    return writer.ok ? writer.len.value() : 0;
}

i64 drain_otlp_batch_json(OtlpSpanRing* ring,
                          const char* service_name,
                          i64 service_name_len,
                          i64 max_spans,
                          char* out,
                          i64 out_cap,
                          i64* out_drained_count) noexcept {
    if (out_drained_count != nullptr) *out_drained_count = 0;
    if (ring == nullptr || out == nullptr || out_cap <= 0 || max_spans <= 0) return 0;
    if (service_name_len < 0 || (service_name_len > 0 && service_name == nullptr)) return 0;
    if (!is_valid_utf8(service_name, service_name_len)) return 0;
    if (ring->empty()) return 0;

    range_int<0, kI64ExclusiveEnd> full_cap;
    if (!full_cap.try_set(out_cap) || full_cap.value() <= kBatchSuffix.len.value()) return 0;

    range_int<0, kI64ExclusiveEnd> body_cap;
    if (!body_cap.try_set((full_cap - kBatchSuffix.len).value())) return 0;

    JsonBufWriter writer{};
    writer.data = out;
    writer.cap = body_cap;

    if (!write_batch_prefix(service_name, service_name_len, &writer)) return 0;

    const i64 available = ring->size();
    const i64 limit = max_spans < available ? max_spans : available;

    checked_index_range<OtlpSpanRing::kMaxBufferedSpans> batch_range;
    if (!checked_index_range<OtlpSpanRing::kMaxBufferedSpans>::try_make(limit, &batch_range)) {
        return 0;
    }

    range_int<0, OtlpSpanRing::kMaxBufferedSpans + 1> drained{};
    for (const auto i : batch_range) {
        OtlpSpanRecord span{};
        if (!ring->peek_at(i.value(), &span)) break;
        const auto checkpoint = writer.len;
        bool wrote = true;
        if (i.value() > 0) wrote = writer.put(',');
        if (wrote) wrote = write_span_object(span, &writer);
        if (!wrote) {
            writer.len = checkpoint;
            writer.ok = true;
            break;
        }
        drained = i + range_constant<1>();
    }

    if (drained.value() == 0) return 0;

    writer.cap = full_cap;
    if (!writer.put_str(kBatchSuffix) || !writer.ok) return 0;

    checked_index_range<OtlpSpanRing::kMaxBufferedSpans> pop_range;
    if (!checked_index_range<OtlpSpanRing::kMaxBufferedSpans>::try_make(drained.value(),
                                                                        &pop_range)) {
        return 0;
    }
    for ([[maybe_unused]] const auto i : pop_range) {
        OtlpSpanRecord discarded{};
        if (!ring->pop(&discarded)) break;
    }

    if (out_drained_count != nullptr) *out_drained_count = drained.value();
    return writer.len.value();
}

}  // namespace rut
