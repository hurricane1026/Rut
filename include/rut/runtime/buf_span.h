#pragma once

#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

// Epoch-bound offset span into a mutable runtime buffer (such as recv_buf,
// send_buf, or an HTTP/2 scratch buffer).
//
// Storing an offset + length + buffer epoch instead of a raw `const char*`
// prevents dangling views across buffer reset, consume, rebind, or slice
// reallocation: any epoch mismatch or out-of-range offset fails closed.
// Resolved `Str` views carry `RUT_LIFETIMEBOUND` so Clang warns if a view is
// returned past the lifetime of its backing buffer.
template <typename Tag>
struct BufSpan {
    i64 offset;
    i64 len;
    i64 epoch;

    [[nodiscard]] constexpr bool valid() const { return offset >= 0 && len >= 0 && epoch > 0; }

    [[nodiscard]] constexpr explicit operator bool() const { return valid(); }

    [[nodiscard]] static constexpr BufSpan invalid() { return BufSpan{-1, 0, 0}; }

    [[nodiscard]] friend constexpr bool operator==(BufSpan a, BufSpan b) {
        return a.offset == b.offset && a.len == b.len && a.epoch == b.epoch;
    }

    [[nodiscard]] friend constexpr bool operator!=(BufSpan a, BufSpan b) { return !(a == b); }

    // Capture a view that lies strictly within `[base, base + base_len)` at
    // `current_epoch`. Uses integer address containment (no UB pointer compare).
    [[nodiscard]] static bool try_capture(
        const u8* base, i64 base_len, i64 current_epoch, Str view, BufSpan* out) {
        if (out == nullptr) return false;
        *out = invalid();
        if (base == nullptr || base_len < 0 || current_epoch <= 0 || view.ptr == nullptr)
            return false;
        i64 captured_offset = 0;
        if (!byte_span_offset_within(base, base_len, view.ptr, view.len.value(), &captured_offset))
            return false;
        *out = BufSpan{captured_offset, view.len.value(), current_epoch};
        return true;
    }

    // Resolve this span against the current backing buffer and epoch.
    // Fails closed if the epoch changed or the buffer no longer covers the span.
    [[nodiscard]] bool resolve(const u8* base RUT_LIFETIMEBOUND,
                               i64 base_len,
                               i64 current_epoch,
                               Str* out) const {
        if (out == nullptr) return false;
        *out = Str{};
        if (!valid() || base == nullptr || base_len < 0 || current_epoch != epoch) return false;
        i64 available = 0;
        if (sub_overflow(base_len, offset, &available) || len > available) return false;
        range_int<0, kI64ExclusiveEnd> bounded_offset;
        StrLength bounded_len;
        if (!bounded_offset.try_set(offset) || !bounded_len.try_set(len)) return false;
        range_int<0, INT64_MAX> start;
        if (start.try_set(bounded_offset.value())) {
            *out = {reinterpret_cast<const char*>(base + start.index()), bounded_len};
        } else {
            *out = {reinterpret_cast<const char*>(base + bounded_offset.index()), 0};
        }
        return true;
    }

    [[nodiscard]] Str view_or_empty(const u8* base RUT_LIFETIMEBOUND,
                                    i64 base_len,
                                    i64 current_epoch) const RUT_LIFETIMEBOUND {
        Str out{};
        if (!resolve(base, base_len, current_epoch, &out)) return Str{};
        return out;
    }
};

static_assert(__is_trivially_constructible(BufSpan<void>),
              "BufSpan must remain trivially constructible for SlabPool/mmap storage");
static_assert(kTriviallyDestructible<BufSpan<void>>,
              "BufSpan must remain trivially destructible for SlabPool/mmap storage");

// Monotonic non-wrapping buffer epoch counter. Advancing on every reset(),
// consume(), or rebind() invalidates all prior BufSpan handles into the buffer.
struct BufferEpoch {
    i64 value = 1;

    [[nodiscard]] constexpr i64 current() const { return value; }

    // Returns false if the epoch counter is exhausted (INT64_MAX), leaving it
    // at 0 (invalid) so no future BufSpan can ever alias a prior epoch.
    [[nodiscard]] constexpr bool advance() {
        range_int<1, INT64_MAX> cur;
        if (!cur.try_set(value)) {
            value = 0;
            return false;
        }
        value = (cur + range_int<1, 2>{}).value();
        return true;
    }
};

// Re-anchor a Str view from `[old_base, old_base + old_len)` into
// `[new_base, new_base + new_len)` without undefined unrelated-pointer
// comparisons or unchecked destination offsets.
//
// - Views outside `[old_base, old_base + old_len)` (e.g. static JIT literals or
//   arena allocations) are left untouched and return true.
// - Views inside `[old_base, old_base + old_len)` are re-anchored only if
//   `new_base` covers `[offset, offset + len)`. If the destination is smaller
//   or null, `*value` is cleared fail-closed (`Str{}`) and false is returned so
//   a dangling pointer can never survive.
[[nodiscard]] inline bool reanchor_str_within(
    const u8* old_base, i64 old_len, const u8* new_base, i64 new_len, Str* value) {
    if (value == nullptr || value->ptr == nullptr) return true;
    if (old_base == nullptr || old_len < 0) return true;
    i64 offset = 0;
    if (!byte_span_offset_within(old_base, old_len, value->ptr, value->len.value(), &offset))
        return true;
    range_int<0, kI64ExclusiveEnd> size;
    range_int<0, kI64ExclusiveEnd> bounded_offset;
    if (new_base == nullptr || !size.try_set(new_len) || !bounded_offset.try_set(offset) ||
        bounded_offset > size.value() || value->len.value() > (size - bounded_offset).value()) {
        *value = Str{};
        return false;
    }
    range_int<0, INT64_MAX> start;
    const auto* ptr = start.try_set(bounded_offset.value()) ? new_base + start.index()
                                                            : new_base + bounded_offset.index();
    value->ptr = reinterpret_cast<const char*>(ptr);
    return true;
}

}  // namespace rut
