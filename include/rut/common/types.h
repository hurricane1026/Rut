#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "safecpp/checked_index_range.h"

// Compile-time feature switches. WebSocket/Upgrade passthrough is ON by default;
// build with -DRUT_ENABLE_WEBSOCKET=0 (e.g. a minimal k8s mesh sidecar that never
// proxies WebSocket) to compile out the 101 tunnel path entirely — no 101 check
// on the proxy response path, no tunnel callbacks, no idle-timeout exemption.
#ifndef RUT_ENABLE_EBPF
#define RUT_ENABLE_EBPF 0
#endif

#ifndef RUT_ENABLE_WEBSOCKET
#define RUT_ENABLE_WEBSOCKET 1
#endif

// Placement new — declaration only; definition lives in src/placement_new.cc.
#include "core/placement_new.h"

namespace rut {

using f32 = float;
using f64 = double;

// Interpret a char from a byte stream as an unsigned octet on either char ABI.
[[nodiscard]] constexpr u8 byte_value(char value) {
    return bounded_remainder<256>((range_int{value} + range_constant<256>()).to_u64()).to<u8>();
}

using StrLength = range_int<0, kI64ExclusiveEnd>;

// Representation used only at untrusted native/JIT and serialized boundaries.
struct RawStr {
    const char* ptr;
    i64 len;
};

// Non-owning string view (no stdlib dependency). Raw signed lengths must be
// validated with try_make before they become part of a Str.
struct Str {
    const char* ptr = nullptr;
    StrLength len{};

    constexpr Str() = default;
    constexpr Str(const char* data, StrLength length) : ptr(data), len(length) {}

    // Trusted callers may construct directly. Invalid internal values fail
    // immediately; untrusted carriers must use try_make instead.
    template <typename T>
        requires(detail::RangeSetSource<T>)
    constexpr Str(const char* data, T length) : ptr(data) {
        if (!len.try_set(length)) RUT_TRAP("Str construction with invalid length");
    }

    template <typename T>
        requires(detail::RangeSetSource<T>)
    [[nodiscard]] static constexpr bool try_make(const char* data, T length, Str* output) {
        if (output == nullptr) return false;
        StrLength checked;
        if (!checked.try_set(length)) return false;
        *output = Str(data, checked);
        return true;
    }

    template <typename T>
        requires(detail::RangeSetSource<T>)
    [[nodiscard]] constexpr bool try_set_len(T length) {
        return len.try_set(length);
    }

    [[nodiscard]] bool eq(Str other) const {
        if ((len.value() != 0 && ptr == nullptr) ||
            (other.len.value() != 0 && other.ptr == nullptr))
            return false;
        if (len.value() != other.len.value()) return false;
        for (::safecpp::range_int<0> i; i < len.value(); ++i) {
            if (ptr[i.index()] != other.ptr[i.index()]) return false;
        }
        return true;
    }

    [[nodiscard]] bool empty() const { return len.value() == 0; }

    [[nodiscard]] Str slice(i64 start, i64 end) const {
        // Invalid ranges are an empty view; validate before forming the pointer
        // so a malformed parser span cannot create an out-of-bounds address.
        if (ptr == nullptr || start < 0 || end < start || end > len.value()) return {};
        Str result;
        i64 length;
        if (sub_overflow(end, start, &length) || !try_make(ptr + start, length, &result)) return {};
        return result;
    }
};

static_assert(sizeof(Str) == 16 && __builtin_offsetof(Str, ptr) == 0 &&
                  __builtin_offsetof(Str, len) == 8,
              "Str layout is a pointer followed by an i64 length");
static_assert(sizeof(StrLength) == sizeof(i64) && alignof(StrLength) == alignof(i64) &&
              alignof(Str) == alignof(i64) && __is_trivially_copyable(Str) &&
              __is_standard_layout(Str));
static_assert(sizeof(RawStr) == sizeof(Str) && __builtin_offsetof(RawStr, ptr) == 0 &&
              __builtin_offsetof(RawStr, len) == 8 && alignof(RawStr) == alignof(Str) &&
              __is_trivially_copyable(RawStr) && __is_standard_layout(RawStr));

template <size_t N>
    requires(N > 0 && N - 1 <= size_t{INT64_MAX})
[[nodiscard]] constexpr Str lit_str(const char (&s)[N]) {
    constexpr auto length = range_int<0, kI64ExclusiveEnd>::template constant<N - 1>();
    return {s, length};
}

// Fixed-capacity vector, no heap allocation
template <typename T, u32 Cap>
struct FixedVec {
    T data[Cap];
    u32 len = 0;

    bool push(const T& val) {
        if constexpr (Cap == 0) {
            return false;
        } else {
            range_int<0, Cap> slot;
            if (!slot.try_set(len)) return false;
            slot.at(data) = val;
            // Trivial assignment only writes the admitted array element.
            // A custom assignment can mutate len through an escaped alias.
            if constexpr (!__is_trivially_assignable(T&, const T&)) {
                if (!slot.try_set(len)) return false;
            }
            len = (slot + range_constant<1>()).template to<decltype(len)>();
            return true;
        }
    }
    // Call only after a successful append or a nonempty check.
    [[nodiscard]] decltype(len) last_index() const {
        range_int<1, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid FixedVec length for last element");
        return (count - range_constant<1>()).template to<decltype(len)>();
    }
    [[nodiscard]] T& back() { return (*this)[last_index()]; }
    [[nodiscard]] const T& back() const { return (*this)[last_index()]; }

    [[nodiscard]] T& operator[](i64 i) { return data[i]; }
    [[nodiscard]] const T& operator[](i64 i) const { return data[i]; }
    T* begin() { return data; }
    [[nodiscard]] T* end() { return data + range_int{len}.index(); }
    [[nodiscard]] bool full() const { return len >= Cap; }
    [[nodiscard]] bool empty() const { return len == 0; }
};

// Intrusive linked list node
struct ListNode {
    ListNode* prev;
    ListNode* next;

    constexpr void init() {
        prev = this;
        next = this;
    }

    constexpr void remove() {
        prev->next = next;
        next->prev = prev;
    }

    constexpr void insert_after(ListNode* node) {
        node->prev = this;
        node->next = next;
        next->prev = node;
        next = node;
    }

    constexpr void detach() {
        remove();
        init();
    }

    constexpr void move_to_tail(ListNode& head) {
        remove();
        head.prev->insert_after(this);
    }

    [[nodiscard]] constexpr bool empty() const { return next == this; }
};

}  // namespace rut
