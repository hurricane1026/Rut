#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"
#include "safecpp/range_int.h"

namespace safecpp {

// Freestanding strongly-typed semantic integers (roadmap #6):
//   - Distinguishes bytes, elements, offsets, timestamps, durations,
//     file descriptors, and opaque tokens at compile time.
//   - Prohibits accidental cross-unit arithmetic and implicit conversions.
//   - Enforces checked overflow/divisibility/non-negativity on conversions.

namespace detail {

template <typename Tag, typename Rep = i64>
    requires(SignedAbiInteger<Rep> || UnsignedAbiInteger<Rep>)
class nonnegative_quantity {
    Rep value_ = 0;

    explicit constexpr nonnegative_quantity(Rep raw, int) noexcept : value_(raw) {}

public:
    using tag_type = Tag;
    using rep_type = Rep;

    constexpr nonnegative_quantity() noexcept = default;

    [[nodiscard]] static constexpr nonnegative_quantity zero() noexcept {
        return nonnegative_quantity(Rep{0}, 0);
    }

    template <RangeSetSource Source>
    [[nodiscard]] static constexpr bool try_from(Source raw, nonnegative_quantity* out) noexcept {
        if (out == nullptr) return false;
        if constexpr (SignedAbiInteger<Source>) {
            if (raw < 0) return false;
        }
        Rep narrowed{};
        if (add_overflow(raw, Source{0}, &narrowed)) return false;
        if constexpr (SignedAbiInteger<Rep>) {
            if (narrowed < 0) return false;
        }
        *out = nonnegative_quantity(narrowed, 0);
        return true;
    }

    template <Rep Value>
    [[nodiscard]] static constexpr nonnegative_quantity constant() noexcept {
        static_assert(Value >= 0, "quantity constant must be non-negative");
        return nonnegative_quantity(Value, 0);
    }

    template <i64 Lo, i64 Hi, typename Storage>
        requires(Lo >= 0 && Hi <= kI64ExclusiveEnd && __is_same(Rep, i64))
    [[nodiscard]] static constexpr nonnegative_quantity from_range(
        range_int<Lo, Hi, Storage> value) noexcept {
        return nonnegative_quantity(value.value(), 0);
    }

    [[nodiscard]] constexpr Rep raw() const noexcept { return value_; }
    [[nodiscard]] constexpr bool is_zero() const noexcept { return value_ == 0; }

    [[nodiscard]] constexpr bool operator==(const nonnegative_quantity& o) const noexcept {
        return value_ == o.value_;
    }
    [[nodiscard]] constexpr bool operator!=(const nonnegative_quantity& o) const noexcept {
        return value_ != o.value_;
    }
    [[nodiscard]] constexpr bool operator<(const nonnegative_quantity& o) const noexcept {
        return value_ < o.value_;
    }
    [[nodiscard]] constexpr bool operator<=(const nonnegative_quantity& o) const noexcept {
        return value_ <= o.value_;
    }
    [[nodiscard]] constexpr bool operator>(const nonnegative_quantity& o) const noexcept {
        return value_ > o.value_;
    }
    [[nodiscard]] constexpr bool operator>=(const nonnegative_quantity& o) const noexcept {
        return value_ >= o.value_;
    }

    [[nodiscard]] static constexpr bool try_add(nonnegative_quantity a,
                                                nonnegative_quantity b,
                                                nonnegative_quantity* out) noexcept {
        if (out == nullptr) return false;
        Rep sum{};
        if (add_overflow(a.value_, b.value_, &sum)) return false;
        *out = nonnegative_quantity(sum, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_sub(nonnegative_quantity a,
                                                nonnegative_quantity b,
                                                nonnegative_quantity* out) noexcept {
        if (out == nullptr || a.value_ < b.value_) return false;
        Rep diff{};
        if (sub_overflow(a.value_, b.value_, &diff)) return false;
        *out = nonnegative_quantity(diff, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_scale(nonnegative_quantity a,
                                                  Rep factor,
                                                  nonnegative_quantity* out) noexcept {
        if (out == nullptr || factor < 0) return false;
        Rep prod{};
        if (mul_overflow(a.value_, factor, &prod)) return false;
        *out = nonnegative_quantity(prod, 0);
        return true;
    }
};

}  // namespace detail

struct bytes_tag {};
template <typename Element = void>
struct elements_tag {};
struct byte_offset_tag {};

using byte_count = detail::nonnegative_quantity<bytes_tag, i64>;
template <typename Element = void>
using element_count = detail::nonnegative_quantity<elements_tag<Element>, i64>;

// Affine byte offset: supports offset + byte_count -> offset and
// offset - offset -> byte_count, but intentionally forbids offset + offset.
class byte_offset {
    i64 value_ = 0;

    explicit constexpr byte_offset(i64 raw, int) noexcept : value_(raw) {}

public:
    constexpr byte_offset() noexcept = default;

    [[nodiscard]] static constexpr byte_offset zero() noexcept { return byte_offset(0, 0); }

    template <detail::RangeSetSource Source>
    [[nodiscard]] static constexpr bool try_from(Source raw, byte_offset* out) noexcept {
        if (out == nullptr) return false;
        if constexpr (detail::SignedAbiInteger<Source>) {
            if (raw < 0) return false;
        }
        i64 narrowed = 0;
        if (add_overflow(raw, Source{0}, &narrowed) || narrowed < 0) return false;
        *out = byte_offset(narrowed, 0);
        return true;
    }

    template <i64 Value>
    [[nodiscard]] static constexpr byte_offset constant() noexcept {
        static_assert(Value >= 0, "byte_offset constant must be non-negative");
        return byte_offset(Value, 0);
    }

    [[nodiscard]] constexpr i64 raw() const noexcept { return value_; }

    [[nodiscard]] constexpr bool operator==(const byte_offset& o) const noexcept {
        return value_ == o.value_;
    }
    [[nodiscard]] constexpr bool operator!=(const byte_offset& o) const noexcept {
        return value_ != o.value_;
    }
    [[nodiscard]] constexpr bool operator<(const byte_offset& o) const noexcept {
        return value_ < o.value_;
    }
    [[nodiscard]] constexpr bool operator<=(const byte_offset& o) const noexcept {
        return value_ <= o.value_;
    }
    [[nodiscard]] constexpr bool operator>(const byte_offset& o) const noexcept {
        return value_ > o.value_;
    }
    [[nodiscard]] constexpr bool operator>=(const byte_offset& o) const noexcept {
        return value_ >= o.value_;
    }

    [[nodiscard]] static constexpr bool try_advance(byte_offset base,
                                                    byte_count delta,
                                                    byte_offset* out) noexcept {
        if (out == nullptr) return false;
        i64 next = 0;
        if (add_overflow(base.value_, delta.raw(), &next)) return false;
        *out = byte_offset(next, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_retreat(byte_offset base,
                                                    byte_count delta,
                                                    byte_offset* out) noexcept {
        if (out == nullptr || base.value_ < delta.raw()) return false;
        i64 prev = 0;
        if (sub_overflow(base.value_, delta.raw(), &prev) || prev < 0) return false;
        *out = byte_offset(prev, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_distance(byte_offset start,
                                                     byte_offset end,
                                                     byte_count* out) noexcept {
        if (out == nullptr || end.value_ < start.value_) return false;
        i64 dist = 0;
        if (sub_overflow(end.value_, start.value_, &dist)) return false;
        return byte_count::try_from(dist, out);
    }
};

// Explicit checked conversions between elements, bytes, and offsets.
template <typename Element>
[[nodiscard]] constexpr bool try_elements_to_bytes(element_count<Element> count,
                                                   byte_count* out) noexcept {
    static_assert(sizeof(Element) > 0, "Element must be a complete type");
    if (out == nullptr) return false;
    i64 bytes = 0;
    if (mul_overflow(count.raw(), sizeof(Element), &bytes)) return false;
    return byte_count::try_from(bytes, out);
}

template <typename Element>
[[nodiscard]] constexpr bool try_bytes_to_elements(byte_count bytes,
                                                   element_count<Element>* out) noexcept {
    static_assert(sizeof(Element) > 0, "Element must be a complete type");
    if (out == nullptr) return false;
    u64 byte_len = 0;
    if (add_overflow(bytes.raw(), i64{0}, &byte_len)) return false;
    if (remainder_const<sizeof(Element)>(byte_len) != 0) return false;
    return element_count<Element>::try_from(divide_const<sizeof(Element)>(byte_len), out);
}

template <typename Element>
[[nodiscard]] constexpr element_count<Element> bytes_to_elements_floor(byte_count bytes) noexcept {
    static_assert(sizeof(Element) > 0, "Element must be a complete type");
    element_count<Element> out;
    u64 byte_len = 0;
    if (!add_overflow(bytes.raw(), i64{0}, &byte_len)) {
        [[maybe_unused]] const bool ok =
            element_count<Element>::try_from(divide_const<sizeof(Element)>(byte_len), &out);
    }
    return out;
}

[[nodiscard]] constexpr bool try_offset_to_bytes(byte_offset offset, byte_count* out) noexcept {
    return byte_count::try_from(offset.raw(), out);
}

[[nodiscard]] constexpr bool try_bytes_to_offset(byte_count bytes, byte_offset* out) noexcept {
    return byte_offset::try_from(bytes.raw(), out);
}

// Signed duration parameterized by nanosecond scale factor.
template <i64 NanosecondsPerUnit>
    requires(NanosecondsPerUnit > 0)
class duration {
    i64 ticks_ = 0;

    explicit constexpr duration(i64 raw, int) noexcept : ticks_(raw) {}

public:
    static constexpr i64 ns_per_unit = NanosecondsPerUnit;

    constexpr duration() noexcept = default;

    [[nodiscard]] static constexpr duration zero() noexcept { return duration(0, 0); }

    template <detail::RangeSetSource Source>
    [[nodiscard]] static constexpr bool try_from(Source raw, duration* out) noexcept {
        if (out == nullptr) return false;
        i64 converted = 0;
        if (add_overflow(raw, Source{0}, &converted)) return false;
        *out = duration(converted, 0);
        return true;
    }

    template <i64 Value>
    [[nodiscard]] static constexpr duration constant() noexcept {
        return duration(Value, 0);
    }

    [[nodiscard]] constexpr i64 raw() const noexcept { return ticks_; }
    [[nodiscard]] constexpr bool is_negative() const noexcept { return ticks_ < 0; }
    [[nodiscard]] constexpr bool is_zero() const noexcept { return ticks_ == 0; }

    [[nodiscard]] constexpr bool operator==(const duration& o) const noexcept {
        return ticks_ == o.ticks_;
    }
    [[nodiscard]] constexpr bool operator!=(const duration& o) const noexcept {
        return ticks_ != o.ticks_;
    }
    [[nodiscard]] constexpr bool operator<(const duration& o) const noexcept {
        return ticks_ < o.ticks_;
    }
    [[nodiscard]] constexpr bool operator<=(const duration& o) const noexcept {
        return ticks_ <= o.ticks_;
    }
    [[nodiscard]] constexpr bool operator>(const duration& o) const noexcept {
        return ticks_ > o.ticks_;
    }
    [[nodiscard]] constexpr bool operator>=(const duration& o) const noexcept {
        return ticks_ >= o.ticks_;
    }

    [[nodiscard]] static constexpr bool try_add(duration a, duration b, duration* out) noexcept {
        if (out == nullptr) return false;
        i64 sum = 0;
        if (add_overflow(a.ticks_, b.ticks_, &sum)) return false;
        *out = duration(sum, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_sub(duration a, duration b, duration* out) noexcept {
        if (out == nullptr) return false;
        i64 diff = 0;
        if (sub_overflow(a.ticks_, b.ticks_, &diff)) return false;
        *out = duration(diff, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_scale(duration a, i64 factor, duration* out) noexcept {
        if (out == nullptr) return false;
        i64 prod = 0;
        if (mul_overflow(a.ticks_, factor, &prod)) return false;
        *out = duration(prod, 0);
        return true;
    }
};

using duration_ns = duration<1>;
using duration_us = duration<1000>;
using duration_ms = duration<1000 * 1000>;
using duration_s = duration<1000 * 1000 * 1000>;

// Exact checked conversion between duration units (rejects overflow and truncation).
template <typename To, i64 FromScale>
[[nodiscard]] constexpr bool try_duration_cast_exact(duration<FromScale> from, To* out) noexcept {
    if (out == nullptr) return false;
    constexpr i64 to_scale = To::ns_per_unit;
    if constexpr (FromScale == to_scale) {
        *out = from;
        return true;
    } else if constexpr (FromScale > to_scale && (FromScale % to_scale) == 0) {
        constexpr i64 factor = FromScale / to_scale;
        i64 scaled = 0;
        if (mul_overflow(from.raw(), factor, &scaled)) return false;
        return To::try_from(scaled, out);
    } else if constexpr (to_scale > FromScale && (to_scale % FromScale) == 0) {
        constexpr i64 divisor = to_scale / FromScale;
        if (remainder_const<divisor>(from.raw()) != 0) return false;
        return To::try_from(divide_const<divisor>(from.raw()), out);
    } else {
        i64 ns = 0;
        if (mul_overflow(from.raw(), FromScale, &ns)) return false;
        if (remainder_const<to_scale>(ns) != 0) return false;
        return To::try_from(divide_const<to_scale>(ns), out);
    }
}

// Explicit truncating conversion between duration units (still checks overflow).
template <typename To, i64 FromScale>
[[nodiscard]] constexpr bool try_duration_cast_trunc(duration<FromScale> from, To* out) noexcept {
    if (out == nullptr) return false;
    constexpr i64 to_scale = To::ns_per_unit;
    if constexpr (FromScale == to_scale) {
        *out = from;
        return true;
    } else if constexpr (FromScale > to_scale && (FromScale % to_scale) == 0) {
        constexpr i64 factor = FromScale / to_scale;
        i64 scaled = 0;
        if (mul_overflow(from.raw(), factor, &scaled)) return false;
        return To::try_from(scaled, out);
    } else if constexpr (to_scale > FromScale && (to_scale % FromScale) == 0) {
        constexpr i64 divisor = to_scale / FromScale;
        return To::try_from(divide_const<divisor>(from.raw()), out);
    } else {
        i64 ns = 0;
        if (mul_overflow(from.raw(), FromScale, &ns)) return false;
        return To::try_from(divide_const<to_scale>(ns), out);
    }
}

// Affine monotonic timestamp: supports timestamp + duration -> timestamp and
// timestamp - timestamp -> duration, but forbids timestamp + timestamp.
template <typename ClockTag, i64 NanosecondsPerUnit>
class timestamp {
    i64 ticks_ = 0;

    explicit constexpr timestamp(i64 raw, int) noexcept : ticks_(raw) {}

public:
    using clock_tag = ClockTag;
    using duration_type = duration<NanosecondsPerUnit>;

    constexpr timestamp() noexcept = default;

    [[nodiscard]] static constexpr timestamp epoch() noexcept { return timestamp(0, 0); }

    template <detail::RangeSetSource Source>
    [[nodiscard]] static constexpr bool try_from(Source raw, timestamp* out) noexcept {
        if (out == nullptr) return false;
        if constexpr (detail::SignedAbiInteger<Source>) {
            if (raw < 0) return false;
        }
        i64 converted = 0;
        if (add_overflow(raw, Source{0}, &converted) || converted < 0) return false;
        *out = timestamp(converted, 0);
        return true;
    }

    [[nodiscard]] constexpr i64 raw() const noexcept { return ticks_; }

    [[nodiscard]] constexpr bool operator==(const timestamp& o) const noexcept {
        return ticks_ == o.ticks_;
    }
    [[nodiscard]] constexpr bool operator!=(const timestamp& o) const noexcept {
        return ticks_ != o.ticks_;
    }
    [[nodiscard]] constexpr bool operator<(const timestamp& o) const noexcept {
        return ticks_ < o.ticks_;
    }
    [[nodiscard]] constexpr bool operator<=(const timestamp& o) const noexcept {
        return ticks_ <= o.ticks_;
    }
    [[nodiscard]] constexpr bool operator>(const timestamp& o) const noexcept {
        return ticks_ > o.ticks_;
    }
    [[nodiscard]] constexpr bool operator>=(const timestamp& o) const noexcept {
        return ticks_ >= o.ticks_;
    }

    [[nodiscard]] static constexpr bool try_advance(timestamp point,
                                                    duration_type delta,
                                                    timestamp* out) noexcept {
        if (out == nullptr) return false;
        i64 next = 0;
        if (add_overflow(point.ticks_, delta.raw(), &next) || next < 0) return false;
        *out = timestamp(next, 0);
        return true;
    }

    [[nodiscard]] static constexpr bool try_elapsed(timestamp earlier,
                                                    timestamp later,
                                                    duration_type* out) noexcept {
        if (out == nullptr || later.ticks_ < earlier.ticks_) return false;
        i64 diff = 0;
        if (sub_overflow(later.ticks_, earlier.ticks_, &diff)) return false;
        return duration_type::try_from(diff, out);
    }

    [[nodiscard]] static constexpr bool try_delta(timestamp from,
                                                  timestamp to,
                                                  duration_type* out) noexcept {
        if (out == nullptr) return false;
        i64 diff = 0;
        if (sub_overflow(to.ticks_, from.ticks_, &diff)) return false;
        return duration_type::try_from(diff, out);
    }
};

struct monotonic_clock_tag {};
struct realtime_clock_tag {};

using monotonic_ns = timestamp<monotonic_clock_tag, 1>;
using monotonic_ms = timestamp<monotonic_clock_tag, 1000 * 1000>;
using realtime_ns = timestamp<realtime_clock_tag, 1>;

// Opaque POSIX file descriptor: equality-only, rejects arithmetic and implicit int conversions.
using posix_fd_t = i32;  // SAFECPP_32BIT: ABI POSIX file descriptor

class file_descriptor {
    posix_fd_t fd_ = -1;

    explicit constexpr file_descriptor(posix_fd_t raw, int) noexcept : fd_(raw) {}

public:
    constexpr file_descriptor() noexcept = default;

    [[nodiscard]] static constexpr file_descriptor invalid() noexcept {
        return file_descriptor(-1, 0);
    }

    [[nodiscard]] static constexpr bool try_from_raw(posix_fd_t raw,
                                                     file_descriptor* out) noexcept {
        if (out == nullptr || raw < 0) return false;
        *out = file_descriptor(raw, 0);
        return true;
    }

    [[nodiscard]] constexpr bool is_valid() const noexcept { return fd_ >= 0; }
    [[nodiscard]] constexpr posix_fd_t raw() const noexcept { return fd_; }

    [[nodiscard]] constexpr bool operator==(const file_descriptor&) const noexcept = default;
};

// Equality-only opaque token (connection token, request ID, io_uring user_data, etc.).
template <typename Tag, typename Rep = u64>
    requires(detail::UnsignedAbiInteger<Rep> || detail::SignedAbiInteger<Rep>)
class opaque_token {
    Rep value_ = 0;

public:
    using tag_type = Tag;
    using rep_type = Rep;

    constexpr opaque_token() noexcept = default;
    explicit constexpr opaque_token(Rep raw) noexcept : value_(raw) {}

    [[nodiscard]] static constexpr opaque_token invalid() noexcept { return opaque_token(Rep{0}); }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return value_ != Rep{0}; }
    [[nodiscard]] constexpr Rep raw() const noexcept { return value_; }

    [[nodiscard]] constexpr bool operator==(const opaque_token&) const noexcept = default;
};

// Bitwise-only flag mask (disallows arithmetic +, -, *, /).
template <typename Tag, typename Rep = u64>
    requires detail::UnsignedAbiInteger<Rep>
class flag_bits {
    Rep mask_ = 0;

public:
    using tag_type = Tag;
    using rep_type = Rep;

    constexpr flag_bits() noexcept = default;
    explicit constexpr flag_bits(Rep raw) noexcept : mask_(raw) {}

    [[nodiscard]] static constexpr flag_bits none() noexcept { return flag_bits(Rep{0}); }
    [[nodiscard]] constexpr Rep raw() const noexcept { return mask_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return mask_ == Rep{0}; }
    [[nodiscard]] constexpr bool has_any(flag_bits other) const noexcept {
        return (mask_ & other.mask_) != Rep{0};
    }
    [[nodiscard]] constexpr bool has_all(flag_bits other) const noexcept {
        return (mask_ & other.mask_) == other.mask_;
    }

    [[nodiscard]] constexpr flag_bits operator|(flag_bits other) const noexcept {
        return flag_bits((ModularBits<Rep>{mask_} | ModularBits<Rep>{other.mask_}).bits());
    }
    [[nodiscard]] constexpr flag_bits operator&(flag_bits other) const noexcept {
        return flag_bits((ModularBits<Rep>{mask_} & ModularBits<Rep>{other.mask_}).bits());
    }
    [[nodiscard]] constexpr flag_bits operator^(flag_bits other) const noexcept {
        return flag_bits((ModularBits<Rep>{mask_} ^ ModularBits<Rep>{other.mask_}).bits());
    }
    [[nodiscard]] constexpr flag_bits operator~() const noexcept {
        return flag_bits((~ModularBits<Rep>{mask_}).bits());
    }
    [[nodiscard]] constexpr bool operator==(const flag_bits&) const noexcept = default;
};

}  // namespace safecpp
