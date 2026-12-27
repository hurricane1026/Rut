#pragma once

#include "safecpp/linear_type.h"
#include "safecpp/range_int.h"

namespace safecpp::detail {

// Only bounded_io_span.h opts in std::span. The core needs no C++ library.
template <typename T>
inline constexpr bool is_io_span = false;

template <typename Byte>
void accept_io_span_data(Byte*) noexcept;

template <typename T, typename Byte>
concept IoSpan = is_io_span<T> && requires(T view) { accept_io_span_data<Byte>(view.data()); };

// Compare before narrowing, including on targets with a 32-bit size_t.
template <RangeSetSource Count>
[[nodiscard]] constexpr bool try_fit_bytes(Count count, size_t available, size_t* out) noexcept {
    if constexpr (SignedAbiInteger<Count>) {
        if (count < 0) return false;
    }
    size_t narrowed = 0;
    if (add_overflow(count, Count{0}, &narrowed) || narrowed > available) return false;
    *out = narrowed;
    return true;
}

template <typename Byte>
    requires(__is_same(Byte, u8) || __is_same(Byte, const u8))
class byte_cursor {
    Byte* next_;
    size_t remaining_;

    static constexpr bool reading = __is_same(Byte, const u8);

    template <typename Other, RangeSetSource Count>
    [[nodiscard]] bool transfer(Other* other, size_t extent, Count count) noexcept {
        size_t n = 0;
        if (!try_fit_bytes(count, remaining_, &n) || n > extent) return false;
        if (n == 0) return true;  // Empty spans may have a null data pointer.
        size_t next_remaining = 0;
        if (sub_overflow(remaining_, n, &next_remaining)) return false;
        if constexpr (reading)
            __builtin_memmove(other, next_, n);
        else
            __builtin_memmove(next_, other, n);
        next_ += n;
        remaining_ = next_remaining;
        return true;
    }

public:
    constexpr byte_cursor() noexcept : next_(nullptr), remaining_(0) {}

    template <size_t N>
    explicit constexpr byte_cursor(Byte (&buffer SAFECPP_LIFETIMEBOUND)[N]) noexcept
        : next_(buffer), remaining_(N) {}

    template <size_t N>
    byte_cursor(Byte (&&)[N]) = delete;

    template <IoSpan<Byte> Span>
    explicit constexpr byte_cursor(Span buffer SAFECPP_LIFETIMEBOUND) noexcept
        : next_(buffer.data()), remaining_(buffer.size()) {}

    byte_cursor(const byte_cursor&) = delete;
    byte_cursor& operator=(const byte_cursor&) = delete;

    [[nodiscard]] constexpr size_t remaining() const noexcept { return remaining_; }

    // Shrink the unconsumed suffix. A failed limit never changes the cursor.
    template <RangeSetSource Count>
    [[nodiscard]] constexpr bool try_limit(Count count) noexcept {
        size_t next_remaining = 0;
        if (!try_fit_bytes(count, remaining_, &next_remaining)) return false;
        remaining_ = next_remaining;
        return true;
    }

    // Advance past `count` unread/unwritten bytes without exposing raw pointer math.
    template <RangeSetSource Count>
    [[nodiscard]] constexpr bool try_skip(Count count) noexcept {
        size_t n = 0;
        if (!try_fit_bytes(count, remaining_, &n)) return false;
        if (n == 0) return true;
        if (!try_subtract_from(&remaining_, n)) return false;
        next_ += n;
        return true;
    }

    // Split off a bounded sub-reader of exact length `count` (e.g. DNS label or
    // MP4/TLV atom) and advance this cursor past it. Fails closed without mutation.
    template <RangeSetSource Count>
    [[nodiscard]] constexpr bool try_sub_reader(Count count, byte_cursor* out) noexcept
        requires reading
    {
        size_t n = 0;
        if (out == nullptr || out == this || !try_fit_bytes(count, remaining_, &n)) return false;
        if (n > 0 && !try_subtract_from(&remaining_, n)) return false;
        out->next_ = next_;
        out->remaining_ = n;
        if (n > 0) next_ += n;
        return true;
    }

    [[nodiscard]] constexpr bool try_read_u8(u8* out) noexcept
        requires reading
    {
        if (out == nullptr || !try_subtract_from(&remaining_, size_t{1})) return false;
        *out = *next_;
        ++next_;
        return true;
    }

    [[nodiscard]] constexpr bool try_write_u8(u8 value) noexcept
        requires(!reading)
    {
        if (!try_subtract_from(&remaining_, size_t{1})) return false;
        *next_ = value;
        ++next_;
        return true;
    }

    [[nodiscard]] constexpr bool try_read_be16(u16* out) noexcept
        requires reading
    {
        if (out == nullptr || !try_subtract_from(&remaining_, size_t{2})) return false;
        const ModularBits<u16> b0{next_[0]};
        const ModularBits<u16> b1{next_[1]};
        *out = (b0.template shift_left<8u>() | b1).bits();
        next_ += 2;
        return true;
    }

    using wire_be32_t = u32;  // SAFECPP_32BIT: PROTOCOL 32-bit big-endian wire integer

    [[nodiscard]] constexpr bool try_read_be32(wire_be32_t* out) noexcept
        requires reading
    {
        if (out == nullptr || !try_subtract_from(&remaining_, size_t{4})) return false;
        const ModularBits<wire_be32_t> b0{next_[0]};
        const ModularBits<wire_be32_t> b1{next_[1]};
        const ModularBits<wire_be32_t> b2{next_[2]};
        const ModularBits<wire_be32_t> b3{next_[3]};
        *out = (b0.template shift_left<24u>() | b1.template shift_left<16u>() |
                b2.template shift_left<8u>() | b3)
                   .bits();
        next_ += 4;
        return true;
    }

    [[nodiscard]] constexpr bool try_read_be64(u64* out) noexcept
        requires reading
    {
        if (out == nullptr || !try_subtract_from(&remaining_, size_t{8})) return false;
        const ModularBits<u64> b0{next_[0]};
        const ModularBits<u64> b1{next_[1]};
        const ModularBits<u64> b2{next_[2]};
        const ModularBits<u64> b3{next_[3]};
        const ModularBits<u64> b4{next_[4]};
        const ModularBits<u64> b5{next_[5]};
        const ModularBits<u64> b6{next_[6]};
        const ModularBits<u64> b7{next_[7]};
        *out = (b0.template shift_left<56u>() | b1.template shift_left<48u>() |
                b2.template shift_left<40u>() | b3.template shift_left<32u>() |
                b4.template shift_left<24u>() | b5.template shift_left<16u>() |
                b6.template shift_left<8u>() | b7)
                   .bits();
        next_ += 8;
        return true;
    }

    template <size_t N, RangeSetSource Count = size_t>
    [[nodiscard]] bool try_read(u8 (&out)[N], Count count = N) noexcept
        requires reading
    {
        return transfer(out, N, count);
    }

    template <size_t N, RangeSetSource Count = size_t>
    [[nodiscard]] bool try_write(const u8 (&in)[N], Count count = N) noexcept
        requires(!reading)
    {
        return transfer(in, N, count);
    }

    template <IoSpan<u8> Span, RangeSetSource Count>
    [[nodiscard]] bool try_read(Span out, Count count) noexcept
        requires reading
    {
        return transfer(out.data(), out.size(), count);
    }

    template <IoSpan<u8> Span>
    [[nodiscard]] bool try_read(Span out) noexcept
        requires reading
    {
        return try_read(out, out.size());
    }

    template <IoSpan<const u8> Span, RangeSetSource Count>
    [[nodiscard]] bool try_write(Span in, Count count) noexcept
        requires(!reading)
    {
        return transfer(in.data(), in.size(), count);
    }

    template <IoSpan<const u8> Span>
    [[nodiscard]] bool try_write(Span in) noexcept
        requires(!reading)
    {
        return try_write(in, in.size());
    }
};

}  // namespace safecpp::detail

namespace safecpp {

using bounded_reader = detail::byte_cursor<const u8>;
using bounded_writer = detail::byte_cursor<u8>;

}  // namespace safecpp
