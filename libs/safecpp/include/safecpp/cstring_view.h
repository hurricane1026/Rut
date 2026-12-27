#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"

#if defined(__clang__)
#define SAFECPP_NUL_TERMINATED [[clang::annotate("safecpp.nul_terminated")]]
#define SAFECPP_NON_NUL_BYTES [[clang::annotate("safecpp.non_nul_bytes")]]
#else
#define SAFECPP_NUL_TERMINATED
#define SAFECPP_NON_NUL_BYTES
#endif

namespace safecpp {

// Freestanding NUL-terminated C-string views and off-by-one-safe builders:
//   - Eliminates unbounded strlen/strcmp/strchr overreads on non-NUL-terminated
//     network/ASN.1/HTTP byte slices (e.g. curl CVE-2024-7264).
//   - Prevents off-by-one trailing NUL / delimiter writes in fixed char buffers
//     (e.g. Nginx CVE-2021-23017).
//   - Rejects embedded NUL bytes and control characters to prevent truncation
//     discrepancies (e.g. Nginx CVE-2013-4547) and CRLF injection.

// Bounded scan for a NUL terminator within [0, max_len). Unlike strnlen, this
// fails closed (returns false) if no '\0' appears within max_len bytes.
SAFECPP_NODISCARD constexpr bool bounded_strlen(const char* buf,
                                                size_t max_len,
                                                size_t* out_len) noexcept {
    if (buf == nullptr || out_len == nullptr) return false;
    for (size_t i = 0; i < max_len; ++i) {
        if (buf[i] == '\0') {
            *out_len = i;
            return true;
        }
    }
    return false;
}

SAFECPP_NODISCARD constexpr bool contains_nul_byte(const u8* data, size_t len) noexcept {
    if (data == nullptr) return len != 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == 0) return true;
    }
    return false;
}

SAFECPP_NODISCARD constexpr bool contains_nul_byte(const char* data, size_t len) noexcept {
    if (data == nullptr) return len != 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}

SAFECPP_NODISCARD constexpr bool contains_crlf_or_nul(const u8* data, size_t len) noexcept {
    if (data == nullptr) return len != 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == 0 || data[i] == '\r' || data[i] == '\n') return true;
    }
    return false;
}

SAFECPP_NODISCARD constexpr bool contains_crlf_or_nul(const char* data, size_t len) noexcept {
    if (data == nullptr) return len != 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == '\0' || data[i] == '\r' || data[i] == '\n') return true;
    }
    return false;
}

SAFECPP_NODISCARD constexpr bool contains_ctl_or_nul(const u8* data, size_t len) noexcept {
    if (data == nullptr) return len != 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] < 0x20u || data[i] == 0x7fu) return true;
    }
    return false;
}

// Non-owning immutable view guaranteed to reference a NUL-terminated string.
// Constructible only after proving a '\0' terminator within bounded storage
// (or from a compile-time string literal in C++20+).
class c_string_view {
    const char* data_;
    size_t len_;

    constexpr c_string_view(const char* data, size_t len) noexcept : data_(data), len_(len) {}
#if __cplusplus >= 202002L
    // Never defined: calling this during consteval rejects non-NUL-terminated char arrays.
    [[noreturn]] static void reject_unterminated_literal() noexcept;
#endif

public:
    constexpr c_string_view() noexcept : data_(""), len_(0) {}

    SAFECPP_NODISCARD static constexpr c_string_view empty_view() noexcept {
        return c_string_view("", 0);
    }

#if __cplusplus >= 202002L
    template <size_t N>
        requires(N >= 1)
    SAFECPP_NODISCARD static consteval c_string_view from_literal(const char (&lit)[N]) noexcept {
        for (size_t i = 0; i < N;) {
            if (lit[i] == '\0') return c_string_view(lit, i);
            if (!try_add_to(&i, size_t{1})) break;
        }
        reject_unterminated_literal();
    }
#endif

    // Scan at most `cap` bytes for a NUL terminator. Fails closed if none exists.
    SAFECPP_NODISCARD static constexpr bool try_from_buffer(const char* buf,
                                                            size_t cap,
                                                            c_string_view* out) noexcept {
        if (out == nullptr) return false;
        size_t len = 0;
        if (!bounded_strlen(buf, cap, &len)) return false;
        *out = c_string_view(buf, len);
        return true;
    }

    // Require that `buf[len_with_nul - 1] == '\0'` AND no earlier embedded '\0'
    // exists (prevents NUL-truncation discrepancies such as Nginx CVE-2013-4547).
    SAFECPP_NODISCARD static constexpr bool try_from_buffer_exact(const char* buf,
                                                                  size_t len_with_nul,
                                                                  c_string_view* out) noexcept {
        if (buf == nullptr || out == nullptr || len_with_nul == 0) return false;
        size_t len = 0;
        size_t len_plus_one = 0;
        if (!bounded_strlen(buf, len_with_nul, &len) ||
            add_overflow(len, size_t{1}, &len_plus_one) || len_plus_one != len_with_nul)
            return false;
        *out = c_string_view(buf, len);
        return true;
    }

    template <size_t N>
    SAFECPP_NODISCARD static constexpr bool try_from_array(const char (&buf)[N],
                                                           c_string_view* out) noexcept {
        return try_from_buffer(buf, N, out);
    }

    SAFECPP_NODISCARD SAFECPP_NUL_TERMINATED constexpr const char* c_str() const noexcept {
        return data_;
    }

    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD constexpr bool empty() const noexcept { return len_ == 0; }

    SAFECPP_NODISCARD constexpr bool equals(c_string_view other) const noexcept {
        if (len_ != other.len_) return false;
        for (size_t i = 0; i < len_; ++i) {
            if (data_[i] != other.data_[i]) return false;
        }
        return true;
    }
};

// Off-by-one-safe NUL-terminated string builder over caller-owned char storage.
// Always reserves 1 byte for the trailing '\0', maintains data_[len_] == '\0'
// after every operation, and rejects embedded NUL bytes atomically.
class bounded_cstring_writer {
    char* data_ = nullptr;
    size_t len_ = 0;
    size_t max_len_ = 0;
    bool valid_ = false;

public:
    template <size_t N>
    explicit bounded_cstring_writer(char (&buf)[N]) noexcept
        : data_(buf), len_(0), max_len_(N - 1), valid_(true) {
        static_assert(N >= 1, "bounded_cstring_writer requires capacity >= 1 for NUL terminator");
        data_[0] = '\0';
    }

    explicit bounded_cstring_writer(char* buf, size_t cap) noexcept
        : data_(buf), len_(0), max_len_(0), valid_(false) {
        if (buf != nullptr && !sub_overflow(cap, size_t{1}, &max_len_)) {
            valid_ = true;
            data_[0] = '\0';
        }
    }

    bounded_cstring_writer(const bounded_cstring_writer&) = delete;
    bounded_cstring_writer& operator=(const bounded_cstring_writer&) = delete;
    bounded_cstring_writer(bounded_cstring_writer&&) = delete;
    bounded_cstring_writer& operator=(bounded_cstring_writer&&) = delete;

    SAFECPP_NODISCARD bool is_valid() const noexcept { return valid_; }
    SAFECPP_NODISCARD size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD size_t capacity() const noexcept { return max_len_; }
    SAFECPP_NODISCARD size_t remaining() const noexcept {
        size_t rem = 0;
        if (!valid_ || sub_overflow(max_len_, len_, &rem)) return 0;
        return rem;
    }

    void clear() noexcept {
        len_ = 0;
        if (valid_) data_[0] = '\0';
    }

    SAFECPP_NODISCARD bool try_push_char(char ch) noexcept {
        if (!valid_ || ch == '\0' || len_ >= max_len_) return false;
        size_t next_len = 0;
        if (add_overflow(len_, size_t{1}, &next_len)) return false;
        data_[len_] = ch;
        len_ = next_len;
        data_[len_] = '\0';
        return true;
    }

    SAFECPP_NODISCARD bool try_append_chars(const char* src, size_t n) noexcept {
        if (!valid_) return false;
        if (n == 0) return true;
        size_t avail = 0;
        size_t next_len = 0;
        if (src == nullptr || sub_overflow(max_len_, len_, &avail) || n > avail ||
            add_overflow(len_, n, &next_len))
            return false;
        if (contains_nul_byte(src, n)) return false;
        __builtin_memmove(data_ + len_, src, n);
        len_ = next_len;
        data_[len_] = '\0';
        return true;
    }

    SAFECPP_NODISCARD bool try_append_bytes(const u8* src, size_t n) noexcept {
        if (!valid_) return false;
        if (n == 0) return true;
        size_t avail = 0;
        size_t next_len = 0;
        if (src == nullptr || sub_overflow(max_len_, len_, &avail) || n > avail ||
            add_overflow(len_, n, &next_len))
            return false;
        if (contains_nul_byte(src, n)) return false;
        __builtin_memmove(data_ + len_, src, n);
        len_ = next_len;
        data_[len_] = '\0';
        return true;
    }

    SAFECPP_NODISCARD bool try_append_cstr(c_string_view sv) noexcept {
        return try_append_chars(sv.c_str(), sv.size());
    }

    SAFECPP_NODISCARD SAFECPP_NUL_TERMINATED const char* c_str() const noexcept {
        return valid_ ? data_ : "";
    }

    SAFECPP_NODISCARD c_string_view view() const noexcept {
        if (!valid_) return c_string_view::empty_view();
        size_t len_with_nul = 0;
        if (add_overflow(len_, size_t{1}, &len_with_nul)) return c_string_view::empty_view();
        c_string_view out;
        if (!c_string_view::try_from_buffer_exact(data_, len_with_nul, &out))
            return c_string_view::empty_view();
        return out;
    }
};

}  // namespace safecpp
