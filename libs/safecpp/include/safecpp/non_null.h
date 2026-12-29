#pragma once

#include "safecpp/integer_types.h"
#include "safecpp/trap.h"

#if defined(__clang__)
#define SAFECPP_NONNULL [[clang::annotate("safecpp.nonnull")]]
#define SAFECPP_NULLABLE [[clang::annotate("safecpp.nullable")]]
#else
#define SAFECPP_NONNULL
#define SAFECPP_NULLABLE
#endif

namespace safecpp {

namespace detail {

template <typename T>
struct is_void_type {
    static constexpr bool value = false;
};
template <>
struct is_void_type<void> {
    static constexpr bool value = true;
};
template <>
struct is_void_type<const void> {
    static constexpr bool value = true;
};
template <>
struct is_void_type<volatile void> {
    static constexpr bool value = true;
};
template <>
struct is_void_type<const volatile void> {
    static constexpr bool value = true;
};

template <typename From, typename To>
struct is_ptr_convertible {
private:
    static char test(To*) noexcept;
    static long test(...) noexcept;

public:
    static constexpr bool value = sizeof(test(static_cast<From*>(nullptr))) == sizeof(char);
};

}  // namespace detail

template <typename Ptr>
class non_null;

// Freestanding non-null pointer wrapper (C++14+):
//   - Cannot be default-constructed or initialized/assigned from nullptr.
//   - Zero runtime overhead for from_ref() / from_array() / converting copies.
//   - Fail-closed trap via assume_non_null() when crossing raw pointer boundaries.
//   - get() is annotated SAFECPP_NONNULL so safecpp-uaf-null-gate proves it non-null.
template <typename T>
class non_null<T*> {
    T* ptr_;

    template <typename U>
    friend class non_null;

    template <typename U>
    friend class nullable_ptr;

    struct trusted_tag {};

    constexpr non_null(T* ptr, trusted_tag) noexcept : ptr_(ptr) {}

public:
    using element_type = T;
    using pointer = T*;

    non_null() = delete;
    non_null(decltype(nullptr)) = delete;
    non_null& operator=(decltype(nullptr)) = delete;

    constexpr non_null(const non_null&) noexcept = default;
    constexpr non_null& operator=(const non_null&) noexcept = default;

    // Converting constructor (e.g. non_null<int*> -> non_null<const int*>,
    // non_null<Derived*> -> non_null<Base*>, non_null<T*> -> non_null<void*>).
    template <typename U,
              typename = typename detail::enable_if<detail::is_ptr_convertible<U, T>::value>::type>
    constexpr non_null(const non_null<U*>& other) noexcept : ptr_(other.ptr_) {}

    // Zero-overhead construction from a live reference (non-void T only).
    template <typename U = T,
              typename = typename detail::enable_if<!detail::is_void_type<U>::value>::type>
    SAFECPP_NODISCARD static constexpr non_null from_ref(U& ref) noexcept {
        return non_null(__builtin_addressof(ref), trusted_tag{});
    }

    // Zero-overhead construction from a fixed array (non-void T only).
    template <size_t N,
              typename U = T,
              typename = typename detail::enable_if<!detail::is_void_type<U>::value>::type>
    SAFECPP_NODISCARD static constexpr non_null from_array(U (&arr)[N]) noexcept {
        return non_null(arr, trusted_tag{});
    }

    // Fail-closed runtime admission from a raw pointer. Traps on nullptr.
    SAFECPP_NODISCARD static non_null assume_non_null(T* ptr) noexcept {
        if (ptr == nullptr) {
            SAFECPP_TRAP("safecpp::non_null::assume_non_null received nullptr");
        }
        return non_null(ptr, trusted_tag{});
    }

    SAFECPP_NODISCARD SAFECPP_NONNULL constexpr T* get() const noexcept { return ptr_; }

    template <typename U = T,
              typename = typename detail::enable_if<!detail::is_void_type<U>::value>::type>
    SAFECPP_NODISCARD constexpr U& operator*() const noexcept {
        return *ptr_;
    }

    template <typename U = T,
              typename = typename detail::enable_if<!detail::is_void_type<U>::value>::type>
    SAFECPP_NODISCARD constexpr U& ref() const noexcept {
        return *ptr_;
    }

    SAFECPP_NODISCARD SAFECPP_NONNULL constexpr T* operator->() const noexcept { return ptr_; }

    SAFECPP_NODISCARD constexpr bool operator==(const non_null& rhs) const noexcept {
        return ptr_ == rhs.ptr_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const non_null& rhs) const noexcept {
        return ptr_ != rhs.ptr_;
    }
    bool operator==(decltype(nullptr)) const = delete;
    bool operator!=(decltype(nullptr)) const = delete;
};

template <typename Ptr>
class nullable_ptr;

// Freestanding explicitly nullable pointer wrapper (C++14+):
//   - Deliberately omits operator* and operator-> so callers cannot dereference
//     without an explicit null check, fallback, or fail-closed unwrap.
template <typename T>
class nullable_ptr<T*> {
    T* ptr_;

    template <typename U>
    friend class nullable_ptr;

public:
    using element_type = T;
    using pointer = T*;

    constexpr nullable_ptr() noexcept : ptr_(nullptr) {}
    constexpr nullable_ptr(decltype(nullptr)) noexcept : ptr_(nullptr) {}
    explicit constexpr nullable_ptr(T* ptr) noexcept : ptr_(ptr) {}
    constexpr nullable_ptr(non_null<T*> nn) noexcept : ptr_(nn.get()) {}

    template <typename U,
              typename = typename detail::enable_if<detail::is_ptr_convertible<U, T>::value>::type>
    constexpr nullable_ptr(const nullable_ptr<U*>& other) noexcept : ptr_(other.ptr_) {}

    template <typename U,
              typename = typename detail::enable_if<detail::is_ptr_convertible<U, T>::value>::type>
    constexpr nullable_ptr(non_null<U*> other) noexcept : ptr_(other.get()) {}

    SAFECPP_NODISCARD constexpr bool is_null() const noexcept { return ptr_ == nullptr; }
    SAFECPP_NODISCARD constexpr bool has_value() const noexcept { return ptr_ != nullptr; }
    SAFECPP_NODISCARD explicit constexpr operator bool() const noexcept { return ptr_ != nullptr; }

    void reset() noexcept { ptr_ = nullptr; }

    // Returns the raw pointer explicitly marked SAFECPP_NULLABLE.
    SAFECPP_NODISCARD SAFECPP_NULLABLE constexpr T* try_get() const noexcept { return ptr_; }

    // Unwrap to non_null<T*> using a guaranteed non-null fallback (zero branches to trap).
    SAFECPP_NODISCARD constexpr non_null<T*> value_or(non_null<T*> fallback) const noexcept {
        return ptr_ != nullptr ? non_null<T*>(ptr_, typename non_null<T*>::trusted_tag{})
                               : fallback;
    }

    // Fail-closed unwrap into a caller-supplied non_null<T*>-compatible raw out-slot.
    SAFECPP_NODISCARD constexpr bool try_unwrap(T** out) const noexcept {
        if (ptr_ == nullptr || out == nullptr) return false;
        *out = ptr_;
        return true;
    }

    // Fail-closed unwrap that traps if null.
    SAFECPP_NODISCARD non_null<T*> unwrap_or_trap() const noexcept {
        if (ptr_ == nullptr) {
            SAFECPP_TRAP("safecpp::nullable_ptr::unwrap_or_trap called on nullptr");
        }
        return non_null<T*>(ptr_, typename non_null<T*>::trusted_tag{});
    }

    // Invoke `fn(non_null<T*>)` only when non-null; returns true iff invoked.
    template <typename Fn>
    SAFECPP_NODISCARD constexpr bool try_apply(Fn&& fn) const noexcept(
        noexcept(static_cast<Fn&&>(fn)(non_null<T*>(ptr_, typename non_null<T*>::trusted_tag{})))) {
        if (ptr_ == nullptr) return false;
        static_cast<Fn&&>(fn)(non_null<T*>(ptr_, typename non_null<T*>::trusted_tag{}));
        return true;
    }
};

template <typename T>
SAFECPP_NODISCARD constexpr non_null<T*> make_non_null(T& ref) noexcept {
    return non_null<T*>::from_ref(ref);
}

}  // namespace safecpp
