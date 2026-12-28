#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"
#include "safecpp/trap.h"

namespace safecpp {

namespace detail {

template <typename T>
struct is_reference {
    static constexpr bool value = false;
};
template <typename T>
struct is_reference<T&> {
    static constexpr bool value = true;
};
template <typename T>
struct is_reference<T&&> {
    static constexpr bool value = true;
};

template <typename T>
struct is_const {
    static constexpr bool value = false;
};
template <typename T>
struct is_const<const T> {
    static constexpr bool value = true;
};

template <typename T>
struct is_volatile {
    static constexpr bool value = false;
};
template <typename T>
struct is_volatile<volatile T> {
    static constexpr bool value = true;
};

template <typename T>
struct is_void {
    static constexpr bool value = __is_same(T, void) || __is_same(T, const void) ||
                                  __is_same(T, volatile void) || __is_same(T, const volatile void);
};

template <typename T>
struct is_array {
    static constexpr bool value = false;
};
template <typename T, size_t N>
struct is_array<T[N]> {
    static constexpr bool value = true;
};
template <typename T>
struct is_array<T[]> {
    static constexpr bool value = true;
};

template <typename T>
struct is_trivially_destructible {
    static constexpr bool value =
#if defined(__has_builtin) && __has_builtin(__is_trivially_destructible)
        __is_trivially_destructible(T);
#elif defined(__clang__)
        __is_trivially_destructible(T);
#else
        __has_trivial_destructor(T);
#endif
};

// Freestanding fallback for compilers without __builtin_is_implicit_lifetime
// (e.g., GCC 14 / Clang 22). Approximates C++23 [basic.types.general]/9 and
// [class.prop]/14 conservatively without requiring the C++ standard library:
// - scalars (non-void, non-reference, non-array, non-class, non-union, non-function)
// - bounded arrays recursively by element type
// - aggregates with a trivial, non-deleted destructor (conservative when no
//   builtin exists to distinguish deleted vs user-provided destructors)
// - classes/unions with a trivial, non-deleted destructor and at least one
//   accessible trivial constructor
template <typename T>
struct is_scalar_or_enum {
    static constexpr bool value = !is_void<T>::value && !is_reference<T>::value &&
                                  !is_array<T>::value && !__is_class(T) && !__is_union(T) &&
                                  is_const<const T>::value;
};

template <typename T>
struct is_implicit_lifetime_fallback {
    static constexpr bool value =
        is_scalar_or_enum<T>::value ||
        ((__is_class(T) || __is_union(T)) && is_trivially_destructible<T>::value &&
         (__is_aggregate(T) || __is_trivially_constructible(T) ||
          __is_trivially_constructible(T, const T&) || __is_trivially_constructible(T, T&) ||
          __is_trivially_constructible(T, T&&)));
};

template <typename T, size_t N>
struct is_implicit_lifetime_fallback<T[N]> {
    static constexpr bool value = is_implicit_lifetime_fallback<T>::value;
};

template <typename T>
struct is_implicit_lifetime {
    static constexpr bool value =
#if defined(__has_builtin)
#if __has_builtin(__builtin_is_implicit_lifetime)
        __builtin_is_implicit_lifetime(T);
#elif __has_builtin(__is_implicit_lifetime)
        __is_implicit_lifetime(T);
#else
        is_implicit_lifetime_fallback<T>::value;
#endif
#else
        is_implicit_lifetime_fallback<T>::value;
#endif
};

#if __cplusplus >= 201703L
template <typename T>
inline constexpr bool is_implicit_lifetime_fallback_v = is_implicit_lifetime_fallback<T>::value;

template <typename T>
inline constexpr bool is_implicit_lifetime_v = is_implicit_lifetime<T>::value;
#endif

template <typename T,
          bool Eligible = !is_reference<T>::value && !is_const<T>::value &&
                          !is_volatile<T>::value && !is_void<T>::value &&
                          __is_trivially_copyable(T)>
struct is_trivially_copyable_object {
    static constexpr bool value = false;
};

template <typename T>
struct is_trivially_copyable_object<T, true> {
    static constexpr bool value = sizeof(T) > 0;
};

template <typename T>
struct remove_lifetime_reference {
    using type = T;
};
template <typename T>
struct remove_lifetime_reference<T&> {
    using type = T;
};
template <typename T>
struct remove_lifetime_reference<T&&> {
    using type = T;
};

template <typename T>
constexpr T&& forward_lifetime_arg(typename remove_lifetime_reference<T>::type& arg) noexcept {
    using rvalue_ref = T&&;
    return rvalue_ref(arg);
}

template <typename T>
constexpr T&& forward_lifetime_arg(typename remove_lifetime_reference<T>::type&& arg) noexcept {
    using rvalue_ref = T&&;
    return rvalue_ref(arg);
}

}  // namespace detail

template <typename T>
struct is_trivially_copyable_object {
    static constexpr bool value = detail::is_trivially_copyable_object<T>::value;
};

template <typename T>
struct is_implicit_lifetime_object {
    static constexpr bool value =
        is_trivially_copyable_object<T>::value && detail::is_implicit_lifetime<T>::value;
};

// Freestanding type requirements for bytewise serialization and implicit-lifetime
// object reinterpretation. Uses portable compiler builtins (no C++ stdlib).
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <typename T>
concept TriviallyCopyableObject = is_trivially_copyable_object<T>::value;

template <typename T>
concept ImplicitLifetimeObject = is_implicit_lifetime_object<T>::value;
#endif

template <size_t Align>
SAFECPP_NODISCARD inline bool is_aligned_to(const void* ptr) noexcept {
    static_assert(Align > 0 && (Align & (Align - 1)) == 0, "Align must be a power of two");
    if (ptr == nullptr) return false;
    return (reinterpret_cast<uintptr_t>(ptr) & (Align - 1)) == 0;
}

template <typename T>
SAFECPP_NODISCARD inline bool is_aligned_for(const void* ptr) noexcept {
    return is_aligned_to<alignof(T)>(ptr);
}

// Strict-aliasing-safe and alignment-independent byte loads and stores.
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline bool try_load_bytes(const u8* src, size_t len, T* out) noexcept {
    if (src == nullptr || out == nullptr || len < sizeof(T)) return false;
    __builtin_memcpy(out, src, sizeof(T));
    return true;
}

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T, size_t N>
#else
template <typename T,
          size_t N,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline bool try_load_bytes(const u8 (&src)[N], T* out) noexcept {
    if (N < sizeof(T)) {
        return false;
    }
    return try_load_bytes(src, N, out);
}

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline T load_exact_bytes(const u8 (&src)[sizeof(T)]) noexcept {
    T out{};
    __builtin_memcpy(__builtin_addressof(out), src, sizeof(T));
    return out;
}

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline bool try_store_bytes(u8* dst, size_t len, const T& value) noexcept {
    if (dst == nullptr || len < sizeof(T)) return false;
    __builtin_memcpy(dst, __builtin_addressof(value), sizeof(T));
    return true;
}

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T, size_t N>
#else
template <typename T,
          size_t N,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline bool try_store_bytes(u8 (&dst)[N], const T& value) noexcept {
    if (N < sizeof(T)) {
        return false;
    }
    return try_store_bytes(dst, N, value);
}

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <TriviallyCopyableObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_trivially_copyable_object<T>::value>::type>
#endif
inline void store_exact_bytes(u8 (&dst)[sizeof(T)], const T& value) noexcept {
    __builtin_memcpy(dst, __builtin_addressof(value), sizeof(T));
}

// Reinterpret raw storage as an implicit-lifetime object only after verifying
// non-nullness, byte capacity, and alignment.
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <ImplicitLifetimeObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_implicit_lifetime_object<T>::value>::type>
#endif
SAFECPP_NODISCARD inline T* try_start_lifetime_as(void* storage, size_t len) noexcept {
    if (storage == nullptr || len < sizeof(T) || !is_aligned_for<T>(storage)) return nullptr;
    __builtin_memmove(storage, storage, sizeof(T));
    return __builtin_launder(reinterpret_cast<T*>(storage));
}

// Starting an object lifetime in `const` storage is not legally possible without
// compiler/library support (e.g. C++23 std::start_lifetime_as). Callers reading
// from `const` byte buffers should use try_load_bytes<T> / load_exact_bytes<T>.
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <ImplicitLifetimeObject T>
#else
template <typename T,
          typename = typename detail::enable_if<is_implicit_lifetime_object<T>::value>::type>
#endif
const T* try_start_lifetime_as(const void*, size_t) = delete;

// Inline aligned storage with explicit construction-state tracking.
// Prevents treating unconstructed storage as a live object or overwriting a live
// nontrivial owner without destroying it first.
template <typename T>
class typed_slot {
    struct holder {
        T value;

        template <typename... Args>
        explicit holder(Args&&... args) noexcept(
            noexcept(T(detail::forward_lifetime_arg<Args>(args)...)))
            : value(detail::forward_lifetime_arg<Args>(args)...) {}

        static void* operator new(size_t, void* p) noexcept { return p; }
        static void operator delete(void*, void*) noexcept {}
    };

    alignas(holder) u8 storage_[sizeof(holder)];
    bool constructed_ = false;

    holder* raw_holder() noexcept { return __builtin_launder(reinterpret_cast<holder*>(storage_)); }
    const holder* raw_holder() const noexcept {
        return __builtin_launder(reinterpret_cast<const holder*>(storage_));
    }

public:
    constexpr typed_slot() noexcept = default;
    typed_slot(const typed_slot&) = delete;
    typed_slot& operator=(const typed_slot&) = delete;
    typed_slot(typed_slot&&) = delete;
    typed_slot& operator=(typed_slot&&) = delete;

    ~typed_slot() noexcept {
        if (constructed_) {
            raw_holder()->~holder();
            constructed_ = false;
        }
    }

    SAFECPP_NODISCARD bool is_constructed() const noexcept { return constructed_; }

    template <typename... Args>
    SAFECPP_NODISCARD bool try_emplace(Args&&... args) noexcept(
        noexcept(T(detail::forward_lifetime_arg<Args>(args)...))) {
        if (constructed_) return false;
        void* storage_ptr = storage_;
        new (storage_ptr) holder(detail::forward_lifetime_arg<Args>(args)...);
        constructed_ = true;
        return true;
    }

    SAFECPP_NODISCARD bool try_destroy() noexcept {
        if (!constructed_) return false;
        raw_holder()->~holder();
        constructed_ = false;
        return true;
    }

    SAFECPP_NODISCARD T* try_get() noexcept {
        return constructed_ ? __builtin_addressof(raw_holder()->value) : nullptr;
    }

    SAFECPP_NODISCARD const T* try_get() const noexcept {
        return constructed_ ? __builtin_addressof(raw_holder()->value) : nullptr;
    }

    SAFECPP_NODISCARD T& get_or_trap() noexcept {
        if (!constructed_) SAFECPP_TRAP("typed_slot accessed before construction");
        return raw_holder()->value;
    }

    SAFECPP_NODISCARD const T& get_or_trap() const noexcept {
        if (!constructed_) SAFECPP_TRAP("typed_slot accessed before construction");
        return raw_holder()->value;
    }
};

}  // namespace safecpp
