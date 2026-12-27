#pragma once

#include "safecpp/integer_types.h"
#include "safecpp/trap.h"

#if defined(__clang__)
#define SAFECPP_SHARD_LOCAL [[clang::annotate("safecpp.shard_local")]]
#define SAFECPP_SHARD_MESSAGE [[clang::annotate("safecpp.shard_message")]]
#else
#define SAFECPP_SHARD_LOCAL
#define SAFECPP_SHARD_MESSAGE
#endif

namespace safecpp {

// Freestanding shard affinity primitives (roadmap #10):
//   - Distinguishes shard-local state from cross-shard transferable messages
//     via C++23 traits/concepts and the `safecpp-uaf-shard-gate` Clang AST gate.
//   - Enforces dynamic shard identity checks at runtime when accessing
//     shard-local state or opening cross-shard messages.

namespace detail {

template <typename T>
struct is_shard_ptr {
    static constexpr bool value = false;
};
template <typename T>
struct is_shard_ptr<T*> {
    static constexpr bool value = true;
};
template <typename T>
struct is_shard_ptr<T* const> {
    static constexpr bool value = true;
};
template <typename T>
struct is_shard_ptr<T* volatile> {
    static constexpr bool value = true;
};
template <typename T>
struct is_shard_ptr<T* const volatile> {
    static constexpr bool value = true;
};

template <typename T>
struct is_shard_ref {
    static constexpr bool value = false;
};
template <typename T>
struct is_shard_ref<T&> {
    static constexpr bool value = true;
};
template <typename T>
struct is_shard_ref<T&&> {
    static constexpr bool value = true;
};

template <typename T>
struct remove_shard_reference {
    using type = T;
};
template <typename T>
struct remove_shard_reference<T&> {
    using type = T;
};
template <typename T>
struct remove_shard_reference<T&&> {
    using type = T;
};

template <typename T>
constexpr T&& forward_shard_arg(typename remove_shard_reference<T>::type& arg) noexcept {
    using rvalue_ref = T&&;
    return rvalue_ref(arg);
}

template <typename T>
constexpr T&& forward_shard_arg(typename remove_shard_reference<T>::type&& arg) noexcept {
    using rvalue_ref = T&&;
    return rvalue_ref(arg);
}

template <typename T>
constexpr typename remove_shard_reference<T>::type&& move_shard_arg(T&& arg) noexcept {
    using rvalue_ref = typename remove_shard_reference<T>::type&&;
    return rvalue_ref(arg);
}

}  // namespace detail

using shard_id_raw_t = u32;  // SAFECPP_32BIT: ABI compact shard identifier

class shard_id {
    shard_id_raw_t id_ = UINT32_MAX;

    explicit constexpr shard_id(shard_id_raw_t raw, int) noexcept : id_(raw) {}

public:
    constexpr shard_id() noexcept = default;

    SAFECPP_NODISCARD static constexpr shard_id invalid() noexcept {
        return shard_id(UINT32_MAX, 0);
    }

    SAFECPP_NODISCARD static constexpr bool try_from(shard_id_raw_t raw, shard_id* out) noexcept {
        if (out == nullptr || raw == UINT32_MAX) return false;
        *out = shard_id(raw, 0);
        return true;
    }

    template <shard_id_raw_t Value>
    SAFECPP_NODISCARD static constexpr shard_id constant() noexcept {
        static_assert(Value != UINT32_MAX, "shard_id constant cannot be invalid sentinel");
        return shard_id(Value, 0);
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept { return id_ != UINT32_MAX; }
    SAFECPP_NODISCARD constexpr shard_id_raw_t raw() const noexcept { return id_; }

    SAFECPP_NODISCARD constexpr bool operator==(const shard_id& other) const noexcept {
        return id_ == other.id_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const shard_id& other) const noexcept {
        return id_ != other.id_;
    }
};

struct shard_local_tag {};

// Opt-in trait for non-trivially-copyable value types that are safe to transfer
// across shards (must contain no shard-local borrows; checked by Clang AST gate).
template <typename T>
struct enable_shard_transfer {
    static constexpr bool value = false;
};

template <typename T>
struct is_shard_local {
    static constexpr bool value = detail::is_shard_ptr<T>::value ||
                                  detail::is_shard_ref<T>::value ||
                                  __is_base_of(shard_local_tag, T);
};

template <typename T>
struct is_shard_transferable {
    static constexpr bool value = !is_shard_local<T>::value &&
                                  (__is_trivially_copyable(T) || enable_shard_transfer<T>::value);
};

#if __cplusplus >= 201703L
template <typename T>
inline constexpr bool is_shard_local_v = is_shard_local<T>::value;

template <typename T>
inline constexpr bool is_shard_transferable_v = is_shard_transferable<T>::value;
#endif

#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <typename T>
concept ShardTransferable = is_shard_transferable<T>::value;
#endif

// Container binding shard-owned state to a specific shard_id.
// Non-copyable, non-transferable, and guarded by dynamic shard identity checks.
template <typename T>
class SAFECPP_SHARD_LOCAL shard_local : public shard_local_tag {
    shard_id owner_ = shard_id::invalid();
    T value_{};

public:
    explicit constexpr shard_local(shard_id owner) noexcept : owner_(owner) {}

    template <typename... Args>
    explicit constexpr shard_local(shard_id owner, Args&&... args) noexcept(
        noexcept(T(detail::forward_shard_arg<Args>(args)...)))
        : owner_(owner), value_(detail::forward_shard_arg<Args>(args)...) {}

    shard_local(const shard_local&) = delete;
    shard_local& operator=(const shard_local&) = delete;
    shard_local(shard_local&&) = delete;
    shard_local& operator=(shard_local&&) = delete;

    SAFECPP_NODISCARD constexpr shard_id owner_shard() const noexcept { return owner_; }

    SAFECPP_NODISCARD constexpr bool belongs_to(shard_id current) const noexcept {
        return owner_.is_valid() && current == owner_;
    }

    SAFECPP_NODISCARD constexpr T* try_access(shard_id current) noexcept {
        return belongs_to(current) ? __builtin_addressof(value_) : nullptr;
    }

    SAFECPP_NODISCARD constexpr const T* try_access(shard_id current) const noexcept {
        return belongs_to(current) ? __builtin_addressof(value_) : nullptr;
    }

    SAFECPP_NODISCARD inline T& access_or_trap(shard_id current) noexcept {
        if (!belongs_to(current)) {
            const unsigned long long current_raw = current.raw();
            const unsigned long long owner_raw = owner_.raw();
            SAFECPP_TRAP(
                "shard_local accessed from shard %llu (owner %llu)", current_raw, owner_raw);
        }
        return value_;
    }

    SAFECPP_NODISCARD inline const T& access_or_trap(shard_id current) const noexcept {
        if (!belongs_to(current)) {
            const unsigned long long current_raw = current.raw();
            const unsigned long long owner_raw = owner_.raw();
            SAFECPP_TRAP(
                "shard_local accessed from shard %llu (owner %llu)", current_raw, owner_raw);
        }
        return value_;
    }
};

// Typed cross-shard message envelope constrained to ShardTransferable payloads.
// Payload is accessible only after verifying the dynamic target shard_id.
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <ShardTransferable Payload>
#else
template <typename Payload,
          typename = typename detail::enable_if<is_shard_transferable<Payload>::value>::type>
#endif
class SAFECPP_SHARD_MESSAGE shard_message {
    shard_id source_ = shard_id::invalid();
    shard_id target_ = shard_id::invalid();
    Payload payload_{};

    constexpr shard_message(shard_id src, shard_id dst, Payload payload) noexcept
        : source_(src), target_(dst), payload_(detail::move_shard_arg(payload)) {}

public:
    constexpr shard_message() noexcept = default;

    SAFECPP_NODISCARD static constexpr bool try_make(shard_id source,
                                                     shard_id target,
                                                     Payload payload,
                                                     shard_message* out) noexcept {
        if (out == nullptr || !source.is_valid() || !target.is_valid()) return false;
        *out = shard_message(source, target, detail::move_shard_arg(payload));
        return true;
    }

    SAFECPP_NODISCARD constexpr shard_id source_shard() const noexcept { return source_; }
    SAFECPP_NODISCARD constexpr shard_id target_shard() const noexcept { return target_; }

    SAFECPP_NODISCARD constexpr const Payload* try_open(shard_id current_shard) const noexcept {
        if (!target_.is_valid() || current_shard != target_) return nullptr;
        return __builtin_addressof(payload_);
    }

    SAFECPP_NODISCARD constexpr Payload* try_open_mut(shard_id current_shard) noexcept {
        if (!target_.is_valid() || current_shard != target_) return nullptr;
        return __builtin_addressof(payload_);
    }
};

}  // namespace safecpp
