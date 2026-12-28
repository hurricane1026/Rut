#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"
#include "safecpp/linear_type.h"

namespace safecpp {

// Freestanding validation typestate and suspension-safe continuations (roadmap #11):
//   - Distinguishes raw, parsed, normalized, and authorized views via separate
//     types with controlled private construction paths.
//   - Binds every validation/authorization decision to an explicit input_version
//     and policy_epoch so stale decisions fail closed if input mutates or policy rotates.
//   - Preserves validated decisions across nonblocking suspension using Clang
//     linear typestate (-Wconsumed) so continuations cannot be dropped or re-used.

class input_version {
    u64 version_ = 0;

    explicit constexpr input_version(u64 v, int) noexcept : version_(v) {}

public:
    constexpr input_version() noexcept = default;

    SAFECPP_NODISCARD static constexpr input_version initial() noexcept {
        return input_version(1, 0);
    }

    SAFECPP_NODISCARD static constexpr bool try_from(u64 raw, input_version* out) noexcept {
        if (out == nullptr || raw == 0) return false;
        *out = input_version(raw, 0);
        return true;
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept { return version_ != 0; }
    SAFECPP_NODISCARD constexpr u64 raw() const noexcept { return version_; }

    SAFECPP_NODISCARD constexpr bool try_bump() noexcept {
        if (version_ == 0) return false;
        return try_add_to(&version_, u64{1});
    }

    SAFECPP_NODISCARD constexpr bool operator==(const input_version& other) const noexcept {
        return version_ == other.version_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const input_version& other) const noexcept {
        return version_ != other.version_;
    }
};

class policy_epoch {
    u64 epoch_ = 0;

    explicit constexpr policy_epoch(u64 e, int) noexcept : epoch_(e) {}

public:
    constexpr policy_epoch() noexcept = default;

    SAFECPP_NODISCARD static constexpr policy_epoch initial() noexcept {
        return policy_epoch(1, 0);
    }

    SAFECPP_NODISCARD static constexpr bool try_from(u64 raw, policy_epoch* out) noexcept {
        if (out == nullptr || raw == 0) return false;
        *out = policy_epoch(raw, 0);
        return true;
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept { return epoch_ != 0; }
    SAFECPP_NODISCARD constexpr u64 raw() const noexcept { return epoch_; }

    SAFECPP_NODISCARD constexpr bool try_bump() noexcept {
        if (epoch_ == 0) return false;
        return try_add_to(&epoch_, u64{1});
    }

    SAFECPP_NODISCARD constexpr bool operator==(const policy_epoch& other) const noexcept {
        return epoch_ == other.epoch_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const policy_epoch& other) const noexcept {
        return epoch_ != other.epoch_;
    }
};

template <typename Tag>
class parsed_view;

template <typename Tag>
class normalized_view;

template <typename Tag, typename PolicyTag>
class authorized_view;

// Stage 0: Untrusted raw input slice tagged with its input_version.
template <typename Tag>
class raw_view {
    const u8* data_ = nullptr;
    size_t len_ = 0;
    input_version version_{};

public:
    constexpr raw_view() noexcept = default;
    constexpr raw_view(const u8* data, size_t len, input_version version) noexcept
        : data_(data), len_(len), version_(version) {}

    template <size_t N>
    constexpr raw_view(const u8 (&buf)[N], input_version version) noexcept
        : data_(buf), len_(N), version_(version) {}

    SAFECPP_NODISCARD constexpr const u8* data() const noexcept { return data_; }
    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD constexpr input_version version() const noexcept { return version_; }
    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept {
        return version_.is_valid() && (data_ != nullptr || len_ == 0);
    }
};

// Stage 1: Syntactically parsed view. Constructible only via try_parse_view.
template <typename Tag>
class parsed_view {
    const u8* data_ = nullptr;
    size_t len_ = 0;
    input_version version_{};

    constexpr parsed_view(const u8* data, size_t len, input_version version) noexcept
        : data_(data), len_(len), version_(version) {}

    template <typename T, typename Parser>
    friend constexpr bool try_parse_view(raw_view<T>, Parser&&, parsed_view<T>*) noexcept;

public:
    constexpr parsed_view() noexcept = default;

    SAFECPP_NODISCARD constexpr input_version version() const noexcept { return version_; }
    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD constexpr bool matches_version(input_version current) const noexcept {
        return version_.is_valid() && version_ == current;
    }
    SAFECPP_NODISCARD constexpr bool try_bytes(input_version current,
                                               const u8** out_data,
                                               size_t* out_len) const noexcept {
        if (!matches_version(current) || out_data == nullptr || out_len == nullptr) return false;
        *out_data = data_;
        *out_len = len_;
        return true;
    }
};

// Stage 2: Canonicalized/normalized view. Constructible only from a parsed_view.
template <typename Tag>
class normalized_view {
    const u8* data_ = nullptr;
    size_t len_ = 0;
    input_version version_{};

    constexpr normalized_view(const u8* data, size_t len, input_version version) noexcept
        : data_(data), len_(len), version_(version) {}

    template <typename T, typename Normalizer>
    friend constexpr bool try_normalize_view(parsed_view<T>,
                                             input_version,
                                             Normalizer&&,
                                             normalized_view<T>*) noexcept;

public:
    constexpr normalized_view() noexcept = default;

    SAFECPP_NODISCARD constexpr input_version version() const noexcept { return version_; }
    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD constexpr bool matches_version(input_version current) const noexcept {
        return version_.is_valid() && version_ == current;
    }
    SAFECPP_NODISCARD constexpr bool try_bytes(input_version current,
                                               const u8** out_data,
                                               size_t* out_len) const noexcept {
        if (!matches_version(current) || out_data == nullptr || out_len == nullptr) return false;
        *out_data = data_;
        *out_len = len_;
        return true;
    }
};

// Stage 3: Policy-authorized view. Constructible only from a normalized_view and
// bound to both input_version and policy_epoch.
template <typename Tag, typename PolicyTag>
class authorized_view {
    const u8* data_ = nullptr;
    size_t len_ = 0;
    input_version version_{};
    policy_epoch epoch_{};

    constexpr authorized_view(const u8* data,
                              size_t len,
                              input_version version,
                              policy_epoch epoch) noexcept
        : data_(data), len_(len), version_(version), epoch_(epoch) {}

    template <typename T, typename P, typename Authorizer>
    friend constexpr bool try_authorize_view(normalized_view<T>,
                                             input_version,
                                             policy_epoch,
                                             Authorizer&&,
                                             authorized_view<T, P>*) noexcept;

public:
    constexpr authorized_view() noexcept = default;

    SAFECPP_NODISCARD constexpr input_version version() const noexcept { return version_; }
    SAFECPP_NODISCARD constexpr policy_epoch epoch() const noexcept { return epoch_; }
    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }

    SAFECPP_NODISCARD constexpr bool matches(input_version current_version,
                                             policy_epoch current_epoch) const noexcept {
        return version_.is_valid() && epoch_.is_valid() && version_ == current_version &&
               epoch_ == current_epoch;
    }

    SAFECPP_NODISCARD constexpr bool try_bytes(input_version current_version,
                                               policy_epoch current_epoch,
                                               const u8** out_data,
                                               size_t* out_len) const noexcept {
        if (!matches(current_version, current_epoch) || out_data == nullptr || out_len == nullptr)
            return false;
        *out_data = data_;
        *out_len = len_;
        return true;
    }
};

template <typename Tag, typename Parser>
SAFECPP_NODISCARD constexpr bool try_parse_view(raw_view<Tag> input,
                                                Parser&& parser,
                                                parsed_view<Tag>* out) noexcept {
    if (!input.is_valid() || out == nullptr) return false;
    const u8* parsed_ptr = input.data();
    size_t parsed_len = input.size();
    if (!parser(input.data(), input.size(), &parsed_ptr, &parsed_len)) return false;
    *out = parsed_view<Tag>(parsed_ptr, parsed_len, input.version());
    return true;
}

template <typename Tag, typename Normalizer>
SAFECPP_NODISCARD constexpr bool try_normalize_view(parsed_view<Tag> input,
                                                    input_version current_version,
                                                    Normalizer&& normalizer,
                                                    normalized_view<Tag>* out) noexcept {
    const u8* ptr = nullptr;
    size_t len = 0;
    if (out == nullptr || !input.try_bytes(current_version, &ptr, &len)) return false;
    const u8* norm_ptr = ptr;
    size_t norm_len = len;
    if (!normalizer(ptr, len, &norm_ptr, &norm_len)) return false;
    *out = normalized_view<Tag>(norm_ptr, norm_len, current_version);
    return true;
}

template <typename Tag, typename PolicyTag, typename Authorizer>
SAFECPP_NODISCARD constexpr bool try_authorize_view(normalized_view<Tag> input,
                                                    input_version current_version,
                                                    policy_epoch current_epoch,
                                                    Authorizer&& authorizer,
                                                    authorized_view<Tag, PolicyTag>* out) noexcept {
    const u8* ptr = nullptr;
    size_t len = 0;
    if (out == nullptr || !current_epoch.is_valid() ||
        !input.try_bytes(current_version, &ptr, &len))
        return false;
    if (!authorizer(ptr, len)) return false;
    *out = authorized_view<Tag, PolicyTag>(ptr, len, current_version, current_epoch);
    return true;
}

namespace detail {

template <typename T>
struct remove_view_reference {
    using type = T;
};
template <typename T>
struct remove_view_reference<T&> {
    using type = T;
};
template <typename T>
struct remove_view_reference<T&&> {
    using type = T;
};

template <typename T>
constexpr typename remove_view_reference<T>::type&& move_view_value(T&& value) noexcept {
    using rvalue_ref = typename remove_view_reference<T>::type&&;
    return rvalue_ref(value);
}

}  // namespace detail

// Linear continuation carrier that preserves a validated decision across
// nonblocking suspension points. Must be explicitly resumed or canceled on every
// path (-Wconsumed), and fails closed if input_version or policy_epoch changed.
template <typename Decision>
class SAFECPP_CONSUMABLE(unconsumed) continuation_state {
    Decision decision_{};
    input_version version_{};
    policy_epoch epoch_{};
    bool active_ = false;

    SAFECPP_CONSTEXPR_DTOR continuation_state(Decision decision,
                                              input_version version,
                                              policy_epoch epoch) noexcept
        : decision_(detail::move_view_value(decision)),
          version_(version),
          epoch_(epoch),
          active_(version.is_valid() && epoch.is_valid()) {}

public:
    SAFECPP_NODISCARD SAFECPP_RETURN_TYPESTATE(unconsumed) static SAFECPP_CONSTEXPR_DTOR
        continuation_state
        suspend(Decision decision, input_version version, policy_epoch epoch) noexcept {
        return continuation_state(detail::move_view_value(decision), version, epoch);
    }

    continuation_state(const continuation_state&) = delete;
    continuation_state& operator=(const continuation_state&) = delete;

    SAFECPP_RETURN_TYPESTATE(unconsumed)
    SAFECPP_CONSTEXPR_DTOR continuation_state(
        continuation_state&& other SAFECPP_CONSUME_PARAM) noexcept
        : decision_(detail::move_view_value(other.decision_)),
          version_(other.version_),
          epoch_(other.epoch_),
          active_(other.active_) {
        other.cancel();
    }

    SAFECPP_CALLABLE_WHEN(consumed)
    SAFECPP_CONSTEXPR_DTOR ~continuation_state() noexcept {}

    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR input_version captured_version() const noexcept {
        return version_;
    }
    SAFECPP_NODISCARD SAFECPP_CONSTEXPR_DTOR policy_epoch captured_epoch() const noexcept {
        return epoch_;
    }

    SAFECPP_NODISCARD SAFECPP_CALLABLE_WHEN(unconsumed)
        SAFECPP_SET_TYPESTATE(consumed) SAFECPP_CONSTEXPR_DTOR
        bool try_resume(input_version current_version,
                        policy_epoch current_epoch,
                        Decision* out) noexcept {
        const bool ok =
            active_ && out != nullptr && version_ == current_version && epoch_ == current_epoch;
        active_ = false;
        if (!ok) return false;
        *out = detail::move_view_value(decision_);
        return true;
    }

    SAFECPP_CALLABLE_WHEN(unconsumed)
    SAFECPP_SET_TYPESTATE(consumed)
    SAFECPP_CONSTEXPR_DTOR void cancel() noexcept { active_ = false; }
};

template <typename Decision>
SAFECPP_NODISCARD SAFECPP_RETURN_TYPESTATE(unconsumed) inline SAFECPP_CONSTEXPR_DTOR
    continuation_state<Decision> suspend_decision(Decision decision,
                                                  input_version version,
                                                  policy_epoch epoch) noexcept {
    return continuation_state<Decision>::suspend(detail::move_view_value(decision), version, epoch);
}

}  // namespace safecpp
