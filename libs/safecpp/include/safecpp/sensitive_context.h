#pragma once

#include "safecpp/integer_types.h"

#if defined(__clang__)
#define SAFECPP_SENSITIVE [[clang::annotate("safecpp.sensitive")]]
#define SAFECPP_LOG_SINK [[clang::annotate("safecpp.log_sink")]]
#define SAFECPP_REDACTED [[clang::annotate("safecpp.redacted")]]
#else
#define SAFECPP_SENSITIVE
#define SAFECPP_LOG_SINK
#define SAFECPP_REDACTED
#endif

namespace safecpp {

// Freestanding context, reuse-key, and sensitive-data primitives (roadmap #12):
//   - Typed reuse_key binds destination authority, credential identity digest,
//     and verification policy digest so connection/session reuse cannot ignore
//     credential or policy changes.
//   - Destination-aware sensitive_value forwarding requires an explicit policy
//     decision when target origin changes (e.g. redirects).
//   - Explicit redaction for logs and volatile zeroing for secret buffers.

using origin_scheme_id_t = u32;  // SAFECPP_32BIT: PROTOCOL compact URI scheme identifier

struct origin_authority {
    origin_scheme_id_t scheme_id = 0;  // 0 = invalid; e.g. 1 = http, 2 = https
    u64 host_hash = 0;                 // 0 = invalid
    u16 port = 0;                      // 0 = invalid

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept {
        return scheme_id != 0 && host_hash != 0 && port != 0;
    }

    SAFECPP_NODISCARD constexpr bool same_origin(const origin_authority& other) const noexcept {
        return is_valid() && other.is_valid() && scheme_id == other.scheme_id &&
               host_hash == other.host_hash && port == other.port;
    }

    SAFECPP_NODISCARD constexpr bool operator==(const origin_authority& other) const noexcept {
        return scheme_id == other.scheme_id && host_hash == other.host_hash && port == other.port;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const origin_authority& other) const noexcept {
        return !(*this == other);
    }
};

class identity_digest {
    u64 digest_ = 0;

    explicit constexpr identity_digest(u64 d, int) noexcept : digest_(d) {}

public:
    constexpr identity_digest() noexcept = default;

    SAFECPP_NODISCARD static constexpr identity_digest anonymous() noexcept {
        return identity_digest(1, 0);
    }

    SAFECPP_NODISCARD static constexpr bool try_from(u64 raw, identity_digest* out) noexcept {
        if (out == nullptr || raw == 0) return false;
        *out = identity_digest(raw, 0);
        return true;
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept { return digest_ != 0; }
    SAFECPP_NODISCARD constexpr u64 raw() const noexcept { return digest_; }

    SAFECPP_NODISCARD constexpr bool operator==(const identity_digest& other) const noexcept {
        return digest_ == other.digest_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const identity_digest& other) const noexcept {
        return digest_ != other.digest_;
    }
};

class policy_digest {
    u64 digest_ = 0;

    explicit constexpr policy_digest(u64 d, int) noexcept : digest_(d) {}

public:
    constexpr policy_digest() noexcept = default;

    SAFECPP_NODISCARD static constexpr bool try_from(u64 raw, policy_digest* out) noexcept {
        if (out == nullptr || raw == 0) return false;
        *out = policy_digest(raw, 0);
        return true;
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept { return digest_ != 0; }
    SAFECPP_NODISCARD constexpr u64 raw() const noexcept { return digest_; }

    SAFECPP_NODISCARD constexpr bool operator==(const policy_digest& other) const noexcept {
        return digest_ == other.digest_;
    }
    SAFECPP_NODISCARD constexpr bool operator!=(const policy_digest& other) const noexcept {
        return digest_ != other.digest_;
    }
};

// Typed connection/session reuse key requiring explicit destination, identity,
// and verification policy agreement before reuse.
class reuse_key {
    origin_authority destination_{};
    identity_digest identity_{};
    policy_digest policy_{};
    bool verified_ = false;

    constexpr reuse_key(origin_authority dest,
                        identity_digest id,
                        policy_digest pol,
                        bool verified) noexcept
        : destination_(dest), identity_(id), policy_(pol), verified_(verified) {}

public:
    constexpr reuse_key() noexcept = default;

    SAFECPP_NODISCARD static constexpr bool try_make(origin_authority destination,
                                                     identity_digest identity,
                                                     policy_digest policy,
                                                     bool verified,
                                                     reuse_key* out) noexcept {
        if (out == nullptr || !destination.is_valid() || !identity.is_valid() || !policy.is_valid())
            return false;
        *out = reuse_key(destination, identity, policy, verified);
        return true;
    }

    SAFECPP_NODISCARD constexpr bool is_valid() const noexcept {
        return destination_.is_valid() && identity_.is_valid() && policy_.is_valid();
    }

    SAFECPP_NODISCARD constexpr origin_authority destination() const noexcept {
        return destination_;
    }
    SAFECPP_NODISCARD constexpr identity_digest identity() const noexcept { return identity_; }
    SAFECPP_NODISCARD constexpr policy_digest policy() const noexcept { return policy_; }
    SAFECPP_NODISCARD constexpr bool is_verified() const noexcept { return verified_; }

    SAFECPP_NODISCARD constexpr bool matches(const reuse_key& other) const noexcept {
        if (!is_valid() || !other.is_valid()) return false;
        return destination_.same_origin(other.destination_) && identity_ == other.identity_ &&
               policy_ == other.policy_ && verified_ == other.verified_;
    }
};

SAFECPP_NODISCARD constexpr bool try_reuse_connection(const reuse_key& pooled,
                                                      const reuse_key& request) noexcept {
    // Never reuse an unverified session when the request requires verification,
    // and never reuse across differing destinations, credentials, or policies.
    return pooled.is_valid() && request.is_valid() && pooled.matches(request);
}

enum class forward_policy : u8 {
    SameOriginOnly = 0,
    StripOnRedirect = 1,
    ExplicitCrossOriginAllow = 2,
};

enum class forward_outcome : u8 {
    Forwarded = 0,
    Stripped = 1,
    Denied = 2,
};

struct redacted_log_view {
    const char* text = "[REDACTED]";
    size_t original_size = 0;
};

// Explicit zeroing that cannot be elided as a dead store.
inline void explicit_zero(u8* data, size_t len) noexcept {
    if (data == nullptr || len == 0) return;
    volatile u8* p = data;
    for (size_t i = 0; i < len; ++i) p[i] = 0;
    __asm__ volatile("" : : "r"(data) : "memory");
}

// Strongly-typed sensitive data wrapper:
//   - No implicit conversion to raw pointers/strings.
//   - Explicit redact() for logging.
//   - Destination-aware try_forward() requiring an explicit decision across origins.
template <typename Tag>
class SAFECPP_SENSITIVE sensitive_value {
    const u8* data_ = nullptr;
    size_t len_ = 0;

public:
    constexpr sensitive_value() noexcept = default;
    explicit constexpr sensitive_value(const u8* data, size_t len) noexcept
        : data_(data), len_(len) {}

    template <size_t N>
    explicit constexpr sensitive_value(const u8 (&buf)[N]) noexcept : data_(buf), len_(N) {}

    SAFECPP_NODISCARD constexpr size_t size() const noexcept { return len_; }
    SAFECPP_NODISCARD constexpr bool empty() const noexcept { return len_ == 0; }

    SAFECPP_NODISCARD SAFECPP_REDACTED constexpr redacted_log_view redact() const noexcept {
        return redacted_log_view{"[REDACTED]", len_};
    }

    SAFECPP_NODISCARD constexpr forward_outcome try_forward(const origin_authority& original,
                                                            const origin_authority& target,
                                                            forward_policy policy,
                                                            const u8** out_data,
                                                            size_t* out_len) const noexcept {
        if (out_data == nullptr || out_len == nullptr) return forward_outcome::Denied;
        *out_data = nullptr;
        *out_len = 0;
        if (!original.is_valid() || !target.is_valid()) return forward_outcome::Denied;
        if (original.same_origin(target)) {
            *out_data = data_;
            *out_len = len_;
            return forward_outcome::Forwarded;
        }
        if (policy == forward_policy::StripOnRedirect) return forward_outcome::Stripped;
        if (policy == forward_policy::ExplicitCrossOriginAllow) {
            *out_data = data_;
            *out_len = len_;
            return forward_outcome::Forwarded;
        }
        return forward_outcome::Denied;
    }
};

// Fixed-capacity inline secret buffer that wipes its bytes on scope exit.
template <size_t Capacity>
class SAFECPP_SENSITIVE secret_buffer {
    u8 bytes_[Capacity]{};
    size_t len_ = 0;

public:
    constexpr secret_buffer() noexcept = default;
    secret_buffer(const secret_buffer&) = delete;
    secret_buffer& operator=(const secret_buffer&) = delete;
    secret_buffer(secret_buffer&&) = delete;
    secret_buffer& operator=(secret_buffer&&) = delete;

    ~secret_buffer() noexcept { wipe(); }

    SAFECPP_NODISCARD bool try_assign(const u8* src, size_t len) noexcept {
        if (len > Capacity || (len > 0 && src == nullptr)) return false;
        // Copy before wiping so slices aliasing bytes_ are preserved without UB.
        if (len > 0 && src != bytes_) __builtin_memmove(bytes_, src, len);
        if (len < Capacity) explicit_zero(bytes_ + len, Capacity - len);
        len_ = len;
        return true;
    }

    void wipe() noexcept {
        explicit_zero(bytes_, Capacity);
        len_ = 0;
    }

    SAFECPP_NODISCARD size_t size() const noexcept { return len_; }

    template <typename Tag>
    SAFECPP_NODISCARD sensitive_value<Tag> as_sensitive() const noexcept {
        return sensitive_value<Tag>(bytes_, len_);
    }

    SAFECPP_NODISCARD SAFECPP_REDACTED redacted_log_view redact() const noexcept {
        return redacted_log_view{"[REDACTED]", len_};
    }
};

}  // namespace safecpp
