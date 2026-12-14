#pragma once

#include "rut/common/shard_limits.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/jwe_gcm.h"
#include "rut/runtime/jwe_key_file.h"
#include "rut/runtime/rs256_policy.h"

namespace rut {
// Configuration contains a private key file path and a fixed RS256 policy;
// parsing never reads the CEK. The live generation loads it separately.
class JwePolicy {
    Rs256Policy signing_;
    JweKeyFile key_;
    char path_[1025]{};
    i64 path_len_ = 0;

public:
    [[nodiscard]] bool parse(Str configuration);
    [[nodiscard]] bool load_key();
    [[nodiscard]] const Rs256Policy& signing() const { return signing_; }
    [[nodiscard]] bool activate(JweGcmDecryptor& cipher) const { return key_.activate(cipher); }
};

class JwePolicies {
public:
    static constexpr i64 kMaxPolicies = 4;
    JwePolicies() = default;
    ~JwePolicies() { destroy(); }
    JwePolicies(const JwePolicies&) = delete;
    [[nodiscard]] JwePolicies& operator=(const JwePolicies&) = delete;
    [[nodiscard]] bool load(const Str* configurations, i64 count);
    [[nodiscard]] bool activate(i64 shard);
    [[nodiscard]] bool verify(
        i64 shard, Str configuration, Str token, i64 now, char* subject, i64 capacity, i64* length);
    void destroy();

private:
    struct Row {
        JweGcmDecryptor cipher[kMaxPolicies];
        Rs256VerifierSet signing[kMaxPolicies];
        bool attempted = false;
        bool ready = false;
    };
    MmapArena arena_;
    JwePolicy* policies_ = nullptr;
    Row* rows_ = nullptr;
    Str configurations_[kMaxPolicies]{};
    i64 count_ = 0;
};
}  // namespace rut
