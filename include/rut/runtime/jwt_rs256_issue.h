#pragma once

#include "rut/runtime/rsa_sign_worker.h"

namespace rut {
class Rs256VerifierSet;
// Trusted issuer configuration; caller controls policy and source authentication.
// This low-level adapter does not verify, transform or re-sign source tokens.
struct JwtRs256IssuePolicy {
    Str issuer;
    Str audience;
    Str kid;
    Str scope;
    i64 ttl_seconds = 0;
};
enum class JwtRs256IssueStatus : u8 { Invalid, Pending, Issued, Failed };

// Shard-owned one-shot adapter. Its worker must outlive it. Caller must provide
// trusted realtime seconds and monotonic milliseconds; neither is request input.
// Poll must be driven by a bounded timer and the same request/stream identity.
class JwtRs256IssueRequest {
public:
    static constexpr u32 kMaxTokenBytes = 14000;
    JwtRs256IssueRequest() = default;
    ~JwtRs256IssueRequest() { cancel(); }
    JwtRs256IssueRequest(const JwtRs256IssueRequest&) = delete;
    JwtRs256IssueRequest& operator=(const JwtRs256IssueRequest&) = delete;
    [[nodiscard]] bool begin(RsaSignWorker& worker,
                             const JwtRs256IssuePolicy& policy,
                             Str subject,
                             i64 now_seconds,
                             u64 now_ms,
                             u32 timeout_ms);
    // Authenticate a source RS256 token with an approved key set and exact
    // source issuer, audience and protected typ. Only sub is projected; all
    // target scopes must already be present, cnf is rejected, and target expiry
    // is capped by the source expiry. Source and policy are trusted inputs.
    [[nodiscard]] bool begin_resign(RsaSignWorker& worker,
                                    Rs256VerifierSet& source_keys,
                                    Str token,
                                    Str source_issuer,
                                    Str source_audience,
                                    Str source_type,
                                    const JwtRs256IssuePolicy& target,
                                    i64 now_seconds,
                                    u64 now_ms,
                                    u32 timeout_ms);
    JwtRs256IssueStatus poll(
        i64 now_seconds, u64 now_ms, char* output, u32 capacity, u32& output_len);
    void cancel();

private:
    RsaSignWorker* worker = nullptr;
    RsaSignTask task{};
    char input[RsaSignWorker::kMaxMessageBytes]{};
    u32 input_len = 0;
    i64 issued_at = 0;
    i64 expires_at = 0;
    u64 started = 0;
    u64 deadline = 0;
};
}  // namespace rut
