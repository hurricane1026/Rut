#pragma once

#include "rut/runtime/rsa_sign_worker.h"

namespace rut {
class Rs256Policies;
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
    static constexpr i64 kMaxTokenBytes = 14000;
    static constexpr i64 kMaxTimeoutMs = 60000;
    static constexpr i64 kMaxPollDelayMs = 1;
    JwtRs256IssueRequest() = default;
    ~JwtRs256IssueRequest() { cancel(); }
    JwtRs256IssueRequest(const JwtRs256IssueRequest&) = delete;
    [[nodiscard]] JwtRs256IssueRequest& operator=(const JwtRs256IssueRequest&) = delete;
    [[nodiscard]] bool begin(RsaSignWorker& worker,
                             const JwtRs256IssuePolicy& policy,
                             Str subject,
                             i64 now_seconds,
                             u64 now_ms,
                             i64 timeout_ms);
    // Authenticate a source RS256 token with an approved key set and exact
    // source issuer, audience and protected typ. Only sub is projected; all
    // target scopes must already be present, cnf is rejected, and target expiry
    // is capped by the source expiry. Source and policy are trusted inputs.
    [[nodiscard]] bool begin_resign(RsaSignWorker& worker,
                                    Rs256Policies& source_policies,
                                    u8 shard,
                                    Str token,
                                    Str source_configuration,
                                    const JwtRs256IssuePolicy& target,
                                    i64 now_seconds,
                                    u64 now_ms,
                                    i64 timeout_ms);
    [[nodiscard]] JwtRs256IssueStatus poll(
        i64 now_seconds, u64 now_ms, char* output, i64 capacity, i64* output_len);
    [[nodiscard]] i64 retry_delay_ms(u64 now_ms) const;
    void cancel();
    [[nodiscard]] i64 last_issued() const { return completed_issued; }
    [[nodiscard]] u64 last_started() const { return completed_started; }
    [[nodiscard]] i64 last_expiry() const { return completed_expiry; }
    [[nodiscard]] u64 last_deadline() const { return completed_deadline; }

private:
    RsaSignWorker* worker = nullptr;
    RsaSignTask task{};
    char input[RsaSignWorker::kMaxMessageBytes]{};
    i64 input_len = 0;
    i64 issued_at = 0;
    i64 expires_at = 0;
    u64 started = 0;
    u64 deadline = 0;
    i64 completed_issued = 0;
    u64 completed_started = 0;
    i64 completed_expiry = 0;
    u64 completed_deadline = 0;
};
}  // namespace rut
