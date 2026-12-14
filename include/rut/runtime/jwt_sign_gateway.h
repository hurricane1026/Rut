#pragma once

#include "rut/runtime/jwt_rs256_issue.h"

namespace rut {
// Times are trusted host samples. The upper bounds are exclusive; any clock
// rollback relative to the original sample rejects publication.
[[nodiscard]] inline bool jwt_sign_publication_valid(
    i64 issued, i64 expires, u64 started, u64 deadline, i64 now, u64 now_ms) {
    return issued > 0 && expires > issued && started != 0 && deadline > started && now > 0 &&
           now >= issued && now < expires && now_ms != 0 && now_ms >= started && now_ms < deadline;
}
// Shard-owned request adapter. The caller supplies a stable, nonzero generation
// for each connection or HTTP/2 stream and cancels it on close/reset. The worker
// is started cold; only the trusted signer ID is compared during requests.
class JwtSignGateway {
public:
    JwtSignGateway() = default;
    ~JwtSignGateway() { stop(); }
    JwtSignGateway(const JwtSignGateway&) = delete;
    [[nodiscard]] JwtSignGateway& operator=(const JwtSignGateway&) = delete;
    [[nodiscard]] bool start(const char* key_file, Str signer_id);
    [[nodiscard]] bool start(const RsaSigningKey& key, Str signer_id);
    void stop();
    [[nodiscard]] i64 last_issued() const { return completed_issued; }
    [[nodiscard]] u64 last_started() const { return completed_started; }
    [[nodiscard]] i64 last_expiry() const { return completed_expiry; }
    [[nodiscard]] u64 last_deadline() const { return completed_deadline; }
    [[nodiscard]] i64 last_retry_ms() const { return pending_retry_ms; }
    void cancel(i64 connection, u64 generation);
    void cancel(i64 connection);
    // A first call snapshots policy/subject; repeated calls for the same owner
    // only poll. The caller must provide a fresh output arena and trusted clocks.
    [[nodiscard]] JwtRs256IssueStatus issue(i64 connection,
                                            u64 generation,
                                            const JwtRs256IssuePolicy& policy,
                                            Str subject,
                                            i64 now_seconds,
                                            u64 now_ms,
                                            i64 timeout_ms,
                                            char* output,
                                            i64 capacity,
                                            i64* length);
    [[nodiscard]] JwtRs256IssueStatus reissue(i64 connection,
                                              u64 generation,
                                              Rs256Policies& source_policies,
                                              u8 shard,
                                              Str token,
                                              Str source_configuration,
                                              const JwtRs256IssuePolicy& policy,
                                              i64 now_seconds,
                                              u64 now_ms,
                                              i64 timeout_ms,
                                              char* output,
                                              i64 capacity,
                                              i64* length);

private:
    struct Entry {
        JwtRs256IssueRequest request;
        i64 connection = 0;
        u64 generation = 0;
        bool active = false;
        bool is_reissue = false;
    };
    RsaSignWorker worker;
    Entry entries[RsaSignWorker::kCapacity]{};
    char id[128]{};
    i64 id_len = 0;
    i64 completed_issued = 0;
    u64 completed_started = 0;
    i64 completed_expiry = 0;
    u64 completed_deadline = 0;
    i64 pending_retry_ms = 0;
    [[nodiscard]] Entry* find(i64 connection, u64 generation);
    [[nodiscard]] Entry* vacant();
};
}  // namespace rut
