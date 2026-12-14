#pragma once

#include "rut/runtime/jwt_rs256_issue.h"

namespace rut {
// Shard-owned request adapter. The caller supplies a stable, nonzero generation
// for each connection or HTTP/2 stream and cancels it on close/reset. The worker
// is started cold; only the trusted signer ID is compared during requests.
class JwtSignGateway {
public:
    JwtSignGateway() = default;
    ~JwtSignGateway() { stop(); }
    JwtSignGateway(const JwtSignGateway&) = delete;
    JwtSignGateway& operator=(const JwtSignGateway&) = delete;
    [[nodiscard]] bool start(const char* key_file, Str signer_id);
    [[nodiscard]] bool start(const RsaSigningKey& key, Str signer_id);
    void stop();
    void cancel(u32 connection, u64 generation);
    void cancel(u32 connection);
    // A first call snapshots policy/subject; repeated calls for the same owner
    // only poll. The caller must provide a fresh output arena and trusted clocks.
    JwtRs256IssueStatus issue(u32 connection,
                              u64 generation,
                              const JwtRs256IssuePolicy& policy,
                              Str subject,
                              i64 now_seconds,
                              u64 now_ms,
                              u32 timeout_ms,
                              char* output,
                              u32 capacity,
                              u32& length);
    JwtRs256IssueStatus reissue(u32 connection,
                                u64 generation,
                                Rs256Policies& source_policies,
                                u32 shard,
                                Str token,
                                Str source_configuration,
                                const JwtRs256IssuePolicy& policy,
                                i64 now_seconds,
                                u64 now_ms,
                                u32 timeout_ms,
                                char* output,
                                u32 capacity,
                                u32& length);

private:
    struct Entry {
        JwtRs256IssueRequest request;
        u32 connection = 0;
        u64 generation = 0;
        bool active = false;
        bool is_reissue = false;
    };
    RsaSignWorker worker;
    Entry entries[RsaSignWorker::kCapacity]{};
    char id[128]{};
    i64 id_len = 0;
    Entry* find(u32 connection, u64 generation);
    Entry* vacant();
};
}  // namespace rut
