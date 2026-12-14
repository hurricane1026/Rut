#include "rut/runtime/jwt_sign_gateway.h"

#include <openssl/crypto.h>

namespace rut {
bool JwtSignGateway::start(const char* key_file, Str signer_id) {
    RsaSigningKey key;
    return key.load(key_file) && start(key, signer_id);
}
bool JwtSignGateway::start(const RsaSigningKey& key, Str signer_id) {
    if (id_len || !signer_id.ptr || signer_id.len.value() <= 0 || signer_id.len.value() > 128)
        return false;
    for (i64 i = 0; i < signer_id.len.value(); ++i) {
        const char c = signer_id.ptr[i];
        if (c < 0x21 || c > 0x7e) return false;
    }
    if (!worker.start(key)) return false;
    __builtin_memcpy(id, signer_id.ptr, static_cast<size_t>(signer_id.len.value()));
    id_len = signer_id.len.value();
    return true;
}
void JwtSignGateway::stop() {
    for (auto& entry : entries) {
        entry.request.cancel();
        entry.active = false;
    }
    worker.stop();
    OPENSSL_cleanse(id, sizeof(id));
    id_len = 0;
}
void JwtSignGateway::cancel(u32 connection, u64 generation) {
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection || entry.generation != generation)
            continue;
        entry.request.cancel();
        entry.active = false;
    }
}
void JwtSignGateway::cancel(u32 connection) {
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection) continue;
        entry.request.cancel();
        entry.active = false;
    }
}
JwtSignGateway::Entry* JwtSignGateway::find(u32 connection, u64 generation) {
    for (auto& entry : entries)
        if (entry.active && entry.connection == connection && entry.generation == generation)
            return &entry;
    return nullptr;
}
JwtSignGateway::Entry* JwtSignGateway::vacant() {
    for (auto& entry : entries)
        if (!entry.active) return &entry;
    return nullptr;
}
JwtRs256IssueStatus JwtSignGateway::issue(u32 connection,
                                          u64 generation,
                                          const JwtRs256IssuePolicy& policy,
                                          Str subject,
                                          i64 now_seconds,
                                          u64 now_ms,
                                          u32 timeout_ms,
                                          char* output,
                                          u32 capacity,
                                          u32& length) {
    length = 0;
    if (!id_len || !generation) return JwtRs256IssueStatus::Invalid;
    Entry* entry = find(connection, generation);
    if (entry && entry->is_reissue) return JwtRs256IssueStatus::Invalid;
    if (!entry) {
        if (!policy.kid.eq({id, id_len}) || !(entry = vacant()) ||
            !entry->request.begin(worker, policy, subject, now_seconds, now_ms, timeout_ms))
            return JwtRs256IssueStatus::Failed;
        entry->connection = connection;
        entry->generation = generation;
        entry->active = true;
        entry->is_reissue = false;
    }
    auto status = entry->request.poll(now_seconds, now_ms, output, capacity, length);
    if (status != JwtRs256IssueStatus::Pending) {
        entry->request.cancel();
        entry->active = false;
    }
    return status;
}
JwtRs256IssueStatus JwtSignGateway::reissue(u32 connection,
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
                                            u32& length) {
    length = 0;
    if (!id_len || !generation) return JwtRs256IssueStatus::Invalid;
    Entry* entry = find(connection, generation);
    if (entry && !entry->is_reissue) return JwtRs256IssueStatus::Invalid;
    if (!entry) {
        if (!policy.kid.eq({id, id_len}) || !(entry = vacant()) ||
            !entry->request.begin_resign(worker,
                                         source_policies,
                                         shard,
                                         token,
                                         source_configuration,
                                         policy,
                                         now_seconds,
                                         now_ms,
                                         timeout_ms))
            return JwtRs256IssueStatus::Failed;
        entry->connection = connection;
        entry->generation = generation;
        entry->active = true;
        entry->is_reissue = true;
    }
    auto status = entry->request.poll(now_seconds, now_ms, output, capacity, length);
    if (status != JwtRs256IssueStatus::Pending) {
        entry->request.cancel();
        entry->active = false;
    }
    return status;
}
}  // namespace rut
