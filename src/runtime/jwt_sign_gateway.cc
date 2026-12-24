#include "rut/runtime/jwt_sign_gateway.h"

#include "safecpp/checked_index_range.h"

#include <openssl/crypto.h>

namespace rut {
bool JwtSignGateway::start(const char* key_file, Str signer_id) {
    RsaSigningKey key;
    return key.load(key_file) && start(key, signer_id);
}
bool JwtSignGateway::start(const RsaSigningKey& key, Str signer_id) {
    if (id_len || !signer_id.ptr || signer_id.len.value() <= 0 || signer_id.len.value() > 128)
        return false;
    for (::safecpp::range_int<0> i; i < signer_id.len.value(); ++i) {
        const char c = signer_id.ptr[i.index()];
        if (c < 0x21 || c > 0x7e) return false;
    }
    if (!worker.start(key)) return false;
    range_int<1, 129> size;
    if (!size.try_set(signer_id.len.value())) return false;
    __builtin_memcpy(id, signer_id.ptr, size.to_u64());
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
void JwtSignGateway::cancel(i64 connection, u64 generation) {
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection || entry.generation != generation)
            continue;
        entry.request.cancel();
        entry.active = false;
    }
}
void JwtSignGateway::cancel(i64 connection) {
    for (auto& entry : entries) {
        if (!entry.active || entry.connection != connection) continue;
        entry.request.cancel();
        entry.active = false;
    }
}
JwtSignGateway::Entry* JwtSignGateway::find(i64 connection, u64 generation) {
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
JwtRs256IssueStatus JwtSignGateway::issue(i64 connection,
                                          u64 generation,
                                          const JwtRs256IssuePolicy& policy,
                                          Str subject,
                                          i64 now_seconds,
                                          u64 now_ms,
                                          i64 timeout_ms,
                                          char* output,
                                          i64 capacity,
                                          i64* length) {
    if (!length) return JwtRs256IssueStatus::Invalid;
    *length = 0;
    pending_retry_ms = 0;
    if (!id_len || !generation) return JwtRs256IssueStatus::Invalid;
    Entry* entry = find(connection, generation);
    if (entry && entry->is_reissue) return JwtRs256IssueStatus::Invalid;
    if (!entry) {
        entry = vacant();
        if (!policy.kid.eq({id, id_len}) || !entry ||
            !entry->request.begin(worker, policy, subject, now_seconds, now_ms, timeout_ms))
            return JwtRs256IssueStatus::Failed;
        entry->connection = connection;
        entry->generation = generation;
        entry->active = true;
        entry->is_reissue = false;
    }
    auto status = entry->request.poll(now_seconds, now_ms, output, capacity, length);
    if (status == JwtRs256IssueStatus::Pending) {
        pending_retry_ms = entry->request.retry_delay_ms(now_ms);
        if (pending_retry_ms <= 0) {
            entry->request.cancel();
            entry->active = false;
            return JwtRs256IssueStatus::Failed;
        }
        return status;
    }
    if (status == JwtRs256IssueStatus::Issued) {
        completed_issued = entry->request.last_issued();
        completed_started = entry->request.last_started();
        completed_expiry = entry->request.last_expiry();
        completed_deadline = entry->request.last_deadline();
    }
    entry->request.cancel();
    entry->active = false;
    return status;
}
JwtRs256IssueStatus JwtSignGateway::reissue(i64 connection,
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
                                            i64* length) {
    if (!length) return JwtRs256IssueStatus::Invalid;
    *length = 0;
    pending_retry_ms = 0;
    if (!id_len || !generation) return JwtRs256IssueStatus::Invalid;
    Entry* entry = find(connection, generation);
    if (entry && !entry->is_reissue) return JwtRs256IssueStatus::Invalid;
    if (!entry) {
        entry = vacant();
        if (!policy.kid.eq({id, id_len}) || !entry ||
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
    if (status == JwtRs256IssueStatus::Pending) {
        pending_retry_ms = entry->request.retry_delay_ms(now_ms);
        if (pending_retry_ms <= 0) {
            entry->request.cancel();
            entry->active = false;
            return JwtRs256IssueStatus::Failed;
        }
        return status;
    }
    if (status == JwtRs256IssueStatus::Issued) {
        completed_issued = entry->request.last_issued();
        completed_started = entry->request.last_started();
        completed_expiry = entry->request.last_expiry();
        completed_deadline = entry->request.last_deadline();
    }
    entry->request.cancel();
    entry->active = false;
    return status;
}
}  // namespace rut
