#include "rut/runtime/jwt_rs256_issue.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/jwt_rs256.h"
#include "rut/runtime/rs256_policy.h"
#include "rut/runtime/uuid.h"

#include <openssl/crypto.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/random.h>
#else
#include <unistd.h>
#endif

namespace rut {
namespace {
[[nodiscard]] bool claim(Str text, i64 max) {
    if (!text.ptr || text.len.value() <= 0 || text.len.value() > max) return false;
    i64 position = 0;
    while (position < text.len.value()) {
        using UnicodeScalar = u32;  // RUT_32BIT: PROTOCOL Unicode scalar value
        UnicodeScalar scalar = 0;
        if (!json::scalar(text, &position, &scalar) || scalar <= 0x1f || scalar == 0x7f)
            return false;
    }
    return true;
}
[[nodiscard]] bool b64(const char* data, i64 size, char* out, i64 capacity, i64* length) {
    if (!length) return false;
    *length = 0;
    range_int<0, RsaSignWorker::kMaxMessageBytes + 1> input_size, output_size;
    if (!input_size.try_set(size) || !output_size.try_set(capacity)) return false;
    decltype(rut_crypto_span_v1::len) encoded = 0;
    if (!rut_crypto_base64_encode_v1(reinterpret_cast<const u8*>(data),
                                     input_size.to<decltype(rut_crypto_span_v1::len)>(),
                                     reinterpret_cast<u8*>(out),
                                     output_size.to<decltype(rut_crypto_span_v1::len)>(),
                                     &encoded))
        return false;
    i64 count = encoded;
    for (i64 i = 0; i < count; ++i) {
        if (out[i] == '+')
            out[i] = '-';
        else if (out[i] == '/')
            out[i] = '_';
    }
    while (count && out[count - 1] == '=') --count;
    *length = count;
    return true;
}
void number(json::Writer& writer, i64 value) {
    char buffer[kFormatIntegerBufferSize];
    writer.text(format_integer(value, buffer));
}
}  // namespace

bool JwtRs256IssueRequest::begin(RsaSignWorker& signer,
                                 const JwtRs256IssuePolicy& policy,
                                 Str subject,
                                 i64 now_seconds,
                                 u64 now_ms,
                                 i64 timeout_ms) {
    if (worker || !claim(subject, 8192) || !claim(policy.issuer, 8192) ||
        !claim(policy.audience, 8192) || !claim(policy.kid, 128) ||
        !jwt_scope_list_valid(policy.scope) || policy.ttl_seconds <= 0 ||
        policy.ttl_seconds > 86400 || now_seconds <= 0 ||
        now_seconds > INT64_MAX - policy.ttl_seconds)
        return false;
    range_int<1, kMaxTimeoutMs + 1> timeout;
    if (!timeout.try_set(timeout_ms) || add_overflow(now_ms, timeout.to_u64(), &deadline))
        return false;
    char id[kUuidTextLength];
    if (!generate_uuid(id, [](u8* bytes, auto size) -> i64 {
#ifdef __linux__
            return getrandom(bytes, size, GRND_NONBLOCK) == 16 ? 16 : -1;
#else
        return getentropy(bytes, size) == 0 ? 16 : -1;
#endif
        }))
        return false;
    char header[1024];
    json::Writer h{header, sizeof(header)};
    h.text(lit_str("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":"));
    if (!json::quote(policy.kid, h)) return false;
    h.put('}');
    char payload[8192];
    json::Writer p{payload, sizeof(payload)};
    p.text(lit_str("{\"sub\":"));
    if (!json::quote(subject, p)) return false;
    p.text(lit_str(",\"iss\":"));
    if (!json::quote(policy.issuer, p)) return false;
    p.text(lit_str(",\"aud\":"));
    if (!json::quote(policy.audience, p)) return false;
    p.text(lit_str(",\"jti\":"));
    if (!json::quote({id, sizeof(id)}, p)) return false;
    p.text(lit_str(",\"scope\":"));
    if (!json::quote(policy.scope, p)) return false;
    p.text(lit_str(",\"iat\":"));
    number(p, now_seconds);
    p.text(lit_str(",\"exp\":"));
    number(p, now_seconds + policy.ttl_seconds);
    p.put('}');
    if (!h.ok || !p.ok) return false;
    i64 head = 0, body = 0;
    if (!b64(header, h.len, input, sizeof(input), &head) ||
        head >= RsaSignWorker::kMaxMessageBytes ||
        !b64(payload, p.len, input + head + 1, RsaSignWorker::kMaxMessageBytes - head - 1, &body))
        return false;
    input[head] = '.';
    input_len = head + 1 + body;
    task = signer.submit({input, input_len});
    if (!task.owner) {
        OPENSSL_cleanse(input, sizeof(input));
        input_len = 0;
        return false;
    }
    worker = &signer;
    started = now_ms;
    issued_at = now_seconds;
    expires_at = now_seconds + policy.ttl_seconds;
    return true;
}
bool JwtRs256IssueRequest::begin_resign(RsaSignWorker& signer,
                                        Rs256Policies& source_policies,
                                        u8 shard,
                                        Str token,
                                        Str source_configuration,
                                        const JwtRs256IssuePolicy& target,
                                        i64 now_seconds,
                                        u64 now_ms,
                                        i64 timeout_ms) {
    if (worker || !source_policies.allows_reissue(source_configuration) ||
        !jwt_scope_list_valid(target.scope) || target.ttl_seconds <= 0 ||
        target.ttl_seconds > 86400)
        return false;
    json::Document document;
    char payload[8192];
    i64 payload_len = 0;
    if (!source_policies.verify(shard,
                                source_configuration,
                                document,
                                token,
                                now_seconds,
                                payload,
                                sizeof(payload),
                                &payload_len,
                                now_ms) ||
        !jwt_has_all_scopes(document, {payload, payload_len}, target.scope))
        return false;
    i64 sub = json::kNone, exp = json::kNone, iat = json::kNone;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[node].key, key)) return false;
        const Str name{document.scratch, key.len};
        if (name.eq(lit_str("cnf"))) return false;
        if (name.eq(lit_str("sub"))) sub = node;
        if (name.eq(lit_str("exp"))) exp = node;
        if (name.eq(lit_str("iat"))) iat = node;
    }
    i64 expires = 0, issued = 0;
    if (sub == json::kNone || exp == json::kNone || iat == json::kNone ||
        document.nodes[exp].kind != json::Kind::Number ||
        document.nodes[iat].kind != json::Kind::Number ||
        !json::integer(document.raw(exp), expires) || !json::integer(document.raw(iat), issued) ||
        issued <= 0 || issued > now_seconds || expires <= now_seconds ||
        now_seconds - issued > 86400 || expires - issued > 86400)
        return false;
    char subject[8192];
    json::Writer decoded{subject, sizeof(subject)};
    if (!document.string(sub, decoded)) return false;
    JwtRs256IssuePolicy bounded = target;
    const i64 remaining = expires - now_seconds;
    if (bounded.ttl_seconds > remaining) bounded.ttl_seconds = remaining;
    return begin(signer, bounded, {subject, decoded.len}, now_seconds, now_ms, timeout_ms);
}

JwtRs256IssueStatus JwtRs256IssueRequest::poll(
    i64 now_seconds, u64 now_ms, char* output, i64 capacity, i64* output_len) {
    if (!output_len) return JwtRs256IssueStatus::Invalid;
    *output_len = 0;
    if (!worker || !output || capacity < kMaxTokenBytes || input_len >= capacity - 1)
        return JwtRs256IssueStatus::Invalid;
    if (now_ms < started || now_ms >= deadline || now_seconds < issued_at ||
        now_seconds >= expires_at) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    i64 size = 0;
    const auto status = worker->poll(task, signature, sizeof(signature), &size);
    if (status == RsaSignStatus::Pending) return JwtRs256IssueStatus::Pending;
    worker = nullptr;
    task = {};
    if (status != RsaSignStatus::Signed) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    i64 encoded = 0;
    if (!b64(reinterpret_cast<const char*>(signature),
             size,
             output + input_len + 1,
             capacity - input_len - 1,
             &encoded)) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    range_int<0, RsaSignWorker::kMaxMessageBytes + 1> input_size;
    if (!input_size.try_set(input_len)) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    __builtin_memcpy(output, input, input_size.to_u64());
    output[input_len] = '.';
    *output_len = input_len + 1 + encoded;
    completed_issued = issued_at;
    completed_started = started;
    completed_expiry = expires_at;
    completed_deadline = deadline;
    cancel();
    return JwtRs256IssueStatus::Issued;
}
i64 JwtRs256IssueRequest::retry_delay_ms(u64 now_ms) const {
    if (!worker || now_ms < started || now_ms >= deadline) return 0;
    u64 remaining = 0;
    if (sub_overflow(deadline, now_ms, &remaining)) return 0;
    range_int<1, kMaxTimeoutMs + 1> bounded;
    if (!bounded.try_set(remaining)) return kMaxPollDelayMs;
    return bounded.min(range_constant<kMaxPollDelayMs>()).value();
}
void JwtRs256IssueRequest::cancel() {
    if (worker) {
        const bool cancelled = worker->cancel(task);
        if (!cancelled) { /* Already consumed or retired. */
        }
    }
    worker = nullptr;
    task = {};
    OPENSSL_cleanse(input, sizeof(input));
    input_len = 0;
    issued_at = expires_at = 0;
    started = deadline = 0;
}
}  // namespace rut
