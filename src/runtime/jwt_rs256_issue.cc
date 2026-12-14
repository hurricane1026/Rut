#include "rut/runtime/jwt_rs256_issue.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/jwt_rs256.h"
#include "rut/runtime/public_key.h"
#include "rut/runtime/uuid.h"

#include <openssl/crypto.h>
#ifdef __linux__
#include <sys/random.h>
#else
#include <unistd.h>
#endif

namespace rut {
namespace {
bool claim(Str text, i64 max) {
    if (!text.ptr || text.len.value() <= 0 || text.len.value() > max) return false;
    i64 position = 0;
    while (position < text.len.value()) {
        u32 scalar = 0;
        if (!json::scalar(text, &position, &scalar) || scalar <= 0x1f || scalar == 0x7f)
            return false;
    }
    return true;
}
bool b64(const char* data, u32 size, char* out, u32 capacity, u32& length) {
    length = 0;
    if (!rut_crypto_base64_encode_v1(
            reinterpret_cast<const u8*>(data), size, reinterpret_cast<u8*>(out), capacity, &length))
        return false;
    for (u32 i = 0; i < length; ++i) {
        if (out[i] == '+')
            out[i] = '-';
        else if (out[i] == '/')
            out[i] = '_';
    }
    while (length && out[length - 1] == '=') --length;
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
                                 u32 timeout_ms) {
    if (worker || !claim(subject, 8192) || !claim(policy.issuer, 8192) ||
        !claim(policy.audience, 8192) || !claim(policy.kid, 128) ||
        !jwt_scope_list_valid(policy.scope) || policy.ttl_seconds <= 0 ||
        policy.ttl_seconds > 86400 || now_seconds <= 0 ||
        now_seconds > INT64_MAX - policy.ttl_seconds || timeout_ms == 0 || timeout_ms > 60000 ||
        add_overflow(now_ms, static_cast<u64>(timeout_ms), &deadline))
        return false;
    char id[kUuidTextLength];
    if (!generate_uuid(id, [](u8* bytes, u32 size) -> i32 {
#ifdef __linux__
            return static_cast<i32>(getrandom(bytes, size, GRND_NONBLOCK));
#else
        return getentropy(bytes, size) == 0 ? static_cast<i32>(size) : -1;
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
    u32 head = 0, body = 0;
    if (!b64(header, static_cast<u32>(h.len), input, sizeof(input), head) ||
        head >= sizeof(input) ||
        !b64(payload, static_cast<u32>(p.len), input + head + 1, sizeof(input) - head - 1, body))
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
                                        Rs256VerifierSet& source_keys,
                                        Str token,
                                        Str source_issuer,
                                        Str source_audience,
                                        Str source_type,
                                        const JwtRs256IssuePolicy& target,
                                        i64 now_seconds,
                                        u64 now_ms,
                                        u32 timeout_ms) {
    if (worker || !claim(source_type, kMaxJwtTypeBytes) || !jwt_scope_list_valid(target.scope))
        return false;
    json::Document document;
    char payload[8192];
    i64 payload_len = 0;
    Str kid;
    if (!jwt_rs256_validate_set(source_keys,
                                document,
                                token,
                                source_issuer,
                                source_audience,
                                now_seconds,
                                payload,
                                sizeof(payload),
                                &payload_len,
                                kid,
                                source_type) ||
        !jwt_claims_valid_with_lifetime(document,
                                        {payload, payload_len},
                                        source_issuer,
                                        source_audience,
                                        now_seconds,
                                        86400,
                                        86400) ||
        !jwt_has_all_scopes(document, {payload, payload_len}, target.scope))
        return false;
    i64 sub = json::kNone, exp = json::kNone;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[node].key, key)) return false;
        const Str name{document.scratch, key.len};
        if (name.eq(lit_str("cnf"))) return false;
        if (name.eq(lit_str("sub"))) sub = node;
        if (name.eq(lit_str("exp"))) exp = node;
    }
    i64 expires = 0;
    if (sub == json::kNone || exp == json::kNone ||
        document.nodes[exp].kind != json::Kind::Number ||
        !json::integer(document.raw(exp), expires) || expires <= now_seconds)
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
    i64 now_seconds, u64 now_ms, char* output, u32 capacity, u32& output_len) {
    output_len = 0;
    if (!worker || !output || capacity < kMaxTokenBytes || input_len >= capacity - 1)
        return JwtRs256IssueStatus::Invalid;
    if (now_ms < started || now_ms >= deadline || now_seconds < issued_at ||
        now_seconds >= expires_at) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    u32 size = 0;
    const auto status = worker->poll(task, signature, sizeof(signature), size);
    if (status == RsaSignStatus::Pending) return JwtRs256IssueStatus::Pending;
    worker = nullptr;
    task = {};
    if (status != RsaSignStatus::Signed) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    u32 encoded = 0;
    if (!b64(reinterpret_cast<const char*>(signature),
             size,
             output + input_len + 1,
             capacity - input_len - 1,
             encoded)) {
        cancel();
        return JwtRs256IssueStatus::Failed;
    }
    __builtin_memcpy(output, input, input_len);
    output[input_len] = '.';
    output_len = input_len + 1 + encoded;
    cancel();
    return JwtRs256IssueStatus::Issued;
}
void JwtRs256IssueRequest::cancel() {
    if (worker) worker->cancel(task);
    worker = nullptr;
    task = {};
    OPENSSL_cleanse(input, sizeof(input));
    input_len = 0;
    issued_at = expires_at = 0;
    started = deadline = 0;
}
}  // namespace rut
