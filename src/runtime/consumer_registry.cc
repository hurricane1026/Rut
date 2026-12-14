#include "rut/runtime/consumer_registry.h"

#include "rut/runtime/auth.h"
#include "rut/runtime/consumer_file.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/shard_control.h"
#include "rut/runtime/signed_request.h"
#include "rut/runtime/webhook.h"

#include <string.h>
#include <time.h>

namespace rut {
namespace {
thread_local const ConsumerFile* shard_consumers = nullptr;
constexpr u32 kMaxConsumers = 32;
constexpr u32 kMaxCredentials = 64;
struct Consumer {
    i64 id = json::kNone;
    i64 groups = json::kNone;
    bool enabled = false;
};
struct Credential {
    i64 id = json::kNone;
    i64 method = json::kNone;
    i64 secret = json::kNone;
    i64 secret_sha256 = json::kNone;
    i64 groups = json::kNone;
    u32 owner = 0;
    i64 not_before = 0;
    i64 expires_at = 0;
    bool enabled = false;
    bool signing = false;
    bool webhook = false;
    char verifier_sha256[64]{};
};
struct Registry {
    Consumer consumers[kMaxConsumers]{};
    Credential credentials[kMaxCredentials]{};
    u32 consumer_count = 0;
    u32 credential_count = 0;
    i64 signing_count = 0;
    bool has_windows = false;
    bool has_hashed_keys = false;
    bool has_hashed_bearer = false;
    bool has_hashed_header = false;
    ~Registry() {
        for (u32 i = 0; i < kMaxCredentials; ++i)
            rut_crypto_clear_v1(credentials[i].verifier_sha256,
                                sizeof(credentials[i].verifier_sha256));
    }
};
struct SensitiveDigest {
    char bytes[64]{};
    ~SensitiveDigest() { rut_crypto_clear_v1(bytes, sizeof(bytes)); }
};
[[nodiscard]] i64 field(json::Document& doc, i64 object, Str name) {
    if (object < 0 || object >= doc.count || doc.nodes[object].kind != json::Kind::Object)
        return json::kNone;
    for (i64 n = doc.nodes[object].child; n != json::kNone; n = doc.nodes[n].next) {
        json::Writer text{doc.scratch};
        if (!doc.string(doc.nodes[n].key, text)) return json::kNone;
        if (name.eq({text.data, text.len})) return n;
    }
    return json::kNone;
}
[[nodiscard]] bool members(json::Document& doc, i64 object, i64 count) {
    if (object < 0 || object >= doc.count || doc.nodes[object].kind != json::Kind::Object)
        return false;
    i64 found = 0;
    for (i64 n = doc.nodes[object].child; n != json::kNone; n = doc.nodes[n].next) ++found;
    return found == count;
}
[[nodiscard]] i64 key_count(json::Document& doc, i64 object, Str name) {
    if (object < 0 || object >= doc.count || doc.nodes[object].kind != json::Kind::Object) return 0;
    i64 count = 0;
    for (i64 n = doc.nodes[object].child; n != json::kNone; n = doc.nodes[n].next) {
        char bytes[32];
        json::Writer key{bytes, sizeof(bytes)};
        if (!doc.string(doc.nodes[n].key, key) || !key.ok) return 0;
        if (name.eq({bytes, key.len})) ++count;
    }
    return count;
}
[[nodiscard]] bool credential_fields_valid(json::Document& doc, i64 object) {
    const Str required[] = {
        lit_str("id"), lit_str("consumerId"), lit_str("method"), lit_str("enabled")};
    const Str alternatives[] = {lit_str("secret"), lit_str("secretSha256")};
    const Str optional[] = {lit_str("notBefore"), lit_str("expiresAt"), lit_str("groups")};
    if (object < 0 || object >= doc.count || doc.nodes[object].kind != json::Kind::Object)
        return false;
    for (Str key : required)
        if (key_count(doc, object, key) != 1) return false;
    if (key_count(doc, object, alternatives[0]) > 1 ||
        key_count(doc, object, alternatives[1]) > 1 ||
        range_int{key_count(doc, object, alternatives[0])}.template to<i64>() +
                range_int{key_count(doc, object, alternatives[1])}.template to<i64>() !=
            1)
        return false;
    for (Str key : optional)
        if (key_count(doc, object, key) > 1) return false;
    i64 count = 0;
    for (i64 n = doc.nodes[object].child; n != json::kNone; n = doc.nodes[n].next) {
        char bytes[32];
        json::Writer key{bytes, sizeof(bytes)};
        if (!doc.string(doc.nodes[n].key, key) || !key.ok) return false;
        const Str value{bytes, key.len};
        bool known = false;
        for (Str candidate : required) known |= candidate.eq(value);
        for (Str candidate : alternatives) known |= candidate.eq(value);
        for (Str candidate : optional) known |= candidate.eq(value);
        if (!known || ++count > 8) return false;
    }
    return count >= 5;
}
[[nodiscard]] bool unix_seconds(json::Document& doc, i64 node, i64* output) {
    if (!output || node < 0 || node >= doc.count || doc.nodes[node].kind != json::Kind::Number ||
        doc.raw(node).len.value() == 0 || doc.raw(node).ptr[0] == '-' ||
        !json::integer(doc.raw(node), *output) || *output < 0)
        return false;
    return true;
}
[[nodiscard]] Str text(json::Document& doc, i64 node, char* bytes, i64 capacity) {
    json::Writer output{bytes, capacity};
    return doc.string(node, output) && output.ok ? Str{bytes, output.len} : Str{};
}
[[nodiscard]] bool label(json::Document& doc, i64 node, i64 limit) {
    const Str kText = text(doc, node, doc.scratch, limit);
    if (!kText.len.value()) return false;
    for (i64 i = 0; i < kText.len.value(); ++i)
        if (byte_value(kText.ptr[i]) < 0x21 || byte_value(kText.ptr[i]) > 0x7e) return false;
    return true;
}
[[nodiscard]] bool same(json::Document& doc, i64 a, i64 b) {
    const Str kLeft = text(doc, a, doc.scratch, json::kMaxBytes);
    const Str kRight = text(doc, b, doc.other, json::kMaxBytes);
    return kLeft.ptr && kRight.ptr && kLeft.eq(kRight);
}
[[nodiscard]] bool enabled(json::Document& doc, i64 node, bool* value) {
    if (!value || node < 0 || node >= doc.count || doc.nodes[node].kind != json::Kind::Boolean)
        return false;
    *value = doc.raw(node).eq(lit_str("true"));
    return true;
}
bool sha256_hex(Str input, char (&output)[64]) {
    char digest[kMaxHashHexBytes]{};
    u32 length = 0;
    const bool ok =
        hash_hex(HashAlgorithm::Sha256, input, {}, false, digest, length) && length == 64;
    if (ok) memcpy(output, digest, 64);
    rut_crypto_clear_v1(digest, sizeof(digest));
    return ok;
}
bool load(json::Document& doc, Str configuration, Registry& result) {
    if (!doc.parse(configuration) || !members(doc, 0, 3)) return false;
    const i64 kVersion = field(doc, 0, lit_str("version"));
    const i64 kConsumers = field(doc, 0, lit_str("consumers"));
    const i64 kCredentials = field(doc, 0, lit_str("credentials"));
    if (kVersion < 0 || kVersion >= doc.count || !doc.raw(kVersion).eq(lit_str("1")) ||
        kConsumers < 0 || kConsumers >= doc.count ||
        doc.nodes[kConsumers].kind != json::Kind::Array || kCredentials < 0 ||
        kCredentials >= doc.count || doc.nodes[kCredentials].kind != json::Kind::Array)
        return false;
    for (i64 n = doc.nodes[kConsumers].child; n != json::kNone; n = doc.nodes[n].next) {
        if (result.consumer_count == kMaxConsumers || !members(doc, n, 3)) return false;
        auto& consumer = result.consumers[result.consumer_count];
        consumer.id = field(doc, n, lit_str("id"));
        consumer.groups = field(doc, n, lit_str("groups"));
        if (!label(doc, consumer.id, 64) ||
            !enabled(doc, field(doc, n, lit_str("enabled")), &consumer.enabled) ||
            consumer.groups < 0 || consumer.groups >= doc.count ||
            doc.nodes[consumer.groups].kind != json::Kind::Array)
            return false;
        for (u32 i = 0; i < result.consumer_count; ++i)
            if (same(doc, consumer.id, result.consumers[i].id)) return false;
        i64 groups = 0;
        for (i64 group = doc.nodes[consumer.groups].child; group != json::kNone;
             group = doc.nodes[group].next) {
            if (++groups > 16 || !label(doc, group, 128)) return false;
            for (i64 previous = doc.nodes[consumer.groups].child; previous != group;
                 previous = doc.nodes[previous].next)
                if (same(doc, previous, group)) return false;
        }
        ++result.consumer_count;
    }
    for (i64 n = doc.nodes[kCredentials].child; n != json::kNone; n = doc.nodes[n].next)
        result.has_hashed_keys |= field(doc, n, lit_str("secretSha256")) != json::kNone;
    for (i64 n = doc.nodes[kCredentials].child; n != json::kNone; n = doc.nodes[n].next) {
        if (result.credential_count == kMaxCredentials || !credential_fields_valid(doc, n))
            return false;
        auto& credential = result.credentials[result.credential_count];
        credential.id = field(doc, n, lit_str("id"));
        credential.method = field(doc, n, lit_str("method"));
        credential.secret = field(doc, n, lit_str("secret"));
        credential.secret_sha256 = field(doc, n, lit_str("secretSha256"));
        credential.groups = field(doc, n, lit_str("groups"));
        const i64 kNotBefore = field(doc, n, lit_str("notBefore"));
        const i64 kExpiresAt = field(doc, n, lit_str("expiresAt"));
        const i64 kOwner = field(doc, n, lit_str("consumerId"));
        if (!label(doc, credential.id, 64) || !label(doc, kOwner, 64) ||
            !enabled(doc, field(doc, n, lit_str("enabled")), &credential.enabled))
            return false;
        if ((kNotBefore >= 0 && kNotBefore < doc.count &&
             !unix_seconds(doc, kNotBefore, &credential.not_before)) ||
            (kExpiresAt >= 0 && kExpiresAt < doc.count &&
             !unix_seconds(doc, kExpiresAt, &credential.expires_at)) ||
            (credential.not_before && credential.expires_at &&
             credential.expires_at <= credential.not_before))
            return false;
        result.has_windows |= credential.not_before != 0 || credential.expires_at != 0;
        bool owner_found = false;
        for (u32 i = 0; i < result.consumer_count; ++i) {
            if (!same(doc, kOwner, result.consumers[i].id)) continue;
            credential.owner = i;
            owner_found = true;
        }
        if (!owner_found) return false;
        if (credential.groups >= 0 && credential.groups < doc.count) {
            if (doc.nodes[credential.groups].kind != json::Kind::Array) return false;
            i64 group_count = 0;
            for (i64 group = doc.nodes[credential.groups].child; group != json::kNone;
                 group = doc.nodes[group].next) {
                if (++group_count > 16 || !label(doc, group, 128)) return false;
                bool owner_group = false;
                for (i64 owner_group_node =
                         doc.nodes[result.consumers[credential.owner].groups].child;
                     owner_group_node != json::kNone;
                     owner_group_node = doc.nodes[owner_group_node].next)
                    owner_group |= same(doc, group, owner_group_node);
                if (!owner_group) return false;
                for (i64 previous = doc.nodes[credential.groups].child; previous != group;
                     previous = doc.nodes[previous].next)
                    if (same(doc, previous, group)) return false;
            }
        }
        char method_bytes[16];
        const Str kMethod = text(doc, credential.method, method_bytes, sizeof(method_bytes));
        credential.webhook = kMethod.eq(lit_str("standardWebhook"));
        credential.signing = credential.webhook || kMethod.eq(lit_str("signedRequest"));
        if (credential.signing) {
            if (++result.signing_count > ConsumerSigningIndex::kLimit) return false;
            if (!credential.webhook &&
                !signed_request_key_id_valid(text(doc, credential.id, doc.scratch, 64)))
                return false;
        }
        const bool hashed = credential.secret_sha256 >= 0 && credential.secret_sha256 < doc.count;
        const Str kSecret = hashed ? text(doc, credential.secret_sha256, doc.scratch, 64)
                                   : text(doc, credential.secret, doc.scratch, kMaxBearerKeyBytes);
        if (!kSecret.len.value() ||
            (hashed ? (!(kMethod.eq(lit_str("bearer")) || kMethod.eq(lit_str("header"))) ||
                       !sha256_hex_format_valid(kSecret))
                    : (kMethod.eq(lit_str("basic")) ? !basic_credentials_valid(kSecret)
                       : kMethod.eq(lit_str("bearer")) || kMethod.eq(lit_str("header"))
                           ? !bearer_key_valid(kSecret)
                       : kMethod.eq(lit_str("mtls")) ? !sha256_hex_format_valid(kSecret)
                                                     : !credential.signing)))
            return false;
        result.has_hashed_bearer |= hashed && kMethod.eq(lit_str("bearer"));
        result.has_hashed_header |= hashed && kMethod.eq(lit_str("header"));
        const bool key_method = kMethod.eq(lit_str("bearer")) || kMethod.eq(lit_str("header"));
        if (key_method && result.has_hashed_keys) {
            if (hashed)
                memcpy(credential.verifier_sha256, kSecret.ptr, sizeof(credential.verifier_sha256));
            else if (!sha256_hex(kSecret, credential.verifier_sha256))
                return false;
        }
        for (u32 i = 0; i < result.credential_count; ++i) {
            const auto& previous = result.credentials[i];
            if (same(doc, previous.id, credential.id)) return false;
            // Signing material cannot double as another raw credential across methods.
            if ((previous.signing || credential.signing) && credential.secret != json::kNone &&
                previous.secret != json::kNone && same(doc, previous.secret, credential.secret))
                return false;
            if (!same(doc, previous.method, credential.method)) continue;
            const bool previous_hashed =
                previous.secret_sha256 >= 0 && previous.secret_sha256 < doc.count;
            const bool duplicate =
                hashed == previous_hashed
                    ? (hashed ? same(doc, credential.secret_sha256, previous.secret_sha256)
                              : same(doc, credential.secret, previous.secret))
                    : rut_crypto_equal_v1(reinterpret_cast<const u8*>(credential.verifier_sha256),
                                          reinterpret_cast<const u8*>(previous.verifier_sha256),
                                          sizeof(credential.verifier_sha256));
            if (duplicate) return false;
        }
        ++result.credential_count;
    }
    return true;
}
}  // namespace

void set_shard_consumers(const ConsumerFile* file) {
    shard_consumers = file;
}

[[nodiscard]] Str resolve_consumer_config(Str value) {
    if (!consumer_live_reference(value)) return value;
    return shard_consumers ? shard_consumers->view() : Str{};
}

[[nodiscard]] bool consumer_registry_counts(Str configuration, ConsumerCounts& counts) {
    json::Document scratch;
    Registry registry;
    const bool ok = load(scratch, configuration, registry);
    if (ok) counts = {registry.consumer_count, registry.credential_count};
    rut_crypto_clear_v1(&scratch, sizeof(scratch));
    rut_crypto_clear_v1(&registry, sizeof(registry));
    return ok;
}

bool consumer_registry_valid(json::Document& document, Str configuration) {
    Registry registry;
    return load(document, configuration, registry);
}

void ConsumerSigningIndex::clear() {
    rut_crypto_clear_v1(decoded, sizeof(decoded));
    for (auto& entry : entries) entry = {};
    count = 0;
}
ConsumerSigningIndex::~ConsumerSigningIndex() {
    clear();
}

[[nodiscard]] bool prepare_consumer_signers(json::Document& document,
                                            Str configuration,
                                            ConsumerSigningIndex& index) {
    index.clear();
    Registry registry;
    if (!load(document, configuration, registry)) return false;
    json::Writer bytes{index.decoded, sizeof(index.decoded)};
    const i64 kCredentialCount = registry.credential_count;
    for (i64 i = 0; i < kCredentialCount; ++i) {
        const auto& item = registry.credentials[i];
        if (!item.signing) continue;
        if (index.count >= ConsumerSigningIndex::kLimit) return false;
        auto& entry = index.entries[index.count++];
        const auto& owner = registry.consumers[item.owner];
        const i64 kStart = bytes.len;
        if (!document.string(item.id, bytes) || !bytes.ok) return false;
        entry.key_id = {bytes.data + kStart, bytes.len - kStart};
        const i64 kSecret = bytes.len;
        if (!document.string(item.secret, bytes) || !bytes.ok) return false;
        entry.secret = {bytes.data + kSecret, bytes.len - kSecret};
        entry.owner_json = document.raw(owner.id);
        entry.id_json = document.raw(item.id);
        entry.method_json = document.raw(item.method);
        entry.groups_json = document.raw(item.groups == json::kNone ? owner.groups : item.groups);
        entry.enabled = item.enabled && owner.enabled;
        entry.not_before = item.not_before;
        entry.expires_at = item.expires_at;
        entry.webhook = item.webhook;
    }
    return true;
}

[[nodiscard]] static bool verify_signed_post(const ConsumerSigningIndex& keys,
                                             const ConsumerSignedPost& request,
                                             json::Writer& output) {
    timespec clock{};
    if (clock_gettime(CLOCK_REALTIME, &clock) != 0 || clock.tv_sec <= 0 || clock.tv_nsec < 0 ||
        clock.tv_nsec >= 1000000000)
        return false;
    const i64 kNow = clock.tv_sec;
    const ConsumerSigningIndex::Entry* selected = nullptr;
    for (i64 i = 0; i < keys.count; ++i) {
        const auto& entry = keys.entries[i];
        if (entry.webhook != request.webhook || !entry.enabled ||
            (entry.not_before && kNow < entry.not_before) ||
            (entry.expires_at && kNow >= entry.expires_at))
            continue;
        const bool kValid = request.webhook
                                ? standard_webhook_valid(request.webhook_id,
                                                         request.webhook_timestamp,
                                                         request.webhook_signature,
                                                         request.body,
                                                         entry.secret,
                                                         kNow)
                                : signed_request_hmac_sha256_valid(lit_str("POST"),
                                                                   request.target,
                                                                   request.authorization,
                                                                   request.date,
                                                                   request.digest,
                                                                   request.body,
                                                                   entry.key_id,
                                                                   entry.secret,
                                                                   kNow);
        if (!kValid) continue;
        // Registry order breaks same-owner ties during Webhook rotation.
        if (selected && !selected->owner_json.eq(entry.owner_json)) return false;
        if (!selected) selected = &entry;
    }
    if (!selected) return false;
    output.text(lit_str("{\"consumerId\":"));
    output.text(selected->owner_json);
    output.text(lit_str(",\"credentialId\":"));
    output.text(selected->id_json);
    output.text(lit_str(",\"method\":"));
    output.text(selected->method_json);
    output.text(lit_str(",\"groups\":"));
    output.text(selected->groups_json);
    output.put('}');
    return output.ok;
}

[[nodiscard]] bool consumer_authenticate_signed_post(json::Document& document,
                                                     Str configuration,
                                                     const ConsumerSignedPost& request,
                                                     json::Writer& output) {
    if (consumer_live_reference(configuration))
        return shard_consumers && shard_consumers->signers &&
               verify_signed_post(*shard_consumers->signers, request, output);
    ConsumerSigningIndex keys;
    return prepare_consumer_signers(document, configuration, keys) &&
           verify_signed_post(keys, request, output);
}

static bool authenticate(json::Document& document,
                         Str configuration,
                         Str method,
                         Str presented,
                         bool allow_mtls,
                         json::Writer& output,
                         bool injected_time = false,
                         i64 injected_seconds = 0) {
    if (method.eq(lit_str("mtls")) && !allow_mtls) return false;
    Registry registry;
    if (!load(document, configuration, registry)) return false;
    i64 now_seconds = injected_seconds;
    if (registry.has_windows && !injected_time) {
        timespec now{};
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
            now.tv_nsec >= 1000000000)
            return false;
        now_seconds = static_cast<i64>(now.tv_sec);
    }
    if (registry.has_windows && now_seconds <= 0) return false;
    if (!presented.ptr || presented.len.value() <= 0) return false;
    SensitiveDigest presented_digest;
    bool has_presented_digest = false;
    if ((method.eq(lit_str("bearer")) && registry.has_hashed_bearer) ||
        (method.eq(lit_str("header")) && registry.has_hashed_header)) {
        Str key = presented;
        if (method.eq(lit_str("bearer"))) key = bearer_token(presented);
        if (!key.ptr || !bearer_key_valid(key) || !sha256_hex(key, presented_digest.bytes))
            return false;
        has_presented_digest = true;
    }
    i64 selected = json::kNone;
    for (u32 i = 0; i < registry.credential_count; ++i) {
        const auto& credential = registry.credentials[i];
        char method_bytes[16];
        if (!method.eq(text(document, credential.method, method_bytes, sizeof(method_bytes))))
            continue;
        const bool hashed =
            credential.secret_sha256 >= 0 && credential.secret_sha256 < document.count;
        const Str kSecret =
            hashed ? text(document, credential.secret_sha256, document.scratch, 64)
                   : text(document, credential.secret, document.scratch, kMaxBearerKeyBytes);
        bool kMatch = false;
        if (hashed) {
            kMatch = has_presented_digest &&
                     rut_crypto_equal_v1(reinterpret_cast<const u8*>(presented_digest.bytes),
                                         reinterpret_cast<const u8*>(kSecret.ptr),
                                         64);
        } else if (method.eq(lit_str("basic"))) {
            kMatch = basic_matches(presented, kSecret);
        } else if (method.eq(lit_str("bearer"))) {
            kMatch = bearer_matches(presented, kSecret);
        } else if (method.eq(lit_str("mtls")) || method.eq(lit_str("header"))) {
            u32 physical_length = 0;
            kMatch = presented.len.value() == kSecret.len.value() &&
                     kSecret.len.to(&physical_length) &&
                     rut_crypto_equal_v1(reinterpret_cast<const u8*>(presented.ptr),
                                         reinterpret_cast<const u8*>(kSecret.ptr),
                                         physical_length);
        }
        // Evaluate every configured credential. Disabled entries never grant.
        const bool time_active = (!credential.not_before || now_seconds >= credential.not_before) &&
                                 (!credential.expires_at || now_seconds < credential.expires_at);
        if (kMatch && time_active && credential.enabled &&
            registry.consumers[credential.owner].enabled)
            selected = i;
    }
    if (selected == json::kNone) return false;
    const auto& credential = registry.credentials[selected];
    const auto& consumer = registry.consumers[credential.owner];
    output.text(lit_str("{\"consumerId\":"));
    output.text(document.raw(consumer.id));
    output.text(lit_str(",\"credentialId\":"));
    output.text(document.raw(credential.id));
    output.text(lit_str(",\"method\":"));
    output.text(document.raw(credential.method));
    output.text(lit_str(",\"groups\":"));
    const i64 kGroups = credential.groups >= 0 && credential.groups < document.count
                            ? credential.groups
                            : consumer.groups;
    output.text(document.raw(kGroups));
    output.put('}');
    return output.ok;
}

bool consumer_registry_authenticate(
    json::Document& document, Str configuration, Str method, Str presented, json::Writer& output) {
    return authenticate(document, configuration, method, presented, false, output);
}

bool consumer_registry_authenticate_at(json::Document& document,
                                       Str configuration,
                                       Str method,
                                       Str presented,
                                       i64 realtime_seconds,
                                       json::Writer& output) {
    return authenticate(
        document, configuration, method, presented, false, output, true, realtime_seconds);
}

bool consumer_registry_authenticate_mtls(json::Document& document,
                                         Str configuration,
                                         Str fingerprint,
                                         json::Writer& output) {
    if (!sha256_hex_format_valid(fingerprint)) return false;
    return authenticate(document, configuration, lit_str("mtls"), fingerprint, true, output);
}
bool consumer_registry_authenticate_mtls_at(json::Document& document,
                                            Str configuration,
                                            Str fingerprint,
                                            i64 realtime_seconds,
                                            json::Writer& output) {
    if (!sha256_hex_format_valid(fingerprint)) return false;
    return authenticate(document,
                        configuration,
                        lit_str("mtls"),
                        fingerprint,
                        true,
                        output,
                        true,
                        realtime_seconds);
}
namespace {
i32 field_hex(char byte) {
    if (byte >= '0' && byte <= '9') return byte - '0';
    if (byte >= 'a' && byte <= 'f') return byte - 'a' + 10;
    if (byte >= 'A' && byte <= 'F') return byte - 'A' + 10;
    return -1;
}
[[nodiscard]] bool decode_field(Str raw, char* bytes, i64 capacity, i64* length) {
    if (!length) return false;
    *length = 0;
    if (capacity < 0 || (capacity && !bytes) || (raw.len.value() && !raw.ptr)) return false;
    for (i64 i = 0; i < raw.len.value(); ++i) {
        u32 byte = byte_value(raw.ptr[i]);
        if (byte == '%') {
            if (raw.len.value() - i < 3) return false;
            const i32 high = field_hex(raw.ptr[i + 1]), low = field_hex(raw.ptr[i + 2]);
            range_int<0, 16> high_nibble, low_nibble;
            if (!high_nibble.try_set(high) || !low_nibble.try_set(low)) return false;
            byte = (high_nibble.scaled_by<16>() + low_nibble).to<u8>();
            i += 2;
        } else if (byte == '+')
            byte = ' ';
        // ASCII profile rejects controls, NUL and alternate raw delimiters.
        else if (byte == ';' || byte == '#')
            return false;
        range_int<32, 127> printable;
        if (!printable.try_set(byte) || *length == capacity) return false;
        bytes[(*length)++] = printable.to<char>();
    }
    return true;
}
}  // namespace
bool consumer_credential_name_valid(Str name) {
    if (!name.ptr || name.len.value() <= 0 || name.len.value() > 64) return false;
    for (i64 i = 0; i < name.len.value(); ++i) {
        const char byte = name.ptr[i];
        if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
              (byte >= '0' && byte <= '9') || byte == '_' || byte == '-' || byte == '.'))
            return false;
    }
    return true;
}
static bool authenticate_fields(json::Document& document,
                                Str configuration,
                                Str name,
                                Str input,
                                bool query,
                                json::Writer& output,
                                bool injected_time,
                                i64 injected_seconds) {
    if (!consumer_credential_name_valid(name) || !input.ptr || input.len.value() <= 0 ||
        input.len.value() > 4096)
        return false;
    if (query) {
        if (input.ptr[0] != '/') return false;
        i64 separator = input.len.value();
        for (i64 i = 0; i < input.len.value(); ++i) {
            const auto byte = byte_value(input.ptr[i]);
            if (byte <= 32 || byte >= 127 || byte == '#') return false;
            if (byte == '?' && separator == input.len.value()) separator = i;
        }
        if (separator == input.len.value()) return false;
        input = {input.ptr + separator + 1, input.len.value() - separator - 1};
    }
    char names[64][64]{};
    i64 lengths[64]{};
    i64 count = 0;
    char credential[512]{};
    i64 credential_length = 0;
    char remaining[4096]{};
    i64 remaining_length = 0;
    for (i64 begin = 0; begin < input.len.value();) {
        if (count == 64) return false;
        i64 end = begin, equals = input.len.value();
        while (end < input.len.value() && input.ptr[end] != '&') {
            if (input.ptr[end] == '=' && equals == input.len.value()) equals = end;
            ++end;
        }
        if (equals >= end || equals == begin || end == begin ||
            !decode_field(input.slice(begin, equals), names[count], 64, &lengths[count]) ||
            !consumer_credential_name_valid({names[count], lengths[count]}))
            return false;
        const Str current{names[count], lengths[count]};
        for (i64 n = 0; n < count; ++n)
            if (current.eq({names[n], lengths[n]})) return false;
        char decoded[4096];
        i64 decoded_length = 0;
        if (!decode_field(input.slice(equals + 1, end), decoded, sizeof(decoded), &decoded_length))
            return false;
        if (current.eq(name)) {
            range_int<1, __int128_t{sizeof(credential)} + 1> physical_length;
            if (!physical_length.try_set(decoded_length)) return false;
            __builtin_memcpy(credential, decoded, physical_length.to_u64());
            credential_length = decoded_length;
        } else {
            range_int<0, 4097> part_length, used, next;
            if (!part_length.try_set(end - begin) || !used.try_set(remaining_length)) return false;
            if (remaining_length) {
                if (!next.try_set((used + range_int<1, 2>{}).value())) return false;
                remaining[used.index()] = '&';
                used = next;
            }
            if (!next.try_set((used + part_length).value())) return false;
            __builtin_memcpy(remaining + used.index(), input.ptr + begin, part_length.to_u64());
            remaining_length = next.value();
        }
        ++count;
        if (end + 1 == input.len.value()) return false;
        begin = end + 1;
    }
    if (!credential_length || !authenticate(document,
                                            configuration,
                                            lit_str("header"),
                                            {credential, credential_length},
                                            false,
                                            output,
                                            injected_time,
                                            injected_seconds))
        return false;
    // Authentication wrote one complete identity object. Extend only on success.
    --output.len;
    output.text(lit_str(",\"remaining\":"));
    if (!json::quote({remaining, remaining_length}, output)) return false;
    output.put('}');
    return output.ok;
}

bool consumer_registry_authenticate_fields(json::Document& document,
                                           Str configuration,
                                           Str name,
                                           Str input,
                                           bool query,
                                           json::Writer& output) {
    return authenticate_fields(document, configuration, name, input, query, output, false, 0);
}

bool consumer_registry_authenticate_fields_at(json::Document& document,
                                              Str configuration,
                                              Str name,
                                              Str input,
                                              bool query,
                                              i64 realtime_seconds,
                                              json::Writer& output) {
    return authenticate_fields(
        document, configuration, name, input, query, output, true, realtime_seconds);
}
}  // namespace rut
