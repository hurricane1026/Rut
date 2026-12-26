#include "rut/runtime/consumer_registry.h"

#include "rut/runtime/auth.h"
#include "rut/runtime/consumer_file.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/shard_control.h"

#include <string.h>
#include <time.h>

namespace rut {
namespace {
thread_local const ConsumerFile* shard_consumers = nullptr;
constexpr u32 kMaxConsumers = 32;
constexpr u32 kMaxCredentials = 64;
using ConsumerCount = range_int<0, __int128_t{kMaxConsumers} + 1>;
using ConsumerSlot = range_int<0, kMaxConsumers>;
using CredentialCount = range_int<0, __int128_t{kMaxCredentials} + 1>;
using CredentialSlot = range_int<0, kMaxCredentials>;
using FullCount = range_int<0, kI64ExclusiveEnd>;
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
    char verifier_sha256[64]{};
};
struct Registry {
    Consumer consumers[kMaxConsumers]{};
    Credential credentials[kMaxCredentials]{};
    ConsumerCount consumer_count;
    CredentialCount credential_count;
    bool has_windows = false;
    bool has_hashed_keys = false;
    bool has_hashed_bearer = false;
    bool has_hashed_header = false;
    ~Registry() {
        for (CredentialSlot i;;) {
            rut_crypto_clear_v1(credentials[i.index()].verifier_sha256,
                                sizeof(credentials[i.index()].verifier_sha256));
            const auto next = i + range_constant<1>();
            if (next.value() == range_constant<kMaxCredentials>().value()) break;
            if (!i.try_set(next.value())) break;
        }
    }
};
struct SensitiveDigest {
    char bytes[64]{};
    ~SensitiveDigest() { rut_crypto_clear_v1(bytes, sizeof(bytes)); }
};
[[nodiscard]] i64 field(json::Document& doc, i64 object, Str name) {
    json::detail::NodeCursor object_node;
    if (!doc.node_cursor(object, object_node) || !object_node.has_value ||
        doc.nodes[object_node.index.index()].kind != json::Kind::Object)
        return json::kNone;
    json::detail::NodeCursor n;
    if (!doc.node_cursor(doc.nodes[object_node.index.index()].child, n)) return json::kNone;
    while (n.has_value) {
        const auto current = n.index;
        json::Writer text{doc.scratch};
        if (!doc.string(doc.nodes[current.index()].key, text)) return json::kNone;
        if (name.eq({text.data, text.len})) return current.value();
        json::detail::NodeCursor next;
        if (!doc.node_cursor(doc.nodes[current.index()].next, next)) return json::kNone;
        n = next;
    }
    return json::kNone;
}
[[nodiscard]] bool members(json::Document& doc, i64 object, i64 count) {
    json::detail::NodeCursor object_node;
    if (!doc.node_cursor(object, object_node) || !object_node.has_value ||
        doc.nodes[object_node.index.index()].kind != json::Kind::Object)
        return false;
    FullCount found;
    json::detail::NodeCursor n;
    if (!doc.node_cursor(doc.nodes[object_node.index.index()].child, n)) return false;
    while (n.has_value) {
        const auto current = n.index;
        range_int<0, INT64_MAX> body;
        if (!body.try_set(found.value())) return false;
        const auto next = body + range_constant<1>();
        if (!found.try_set(next.value())) return false;
        json::detail::NodeCursor tail;
        if (!doc.node_cursor(doc.nodes[current.index()].next, tail)) return false;
        n = tail;
    }
    return found.value() == count;
}
[[nodiscard]] FullCount key_count(json::Document& doc, i64 object, Str name) {
    json::detail::NodeCursor object_node;
    if (!doc.node_cursor(object, object_node) || !object_node.has_value ||
        doc.nodes[object_node.index.index()].kind != json::Kind::Object)
        return {};
    FullCount count;
    json::detail::NodeCursor n;
    if (!doc.node_cursor(doc.nodes[object_node.index.index()].child, n)) return {};
    while (n.has_value) {
        const auto current = n.index;
        char bytes[32];
        json::Writer key{bytes, sizeof(bytes)};
        if (!doc.string(doc.nodes[current.index()].key, key) || !key.ok) return {};
        if (name.eq({bytes, key.len})) {
            range_int<0, INT64_MAX> body;
            if (!body.try_set(count.value())) return {};
            const auto next = body + range_constant<1>();
            if (!count.try_set(next.value())) return {};
        }
        json::detail::NodeCursor next;
        if (!doc.node_cursor(doc.nodes[current.index()].next, next)) return {};
        n = next;
    }
    return count;
}
[[nodiscard]] bool credential_fields_valid(json::Document& doc, i64 object) {
    const Str required[] = {
        lit_str("id"), lit_str("consumerId"), lit_str("method"), lit_str("enabled")};
    const Str alternatives[] = {lit_str("secret"), lit_str("secretSha256")};
    const Str optional[] = {lit_str("notBefore"), lit_str("expiresAt"), lit_str("groups")};
    json::detail::NodeCursor object_node;
    if (!doc.node_cursor(object, object_node) || !object_node.has_value ||
        doc.nodes[object_node.index.index()].kind != json::Kind::Object)
        return false;
    for (Str key : required)
        if (key_count(doc, object, key) != 1) return false;
    const FullCount kSecretCount = key_count(doc, object, alternatives[0]);
    const FullCount kHashedSecretCount = key_count(doc, object, alternatives[1]);
    range_int<0, 3> secret_count;
    range_int<0, 3> hashed_secret_count;
    if (!secret_count.try_set(kSecretCount.value()) ||
        !hashed_secret_count.try_set(kHashedSecretCount.value()) ||
        (secret_count + hashed_secret_count).value() != 1)
        return false;
    for (Str key : optional)
        if (key_count(doc, object, key).value() > 1) return false;
    range_int<0, 9> known_field_count;
    json::detail::NodeCursor n;
    if (!doc.node_cursor(doc.nodes[object_node.index.index()].child, n)) return false;
    while (n.has_value) {
        const auto current = n.index;
        char bytes[32];
        json::Writer key{bytes, sizeof(bytes)};
        if (!doc.string(doc.nodes[current.index()].key, key) || !key.ok) return false;
        const Str value{bytes, key.len};
        bool known = false;
        for (Str candidate : required) known |= candidate.eq(value);
        for (Str candidate : alternatives) known |= candidate.eq(value);
        for (Str candidate : optional) known |= candidate.eq(value);
        if (!known) return false;
        const auto next = known_field_count + range_constant<1>();
        if (!known_field_count.try_set(next.value())) return false;
        json::detail::NodeCursor tail;
        if (!doc.node_cursor(doc.nodes[current.index()].next, tail)) return false;
        n = tail;
    }
    return known_field_count.value() >= 5;
}
[[nodiscard]] bool unix_seconds(json::Document& doc, i64 node, i64* output) {
    json::detail::NodeCursor node_index;
    if (!output || !doc.node_cursor(node, node_index) || !node_index.has_value ||
        doc.nodes[node_index.index.index()].kind != json::Kind::Number ||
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
    range_int<1, 129> length;
    if (!length.try_set(kText.len.value()) || length.value() > limit) return false;
    range_int<0, 129> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, 128> body;
        if (!body.try_set(cursor.value())) return false;
        if (byte_value(kText.ptr[body.index()]) < 0x21 ||
            byte_value(kText.ptr[body.index()]) > 0x7e)
            return false;
        const auto next = cursor + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }
    return true;
}
[[nodiscard]] bool same(json::Document& doc, i64 a, i64 b) {
    const Str kLeft = text(doc, a, doc.scratch, json::kMaxBytes);
    const Str kRight = text(doc, b, doc.other, json::kMaxBytes);
    return kLeft.ptr && kRight.ptr && kLeft.eq(kRight);
}
[[nodiscard]] bool enabled(json::Document& doc, i64 node, bool* value) {
    json::detail::NodeCursor node_index;
    if (!value || !doc.node_cursor(node, node_index) || !node_index.has_value ||
        doc.nodes[node_index.index.index()].kind != json::Kind::Boolean)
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
    json::detail::NodeCursor version_node, consumers_node, credentials_node;
    if (!doc.node_cursor(kVersion, version_node) || !version_node.has_value ||
        !doc.raw(kVersion).eq(lit_str("1")) || !doc.node_cursor(kConsumers, consumers_node) ||
        !consumers_node.has_value ||
        doc.nodes[consumers_node.index.index()].kind != json::Kind::Array ||
        !doc.node_cursor(kCredentials, credentials_node) || !credentials_node.has_value ||
        doc.nodes[credentials_node.index.index()].kind != json::Kind::Array)
        return false;
    json::detail::NodeCursor n;
    if (!doc.node_cursor(doc.nodes[consumers_node.index.index()].child, n)) return false;
    while (n.has_value) {
        const auto current = n.index;
        const i64 n_value = current.value();
        ConsumerSlot consumer_slot;
        if (result.consumer_count.value() == range_constant<kMaxConsumers>().value() ||
            !consumer_slot.try_set(result.consumer_count.value()) || !members(doc, n_value, 3))
            return false;
        auto& consumer = result.consumers[consumer_slot.index()];
        consumer.id = field(doc, n_value, lit_str("id"));
        consumer.groups = field(doc, n_value, lit_str("groups"));
        if (!label(doc, consumer.id, 64) ||
            !enabled(doc, field(doc, n_value, lit_str("enabled")), &consumer.enabled))
            return false;
        json::detail::NodeCursor consumer_groups;
        if (!doc.node_cursor(consumer.groups, consumer_groups) || !consumer_groups.has_value ||
            doc.nodes[consumer_groups.index.index()].kind != json::Kind::Array)
            return false;
        for (ConsumerSlot i; i.value() < result.consumer_count.value();) {
            if (same(doc, consumer.id, result.consumers[i.index()].id)) return false;
            const auto next = i + range_constant<1>();
            if (next.value() == result.consumer_count.value()) break;
            if (!i.try_set(next.value())) return false;
        }
        range_int<0, 17> groups;
        json::detail::NodeCursor group_node;
        if (!doc.node_cursor(doc.nodes[consumer_groups.index.index()].child, group_node))
            return false;
        while (group_node.has_value) {
            const auto group_index = group_node.index;
            const i64 group = group_index.value();
            const auto next_group = groups + range_constant<1>();
            if (!groups.try_set(next_group.value()) || !label(doc, group, 128)) return false;
            json::detail::NodeCursor previous_node;
            if (!doc.node_cursor(doc.nodes[consumer_groups.index.index()].child, previous_node))
                return false;
            while (previous_node.has_value && previous_node.index.value() != group) {
                const auto previous = previous_node.index;
                if (same(doc, previous.value(), group)) return false;
                json::detail::NodeCursor previous_next;
                if (!doc.node_cursor(doc.nodes[previous.index()].next, previous_next)) return false;
                previous_node = previous_next;
            }
            if (!previous_node.has_value) return false;
            json::detail::NodeCursor group_next;
            if (!doc.node_cursor(doc.nodes[group_index.index()].next, group_next)) return false;
            group_node = group_next;
        }
        const auto next_consumer = result.consumer_count + range_constant<1>();
        if (!result.consumer_count.try_set(next_consumer.value())) return false;
        json::detail::NodeCursor consumer_next;
        if (!doc.node_cursor(doc.nodes[current.index()].next, consumer_next)) return false;
        n = consumer_next;
    }
    json::detail::NodeCursor credential_node;
    if (!doc.node_cursor(doc.nodes[credentials_node.index.index()].child, credential_node))
        return false;
    while (credential_node.has_value) {
        const auto current = credential_node.index;
        result.has_hashed_keys |=
            field(doc, current.value(), lit_str("secretSha256")) != json::kNone;
        json::detail::NodeCursor next;
        if (!doc.node_cursor(doc.nodes[current.index()].next, next)) return false;
        credential_node = next;
    }
    if (!doc.node_cursor(doc.nodes[credentials_node.index.index()].child, credential_node))
        return false;
    while (credential_node.has_value) {
        const auto current = credential_node.index;
        const i64 n = current.value();
        CredentialSlot credential_slot;
        if (result.credential_count.value() == range_constant<kMaxCredentials>().value() ||
            !credential_slot.try_set(result.credential_count.value()) ||
            !credential_fields_valid(doc, n))
            return false;
        auto& credential = result.credentials[credential_slot.index()];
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
        for (ConsumerSlot i; i.value() < result.consumer_count.value();) {
            if (same(doc, kOwner, result.consumers[i.index()].id)) {
                credential.owner = i.to<decltype(credential.owner)>();
                owner_found = true;
            }
            const auto next = i + range_constant<1>();
            if (next.value() == result.consumer_count.value()) break;
            if (!i.try_set(next.value())) return false;
        }
        if (!owner_found) return false;
        if (credential.groups >= 0) {
            json::detail::NodeCursor groups_node;
            if (!doc.node_cursor(credential.groups, groups_node) || !groups_node.has_value ||
                doc.nodes[groups_node.index.index()].kind != json::Kind::Array)
                return false;
            range_int<0, 17> group_count;
            ConsumerSlot owner_slot;
            if (!owner_slot.try_set(credential.owner)) return false;
            json::detail::NodeCursor group_node;
            if (!doc.node_cursor(doc.nodes[groups_node.index.index()].child, group_node))
                return false;
            while (group_node.has_value) {
                const auto group_index = group_node.index;
                const i64 group = group_index.value();
                const auto next_group = group_count + range_constant<1>();
                if (!group_count.try_set(next_group.value()) || !label(doc, group, 128))
                    return false;
                bool owner_group = false;
                json::detail::NodeCursor owner_group_node;
                json::detail::NodeCursor owner_groups_node;
                if (!doc.node_cursor(result.consumers[owner_slot.index()].groups,
                                     owner_groups_node) ||
                    !owner_groups_node.has_value)
                    return false;
                if (!doc.node_cursor(doc.nodes[owner_groups_node.index.index()].child,
                                     owner_group_node))
                    return false;
                while (owner_group_node.has_value) {
                    const auto owner_group_index = owner_group_node.index;
                    owner_group |= same(doc, group, owner_group_index.value());
                    json::detail::NodeCursor owner_group_next;
                    if (!doc.node_cursor(doc.nodes[owner_group_index.index()].next,
                                         owner_group_next))
                        return false;
                    owner_group_node = owner_group_next;
                }
                if (!owner_group) return false;
                json::detail::NodeCursor previous_node;
                if (!doc.node_cursor(doc.nodes[groups_node.index.index()].child, previous_node))
                    return false;
                while (previous_node.has_value && previous_node.index.value() != group) {
                    const auto previous = previous_node.index;
                    if (same(doc, previous.value(), group)) return false;
                    json::detail::NodeCursor previous_next;
                    if (!doc.node_cursor(doc.nodes[previous.index()].next, previous_next))
                        return false;
                    previous_node = previous_next;
                }
                if (!previous_node.has_value) return false;
                json::detail::NodeCursor group_next;
                if (!doc.node_cursor(doc.nodes[group_index.index()].next, group_next)) return false;
                group_node = group_next;
            }
        }
        char method_bytes[16];
        const Str kMethod = text(doc, credential.method, method_bytes, sizeof(method_bytes));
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
                                                     : true)))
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
        for (CredentialSlot i; i.value() < result.credential_count.value();) {
            const auto& previous = result.credentials[i.index()];
            if (same(doc, previous.id, credential.id)) return false;
            if (same(doc, previous.method, credential.method)) {
                const bool previous_hashed =
                    previous.secret_sha256 >= 0 && previous.secret_sha256 < doc.count;
                const bool duplicate =
                    hashed == previous_hashed
                        ? (hashed ? same(doc, credential.secret_sha256, previous.secret_sha256)
                                  : same(doc, credential.secret, previous.secret))
                        : rut_crypto_equal_v1(
                              reinterpret_cast<const u8*>(credential.verifier_sha256),
                              reinterpret_cast<const u8*>(previous.verifier_sha256),
                              sizeof(credential.verifier_sha256));
                if (duplicate) return false;
            }
            const auto next = i + range_constant<1>();
            if (next.value() == result.credential_count.value()) break;
            if (!i.try_set(next.value())) return false;
        }
        const auto next_credential = result.credential_count + range_constant<1>();
        if (!result.credential_count.try_set(next_credential.value())) return false;
        json::detail::NodeCursor next;
        if (!doc.node_cursor(doc.nodes[current.index()].next, next)) return false;
        credential_node = next;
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

bool consumer_registry_valid(json::Document& document, Str configuration) {
    Registry registry;
    return load(document, configuration, registry);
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
        now_seconds = range_int{now.tv_sec}.value();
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
    for (CredentialSlot i; i.value() < registry.credential_count.value();) {
        const auto& credential = registry.credentials[i.index()];
        ConsumerSlot owner_slot;
        if (!owner_slot.try_set(credential.owner)) return false;
        char method_bytes[16];
        if (!method.eq(text(document, credential.method, method_bytes, sizeof(method_bytes)))) {
            const auto next = i + range_constant<1>();
            if (next.value() == registry.credential_count.value()) break;
            if (!i.try_set(next.value())) return false;
            continue;
        }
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
            registry.consumers[owner_slot.index()].enabled)
            selected = i.to<i64>();
        const auto next = i + range_constant<1>();
        if (next.value() == registry.credential_count.value()) break;
        if (!i.try_set(next.value())) return false;
    }
    if (selected == json::kNone) return false;
    CredentialSlot selected_slot;
    if (!selected_slot.try_set(selected)) return false;
    const auto& credential = registry.credentials[selected_slot.index()];
    ConsumerSlot owner_slot;
    if (!owner_slot.try_set(credential.owner)) return false;
    const auto& consumer = registry.consumers[owner_slot.index()];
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
    if (byte >= '0' && byte <= '9') return (range_int{byte} - range_constant<'0'>()).to<int>();
    if (byte >= 'a' && byte <= 'f')
        return (range_int{byte} - range_constant<'a'>() + range_constant<10>()).to<int>();
    if (byte >= 'A' && byte <= 'F')
        return (range_int{byte} - range_constant<'A'>() + range_constant<10>()).to<int>();
    return -1;
}
template <size_t Capacity>
[[nodiscard]] bool decode_field(Str raw, char (&bytes)[Capacity], i64* length) {
    static_assert(Capacity > 0 && Capacity <= 4096);
    if (!length) return false;
    *length = 0;
    if (raw.len.value() > 4096 || (raw.len.value() && !raw.ptr)) return false;
    range_int<0, 4097> raw_length;
    if (!raw_length.try_set(raw.len.value())) return false;
    range_int<0, 4097> input;
    range_int<0, Capacity + 1> output;
    constexpr auto kOne = range_constant<1>();
    while (input < raw_length.value()) {
        range_int<0, 4096> body;
        if (!body.try_set(input.value())) return false;
        auto byte = byte_value(raw.ptr[body.index()]);
        bool encoded = false;
        if (byte == '%') {
            encoded = true;
            if ((raw_length - input).value() < 3) return false;
            using Triplet = range_int<0, 4094>;
            Triplet triplet;
            if (!triplet.try_set(body.value())) return false;
            const auto high_index = triplet + kOne;
            const auto low_index = high_index + kOne;
            const auto high = field_hex(raw.ptr[high_index.index()]);
            const auto low = field_hex(raw.ptr[low_index.index()]);
            range_int<0, 16> high_nibble, low_nibble;
            if (!high_nibble.try_set(high) || !low_nibble.try_set(low)) return false;
            byte = (high_nibble.scaled_by<16>() + low_nibble).to<u8>();
            if (!input.try_set((low_index + kOne).value())) return false;
        } else if (byte == '+')
            byte = ' ';
        // ASCII profile rejects controls, NUL and alternate raw delimiters.
        else if (byte == ';' || byte == '#')
            return false;
        range_int<32, 127> printable;
        if (!printable.try_set(byte)) return false;
        range_int<0, Capacity> slot;
        if (!slot.try_set(output.value())) return false;
        bytes[slot.index()] = printable.to<char>();
        if (!output.try_set((slot + kOne).value())) return false;
        if (!encoded) {
            if (!input.try_set((body + kOne).value())) return false;
        }
    }
    *length = output.value();
    return true;
}
}  // namespace
bool consumer_credential_name_valid(Str name) {
    if (!name.ptr || name.len.value() <= 0 || name.len.value() > 64) return false;
    range_int<0, 65> length;
    if (!length.try_set(name.len.value())) return false;
    range_int<0, 65> cursor;
    while (cursor < length.value()) {
        range_int<0, 64> body;
        if (!body.try_set(cursor.value())) return false;
        const char byte = name.ptr[body.index()];
        if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
              (byte >= '0' && byte <= '9') || byte == '_' || byte == '-' || byte == '.'))
            return false;
        if (!cursor.try_set((body + range_constant<1>()).value())) return false;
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
    using Cursor = range_int<0, 4097>;
    using BodyCursor = range_int<0, 4096>;
    constexpr auto kOne = range_constant<1>();
    Cursor input_length;
    if (!input_length.try_set(input.len.value())) return false;
    if (query) {
        if (input.ptr[0] != '/') return false;
        Cursor separator = input_length;
        Cursor cursor;
        while (cursor.value() < input_length.value()) {
            BodyCursor body;
            if (!body.try_set(cursor.value())) return false;
            const auto byte = byte_value(input.ptr[body.index()]);
            if (byte <= 32 || byte >= 127 || byte == '#') return false;
            if (byte == '?' && separator.value() == input_length.value()) separator = body;
            const auto next_cursor = body + kOne;
            if (next_cursor.value() == input_length.value()) break;
            if (!cursor.try_set(next_cursor.value())) return false;
        }
        if (separator.value() == input_length.value()) return false;
        BodyCursor separator_body;
        if (!separator_body.try_set(separator.value())) return false;
        const auto query_start = separator_body + kOne;
        Cursor query_length;
        if (!query_length.try_set((input_length - query_start).value())) return false;
        BodyCursor query_body;
        const char* query_data = query_body.try_set(query_start.value())
                                     ? input.ptr + query_body.index()
                                     : input.ptr + query_start.index();
        input = {query_data, query_length.value()};
        input_length = query_length;
    }
    char names[64][64]{};
    i64 lengths[64]{};
    using FieldCount = range_int<0, 65>;
    using FieldSlot = range_int<0, 64>;
    FieldCount count;
    char credential[512]{};
    i64 credential_length = 0;
    char remaining[4096]{};
    i64 remaining_length = 0;
    Cursor begin;
    while (begin.value() < input_length.value()) {
        if (count.value() == 64) return false;
        FieldSlot count_index;
        if (!count_index.try_set(count.value())) return false;
        Cursor end = begin;
        Cursor equals = input_length;
        while (end.value() < input_length.value()) {
            BodyCursor body;
            if (!body.try_set(end.value())) return false;
            if (input.ptr[body.index()] == '&') break;
            if (input.ptr[body.index()] == '=' && equals.value() == input_length.value())
                equals = end;
            if (!end.try_set((body + kOne).value())) return false;
        }
        if (equals.value() >= end.value() || equals.value() == begin.value() ||
            end.value() == begin.value() ||
            !decode_field(input.slice(begin.value(), equals.value()),
                          names[count_index.index()],
                          &lengths[count_index.index()]) ||
            !consumer_credential_name_valid(
                {names[count_index.index()], lengths[count_index.index()]}))
            return false;
        const Str current{names[count_index.index()], lengths[count_index.index()]};
        range_int<0, 64> previous;
        while (previous.value() < count.value()) {
            const auto previous_index = previous;
            if (current.eq({names[previous_index.index()], lengths[previous_index.index()]}))
                return false;
            if (!previous.try_set((previous + kOne).value())) return false;
        }
        char decoded[4096];
        i64 decoded_length = 0;
        BodyCursor equals_body;
        if (!equals_body.try_set(equals.value())) return false;
        const auto value_start = equals_body + kOne;
        if (!decode_field(input.slice(value_start.value(), end.value()), decoded, &decoded_length))
            return false;
        if (current.eq(name)) {
            range_int<1, __int128_t{sizeof(credential)} + 1> physical_length;
            if (!physical_length.try_set(decoded_length)) return false;
            __builtin_memcpy(credential, decoded, physical_length.to_u64());
            credential_length = decoded_length;
        } else {
            range_int<1, 4097> part_length;
            Cursor used, next;
            if (!part_length.try_set((end - begin).value()) || !used.try_set(remaining_length))
                return false;
            if (remaining_length) {
                if (!next.try_set((used + range_int<1, 2>{}).value())) return false;
                BodyCursor used_body;
                if (!used_body.try_set(used.value())) return false;
                remaining[used_body.index()] = '&';
                used = next;
            }
            BodyCursor destination, source;
            if (!next.try_set((used + part_length).value()) || !destination.try_set(used.value()) ||
                !source.try_set(begin.value()))
                return false;
            __builtin_memcpy(
                remaining + destination.index(), input.ptr + source.index(), part_length.to_u64());
            remaining_length = next.value();
        }
        if (!count.try_set((count + kOne).value())) return false;
        if (end.value() == input_length.value()) break;
        BodyCursor end_body;
        if (!end_body.try_set(end.value())) return false;
        const auto next_begin = end_body + kOne;
        if (next_begin.value() == input_length.value() || !begin.try_set(next_begin.value()))
            return false;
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
    range_int<1, kI64ExclusiveEnd> output_length;
    if (!output_length.try_set(output.len)) return false;
    const auto shortened = output_length - kOne;
    output.len = shortened.value();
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
