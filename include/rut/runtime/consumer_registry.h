#pragma once

#include "rut/runtime/json.h"

namespace rut {
[[nodiscard]] inline bool consumer_live_reference(Str value) {
    return value.eq(lit_str("@live"));
}
// Borrowed only for the synchronous verifier. No registry views escape to handlers.
[[nodiscard]] Str resolve_consumer_config(Str value);

// Entries borrow from one immutable file and its associated decoded storage.
// Build on the control thread before publishing to serving shards.
struct ConsumerSigningIndex {
    struct Entry {
        Str key_id, secret, owner_json, id_json, method_json, groups_json;
        i64 not_before = 0;
        i64 expires_at = 0;
        bool webhook = false;
        bool enabled = false;
    };
    static constexpr i64 kLimit = 8;
    Entry entries[kLimit]{};
    i64 count = 0;
    char decoded[json::kMaxBytes]{};
    ConsumerSigningIndex() = default;
    ConsumerSigningIndex(const ConsumerSigningIndex&) = delete;
    [[nodiscard]] ConsumerSigningIndex& operator=(const ConsumerSigningIndex&) = delete;
    ~ConsumerSigningIndex();
    void clear();
};

struct ConsumerSignedPost {
    Str target, authorization, date, digest, body;
    Str webhook_id, webhook_timestamp, webhook_signature;
    bool webhook = false;
};
[[nodiscard]] bool prepare_consumer_signers(json::Document& document,
                                            Str configuration,
                                            ConsumerSigningIndex& index);
[[nodiscard]] bool consumer_authenticate_signed_post(json::Document& document,
                                                     Str configuration,
                                                     const ConsumerSignedPost& request,
                                                     json::Writer& output);

// Configuration-owned, bounded registry snapshot. Parsing retains no input views
// outside this call. Output contains only identity and groups, never secrets.
struct ConsumerCounts {
    i64 consumers = 0;
    i64 credentials = 0;
};
[[nodiscard]] bool consumer_registry_counts(Str configuration, ConsumerCounts& counts);
bool consumer_registry_valid(json::Document& document, Str configuration);
bool consumer_registry_authenticate(
    json::Document& document, Str configuration, Str method, Str presented, json::Writer& output);
// Trusted native callers may provide a Unix-seconds sample. Rut and request
// authentication paths use the OS realtime clock through the wrappers below.
bool consumer_registry_authenticate_at(json::Document& document,
                                       Str configuration,
                                       Str method,
                                       Str presented,
                                       i64 realtime_seconds,
                                       json::Writer& output);
// Uses only the verified TLS client fingerprint supplied by the request runtime.
bool consumer_registry_authenticate_mtls(json::Document& document,
                                         Str configuration,
                                         Str fingerprint,
                                         json::Writer& output);
bool consumer_registry_authenticate_mtls_at(json::Document& document,
                                            Str configuration,
                                            Str fingerprint,
                                            i64 realtime_seconds,
                                            json::Writer& output);
// Explicit, single-source URL-encoded credentials. Output adds only sanitized
// remaining fields, never the credential. Query input is an origin-form target.
bool consumer_credential_name_valid(Str name);
bool consumer_registry_authenticate_fields(json::Document& document,
                                           Str configuration,
                                           Str name,
                                           Str input,
                                           bool query,
                                           json::Writer& output);
bool consumer_registry_authenticate_fields_at(json::Document& document,
                                              Str configuration,
                                              Str name,
                                              Str input,
                                              bool query,
                                              i64 realtime_seconds,
                                              json::Writer& output);
}  // namespace rut
