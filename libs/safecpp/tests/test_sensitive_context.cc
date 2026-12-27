#include "safecpp/sensitive_context.h"

#include <stdio.h>
#include <stdlib.h>

using namespace safecpp;

namespace {

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        ::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ::exit(1);
    }
}

#define EXPECT(expr) expect((expr), #expr, __LINE__)

struct AuthorizationTag {};

void test_reuse_keys() {
    origin_authority api_origin{2, 0x1111222233334444ULL, 443};
    origin_authority other_origin{2, 0x9999888877776666ULL, 443};
    identity_digest alice, bob;
    policy_digest strict_tls, relaxed_tls;
    EXPECT(identity_digest::try_from(0xA11CEULL, &alice));
    EXPECT(identity_digest::try_from(0xB0BULL, &bob));
    EXPECT(policy_digest::try_from(100, &strict_tls));
    EXPECT(policy_digest::try_from(200, &relaxed_tls));

    reuse_key pooled_alice, req_alice, req_bob, req_other_policy, req_other_host, req_unverified;
    EXPECT(reuse_key::try_make(api_origin, alice, strict_tls, true, &pooled_alice));
    EXPECT(reuse_key::try_make(api_origin, alice, strict_tls, true, &req_alice));
    EXPECT(reuse_key::try_make(api_origin, bob, strict_tls, true, &req_bob));
    EXPECT(reuse_key::try_make(api_origin, alice, relaxed_tls, true, &req_other_policy));
    EXPECT(reuse_key::try_make(other_origin, alice, strict_tls, true, &req_other_host));
    EXPECT(reuse_key::try_make(api_origin, alice, strict_tls, false, &req_unverified));

    // Exact destination + credential identity + policy + verification match succeeds.
    EXPECT(try_reuse_connection(pooled_alice, req_alice));
    // Credential change (CVE-2026-3784) must fail closed!
    EXPECT(!try_reuse_connection(pooled_alice, req_bob));
    // TLS verification policy change (CVE-2024-0853) must fail closed!
    EXPECT(!try_reuse_connection(pooled_alice, req_other_policy));
    EXPECT(!try_reuse_connection(pooled_alice, req_unverified));
    // Destination change must fail closed!
    EXPECT(!try_reuse_connection(pooled_alice, req_other_host));
    // Invalid key must fail closed!
    EXPECT(!try_reuse_connection(reuse_key{}, req_alice));
}

void test_destination_aware_forwarding_and_redaction() {
    origin_authority orig{2, 0xAAAABBBBULL, 443};
    origin_authority redirect{2, 0xCCCCDDDDULL, 443};
    const u8 token[] = {'B', 'e', 'a', 'r', 'e', 'r', ' ', 'X'};
    sensitive_value<AuthorizationTag> auth(token);

    // Redaction never exposes secret bytes.
    redacted_log_view log = auth.redact();
    EXPECT(log.text[0] == '[' && log.original_size == sizeof(token));

    const u8* out_ptr = nullptr;
    size_t out_len = 0;

    // Same-origin forwarding succeeds.
    EXPECT(auth.try_forward(orig, orig, forward_policy::SameOriginOnly, &out_ptr, &out_len) ==
           forward_outcome::Forwarded);
    EXPECT(out_ptr == token && out_len == sizeof(token));

    // Cross-origin redirect denied under SameOriginOnly (CVE-2018-1000007).
    EXPECT(auth.try_forward(orig, redirect, forward_policy::SameOriginOnly, &out_ptr, &out_len) ==
           forward_outcome::Denied);
    EXPECT(out_ptr == nullptr && out_len == 0);

    // Cross-origin redirect stripped under StripOnRedirect.
    EXPECT(auth.try_forward(orig, redirect, forward_policy::StripOnRedirect, &out_ptr, &out_len) ==
           forward_outcome::Stripped);
    EXPECT(out_ptr == nullptr && out_len == 0);

    // Cross-origin redirect allowed only with ExplicitCrossOriginAllow.
    EXPECT(auth.try_forward(orig, redirect, forward_policy::ExplicitCrossOriginAllow, &out_ptr,
                            &out_len) == forward_outcome::Forwarded);
    EXPECT(out_ptr == token && out_len == sizeof(token));
}

void test_secret_buffer_wipe() {
    u8 raw[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    explicit_zero(raw, sizeof(raw));
    for (u8 b : raw) EXPECT(b == 0);

    secret_buffer<16> buf;
    const u8 key[] = {'s', 'e', 'c', 'r', 'e', 't'};
    EXPECT(buf.try_assign(key, sizeof(key)));
    EXPECT(buf.size() == sizeof(key));
    EXPECT(buf.redact().original_size == sizeof(key));

    // Self-aliasing slices obtained via as_sensitive().try_forward() must preserve
    // source bytes and zero the unused tail.
    origin_authority origin{2, 0x1111ULL, 443};
    const u8* secret_ptr = nullptr;
    size_t secret_len = 0;
    EXPECT(buf.as_sensitive<AuthorizationTag>().try_forward(
               origin, origin, forward_policy::SameOriginOnly, &secret_ptr, &secret_len) ==
           forward_outcome::Forwarded);
    EXPECT(secret_ptr != nullptr && secret_len == sizeof(key));

    // Full self-alias.
    EXPECT(buf.try_assign(secret_ptr, secret_len));
    EXPECT(buf.size() == 6);
    EXPECT(secret_ptr[0] == 's' && secret_ptr[5] == 't');
    for (size_t i = 6; i < 16; ++i) EXPECT(secret_ptr[i] == 0);

    // Suffix slice ("cret").
    EXPECT(buf.try_assign(secret_ptr + 2, 4));
    EXPECT(buf.size() == 4);
    EXPECT(secret_ptr[0] == 'c' && secret_ptr[1] == 'r' && secret_ptr[2] == 'e' &&
           secret_ptr[3] == 't');
    for (size_t i = 4; i < 16; ++i) EXPECT(secret_ptr[i] == 0);

    // Interior slice ("re").
    EXPECT(buf.try_assign(secret_ptr + 1, 2));
    EXPECT(buf.size() == 2);
    EXPECT(secret_ptr[0] == 'r' && secret_ptr[1] == 'e');
    for (size_t i = 2; i < 16; ++i) EXPECT(secret_ptr[i] == 0);

    // Prefix slice ("r").
    EXPECT(buf.try_assign(secret_ptr, 1));
    EXPECT(buf.size() == 1);
    EXPECT(secret_ptr[0] == 'r');
    for (size_t i = 1; i < 16; ++i) EXPECT(secret_ptr[i] == 0);

    // Over-capacity or null non-empty input must fail without modifying buffer.
    EXPECT(!buf.try_assign(nullptr, 1));
    EXPECT(!buf.try_assign(key, 17));
    EXPECT(buf.size() == 1 && secret_ptr[0] == 'r');

    // Zero-length aliased slice clears the entire buffer.
    EXPECT(buf.try_assign(secret_ptr, 0));
    EXPECT(buf.size() == 0);
    for (size_t i = 0; i < 16; ++i) EXPECT(secret_ptr[i] == 0);

    buf.wipe();
    EXPECT(buf.size() == 0);
}

void test_origin_and_digest_edge_cases() {
    // Missing scheme, host_hash, or port makes origin invalid.
    EXPECT(!(origin_authority{0, 1, 443}).is_valid());
    EXPECT(!(origin_authority{2, 0, 443}).is_valid());
    EXPECT(!(origin_authority{2, 1, 0}).is_valid());

    // Port or scheme differences must not match same_origin.
    origin_authority http80{1, 0xABCDULL, 80};
    origin_authority https80{2, 0xABCDULL, 80};
    origin_authority https443{2, 0xABCDULL, 443};
    EXPECT(!http80.same_origin(https80));
    EXPECT(!https80.same_origin(https443));

    // Zero or null-out digest creation must fail closed.
    identity_digest id{};
    policy_digest pol{};
    EXPECT(!identity_digest::try_from(0, &id));
    EXPECT(!identity_digest::try_from(1, nullptr));
    EXPECT(!policy_digest::try_from(0, &pol));
    EXPECT(!policy_digest::try_from(1, nullptr));

    // Null output pointers on try_forward must fail closed.
    const u8 tok[] = {'a', 'b'};
    sensitive_value<AuthorizationTag> sv(tok);
    const u8* out_p = nullptr;
    size_t out_n = 0;
    EXPECT(sv.try_forward(https443, https443, forward_policy::SameOriginOnly, nullptr, &out_n) ==
           forward_outcome::Denied);
    EXPECT(sv.try_forward(https443, https443, forward_policy::SameOriginOnly, &out_p, nullptr) ==
           forward_outcome::Denied);
    EXPECT(sv.try_forward(origin_authority{}, https443, forward_policy::ExplicitCrossOriginAllow,
                          &out_p, &out_n) == forward_outcome::Denied);
}

}  // namespace

int main() {
    test_reuse_keys();
    test_destination_aware_forwarding_and_redaction();
    test_secret_buffer_wipe();
    test_origin_and_digest_edge_cases();
    return 0;
}
