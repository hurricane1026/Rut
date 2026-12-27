#include "safecpp/validated_view.h"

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

struct HttpPathTag {};
struct AdminPolicyTag {};

void test_validation_pipeline_and_version_binding() {
    input_version ver = input_version::initial();
    policy_epoch pol = policy_epoch::initial();
    const u8 path_bytes[] = {'/', 'a', 'd', 'm', 'i', 'n'};

    raw_view<HttpPathTag> raw(path_bytes, ver);
    EXPECT(raw.is_valid() && raw.size() == 6);

    parsed_view<HttpPathTag> parsed;
    EXPECT(try_parse_view(
        raw,
        [](const u8* data, size_t len, const u8** out_p, size_t* out_n) noexcept {
            if (len == 0 || data[0] != '/') return false;
            *out_p = data;
            *out_n = len;
            return true;
        },
        &parsed));

    normalized_view<HttpPathTag> normalized;
    EXPECT(try_normalize_view(
        parsed, ver,
        [](const u8* data, size_t len, const u8** out_p, size_t* out_n) noexcept {
            // Reject un-normalized ".." segments.
            for (size_t i = 0; i + 1 < len; ++i)
                if (data[i] == '.' && data[i + 1] == '.') return false;
            *out_p = data;
            *out_n = len;
            return true;
        },
        &normalized));

    authorized_view<HttpPathTag, AdminPolicyTag> auth;
    const bool authorized = try_authorize_view<HttpPathTag, AdminPolicyTag>(
        normalized, ver, pol,
        [](const u8* data, size_t len) noexcept { return len == 6 && data[1] == 'a'; },
        &auth);
    EXPECT(authorized);

    const u8* ptr = nullptr;
    size_t len = 0;
    EXPECT(auth.try_bytes(ver, pol, &ptr, &len) && ptr == path_bytes && len == 6);

    // Mutating the input bumps input_version: prior authorized_view MUST fail closed!
    input_version mutated = ver;
    EXPECT(mutated.try_bump());
    EXPECT(!auth.try_bytes(mutated, pol, &ptr, &len));

    // Rotating the policy bumps policy_epoch: prior authorized_view MUST fail closed!
    policy_epoch rotated = pol;
    EXPECT(rotated.try_bump());
    EXPECT(!auth.try_bytes(ver, rotated, &ptr, &len));
}

void test_continuation_across_suspension() {
    struct HandshakeDecision {
        u32 upstream_id;
        bool use_tls;
    };

    input_version ver = input_version::initial();
    policy_epoch pol = policy_epoch::initial();

    // Resume succeeds when version and policy remain unchanged across suspension.
    {
        auto cont = suspend_decision(HandshakeDecision{7, true}, ver, pol);
        HandshakeDecision resumed{};
        EXPECT(cont.try_resume(ver, pol, &resumed));
        EXPECT(resumed.upstream_id == 7 && resumed.use_tls);
    }

    // Resume fails closed if input version changed during suspension.
    {
        auto cont = suspend_decision(HandshakeDecision{9, false}, ver, pol);
        input_version changed = ver;
        EXPECT(changed.try_bump());
        HandshakeDecision resumed{0, true};
        EXPECT(!cont.try_resume(changed, pol, &resumed));
        EXPECT(resumed.upstream_id == 0 && resumed.use_tls);
    }

    // Explicit cancel satisfies linear typestate on abort paths.
    {
        auto cont = suspend_decision(HandshakeDecision{11, true}, ver, pol);
        cont.cancel();
    }
}

void test_version_and_epoch_boundaries() {
    // Zero is invalid for both input_version and policy_epoch.
    input_version v{};
    policy_epoch e{};
    EXPECT(!v.is_valid() && !e.is_valid());
    EXPECT(!input_version::try_from(0, &v));
    EXPECT(!policy_epoch::try_from(0, &e));
    EXPECT(!input_version::try_from(1, nullptr));
    EXPECT(!policy_epoch::try_from(1, nullptr));
    EXPECT(!v.try_bump() && !e.try_bump());

    // Saturation at UINT64_MAX must fail closed without wrapping to 0.
    input_version vmax{};
    policy_epoch emax{};
    EXPECT(input_version::try_from(UINT64_MAX, &vmax));
    EXPECT(policy_epoch::try_from(UINT64_MAX, &emax));
    EXPECT(!vmax.try_bump() && vmax.raw() == UINT64_MAX);
    EXPECT(!emax.try_bump() && emax.raw() == UINT64_MAX);

    // Null output pointers fail closed cleanly.
    const u8 path[] = {'/', 'o', 'k'};
    raw_view<HttpPathTag> raw(path, input_version::initial());
    EXPECT(!try_parse_view(
        raw,
        [](const u8* d, size_t n, const u8** out_p, size_t* out_n) noexcept {
            *out_p = d;
            *out_n = n;
            return true;
        },
        static_cast<parsed_view<HttpPathTag>*>(nullptr)));
}

}  // namespace

int main() {
    test_validation_pipeline_and_version_binding();
    test_continuation_across_suspension();
    test_version_and_epoch_boundaries();
    return 0;
}
