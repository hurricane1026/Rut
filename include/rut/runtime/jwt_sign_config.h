#pragma once

#include "rut/runtime/jwt_rs256_issue.h"

namespace rut {
// Trusted compile/start-time policy. parse performs only bounded JSON work;
// validate_source additionally imports public keys and is cold-path only.
struct JwtSignConfig {
    char issuer[1024]{};
    char audience[1024]{};
    char kid[128]{};
    char scope[1024]{};
    char source[8192]{};
    i64 issuer_len = 0, audience_len = 0, kid_len = 0, scope_len = 0, source_len = 0;
    i64 ttl = 0;
    [[nodiscard]] bool parse(Str configuration, bool reissue, bool validate_source);
    [[nodiscard]] JwtRs256IssuePolicy policy() const {
        return {{issuer, issuer_len},
                {audience, audience_len},
                {kid, kid_len},
                {scope, scope_len},
                ttl};
    }
    [[nodiscard]] Str source_policy() const { return {source, source_len}; }
};
}  // namespace rut
