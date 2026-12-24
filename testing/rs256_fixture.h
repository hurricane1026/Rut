#pragma once

#include "rut/runtime/hash.h"
#include "token_fixture_encoding.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

namespace rut::test {
// Generated test-only signing material, never installed in runtime configuration.
struct Rs256Fixture {
    RSA* key = nullptr;
    char policy_bytes[4096]{};
    Str policy{};
    ~Rs256Fixture() { RSA_free(key); }
    bool init() {
        BIGNUM* exponent = BN_new();
        key = RSA_new();
        const bool generated = exponent && key && BN_set_word(exponent, 65537) &&
                               RSA_generate_key_ex(key, 2048, exponent, nullptr);
        BN_free(exponent);
        if (!generated) return false;
        const BIGNUM* modulus = nullptr;
        RSA_get0_key(key, &modulus, nullptr, nullptr);
        unsigned char bytes[512];
        const int size = BN_bn2bin(modulus, bytes);
        if (size <= 0 || size > sizeof(bytes)) return false;
        json::Writer out{policy_bytes, sizeof(policy_bytes)};
        out.text(lit_str(
            R"({"issuer":"issuer","audience":"gateway","kids":["current"],"jwks":{"keys":[{"kid":"current","kty":"RSA","alg":"RS256","e":"AQAB","n":")"));
        write_fixture_base64url(out, {reinterpret_cast<const char*>(bytes), size});
        out.text(lit_str(R"("}]}})"));
        policy = {policy_bytes, out.len};
        return out.ok;
    }
    template <size_t Capacity>
    Str sign(Str header, Str claims, char (&output)[Capacity]) const {
        json::Writer token{output, Capacity};
        write_fixture_base64url(token, header);
        token.put('.');
        write_fixture_base64url(token, claims);
        if (!token.ok) return {};
        u8 digest[32];
        u32 digest_length = 0;
        if (!hash_digest(
                HashAlgorithm::Sha256, {output, token.len}, {}, false, digest, 32, digest_length))
            return {};
        unsigned char signature[512];
        unsigned int signature_length = 0;
        if (!RSA_sign(NID_sha256, digest, 32, signature, &signature_length, key)) return {};
        token.put('.');
        write_fixture_base64url(token,
                                {reinterpret_cast<const char*>(signature), signature_length});
        return token.ok ? Str{output, token.len} : Str{};
    }
    static constexpr Str header = lit_str(R"({"alg":"RS256","kid":"current"})");
    static constexpr Str access_header =
        lit_str(R"({"alg":"RS256","kid":"current","typ":"at+jwt"})");
    static constexpr Str unapproved_access_header =
        lit_str(R"({"alg":"RS256","kid":"unapproved","typ":"at+jwt"})");
    static constexpr Str wrong_type_access_header =
        lit_str(R"({"alg":"RS256","kid":"current","typ":"JWT"})");
    static constexpr Str claims = lit_str(
        R"({"sub":"alice","iss":"issuer","aud":"gateway","exp":4102444800,"scope":"read write"})");
};
}  // namespace rut::test
