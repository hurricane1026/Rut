#include "rut/runtime/jwe_nested.h"

#include "rut/runtime/json.h"
#include "rut/runtime/jwe_gcm.h"
#include "rut/runtime/jwt_rs256.h"
#include "rut/runtime/public_key.h"

#include <openssl/crypto.h>

namespace rut {
namespace {
constexpr i64 kMaxToken = 35000;
struct Workspace {
    json::Document doc;
    char header[1024]{};
    char ciphertext[JweGcmDecryptor::kMaxCiphertext]{};
    char plaintext[JweGcmDecryptor::kMaxCiphertext]{};
    char claims[json::kMaxBytes]{};
    char iv[12]{};
    char tag[16]{};
    ~Workspace() { OPENSSL_cleanse(this, sizeof(*this)); }
};

// Strict RFC 4648 base64url, no padding and no nonzero discarded tail bits.
[[nodiscard]] bool decode(Str input, char* output, i64 capacity, i64* length) {
    if (!length) return false;
    *length = 0;
    if (!input.ptr || input.len.value() <= 0 || input.len.value() > kMaxToken ||
        input.len.value() % 4 == 1 || !output || capacity < 0)
        return false;
    i64 acc = 0;
    i64 bits = 0;
    for (i64 i = 0; i < input.len.value(); ++i) {
        const i64 c = range_int{byte_value(input.ptr[i])}.value();
        i64 v = -1;
        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= 'a' && c <= 'z')
            v = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            v = c - '0' + 52;
        else if (c == '-')
            v = 62;
        else if (c == '_')
            v = 63;
        if (v < 0) return false;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (*length == capacity) return false;
            range_int<0, 256> octet;
            if (!octet.try_set((acc >> bits) & 255)) return false;
            const auto value = octet.to<u8>();
            __builtin_memcpy(&output[*length], &value, 1);
            ++*length;
            acc &= (1L << bits) - 1;
        }
    }
    return acc == 0;
}

[[nodiscard]] bool header_valid(json::Document& doc, Str input) {
    if (!doc.parse(input) || doc.nodes[0].kind != json::Kind::Object) return false;
    bool alg = false;
    bool enc = false;
    bool cty = false;
    for (i64 node = doc.nodes[0].child; node != json::kNone; node = doc.nodes[node].next) {
        json::Writer name{doc.scratch};
        if (!doc.string(doc.nodes[node].key, name) || doc.nodes[node].kind != json::Kind::String)
            return false;
        json::Writer value{doc.other};
        if (!doc.string(node, value)) return false;
        const Str k{doc.scratch, name.len};
        const Str v{doc.other, value.len};
        if (k.eq(lit_str("alg")) && !alg && v.eq(lit_str("dir")))
            alg = true;
        else if (k.eq(lit_str("enc")) && !enc && v.eq(lit_str("A256GCM")))
            enc = true;
        else if (k.eq(lit_str("cty")) && !cty && v.eq(lit_str("JWT")))
            cty = true;
        else
            return false;
    }
    return alg && enc && cty;
}

[[nodiscard]] bool copy_subject(json::Document& doc, char* subject, i64 capacity, i64* length) {
    for (i64 node = doc.nodes[0].child; node != json::kNone; node = doc.nodes[node].next) {
        json::Writer name{doc.scratch};
        if (!doc.string(doc.nodes[node].key, name)) return false;
        if (!Str{doc.scratch, name.len}.eq(lit_str("sub"))) continue;
        json::Writer value{doc.other};
        if (!doc.string(node, value) || value.len <= 0 || value.len > capacity) return false;
        for (i64 i = 0; i < value.len; ++i) subject[i] = doc.other[i];
        *length = value.len;
        return true;
    }
    return false;
}
}  // namespace

bool jwe_nested_identity(JweGcmDecryptor& cipher,
                         Rs256VerifierSet& keys,
                         Str token,
                         Str issuer,
                         Str audience,
                         i64 unix_seconds,
                         char* subject,
                         i64 capacity,
                         i64* length) {
    if (!length) return false;
    *length = 0;
    if (!cipher.valid() || !keys.valid() || !token.ptr || token.len.value() > kMaxToken ||
        !subject || capacity <= 0 || unix_seconds <= 0)
        return false;
    i64 dots[4]{};
    i64 count = 0;
    for (i64 i = 0; i < token.len.value(); ++i) {
        if (token.ptr[i] != '.') continue;
        if (count == 4) return false;
        dots[count++] = i;
    }
    if (count != 4 || dots[0] == 0 || dots[1] != dots[0] + 1 || dots[2] <= dots[1] + 1 ||
        dots[3] <= dots[2] + 1 || dots[3] >= token.len.value() - 1)
        return false;
    Workspace w;
    i64 decoded = 0;
    const Str aad{token.ptr, dots[0]};
    if (!decode(aad, w.header, sizeof(w.header), &decoded) ||
        !header_valid(w.doc, {w.header, decoded}))
        return false;
    if (!decode({token.ptr + dots[1] + 1, dots[2] - dots[1] - 1}, w.iv, sizeof(w.iv), &decoded) ||
        decoded != range_constant<sizeof(w.iv)>().value())
        return false;
    if (!decode({token.ptr + dots[3] + 1, token.len.value() - dots[3] - 1},
                w.tag,
                sizeof(w.tag),
                &decoded) ||
        decoded != range_constant<sizeof(w.tag)>().value())
        return false;
    i64 ciphertext_length = 0;
    if (!decode({token.ptr + dots[2] + 1, dots[3] - dots[2] - 1},
                w.ciphertext,
                sizeof(w.ciphertext),
                &ciphertext_length))
        return false;
    i64 plaintext_length = 0;
    if (!cipher.decrypt({w.iv, sizeof(w.iv)},
                        aad,
                        {w.ciphertext, ciphertext_length},
                        {w.tag, sizeof(w.tag)},
                        w.plaintext,
                        sizeof(w.plaintext),
                        &plaintext_length))
        return false;
    i64 claims_length = 0;
    Str selected_kid{};
    if (!jwt_rs256_validate_set(keys,
                                w.doc,
                                {w.plaintext, plaintext_length},
                                issuer,
                                audience,
                                unix_seconds,
                                w.claims,
                                sizeof(w.claims),
                                &claims_length,
                                selected_kid,
                                lit_str("JWT")))
        return false;
    return copy_subject(w.doc, subject, capacity, length);
}
}  // namespace rut
