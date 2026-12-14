// Test-only offline OCSP responses, signed by the project's fixed OpenSSL.
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

namespace {
[[nodiscard]] FILE* open_file(const char* directory, const char* name, const char* mode) {
    char path[1024];
    const int length = snprintf(path, sizeof(path), "%s/%s", directory, name);
    return length > 0 && length < 1024 ? fopen(path, mode) : nullptr;
}

[[nodiscard]] X509* read_cert(const char* directory, const char* name) {
    FILE* in = open_file(directory, name, "rb");
    X509* cert = in ? PEM_read_X509(in, nullptr, nullptr, nullptr) : nullptr;
    if (in) fclose(in);
    return cert;
}

struct Fixture {
    const char* name;
    int status;
    long first;
    long next;
    bool second;
    bool wrong_issuer;
    bool duplicate;
    bool corrupt;
};

[[nodiscard]] bool generate(X509* ca,
                            EVP_PKEY* key,
                            X509* leaf,
                            X509* other,
                            const char* output,
                            const Fixture& fixture,
                            time_t now) {
    ASN1_TIME* first = ASN1_TIME_adj(nullptr, now, 0, fixture.first);
    ASN1_TIME* next = ASN1_TIME_adj(nullptr, now, 0, fixture.next);
    ASN1_TIME* revoked = ASN1_TIME_adj(nullptr, now, 0, fixture.first - 1);
    OCSP_CERTID* expected =
        fixture.wrong_issuer ? OCSP_cert_to_id(EVP_sha256(), leaf, ca) : nullptr;
    OCSP_CERTID* id = fixture.wrong_issuer
                          ? OCSP_cert_id_new(EVP_sha256(),
                                             X509_get_subject_name(other),
                                             X509_get0_pubkey_bitstr(ca),
                                             X509_get0_serialNumber(leaf))
                          : OCSP_cert_to_id(EVP_sha256(), fixture.second ? other : leaf, ca);
    OCSP_BASICRESP* basic = OCSP_BASICRESP_new();
    bool ok =
        first && next && revoked && id && basic &&
        (!fixture.wrong_issuer || (expected && OCSP_id_cmp(id, expected) != 0)) &&
        OCSP_basic_add1_status(basic,
                               id,
                               fixture.status,
                               OCSP_REVOKED_STATUS_UNSPECIFIED,
                               fixture.status == V_OCSP_CERTSTATUS_REVOKED ? revoked : nullptr,
                               first,
                               next);
    if (ok && fixture.duplicate)
        ok =
            OCSP_basic_add1_status(
                basic, id, fixture.status, OCSP_REVOKED_STATUS_UNSPECIFIED, nullptr, first, next) !=
            nullptr;
    ok = ok && OCSP_basic_sign(basic, ca, key, EVP_sha256(), nullptr, OCSP_NOCERTS) == 1;
    OCSP_RESPONSE* response =
        ok ? OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic) : nullptr;
    FILE* out = response ? open_file(output, fixture.name, "wb") : nullptr;
    ok = ok && response && out &&
         ASN1_item_i2d_fp(ASN1_ITEM_rptr(OCSP_RESPONSE), out, response) == 1;
    if (out && fclose(out) != 0) ok = false;
    if (ok && fixture.corrupt) {
        out = open_file(output, fixture.name, "r+b");
        ok = out && fseek(out, -1, SEEK_END) == 0;
        const int byte = ok ? fgetc(out) : EOF;
        ok = ok && byte != EOF && fseek(out, -1, SEEK_END) == 0 && fputc(byte ^ 1, out) != EOF;
        if (out && fclose(out) != 0) ok = false;
    }
    OCSP_RESPONSE_free(response);
    OCSP_BASICRESP_free(basic);
    OCSP_CERTID_free(id);
    OCSP_CERTID_free(expected);
    ASN1_TIME_free(first);
    ASN1_TIME_free(next);
    ASN1_TIME_free(revoked);
    return ok;
}
}  // namespace

[[nodiscard]] int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) return 2;
    X509* ca = read_cert(argv[1], "localhost_cert.pem");
    X509* leaf = read_cert(argv[2], "first.pem");
    X509* other = read_cert(argv[2], "second.pem");
    FILE* in = open_file(argv[1], "localhost_key.pem", "rb");
    EVP_PKEY* key = in ? PEM_read_PrivateKey(in, nullptr, nullptr, nullptr) : nullptr;
    if (in) fclose(in);
    const Fixture fixtures[] = {
        {"initial.der", V_OCSP_CERTSTATUS_GOOD, -140, 3600, false, false, false, false},
        {"good.der", V_OCSP_CERTSTATUS_GOOD, -120, 3600, false, false, false, false},
        {"tie-revoked.der", V_OCSP_CERTSTATUS_REVOKED, -120, 3600, false, false, false, false},
        {"revoked.der", V_OCSP_CERTSTATUS_REVOKED, -100, 3600, false, false, false, false},
        {"unknown.der", V_OCSP_CERTSTATUS_UNKNOWN, -80, 3600, false, false, false, false},
        {"recovered.der", V_OCSP_CERTSTATUS_GOOD, -60, 3600, false, false, false, false},
        {"bad-signature.der", V_OCSP_CERTSTATUS_GOOD, -40, 3600, false, false, false, true},
        {"wrong-issuer.der", V_OCSP_CERTSTATUS_GOOD, -40, 3600, false, true, false, false},
        {"wrong-serial.der", V_OCSP_CERTSTATUS_GOOD, -40, 3600, true, false, false, false},
        {"duplicate.der", V_OCSP_CERTSTATUS_GOOD, -40, 3600, false, false, true, false},
        {"expired.der", V_OCSP_CERTSTATUS_GOOD, -180, -120, false, false, false, false},
        {"future.der", V_OCSP_CERTSTATUS_GOOD, 60, 3600, false, false, false, false},
        {"long.der", V_OCSP_CERTSTATUS_GOOD, -40, 90000, false, false, false, false},
        {"short.der", V_OCSP_CERTSTATUS_GOOD, -20, 30, false, false, false, false},
    };
    bool ok = ca && leaf && other && key;
    const time_t now = time(nullptr);
    if (argc == 4 && strcmp(argv[3], "--short") == 0) {
        const Fixture short_lived = {
            "short.der", V_OCSP_CERTSTATUS_GOOD, -1, 20, false, false, false, false};
        ok = ok && generate(ca, key, leaf, other, argv[2], short_lived, now);
    } else if (argc == 4) {
        const Fixture fresh = {
            "fresh.der", V_OCSP_CERTSTATUS_GOOD, -1, 3600, false, false, false, false};
        ok = ok && strcmp(argv[3], "--fresh") == 0 &&
             generate(ca, key, leaf, other, argv[2], fresh, now);
    } else {
        for (const auto& fixture : fixtures)
            ok = ok && generate(ca, key, leaf, other, argv[2], fixture, now);
    }
    EVP_PKEY_free(key);
    X509_free(other);
    X509_free(leaf);
    X509_free(ca);
    return ok ? 0 : 1;
}
