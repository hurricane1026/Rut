#include "rut/common/range_int.h"
#include "tls_internal.h"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace rut {
namespace {
// SSL_set1_verify_cert_store pins the response for the entire handshake.
// Both objects are immutable after publication and owned by that store.
CRYPTO_ONCE indexes_once = CRYPTO_ONCE_STATIC_INIT;
int response_index = -1;
int serial_index = -1;

void free_response(void*, void* value, CRYPTO_EX_DATA*, int, long, void*) {
    OCSP_BASICRESP_free(reinterpret_cast<OCSP_BASICRESP*>(value));
}
void free_serial(void*, void* value, CRYPTO_EX_DATA*, int, long, void*) {
    ASN1_INTEGER_free(reinterpret_cast<ASN1_INTEGER*>(value));
}
void register_indexes() {
    response_index = CRYPTO_get_ex_new_index(
        CRYPTO_EX_INDEX_X509_STORE, 0, nullptr, nullptr, nullptr, free_response);
    serial_index = CRYPTO_get_ex_new_index(
        CRYPTO_EX_INDEX_X509_STORE, 0, nullptr, nullptr, nullptr, free_serial);
}

[[nodiscard]] OCSP_BASICRESP* response_of(X509_STORE* store) {
    return reinterpret_cast<OCSP_BASICRESP*>(X509_STORE_get_ex_data(store, response_index));
}

[[nodiscard]] OCSP_BASICRESP* read_response(const char* path) {
    const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return nullptr;
    struct stat metadata{};
    unsigned char bytes[65537];
    // Only a complete read of a bounded, atomically supplied regular file is eligible.
    const ssize_t count = fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode)
                              ? read(fd, bytes, sizeof(bytes))
                              : -1;
    close(fd);
    range_int<1, 65537> length;
    if (!length.try_set(count) || count != metadata.st_size) return nullptr;
    const unsigned char* cursor = bytes;
    OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(nullptr, &cursor, count);
    if (!response) return nullptr;
    OCSP_BASICRESP* basic = nullptr;
    if (cursor == bytes + length.index() &&
        OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL)
        basic = OCSP_response_get1_basic(response);
    OCSP_RESPONSE_free(response);
    if (!basic) return nullptr;

    // Re-encode the inner BasicResponse as well. The outer OCTET STRING
    // otherwise hides any bytes left over by the nested ASN.1 decoder.
    auto* canonical = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    unsigned char* encoded = nullptr;
    const bool exact = canonical && i2d_OCSP_RESPONSE(canonical, &encoded) == count &&
                       CRYPTO_memcmp(bytes, encoded, length.to_u64()) == 0;
    OPENSSL_free(encoded);
    OCSP_RESPONSE_free(canonical);
    if (exact) return basic;
    OCSP_BASICRESP_free(basic);
    return nullptr;
}

[[nodiscard]] bool utc_seconds(const ASN1_GENERALIZEDTIME* t) {
    return t && ASN1_STRING_length(t) == 15 && ASN1_STRING_get0_data(t)[14] == 'Z';
}

struct Window {
    ASN1_GENERALIZEDTIME* start = nullptr;
    ASN1_GENERALIZEDTIME* end = nullptr;
    bool good = false;
    [[nodiscard]] bool current(OCSP_BASICRESP* basic) {
        auto* item = OCSP_resp_get0(basic, 0);
        if (!item) return false;
        const int status = OCSP_single_get0_status(item, nullptr, nullptr, &start, &end);
        good = status == V_OCSP_CERTSTATUS_GOOD;
        if (!good && status != V_OCSP_CERTSTATUS_REVOKED && status != V_OCSP_CERTSTATUS_UNKNOWN)
            return false;
        const auto* produced = OCSP_resp_get0_produced_at(basic);
        const time_t now = time(nullptr);
        if (!utc_seconds(start) || !utc_seconds(end) || !utc_seconds(produced) || now <= 0)
            return false;
        const int issued = ASN1_TIME_cmp_time_t(produced, now);
        const int sequence = ASN1_TIME_compare(start, produced);
        return (issued == -1 || issued == 0) && (sequence == -1 || sequence == 0) &&
               ASN1_TIME_cmp_time_t(end, now) == 1;
    }
};

[[nodiscard]] bool verify_snapshot(OCSP_BASICRESP* basic, X509_STORE* store, X509_STORE* previous) {
    const auto* objects = X509_STORE_get0_objects(store);
    if (sk_X509_OBJECT_num(objects) != 1 || OCSP_resp_count(basic) != 1 ||
        OCSP_BASICRESP_get_ext_count(basic) != 0 ||
        OCSP_SINGLERESP_get_ext_count(OCSP_resp_get0(basic, 0)) != 0)
        return false;
    X509* ca = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(objects, 0));
    if (!ca || X509_check_ca(ca) <= 0) return false;
    const ASN1_OBJECT* algorithm = nullptr;
    X509_ALGOR_get0(&algorithm, nullptr, nullptr, OCSP_resp_get0_tbs_sigalg(basic));
    if (!algorithm || OBJ_obj2nid(algorithm) != NID_sha256WithRSAEncryption) return false;
    auto* signers = sk_X509_new_null();
    if (!signers) return false;
    const bool verified =
        sk_X509_push(signers, ca) == 1 &&
        OCSP_basic_verify(basic, signers, store, OCSP_NOINTERN | OCSP_NOCHAIN | OCSP_NOEXPLICIT) ==
            1;
    sk_X509_free(signers);
    if (!verified) return false;

    Window window;
    int days = 0;
    int seconds = 0;
    if (!window.current(basic) || ASN1_TIME_diff(&days, &seconds, window.start, window.end) != 1 ||
        !(days == 0 || (days == 1 && seconds == 0)))
        return false;

    const auto* id = OCSP_SINGLERESP_get0_id(OCSP_resp_get0(basic, 0));
    if (previous) {
        auto* old = response_of(previous);
        if (!old) return false;
        auto* prior = OCSP_resp_get0(old, 0);
        ASN1_GENERALIZEDTIME* last = nullptr;
        const int prior_status = OCSP_single_get0_status(prior, nullptr, nullptr, &last, nullptr);
        if (!last || OCSP_id_cmp(id, OCSP_SINGLERESP_get0_id(prior)) != 0) return false;
        const int order = ASN1_TIME_compare(window.start, last);
        // A simultaneous definitive denial can narrow an existing GOOD decision.
        if (order != 1 && !(order == 0 && prior_status == V_OCSP_CERTSTATUS_GOOD && !window.good))
            return false;
    }

    // OpenSSL's serial accessor takes a mutable CertID. Keep the shared response const.
    OCSP_CERTID* copy = OCSP_CERTID_dup(id);
    if (!copy) return false;
    ASN1_INTEGER* serial = nullptr;
    const bool present = OCSP_id_get0_info(nullptr, nullptr, nullptr, &serial, copy) == 1 &&
                         serial && ASN1_STRING_type(serial) == V_ASN1_INTEGER &&
                         ASN1_STRING_length(serial) > 0 && ASN1_STRING_length(serial) <= 20 &&
                         ASN1_STRING_get0_data(serial)[0] != 0;
    OCSP_CERTID* expected =
        present ? OCSP_cert_id_new(
                      EVP_sha256(), X509_get_subject_name(ca), X509_get0_pubkey_bitstr(ca), serial)
                : nullptr;
    ASN1_INTEGER* pin =
        expected && OCSP_id_cmp(expected, id) == 0 ? ASN1_INTEGER_dup(serial) : nullptr;
    OCSP_CERTID_free(expected);
    OCSP_CERTID_free(copy);
    if (!pin) return false;
    if (X509_STORE_set_ex_data(store, serial_index, pin) != 1) {
        ASN1_INTEGER_free(pin);
        return false;
    }
    return X509_STORE_set_ex_data(store, response_index, basic) == 1;
}
}  // namespace

[[nodiscard]] bool load_client_ocsp(X509_STORE* store, const char* path, X509_STORE* previous) {
    if (!store || !path || !*path || CRYPTO_THREAD_run_once(&indexes_once, register_indexes) != 1 ||
        response_index < 0 || serial_index < 0)
        return false;
    OCSP_BASICRESP* basic = read_response(path);
    if (basic && verify_snapshot(basic, store, previous)) return true;
    OCSP_BASICRESP_free(basic);
    ERR_clear_error();
    return false;
}

[[nodiscard]] int verify_client_ocsp(int ok, X509_STORE_CTX* context) {
    if (ok != 1 || X509_STORE_CTX_get_error_depth(context) != 0) return ok;
    X509_STORE* store = X509_STORE_CTX_get0_store(context);
    X509* leaf = X509_STORE_CTX_get_current_cert(context);
    auto* basic = store ? response_of(store) : nullptr;
    const auto* serial =
        store ? reinterpret_cast<const ASN1_INTEGER*>(X509_STORE_get_ex_data(store, serial_index))
              : nullptr;
    Window window;
    if (leaf && serial && basic && X509_check_ca(leaf) == 0 &&
        sk_X509_num(X509_STORE_CTX_get0_chain(context)) == 2 &&
        ASN1_INTEGER_cmp(serial, X509_get0_serialNumber(leaf)) == 0 && window.current(basic) &&
        window.good)
        return 1;
    X509_STORE_CTX_set_error(context, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

}  // namespace rut
