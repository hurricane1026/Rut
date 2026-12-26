#pragma once

#include "safecpp/checked_arithmetic.h"
#include <string>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <time.h>

namespace rut::test::signed_request {

inline constexpr char kKeyId[] = "rut-test-key";
inline constexpr char kSecret[] = "signed-request-test-secret-32bytes";

struct Headers {
    std::string date;
    std::string digest;
    std::string authorization;
};

inline std::string base64(const unsigned char* bytes, unsigned int length) {
    int input_bytes = 0, encoded_bytes = 0;
    std::size_t rounded = 0, capacity = 0;
    if (safecpp::add_overflow(length, 0, &input_bytes) ||
        safecpp::add_overflow(length, 2u, &rounded) ||
        safecpp::mul_overflow(safecpp::divide_const<3u>(rounded), 4u, &encoded_bytes) ||
        safecpp::add_overflow(encoded_bytes, 1u, &capacity))
        return {};
    std::string result(capacity, '\0');
    const int encoded =
        EVP_EncodeBlock(reinterpret_cast<unsigned char*>(result.data()), bytes, input_bytes);
    std::size_t used = 0;
    if (encoded <= 0 || encoded != encoded_bytes || safecpp::add_overflow(encoded, 0, &used))
        return {};
    result.resize(used);
    return result;
}

inline std::string format_date(long long unix_seconds) {
    const time_t seconds = static_cast<time_t>(unix_seconds);
    struct tm utc{};
    if (gmtime_r(&seconds, &utc) == nullptr) return {};
    static constexpr const char* kWeekdays[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (utc.tm_wday < 0 || utc.tm_wday >= 7 || utc.tm_mon < 0 || utc.tm_mon >= 12) return {};
    int year = 0;
    if (safecpp::add_overflow(utc.tm_year, 1900, &year)) return {};
    char value[30]{};
    const int length = __builtin_snprintf(value,
                                          sizeof(value),
                                          "%s, %02d %s %04d %02d:%02d:%02d GMT",
                                          kWeekdays[utc.tm_wday],
                                          utc.tm_mday,
                                          kMonths[utc.tm_mon],
                                          year,
                                          utc.tm_hour,
                                          utc.tm_min,
                                          utc.tm_sec);
    return length == 29 ? std::string(value, 29) : std::string{};
}

inline Headers make_headers(const char* method,
                            const std::string& target,
                            const std::string& body,
                            long long unix_seconds,
                            const std::string& key_id = kKeyId,
                            const std::string& secret = kSecret) {
    Headers result;
    result.date = format_date(unix_seconds);
    unsigned char body_hash[EVP_MAX_MD_SIZE]{};
    unsigned int body_hash_len = 0;
    if (EVP_Digest(body.data(), body.size(), body_hash, &body_hash_len, EVP_sha256(), nullptr) != 1)
        return {};
    result.digest = "SHA-256=" + base64(body_hash, body_hash_len);
    if (secret.size() > 4096) return {};

    const std::string canonical = key_id + "\n" + method + " " + target + "\n" +
                                  "date: " + result.date + "\n" + "digest: " + result.digest + "\n";
    unsigned char signature[EVP_MAX_MD_SIZE]{};
    unsigned int signature_len = 0;
    if (HMAC(EVP_sha256(),
             secret.data(),
             static_cast<int>(secret.size()),
             reinterpret_cast<const unsigned char*>(canonical.data()),
             canonical.size(),
             signature,
             &signature_len) == nullptr)
        return {};
    result.authorization = "Signature keyId=\"";
    result.authorization += key_id;
    result.authorization +=
        "\",algorithm=\"hmac-sha256\",headers=\"@request-target date digest\",signature=\"";
    result.authorization += base64(signature, signature_len);
    result.authorization += '"';
    return result;
}

}  // namespace rut::test::signed_request
