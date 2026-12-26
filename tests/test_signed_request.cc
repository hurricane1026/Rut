#include "rut/runtime/signed_request.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

#include <openssl/crypto.h>
#include <stdlib.h>

using namespace rut;
namespace {
constexpr Str kGetDate = lit_str("Wed, 21 Oct 2015 07:28:00 GMT");
constexpr Str kGetDigest = lit_str("SHA-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
constexpr Str kGetAuth = lit_str(
    "Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target date digest\","
    "signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\"");
constexpr Str kPostDate = lit_str("Tue, 14 Nov 2023 22:13:20 GMT");
constexpr Str kPostDigest = lit_str("SHA-256=KrAu3xp6jgTV9B5KgztSeRRT6OQKLXXoURU47mms6ZA=");
constexpr Str kPostAuth = lit_str(
    "Signature keyId=\"kid-A\",algorithm=\"hmac-sha256\",headers=\"@request-target date digest\","
    "signature=\"hsd9DbOVH6MWfFBx+1QaLwOPi7kt8mELWkoxY0Scmj8=\"");
constexpr char kPostBodyBytes[] = {
    '\0', 'a', static_cast<char>(0xff), '\r', '\n', 'b', 'o', 'd', 'y'};
constexpr Str kPostBody = {kPostBodyBytes, sizeof(kPostBodyBytes)};
constexpr Str kPostSecret = lit_str("webhook-secret");
char g_oversized_input[1024 * 1024 + 1];
char g_max_target[8192];
char g_max_key_id[128];
char g_max_secret[4096];
char g_max_auth[512];

bool append(char* output, i64 capacity, i64& length, Str value) {
    if (!value.ptr || length < 0 || length > capacity ||
        value.len.value() > test::checked_test_difference<i64>(capacity, length))
        return false;
    __builtin_memcpy(output + length, value.ptr, value.len.value());
    test::add_test_count(length, value.len.value());
    return true;
}

bool tracking = false;
u32 allocations = 0;
void* counted_malloc(size_t n, const char*, int) {
    if (tracking) test::add_test_count(allocations);
    return malloc(n);
}
void* counted_realloc(void* p, size_t n, const char*, int) {
    if (tracking) test::add_test_count(allocations);
    return realloc(p, n);
}
void counted_free(void* p, const char*, int) {
    free(p);
}

bool get_valid(Str method = lit_str("GET"),
               Str target = lit_str("/v1/items?x=a%2Fb"),
               Str auth = kGetAuth,
               Str date = kGetDate,
               Str digest = kGetDigest,
               Str body = {},
               Str kid = lit_str("key-1"),
               Str secret = lit_str("fixed-secret-0123456789"),
               i64 now = 1445412480) {
    return signed_request_hmac_sha256_valid(
        method, target, auth, date, digest, body, kid, secret, now);
}

bool get_date_vector(Str date, Str signature, i64 now) {
    char auth[512];
    i64 auth_length = 0;
    if (!append(
            auth,
            sizeof(auth),
            auth_length,
            lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                    "date digest\",signature=\"")) ||
        !append(auth, sizeof(auth), auth_length, signature) ||
        !append(auth, sizeof(auth), auth_length, lit_str("\"")))
        return false;
    return get_valid(lit_str("GET"),
                     lit_str("/v1/items?x=a%2Fb"),
                     {auth, auth_length},
                     date,
                     kGetDigest,
                     {},
                     lit_str("key-1"),
                     lit_str("fixed-secret-0123456789"),
                     now);
}

bool get_shape_vector(Str target, Str kid, Str signature) {
    char auth[512];
    i64 auth_length = 0;
    if (!append(auth, sizeof(auth), auth_length, lit_str("Signature keyId=\"")) ||
        !append(auth, sizeof(auth), auth_length, kid) ||
        !append(auth,
                sizeof(auth),
                auth_length,
                lit_str("\",algorithm=\"hmac-sha256\",headers=\"@request-target date "
                        "digest\",signature=\"")) ||
        !append(auth, sizeof(auth), auth_length, signature) ||
        !append(auth, sizeof(auth), auth_length, lit_str("\"")))
        return false;
    return get_valid(lit_str("GET"),
                     target,
                     {auth, auth_length},
                     kGetDate,
                     kGetDigest,
                     {},
                     kid,
                     lit_str("fixed-secret-0123456789"));
}

i64 make_ows_auth(char* output, i64 capacity, i64 desired_length) {
    const i64 base_length = kGetAuth.len.value();
    if (!output || desired_length < base_length || desired_length > capacity) return 0;
    const i64 extra = test::checked_test_difference(desired_length, base_length);
    i64 length = 0;
    bool inserted = false;
    for (::safecpp::range_int<0> i; i < base_length; ++i) {
        output[length] = kGetAuth.ptr[i.index()];
        test::add_test_count(length);
        if (!inserted && kGetAuth.ptr[i.index()] == ',') {
            __builtin_memset(output + length, ' ', test::checked_test_integer<size_t>(extra));
            test::add_test_count(length, extra);
            inserted = true;
        }
    }
    return length;
}

}  // namespace

TEST(signed_request, independent_python_vectors_cover_empty_and_binary_body) {
    // Frozen independently generated Python hashlib.sha256 / hmac / base64 vectors.
    CHECK(get_valid());
    CHECK(signed_request_hmac_sha256_valid(lit_str("POST"),
                                           lit_str("/hooks?mode=raw"),
                                           kPostAuth,
                                           kPostDate,
                                           kPostDigest,
                                           kPostBody,
                                           lit_str("kid-A"),
                                           kPostSecret,
                                           1700000000));

    const Str reordered = lit_str(
        "Signature headers=\"@request-target date digest\", keyId=\"key-1\",\t"
        "signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\",algorithm=\"hmac-sha256\"");
    CHECK(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), reordered));
    CHECK(get_valid());  // Repeated verification is permitted; this profile does not deduplicate.
}

TEST(signed_request, signed_date_vectors_cover_calendar_extremes_and_weekdays) {
    CHECK(get_date_vector(lit_str("Thu, 01 Jan 1970 00:00:00 GMT"),
                          lit_str("ETkD3addmI77dtVg2YtCXSmzNGh+XiCDiMBXFXYnA9A="),
                          1));
    CHECK(get_date_vector(lit_str("Tue, 29 Feb 2000 00:00:00 GMT"),
                          lit_str("Gb5aBSE+8YU7CQnEDTnp1bRY+qkFf5kB4Hg46fkgNjM="),
                          951782400));
    CHECK(get_date_vector(lit_str("Sun, 28 Feb 2100 00:00:00 GMT"),
                          lit_str("L4Bw2h4j3jDUDYvzVEoQGhgX9evBW0i+bfwQY9G5rHk="),
                          4107456000));
    CHECK(get_date_vector(lit_str("Sun, 31 Dec 2000 23:59:59 GMT"),
                          lit_str("o3RWBe7JSOwW/RD2h9LzNZzJxrkrdeu+S4rkPInWPQ4="),
                          978307199));
    CHECK(get_date_vector(lit_str("Fri, 31 Dec 9999 23:59:59 GMT"),
                          lit_str("JdxrW/e8mDp6syv9dVzmXgV45rf7xvpL3rA/8Tmkjsc="),
                          253402300799));
    CHECK_FALSE(get_date_vector(lit_str("Mon, 29 Feb 2100 00:00:00 GMT"),
                                lit_str("9O3yEEX5xtKrW6GTeC8wElyRneOsspu/0s/Y0DVgniA="),
                                4107542400));
    CHECK_FALSE(get_date_vector(lit_str("Thu, 31 Dec 9999 23:59:59 GMT"),
                                lit_str("4+864+q1B8SPd/KdDbS2Ca6eCuoU1eN+JpvDolae8SQ="),
                                253402300799));
}

TEST(signed_request, rejects_changes_to_every_signed_input) {
    CHECK_FALSE(get_valid(lit_str("POST")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a/b")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb#part")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          lit_str("Wed, 21 Oct 2015 07:28:01 GMT")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          lit_str("x")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          lit_str("other")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          lit_str("key-1"),
                          lit_str("wrong-secret")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          lit_str("SHA-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV=")));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          lit_str("SHA-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF!=")));
}

TEST(signed_request, authorization_shape_is_closed_and_exact) {
    const Str cases[] = {
        lit_str(
            "Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target date "
            "digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\",extra=\"x\""),
        lit_str("Signature "
                "keyId=\"key-1\",keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-"
                "target date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\""),
        lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                "date digest\""),
        lit_str("Signature keyId=\"key-1\",algorithm=\"HMAC-SHA256\",headers=\"@request-target "
                "date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\""),
        lit_str(
            "Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"date @request-target "
            "digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\""),
        lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                "date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ==\""),
        lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                "date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ!\""),
        lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                "date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\" garbage"),
        lit_str("Signature keyId=\"key-1\",algorithm=\"hmac-sha256\",headers=\"@request-target "
                "date digest\",signature=\"aXAPP5PHaRkQ03BHoTSPxmnTK/DmwBPY8WnLziletmQ=\"\r\n"),
    };
    for (Str auth : cases)
        CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), auth));
}

TEST(signed_request, independently_verified_key_and_target_boundaries) {
    char key128[128];
    char key129[129];
    char first_space[128];
    char last_space[128];
    char target8192[8192];
    char target8193[8193];
    char second_space[8192];
    char last_fragment[8192];
    __builtin_memset(key128, 'k', sizeof(key128));
    __builtin_memset(key129, 'k', sizeof(key129));
    __builtin_memcpy(first_space, key128, sizeof(first_space));
    __builtin_memcpy(last_space, key128, sizeof(last_space));
    first_space[0] = ' ';
    last_space[sizeof(last_space) - 1] = ' ';
    __builtin_memset(target8192, 'a', sizeof(target8192));
    __builtin_memset(target8193, 'a', sizeof(target8193));
    target8192[0] = '/';
    target8193[0] = '/';
    __builtin_memcpy(second_space, target8192, sizeof(second_space));
    __builtin_memcpy(last_fragment, target8192, sizeof(last_fragment));
    second_space[1] = ' ';
    last_fragment[sizeof(last_fragment) - 1] = '#';

    CHECK(get_shape_vector({target8192, sizeof(target8192)},
                           lit_str("key-1"),
                           lit_str("RpqqTXXl7tLgvf5Pm+mbsSxzQmIKHANRtbKVBoHGKik=")));
    CHECK_FALSE(get_shape_vector({target8193, sizeof(target8193)},
                                 lit_str("key-1"),
                                 lit_str("YV+wxOL42+h2S2U+RXnq9DhtP7DIACQ3S2/FgJLpYk8=")));
    CHECK(get_shape_vector(lit_str("/v1/items?x=a%2Fb"),
                           {key128, sizeof(key128)},
                           lit_str("RIgDqHXi7oGp6M49tESIeWVI18tYIlMxAfSE15I0er0=")));
    CHECK_FALSE(get_shape_vector(lit_str("/v1/items?x=a%2Fb"),
                                 {key129, sizeof(key129)},
                                 lit_str("f3r+S2kwty5yLsnuiMKQAR5cJtZfQXlAYyh9G7Vkfl0=")));
    CHECK_FALSE(get_shape_vector(lit_str("/v1/items?x=a%2Fb"),
                                 {first_space, sizeof(first_space)},
                                 lit_str("Tb/ERsTDjraL2gD5RnM1SKGkdNfbz98G1o8GheYbAGc=")));
    CHECK_FALSE(get_shape_vector(lit_str("/v1/items?x=a%2Fb"),
                                 {last_space, sizeof(last_space)},
                                 lit_str("se7G3p79k+6BzAKOdLj+SepPUqTIxJR6m+zCunpWqQg=")));
    CHECK_FALSE(get_shape_vector({second_space, sizeof(second_space)},
                                 lit_str("key-1"),
                                 lit_str("t8Vai8ChTNcy9NQnSVfRjcLT0sA1BXAT0llhYR7Pzto=")));
    CHECK_FALSE(get_shape_vector({last_fragment, sizeof(last_fragment)},
                                 lit_str("key-1"),
                                 lit_str("SAezd0YBTGx4RkB9M20irWMv6RTjHzrqNP3snTKH1nM=")));
}

TEST(signed_request, authorization_ows_accepts_4096_but_rejects_4097) {
    static char auth4096[4096];
    static char auth4097[4097];
    const i64 base_length = kGetAuth.len.value();
    REQUIRE(base_length < range_constant<sizeof(auth4096)>().value());
    REQUIRE(make_ows_auth(auth4096, sizeof(auth4096), sizeof(auth4096)) == sizeof(auth4096));
    REQUIRE(make_ows_auth(auth4097, sizeof(auth4097), sizeof(auth4097)) == sizeof(auth4097));
    CHECK(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), {auth4096, sizeof(auth4096)}));
    CHECK_FALSE(
        get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), {auth4097, sizeof(auth4097)}));
}

TEST(signed_request, validates_date_target_key_and_body_bounds) {
    CHECK_FALSE(get_valid({nullptr, 3}));
    CHECK_FALSE(get_valid(lit_str("GET"), {nullptr, 3}));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), kGetAuth, {nullptr, 29}));
    CHECK_FALSE(
        get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), kGetAuth, kGetDate, {nullptr, 44}));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {nullptr, 1}));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          {nullptr, 5}));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          lit_str("key-1"),
                          {nullptr, 5}));
    CHECK_FALSE(get_valid(lit_str("CONNECT")));
    CHECK_FALSE(get_valid(lit_str("get")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("*")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/bad target")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/bad\x7fpath")));
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/fragment#x")));

    const Str invalid_dates[] = {
        lit_str("Thu, 21 Oct 2015 07:28:00 GMT"),  // wrong weekday
        lit_str("Wed, 32 Oct 2015 07:28:00 GMT"),
        lit_str("Wed, 29 Feb 2015 07:28:00 GMT"),
        lit_str("Wed, 21 Oct 2015 24:00:00 GMT"),
        lit_str("Wed, 21 Oct 2015 07:28:60 GMT"),
        lit_str("Wed, 21 Oct 2015 07:28:00 gmt"),
        lit_str("Wed, 21 Oct 2015 07:28:00 GMT "),
    };
    for (Str date : invalid_dates)
        CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), kGetAuth, date));

    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          lit_str("bad\"kid")));
    __builtin_memset(g_oversized_input, 'a', 8193);
    g_oversized_input[0] = '/';
    CHECK_FALSE(get_valid(lit_str("GET"), {g_oversized_input, 8193}));
    __builtin_memset(g_oversized_input, 'a', 129);
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          {g_oversized_input, 129}));
    __builtin_memset(g_oversized_input, 'k', 4097);
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {},
                          lit_str("key-1"),
                          {g_oversized_input, 4097}));
    __builtin_memset(g_oversized_input, 'x', sizeof(g_oversized_input));
    CHECK_FALSE(get_valid(lit_str("GET"),
                          lit_str("/v1/items?x=a%2Fb"),
                          kGetAuth,
                          kGetDate,
                          kGetDigest,
                          {g_oversized_input, sizeof(g_oversized_input)}));
    __builtin_memset(g_oversized_input, 'x', 4097);
    CHECK_FALSE(get_valid(lit_str("GET"), lit_str("/v1/items?x=a%2Fb"), {g_oversized_input, 4097}));
}

TEST(signed_request, accepts_combined_inclusive_size_limits) {
    __builtin_memset(g_max_key_id, 'k', sizeof(g_max_key_id));
    __builtin_memset(g_max_secret, 's', sizeof(g_max_secret));
    __builtin_memset(g_max_target, 'p', sizeof(g_max_target));
    g_max_target[0] = '/';
    __builtin_memset(g_oversized_input, 'x', 1024 * 1024);

    i64 auth_len = 0;
    REQUIRE(append(g_max_auth, sizeof(g_max_auth), auth_len, lit_str("Signature keyId=\"")));
    REQUIRE(append(g_max_auth, sizeof(g_max_auth), auth_len, {g_max_key_id, sizeof(g_max_key_id)}));
    REQUIRE(append(
        g_max_auth,
        sizeof(g_max_auth),
        auth_len,
        lit_str(
            "\",algorithm=\"hmac-sha256\",headers=\"@request-target date digest\",signature=\"")));
    REQUIRE(append(g_max_auth,
                   sizeof(g_max_auth),
                   auth_len,
                   lit_str("TYmHPIsiplyvJG2XDoqewHfk/jKKITWUr5BUF/Zr0Qc=")));
    REQUIRE(append(g_max_auth, sizeof(g_max_auth), auth_len, lit_str("\"")));

    CHECK(signed_request_hmac_sha256_valid(
        lit_str("POST"),
        {g_max_target, sizeof(g_max_target)},
        {g_max_auth, auth_len},
        kPostDate,
        lit_str("SHA-256=j5kLoLV3tRzwCeoEk2jBa72hsh4bk74HqCR1i7JTw5s="),
        {g_oversized_input, 1024 * 1024},
        {g_max_key_id, sizeof(g_max_key_id)},
        {g_max_secret, sizeof(g_max_secret)},
        1700000000));
}

TEST(signed_request, freshness_boundaries_and_clock_overflow_cases) {
    CHECK(signed_request_hmac_sha256_valid(lit_str("POST"),
                                           lit_str("/hooks?mode=raw"),
                                           kPostAuth,
                                           kPostDate,
                                           kPostDigest,
                                           kPostBody,
                                           lit_str("kid-A"),
                                           kPostSecret,
                                           1699999700));
    CHECK(signed_request_hmac_sha256_valid(lit_str("POST"),
                                           lit_str("/hooks?mode=raw"),
                                           kPostAuth,
                                           kPostDate,
                                           kPostDigest,
                                           kPostBody,
                                           lit_str("kid-A"),
                                           kPostSecret,
                                           1700000300));
    CHECK_FALSE(signed_request_hmac_sha256_valid(lit_str("POST"),
                                                 lit_str("/hooks?mode=raw"),
                                                 kPostAuth,
                                                 kPostDate,
                                                 kPostDigest,
                                                 kPostBody,
                                                 lit_str("kid-A"),
                                                 kPostSecret,
                                                 1699999699));
    CHECK_FALSE(signed_request_hmac_sha256_valid(lit_str("POST"),
                                                 lit_str("/hooks?mode=raw"),
                                                 kPostAuth,
                                                 kPostDate,
                                                 kPostDigest,
                                                 kPostBody,
                                                 lit_str("kid-A"),
                                                 kPostSecret,
                                                 1700000301));
    CHECK_FALSE(signed_request_hmac_sha256_valid(lit_str("POST"),
                                                 lit_str("/hooks?mode=raw"),
                                                 kPostAuth,
                                                 kPostDate,
                                                 kPostDigest,
                                                 kPostBody,
                                                 lit_str("kid-A"),
                                                 kPostSecret,
                                                 -1));
    CHECK_FALSE(signed_request_hmac_sha256_valid(lit_str("POST"),
                                                 lit_str("/hooks?mode=raw"),
                                                 kPostAuth,
                                                 kPostDate,
                                                 kPostDigest,
                                                 kPostBody,
                                                 lit_str("kid-A"),
                                                 kPostSecret,
                                                 0));
    CHECK_FALSE(signed_request_hmac_sha256_valid(lit_str("POST"),
                                                 lit_str("/hooks?mode=raw"),
                                                 kPostAuth,
                                                 kPostDate,
                                                 kPostDigest,
                                                 kPostBody,
                                                 lit_str("kid-A"),
                                                 kPostSecret,
                                                 9223372036854775807LL));
}

TEST(signed_request, successful_verification_has_no_crypto_allocations) {
    REQUIRE(get_valid());
    allocations = 0;
    tracking = true;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<32>::constant<32>())
        CHECK(get_valid());
    tracking = false;
    CHECK_EQ(allocations, 0u);
}

int main(int argc, char** argv) {
    if (!CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free)) return 2;
    return rut::test::run_all(argc, argv);
}
