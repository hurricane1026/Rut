#include "../src/runtime/password_internal.h"
#include "rut/common/modular_int.h"
#include "rut/runtime/consistent_hash.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/password.h"
#include "rut/runtime/password_request.h"
#include "rut/runtime/password_worker.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>

using namespace rut;

namespace {
void expect_hash(rut::test::TestCase* _tc,
                 HashAlgorithm algorithm,
                 Str data,
                 Str key,
                 bool keyed,
                 Str expected) {
    char output[kMaxHashHexBytes];
    u32 length = 0;
    REQUIRE(hash_hex(algorithm, data, key, keyed, output, length));
    CHECK((Str{output, length}.eq(expected)));
}
}  // namespace

TEST(hash, digests_empty) {
    expect_hash(
        _tc, HashAlgorithm::Md5, {"", 0}, {}, false, lit_str("d41d8cd98f00b204e9800998ecf8427e"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"", 0},
                {},
                false,
                lit_str("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"", 0},
                {},
                false,
                lit_str("d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"", 0},
                {},
                false,
                lit_str("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"", 0},
                {},
                false,
                lit_str("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe7"
                        "6f65fbd51ad2f14898b95b"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"", 0},
                {},
                false,
                lit_str("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d"
                        "85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
}

TEST(hash, digests_abc) {
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("900150983cd24fb0d6963f7d28e17f72"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("a9993e364706816aba3e25717850c26c9cd0d89d"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1"
                        "e7cc2358baeca134c825a7"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"\x61\x62\x63", 3},
                {},
                false,
                lit_str("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a27"
                        "4fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
}

TEST(hash, digests_binary) {
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("0dd4df5b5be53b9566c53387ec9a7bac"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("63fcb4a9187af3e3e3319584f43e809426e0b000"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("6aa2a868a9c3ce5b5410a8873d4d7dac6d755965e4836f79dd30fe47"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("a37cc3026aae4d519e0b19c298fa913b4dccfdf0658cbccbb7deaa0226d5acdb"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("47f55ceefdbee8e10c2d3621c27916990d7dc39155a09dffc95096d05b7f920f60218dc4a0"
                        "e184b24a6a3a68b90f5765"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"\x61\x00\x62\xff", 4},
                {},
                false,
                lit_str("1e76645fa15e740d214209146606412765717327c1ec1f3f8ef0bb29af267ff80fbc4a4594"
                        "20a32b19508e17520e7ded1cf6a9633186d1f1381aa67dc075ef39"));
}

TEST(hash, hmac_rfc_jefe) {
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("750c783e6ab0b503eaa86e310a5db738"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e"
                        "69e2c78b3239ecfab21649"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20"
                 "\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
                 28},
                {"\x4a\x65\x66\x65", 4},
                true,
                lit_str("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c0"
                        "5a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"));
}

TEST(hash, hmac_long_key) {
    char key[131];
    for (char& c : key) c = static_cast<char>(0xaa);
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("bfecaf4efff90a3a668f3922fec3762d"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("90d0dace1c1bdc957339307803160335bde6df2b"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab40"
                        "30fe8296248df163f44952"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68"
                 "\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20"
                 "\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
                 54},
                {key, sizeof(key)},
                true,
                lit_str("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e0"
                        "5f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"));
}

TEST(hash, hmac_empty_key) {
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"", 0},
                {"", 0},
                true,
                lit_str("74e6f7298a9c2d168935f58c001bad88"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"", 0},
                {"", 0},
                true,
                lit_str("fbdb1d1b18aa6c08324b7d64b71fb76370690e1d"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"", 0},
                {"", 0},
                true,
                lit_str("5ce14f72894662213e2748d2a6ba234b74263910cedde2f5a9271524"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"", 0},
                {"", 0},
                true,
                lit_str("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"", 0},
                {"", 0},
                true,
                lit_str("6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8"
                        "209cd4b792302840234adc"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"", 0},
                {"", 0},
                true,
                lit_str("b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421"
                        "b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47"));
}

TEST(hash, hmac_binary_key_and_data) {
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("4ca47cabea28b0ff625bd51ee7a99009"));
    expect_hash(_tc,
                HashAlgorithm::Sha1,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("983556e8c2281a87b44ffa7ed34cb1395907dbcc"));
    expect_hash(_tc,
                HashAlgorithm::Sha224,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("f5501978dabb0520e3593258b2509644e13c6d6dd7451176c32b1ac7"));
    expect_hash(_tc,
                HashAlgorithm::Sha256,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("25ae054ebc485b2958453378b3d060442cb69825e7836451673a73c22a9a191c"));
    expect_hash(_tc,
                HashAlgorithm::Sha384,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("8ed74017663c1696a464732ec1a8f74b683d1caacbcbb759450ea60ac54ba97626af77e203"
                        "e8513ee67b22af716f21f4"));
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {"\x61\x00\x62\xff", 4},
                {"\x6b\x65\x79\x00\x73\x65\x63\x72\x65\x74", 10},
                true,
                lit_str("7caba61fd31e06171f13bfb0697b4b0e051c08c7d1048ca017e334e41acfd64644d8734438"
                        "4f9f38f655d2eb1cc1ab14f22a83d1ca5b77eef7db7aab2fc90af9"));
}

TEST(hash, invalid_spans_algorithms_and_output_capacity_fail_closed) {
    char output[kMaxHashHexBytes];
    u32 length = 123;
    CHECK(!hash_hex(HashAlgorithm::Sha256, {nullptr, 1}, {}, false, output, length));
    CHECK_EQ(length, 0u);
    CHECK(!hash_hex(HashAlgorithm::Sha256, {}, {nullptr, 1}, true, output, length));
    CHECK(!hash_hex(static_cast<HashAlgorithm>(255), {}, {}, false, output, length));
    CHECK(
        !hash_hex(HashAlgorithm::Sha256, {"x", kMaxHashInputBytes + 1}, {}, false, output, length));
    CHECK(!hash_hex(HashAlgorithm::Sha256, {}, {"x", kMaxHashKeyBytes + 1}, true, output, length));
    u8 raw[kMaxHashDigestBytes];
    CHECK(!hash_digest(HashAlgorithm::Sha256, {}, {}, false, raw, 31, length));
    CHECK(!hash_digest(HashAlgorithm::Sha256, {}, {}, false, nullptr, sizeof(raw), length));
    CHECK_EQ(length, 0u);
}

TEST(hash, exact_public_capacity_limits) {
    static char data[kMaxHashInputBytes];
    char key[kMaxHashKeyBytes];
    for (char& c : data) c = 'm';
    for (char& c : key) c = 'k';
    expect_hash(_tc,
                HashAlgorithm::Sha512,
                {data, sizeof(data)},
                {key, sizeof(key)},
                true,
                lit_str("a8a75863562f7b04f81f8550357ec4a8616bc86f418ecb3853739ad1a8f32770f5d222ba65"
                        "9c81f9eb125f55db3c5a024b9116442aba247ba0a44b956a7595fb"));
    expect_hash(_tc,
                HashAlgorithm::Md5,
                {data, sizeof(data)},
                {},
                false,
                lit_str("12564a07eb1f09728e729910398fd87f"));
}

namespace {
constexpr char kPasswordSalt[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
constexpr auto kPasswordRecord = lit_str(
    "$rut-pbkdf2-sha256$600000$000102030405060708090a0b0c0d0e0f$"
    "3bc37118e625093e9b79ed08930ea7af7389591233fdd92dddf369371e60dbc0");
}  // namespace

TEST(password, independent_pbkdf2_vectors) {
    // Expected keys generated independently with Python hashlib.pbkdf2_hmac,
    // SHA-256, 600000 iterations, 32-byte output and salt bytes 00..0f.
    const Str passwords[] = {
        lit_str("password"),
        lit_str("p\0ass"),
        lit_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")};
    const Str keys[] = {
        lit_str("3bc37118e625093e9b79ed08930ea7af7389591233fdd92dddf369371e60dbc0"),
        lit_str("ca6e6d4f7568ea657b09ce12636e811a2567b66d62f4a38c9a0752e3977d3e5d"),
        lit_str("41ff739e02993513386b70b4c6781e18f8be16f03ad67d744de353d9117fbba9")};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        char output[kPasswordRecordBytes + 1]{};
        output[kPasswordRecordBytes] = '!';
        u32 length = 999;
        REQUIRE(password_hash(
            passwords[i.index()], {kPasswordSalt, 16}, output, kPasswordRecordBytes, length));
        CHECK(length == kPasswordRecordBytes);
        CHECK(output[kPasswordRecordBytes] == '!');
        CHECK((Str{output + length - 64, 64}.eq(keys[i.index()])));
        CHECK(password_verify(passwords[i.index()], {output, length}));
    }
    CHECK(!password_verify(lit_str("Password"), kPasswordRecord));
    CHECK(!password_verify(lit_str("password!"), kPasswordRecord));
}

TEST(password, maximum_length_and_overlapping_buffers) {
    char password[kPasswordMaxBytes];
    for (char& c : password) c = 'x';
    char output[kPasswordRecordBytes];
    u32 length = 0;
    REQUIRE(password_hash(
        {password, sizeof(password)}, {kPasswordSalt, 16}, output, sizeof(output), length));
    CHECK((Str{output + length - 64, 64}.eq(
        lit_str("e7ca86fcdbb39bab2f02b6f9ef1225d6009bf5e88f5c1520d8d142bb2b331454"))));
    CHECK(password_verify({password, sizeof(password)}, {output, length}));
    // The native API stages output, so an overlapping salt is consumed first.
    for (const auto j : ::safecpp::checked_index_range<16>::constant<16>())
        output[j.index()] = kPasswordSalt[j.index()];
    REQUIRE(password_hash(lit_str("password"), {output, 16}, output, sizeof(output), length));
    CHECK((Str{output, length}.eq(kPasswordRecord)));
}

TEST(password, malformed_records_and_invalid_inputs) {
    char record[kPasswordRecordBytes + 1];
    for (::safecpp::range_int<0, __int128_t{kPasswordRecordBytes} + 1> i; i < kPasswordRecordBytes;
         ++i)
        record[i.index()] = kPasswordRecord.ptr[i.index()];
    record[kPasswordRecordBytes] = 0;
    CHECK(!password_verify(lit_str("password"), {nullptr, kPasswordRecordBytes}));
    CHECK(!password_verify(lit_str("password"), {record, kPasswordRecordBytes - 1}));
    CHECK(!password_verify(lit_str("password"), {record, kPasswordRecordBytes + 1}));
    // Version, iteration count, separators, uppercase salt, invalid hash/NUL.
    const u32 positions[] = {0, 5, 18, 25, 32, 58, 59, 122};
    for (u32 pos : positions) {
        const char saved = record[pos];
        record[pos] = 'Z';
        CHECK(!password_verify(lit_str("password"), {record, kPasswordRecordBytes}));
        record[pos] = 0;
        CHECK(!password_verify(lit_str("password"), {record, kPasswordRecordBytes}));
        record[pos] = saved;
    }
    CHECK(!password_verify({}, kPasswordRecord));
    CHECK(!password_verify({nullptr, 5}, kPasswordRecord));
    char too_long[kPasswordMaxBytes + 1]{};
    CHECK(!password_verify({too_long, sizeof(too_long)}, kPasswordRecord));
    char output[kPasswordRecordBytes];
    for (char& c : output) c = '!';
    u32 length = 42;
    CHECK(!password_hash({}, {kPasswordSalt, 16}, output, sizeof(output), length));
    CHECK(length == 0);
    CHECK(!password_hash({nullptr, 4}, {kPasswordSalt, 16}, output, sizeof(output), length));
    CHECK(!password_hash(
        {too_long, sizeof(too_long)}, {kPasswordSalt, 16}, output, sizeof(output), length));
    CHECK(!password_hash(lit_str("password"), {nullptr, 16}, output, sizeof(output), length));
    CHECK(!password_hash(lit_str("password"), {kPasswordSalt, 15}, output, sizeof(output), length));
    CHECK(!password_hash(lit_str("password"), {}, output, sizeof(output), length));
    CHECK(
        !password_hash(lit_str("password"), {kPasswordSalt, 16}, nullptr, sizeof(output), length));
    CHECK(!password_hash(
        lit_str("password"), {kPasswordSalt, 16}, output, sizeof(output) - 1, length));
    CHECK(length == 0);
    for (char c : output) CHECK(c == '!');
}

TEST(password, random_salt_failure_and_preflight) {
    char output[kPasswordRecordBytes];
    for (char& c : output) c = '!';
    u32 length = 99;
    u32 calls = 0;
    auto entropy = [&](u8* bytes, u32 count) -> i32 {
        test::add_test_count(calls);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) bytes[i.index()] = 42;
        return -1;
    };
    CHECK(!detail::password_hash_random({}, output, sizeof(output), length, entropy));
    CHECK(!detail::password_hash_random({nullptr, 3}, output, sizeof(output), length, entropy));
    CHECK(!detail::password_hash_random(
        lit_str("password"), nullptr, sizeof(output), length, entropy));
    CHECK(!detail::password_hash_random(
        lit_str("password"), output, sizeof(output) - 1, length, entropy));
    char oversized[kPasswordMaxBytes + 1]{};
    CHECK(!detail::password_hash_random(
        {oversized, sizeof(oversized)}, output, sizeof(output), length, entropy));
    CHECK(calls == 0);
    CHECK(length == 0);
    CHECK(!detail::password_hash_random(
        lit_str("password"), output, sizeof(output), length, entropy));
    CHECK(calls == 1);
    // Partial writes followed by failure never produce a stored credential.
    const i32 results[] = {-1, 0, 1, 15, 17};
    for (i32 result : results) {
        CHECK(!detail::password_hash_random(
            lit_str("password"),
            output,
            sizeof(output),
            length,
            [result](u8* bytes, unsigned count) -> int {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i.to<unsigned>() < count; ++i)
                    bytes[i.index()] = 9;
                return result;
            }));
        CHECK(length == 0);
        for (char c : output) CHECK(c == '!');
    }
}

TEST(password, random_salt_success_and_system_entropy) {
    char output[kPasswordRecordBytes + 1]{};
    output[kPasswordRecordBytes] = '!';
    u32 length = 0;
    u32 calls = 0;
    REQUIRE(detail::password_hash_random(
        lit_str("password"),
        output,
        kPasswordRecordBytes,
        length,
        [&](u8* bytes, unsigned count) -> int {
            test::add_test_count(calls);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i.to<unsigned>() < count; ++i)
                bytes[i.index()] = ::safecpp::bounded_remainder<256>(i.to_u64()).to<u8>();
            return ::rut::test::checked_test_integer<int>(count);
        }));
    CHECK(calls == 1);
    CHECK((Str{output, length}.eq(kPasswordRecord)));
    CHECK(output[kPasswordRecordBytes] == '!');
    // Real OS entropy smoke test. Verification also confirms salt serialization.
    REQUIRE(password_hash(lit_str("password"), output, kPasswordRecordBytes, length));
    REQUIRE(length == kPasswordRecordBytes);
    CHECK(password_verify(lit_str("password"), {output, length}));
    CHECK(output[kPasswordRecordBytes] == '!');
    // Avoid probabilistic assertions about RNG distribution or uniqueness.
}

namespace {
PasswordTaskStatus wait_password(PasswordWorker& worker, PasswordTask task, bool running = false) {
    const timespec pause = {0, 1000000};
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<30000>::constant<30000>()) {
        auto status = worker.poll(task);
        if (running && status == PasswordTaskStatus::Running) return status;
        if (status != PasswordTaskStatus::Queued && status != PasswordTaskStatus::Running)
            return status;
        nanosleep(&pause, nullptr);
    }
    return PasswordTaskStatus::Invalid;
}
}  // namespace

TEST(password_worker, lifecycle_and_invalid_inputs) {
    PasswordWorker worker;
    CHECK(worker.submit(lit_str("password"), kPasswordRecord).owner == nullptr);
    CHECK(worker.poll({}) == PasswordTaskStatus::Invalid);
    CHECK(!worker.cancel({}));
    worker.stop();
    REQUIRE(worker.start().has_value());
    CHECK(!worker.start().has_value());
    CHECK(worker.submit({}, kPasswordRecord).owner == nullptr);
    CHECK(worker.submit({nullptr, 1}, kPasswordRecord).owner == nullptr);
    char oversized[kPasswordMaxBytes + 1]{};
    CHECK(worker.submit({oversized, sizeof(oversized)}, kPasswordRecord).owner == nullptr);
    CHECK(worker.submit(lit_str("p"), {}).owner == nullptr);
    CHECK(worker.submit(lit_str("p"), {nullptr, kPasswordRecordBytes}).owner == nullptr);
    CHECK(worker.submit(lit_str("p"), {kPasswordRecord.ptr, kPasswordRecordBytes - 1}).owner ==
          nullptr);
    CHECK(worker.poll({&worker, 1, PasswordWorker::kCapacity}) == PasswordTaskStatus::Invalid);
    CHECK(!worker.cancel({&worker, 1, PasswordWorker::kCapacity}));
    worker.stop();
    worker.stop();
}

TEST(password_worker, copied_inputs_and_consumed_generation) {
    PasswordWorker worker;
    REQUIRE(worker.start().has_value());
    char password[] = "password";
    char record[kPasswordRecordBytes];
    for (::safecpp::range_int<0, __int128_t{sizeof(record)} + 1> i; i < sizeof(record); ++i)
        record[i.index()] = kPasswordRecord.ptr[i.index()];
    const auto first = worker.submit({password, 8}, {record, sizeof(record)});
    REQUIRE(first.owner != nullptr);
    for (char& c : password) c = 'x';
    for (char& c : record) c = '!';
    CHECK(wait_password(worker, first) == PasswordTaskStatus::Matched);
    CHECK(worker.poll(first) == PasswordTaskStatus::Invalid);
    const auto second = worker.submit(lit_str("wrong"), kPasswordRecord);
    REQUIRE(second.owner != nullptr);
    CHECK(second.generation != first.generation);
    CHECK(!worker.cancel(first));
    CHECK(wait_password(worker, second) == PasswordTaskStatus::Rejected);
    CHECK(!worker.cancel(second));
    const auto malformed = worker.submit(lit_str("p"), {record, sizeof(record)});
    REQUIRE(malformed.owner != nullptr);
    CHECK(wait_password(worker, malformed) == PasswordTaskStatus::Rejected);
}

TEST(password_worker, saturation_cancel_running_and_queued) {
    PasswordWorker worker;
    REQUIRE(worker.start().has_value());
    PasswordTask tasks[PasswordWorker::kCapacity];
    for (auto& task : tasks) {
        task = worker.submit(lit_str("password"), kPasswordRecord);
        REQUIRE(task.owner != nullptr);
    }
    // Done jobs retain their slots, making saturation independent of timing.
    CHECK(worker.submit(lit_str("password"), kPasswordRecord).owner == nullptr);
    const auto observed = wait_password(worker, tasks[0], true);
    REQUIRE(observed == PasswordTaskStatus::Running || observed == PasswordTaskStatus::Matched);
    // An oversubscribed host may finish the KDF before this producer runs.
    if (observed == PasswordTaskStatus::Running) CHECK(worker.cancel(tasks[0]));
    CHECK(!worker.cancel(tasks[0]));
    CHECK(worker.poll(tasks[0]) == PasswordTaskStatus::Invalid);
    for (::safecpp::range_int<1, __int128_t{PasswordWorker::kCapacity} + 1> i;
         i < PasswordWorker::kCapacity;
         ++i) {
        CHECK(worker.cancel(tasks[i.index()]));
        CHECK(worker.poll(tasks[i.index()]) == PasswordTaskStatus::Invalid);
    }
    // stop waits only for in-flight work and wipes queued cancelled jobs.
    worker.stop();
    REQUIRE(worker.start().has_value());
    const auto restarted = worker.submit(lit_str("password"), kPasswordRecord);
    REQUIRE(restarted.owner != nullptr);
    for (auto task : tasks) {
        CHECK(worker.poll(task) == PasswordTaskStatus::Invalid);
        CHECK(!worker.cancel(task));
    }
    CHECK(wait_password(worker, restarted) == PasswordTaskStatus::Matched);
}

TEST(password_worker, cancel_completed_result) {
    PasswordWorker worker;
    REQUIRE(worker.start().has_value());
    const auto first = worker.submit(lit_str("password"), kPasswordRecord);
    REQUIRE(first.owner != nullptr);
    char malformed[kPasswordRecordBytes]{};
    const auto barrier = worker.submit(lit_str("p"), {malformed, sizeof(malformed)});
    REQUIRE(barrier.owner != nullptr);
    // Slots are scanned in order. Completion of slot 1 proves slot 0 is Done,
    // without consuming its result or making a wall-clock assumption.
    REQUIRE(wait_password(worker, barrier) == PasswordTaskStatus::Rejected);
    CHECK(worker.cancel(first));
    CHECK(worker.poll(first) == PasswordTaskStatus::Invalid);
    CHECK(!worker.cancel(first));
}

TEST(password_worker, foreign_tokens_and_shutdown) {
    PasswordWorker worker;
    PasswordWorker other;
    REQUIRE(worker.start().has_value());
    REQUIRE(other.start().has_value());
    const auto task = worker.submit(lit_str("password"), kPasswordRecord);
    REQUIRE(task.owner != nullptr);
    CHECK(other.poll(task) == PasswordTaskStatus::Invalid);
    CHECK(!other.cancel(task));
    // Pending work and unconsumed results may be abandoned at lifecycle stop.
    worker.stop();
    CHECK(worker.poll(task) == PasswordTaskStatus::Invalid);
    CHECK(!worker.cancel(task));
    CHECK(worker.submit(lit_str("password"), kPasswordRecord).owner == nullptr);
    REQUIRE(worker.start().has_value());
    const auto replacement = worker.submit(lit_str("password"), kPasswordRecord);
    REQUIRE(replacement.owner != nullptr);
    CHECK(!worker.cancel(task));
    CHECK(wait_password(worker, replacement) == PasswordTaskStatus::Matched);
}

namespace {
bool password_ready(PasswordWorker& worker) {
    pollfd event = {worker.completion_fd(), POLLIN, 0};
    return ::poll(&event, 1, 10000) == 1 && (event.revents & POLLIN);
}
}  // namespace

TEST(password_request, idle_fd_wakeup_and_once_only_result) {
    PasswordWorker worker;
    CHECK(worker.completion_fd() == -1);
    CHECK(!worker.drain_completions());
    REQUIRE(worker.start().has_value());
    REQUIRE(worker.completion_fd() >= 0);
    CHECK((fcntl(worker.completion_fd(), F_GETFL) & O_NONBLOCK) != 0);
    CHECK((fcntl(worker.completion_fd(), F_GETFD) & FD_CLOEXEC) != 0);
    REQUIRE(worker.drain_completions());
    PasswordRequest request;
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 100, 60000));
    CHECK(request.deadline_ms() == 60100);
    CHECK(!request.begin(worker, lit_str("wrong"), kPasswordRecord, 100, 100));
    CHECK(request.take() == PasswordRequestStatus::Idle);
    // No HTTP traffic, active polling of task state, or maintenance timer needed.
    REQUIRE(password_ready(worker));
    REQUIRE(worker.drain_completions());
    CHECK(request.poll(101) == PasswordRequestStatus::Matched);
    CHECK(request.poll(102) == PasswordRequestStatus::Matched);
    CHECK(request.take() == PasswordRequestStatus::Matched);
    CHECK(request.take() == PasswordRequestStatus::Idle);
    CHECK(request.deadline_ms() == 0);
    request.reset();
    worker.stop();
    CHECK(worker.completion_fd() == -1);
}

TEST(password_request, deadline_beats_completed_result_and_reuse) {
    PasswordWorker worker;
    REQUIRE(worker.start().has_value());
    PasswordRequest request;
    CHECK(!request.begin(worker, lit_str("password"), kPasswordRecord, 100, 0));
    CHECK(!request.begin(worker, lit_str("password"), kPasswordRecord, 100, 60001));
    CHECK(!request.begin(worker, lit_str("password"), kPasswordRecord, ~u64{0}, 10));
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 100, 10));
    REQUIRE(password_ready(worker));
    REQUIRE(worker.drain_completions());
    CHECK(request.poll(110) == PasswordRequestStatus::TimedOut);
    CHECK(request.poll(111) == PasswordRequestStatus::TimedOut);
    CHECK(request.take() == PasswordRequestStatus::TimedOut);
    REQUIRE(request.begin(worker, lit_str("wrong"), kPasswordRecord, 200, 60000));
    REQUIRE(password_ready(worker));
    REQUIRE(worker.drain_completions());
    CHECK(request.poll(201) == PasswordRequestStatus::Rejected);
    CHECK(request.take() == PasswordRequestStatus::Rejected);
    request.reset();
}

TEST(password_request, cancel_close_and_unavailable) {
    PasswordWorker worker;
    PasswordRequest request;
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 0, 10));
    CHECK(request.take() == PasswordRequestStatus::Unavailable);
    REQUIRE(worker.start().has_value());
    REQUIRE(request.begin(worker, {}, kPasswordRecord, 0, 10));
    CHECK(request.take() == PasswordRequestStatus::Unavailable);
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 0, 60000));
    request.cancel();
    CHECK(request.poll(1) == PasswordRequestStatus::Cancelled);
    CHECK(request.take() == PasswordRequestStatus::Cancelled);
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 0, 60000));
    request.reset();  // Connection close/reload detaches before worker shutdown.
    CHECK(request.poll(1) == PasswordRequestStatus::Idle);
    worker.stop();
    REQUIRE(worker.start().has_value());
    REQUIRE(worker.drain_completions());
    REQUIRE(request.begin(worker, lit_str("wrong"), kPasswordRecord, 10, 60000));
    // A fresh request must never consume a cancelled predecessor's success.
    REQUIRE(password_ready(worker));
    REQUIRE(worker.drain_completions());
    CHECK(request.poll(11) == PasswordRequestStatus::Rejected);
    CHECK(request.take() == PasswordRequestStatus::Rejected);
    request.reset();
}

TEST(password_request, queue_pressure_and_pending_timeout) {
    PasswordWorker worker;
    REQUIRE(worker.start().has_value());
    PasswordTask tasks[PasswordWorker::kCapacity];
    char malformed[kPasswordRecordBytes]{};
    for (auto& task : tasks) {
        task = worker.submit(lit_str("p"), {malformed, sizeof(malformed)});
        REQUIRE(task.owner != nullptr);
    }
    PasswordRequest request;
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 1, 10));
    CHECK(request.take() == PasswordRequestStatus::Unavailable);
    for (auto task : tasks) worker.cancel(task);
    worker.stop();
    REQUIRE(worker.start().has_value());
    REQUIRE(request.begin(worker, lit_str("password"), kPasswordRecord, 1, 10));
    CHECK(request.poll(11) == PasswordRequestStatus::TimedOut);
    CHECK(request.take() == PasswordRequestStatus::TimedOut);
    request.reset();
}

TEST(password_worker, completion_fd_restart_and_cancel_cleanup) {
    PasswordWorker worker;
    for ([[maybe_unused]] const auto attempt : ::safecpp::checked_index_range<3>::constant<3>()) {
        REQUIRE(worker.start().has_value());
        const auto task = worker.submit(lit_str("password"), kPasswordRecord);
        REQUIRE(task.owner != nullptr);
        REQUIRE(worker.cancel(task));
        REQUIRE(password_ready(worker));
        REQUIRE(worker.drain_completions());
        CHECK(worker.poll(task) == PasswordTaskStatus::Invalid);
        const i32 fd = worker.completion_fd();
        worker.stop();
        errno = 0;
        CHECK(fcntl(fd, F_GETFD) == -1);
        CHECK(errno == EBADF);
    }
}

TEST(hash, consistent_hash_vectors_and_validation) {
    constexpr Str seed = lit_str("0123456789abcdef0123456789abcdef");
    u8 digest[32];
    REQUIRE(consistent_hash_digest(lit_str("tenant-42"), 1, seed, digest));
    // Generated independently with Python hashlib/hmac (see wire test oracle).
    const u8 expected[32] = {0xe9, 0x79, 0x1c, 0x2c, 0x5d, 0x8d, 0x6d, 0xed, 0x88, 0x8e, 0x7f,
                             0x8f, 0xf9, 0x47, 0x9c, 0xc8, 0x7a, 0x5e, 0x30, 0xef, 0xba, 0xd5,
                             0x51, 0x97, 0x52, 0x9c, 0x87, 0xb2, 0xfd, 0x30, 0x7b, 0x5d};
    CHECK(__builtin_memcmp(digest, expected, 32) == 0);
    CHECK_EQ(consistent_hash_cost(0), 274877906944ull);
    CHECK_EQ(consistent_hash_cost(1), 274877906944ull);
    CHECK_EQ(consistent_hash_cost(2), 270582939648ull);
    CHECK_EQ(consistent_hash_cost(3), 268070544839ull);
    CHECK_EQ(consistent_hash_cost(u64{1} << 63), 4294967296ull);
    CHECK_EQ(consistent_hash_cost(~u64{0}), 1ull);
    u8 bytes[16];
    CHECK_FALSE(consistent_hash_seed(lit_str("00000000000000000000000000000000"), bytes));
    CHECK_FALSE(consistent_hash_seed(lit_str("0123456789ABCDEF0123456789abcdef"), bytes));
    CHECK_FALSE(consistent_hash_digest({}, 1, seed, digest));
    char oversized[4097]{};
    CHECK_FALSE(consistent_hash_digest({oversized, 4097}, 1, seed, digest));
    REQUIRE(consistent_hash_digest({"a\0b", 3}, 1, seed, digest));
    u8 other[32];
    REQUIRE(consistent_hash_digest({"a\0c", 3}, 1, seed, other));
    CHECK(__builtin_memcmp(digest, other, 32) != 0);
}

TEST(hash, consistent_hash_seed_visits_first_and_last_nibbles) {
    u8 bytes[16]{};
    const u8 expected[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    REQUIRE(consistent_hash_seed(lit_str("000102030405060708090a0b0c0d0e0f"), bytes));
    CHECK(__builtin_memcmp(bytes, expected, sizeof(bytes)) == 0);
    const u8 last_only[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    REQUIRE(consistent_hash_seed(lit_str("00000000000000000000000000000001"), bytes));
    CHECK(__builtin_memcmp(bytes, last_only, sizeof(bytes)) == 0);
    CHECK_FALSE(consistent_hash_seed(lit_str("000102030405060708090a0b0c0d0e0"), bytes));
    CHECK_FALSE(consistent_hash_seed(lit_str("000102030405060708090a0b0c0d0e0ff"), bytes));
    CHECK_FALSE(consistent_hash_seed(lit_str("g00102030405060708090a0b0c0d0e0f"), bytes));
    CHECK_FALSE(consistent_hash_seed(lit_str("000102030405060708090a0b0c0d0e0g"), bytes));
}

TEST(hash, consistent_hash_distribution_remapping_and_eligibility) {
    sockaddr_in addresses[8]{};
    u16 weights[8] = {1, 3, 1, 1, 1, 1, 1, 1};
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        addresses[i.index()].sin_family = AF_INET;
        addresses[i.index()].sin_addr.s_addr = htonl(0x7f000001);
        addresses[i.index()].sin_port = htons(test::checked_test_sum<u16>(9000, i.to<unsigned>()));
    }
    u32 hits[2]{};
    ForwardLoadBalance spec{};
    spec.hash_status = 1;
    constexpr Str seed = lit_str("0123456789abcdef0123456789abcdef");
    for (::safecpp::range_int<0, 100001> k; k < 100000; ++k) {
        const u8 key[] = {
            ::safecpp::bounded_remainder<256>(shift_right_bits<24u>(k.to_u64())).to<u8>(),
            ::safecpp::bounded_remainder<256>(shift_right_bits<16u>(k.to_u64())).to<u8>(),
            ::safecpp::bounded_remainder<256>(shift_right_bits<8u>(k.to_u64())).to<u8>(),
            ::safecpp::bounded_remainder<256>(k.to_u64()).to<u8>()};
        REQUIRE(consistent_hash_digest(
            {reinterpret_cast<const char*>(key), 4}, 1, seed, spec.hash_digest));
        const auto old = select_consistent_hash(spec, addresses, weights, 2, BackendMask{3});
        REQUIRE(old >= 0 && old < 2);
        test::add_test_count(hits[old]);
        const auto added = select_consistent_hash(spec, addresses, weights, 3, BackendMask{7});
        CHECK(added == old || added == 2);
        const auto removed = select_consistent_hash(spec, addresses, weights, 3, BackendMask{3});
        CHECK_EQ(removed, old);
        const u16 increased[] = {2, 3};
        const auto changed = select_consistent_hash(spec, addresses, increased, 2, BackendMask{3});
        CHECK(changed == old || changed == 0);
        const sockaddr_in reverse[] = {addresses[1], addresses[0]};
        const u16 reversed[] = {3, 1};
        CHECK_EQ(select_consistent_hash(spec, reverse, reversed, 2, BackendMask{3}),
                 test::checked_test_difference(range_constant<1>().value(), old));
        CHECK_EQ(select_consistent_hash(spec, addresses, weights, 8, BackendMask{128}),
                 range_constant<7>().value());
    }
    CHECK(hits[0] > 24000 && hits[0] < 26000);
    CHECK(hits[1] > 74000 && hits[1] < 76000);
    CHECK_EQ(select_consistent_hash(spec, addresses, weights, 8, BackendMask::none()),
             range_constant<8>().value());
    weights[0] = 0;
    CHECK_EQ(select_consistent_hash(spec, addresses, weights, 2, BackendMask{1}),
             range_constant<2>().value());
    addresses[1] = addresses[0];
    CHECK_EQ(select_consistent_hash(spec, addresses, weights, 2, BackendMask{3}),
             range_constant<2>().value());
    spec.hash_status = 0;
    CHECK_EQ(select_consistent_hash(spec, addresses, weights, 2, BackendMask{3}),
             range_constant<2>().value());
}

TEST(hash, consistent_hash_bounded_cost_and_max_u16_weight) {
    constexpr Str seed = lit_str("0123456789abcdef0123456789abcdef");
    ForwardLoadBalance spec{};
    spec.hash_status = 1;
    REQUIRE(consistent_hash_digest(lit_str("bounded-cost"), 1, seed, spec.hash_digest));

    sockaddr_in addresses[2]{};
    constexpr u16 kPorts[]{9100, 9101};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        addresses[i.index()].sin_family = AF_INET;
        addresses[i.index()].sin_addr.s_addr = htonl(0x7f000001);
        addresses[i.index()].sin_port = htons(kPorts[i.index()]);
    }
    ConsistentHashCost cost;
    REQUIRE(consistent_hash_score(spec.hash_digest, addresses[0], cost));
    CHECK(cost < i64{65} * (i64{1} << 32));
    const auto max_product = cost * range_int<0, 65536>{u16{UINT16_MAX}};
    CHECK(max_product.value() >= cost.value());

    const u16 equal_weights[] = {1, 1};
    const u16 max_weights[] = {UINT16_MAX, UINT16_MAX};
    CHECK_EQ(select_consistent_hash(spec, addresses, equal_weights, 2, BackendMask{3}),
             select_consistent_hash(spec, addresses, max_weights, 2, BackendMask{3}));
    const u16 skewed_weights[] = {UINT16_MAX, 1};
    CHECK(select_consistent_hash(spec, addresses, skewed_weights, 2, BackendMask{3}) < 2);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
