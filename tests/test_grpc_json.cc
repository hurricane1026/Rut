#include "rut/runtime/grpc_json.h"
#include "test.h"
#include <cstring>
using namespace rut;

TEST(grpc_json, request) {
    const char input[] = " { \"te\\u0078t\" : \"hi\" } ";
    const u8 expected[] = {0, 0, 0, 0, 4, 0x0a, 2, 'h', 'i'};
    u8 out[kGrpcJsonMaxFrame];
    i64 n = 99;
    memset(out, 0x5a, sizeof(out));
    CHECK(grpc_json_encode_request(
              reinterpret_cast<const u8*>(input), sizeof(input) - 1, out, 8, &n) ==
          GrpcJsonError::ShortOutput);
    CHECK_EQ(n, 99);
    CHECK_EQ(out[0], 0x5a);
    CHECK(grpc_json_encode_request(
              reinterpret_cast<const u8*>(input), sizeof(input) - 1, out, sizeof(out), &n) ==
          GrpcJsonError::None);
    CHECK_EQ(n, range_constant<sizeof(expected)>().value());
    CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
    const char* invalid[] = {"{}",
                             "{\"text\":null}",
                             "{\"text\":\"x\",\"text\":\"y\"}",
                             "{\"other\":\"x\"}",
                             "{\"text\":\"\\ud800\"}",
                             "{\"text\":\"x\"}x"};
    for (auto s : invalid) {
        range_int<0, kGrpcJsonMaxInput> len;
        CHECK(len.try_set(strlen(s)));
        CHECK(grpc_json_encode_request(
                  reinterpret_cast<const u8*>(s), len.value(), out, sizeof(out), &n) ==
              GrpcJsonError::Invalid);
    }
    const char escaped[] = "{\"text\":\"\\u0000\\\"\\n\\ud83d\\ude00\"}";
    CHECK(grpc_json_encode_request(
              reinterpret_cast<const u8*>(escaped), sizeof(escaped) - 1, out, sizeof(out), &n) ==
          GrpcJsonError::None);
    const u8 bytes[] = {0, 0, 0, 0, 9, 10, 7, 0, '"', '\n', 0xf0, 0x9f, 0x98, 0x80};
    CHECK_EQ(n, range_constant<sizeof(bytes)>().value());
    CHECK_EQ(memcmp(out, bytes, sizeof(bytes)), 0);
}

TEST(grpc_json, boundaries) {
    char input[1040] = "{\"text\":\"";
    u8 out[kGrpcJsonMaxFrame];
    i64 written = 0;
    const i64 sizes[] = {0, 1, 127, 128, 1024, 1025};
    for (i64 size : sizes) {
        range_int<0, 1026> bounded;
        CHECK(bounded.try_set(size));
        memset(input + 9, 'x', bounded.to_u64());
        input[(bounded + range_constant<9>()).index()] = '"';
        input[(bounded + range_constant<10>()).index()] = '}';
        auto result = grpc_json_encode_request(reinterpret_cast<const u8*>(input),
                                               (bounded + range_constant<11>()).value(),
                                               out,
                                               sizeof(out),
                                               &written);
        CHECK(result == (size > 1024 ? GrpcJsonError::Oversized : GrpcJsonError::None));
        if (size == 0) {
            CHECK_EQ(written, 5);
            CHECK_EQ(out[4], 0);
        }
        if (size == 127) {
            CHECK_EQ(out[6], 127);
        }
        if (size == 128) {
            CHECK_EQ(out[6], 0x80);
            CHECK_EQ(out[7], 1);
        }
    }
}

TEST(grpc_json, response) {
    hpack::Header status[] = {{{"grpc-status", 11}, {"0", 1}}};
    const u8 frame[] = {0, 0, 0, 0, 4, 10, 2, 'h', 'i'};
    u8 out[kGrpcJsonMaxResponse];
    i64 n = 77, http = 88;
    CHECK(grpc_json_write_response(frame, sizeof(frame), status, 1, out, 12, &n, &http) ==
          GrpcJsonError::ShortOutput);
    CHECK_EQ(n, 77);
    CHECK_EQ(http, 88);
    CHECK(grpc_json_write_response(frame, sizeof(frame), status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::None);
    CHECK_EQ(n, 13);
    CHECK_EQ(http, 200);
    CHECK_EQ(memcmp(out, "{\"text\":\"hi\"}", 13), 0);
    const u8 empty[] = {0, 0, 0, 0, 0};
    CHECK(grpc_json_write_response(empty, sizeof(empty), status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::None);
    CHECK_EQ(memcmp(out, "{\"text\":\"\"}", 11), 0);
    const u8 noncanonical[] = {0, 0, 0, 0, 3, 10, 0x80, 0};
    CHECK(grpc_json_write_response(
              noncanonical, sizeof(noncanonical), status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    CHECK(grpc_json_write_response(
              frame, sizeof(frame) - 1, status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    CHECK(grpc_json_write_response(frame, sizeof(frame), nullptr, 0, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    hpack::Header duplicate[] = {status[0], status[0]};
    CHECK(
        grpc_json_write_response(frame, sizeof(frame), duplicate, 2, out, sizeof(out), &n, &http) ==
        GrpcJsonError::Invalid);
    status[0].value = {"7", 1};
    CHECK(grpc_json_write_response(nullptr, 0, status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::None);
    CHECK_EQ(http, 403);
    CHECK(grpc_json_write_response(frame, sizeof(frame), status, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
}
TEST(grpc_json, invalid_wire_and_status_mapping) {
    const hpack::Header ok[] = {{{"grpc-status", 11}, {"0", 1}}};
    const u8 empty_field[] = {0, 0, 0, 0, 2, 10, 0};
    const u8 invalid_utf8[] = {0, 0, 0, 0, 3, 10, 1, 0xff};
    const u8 wrong_wire[] = {0, 0, 0, 0, 2, 8, 0};
    const u8 extra[] = {0, 0, 0, 0, 4, 10, 0, 10, 0};
    const u8 repeated[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    u8 out[kGrpcJsonMaxResponse];
    i64 n = 0, http = 0;
    CHECK(grpc_json_write_response(
              empty_field, sizeof(empty_field), ok, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::None);
    CHECK(grpc_json_write_response(
              invalid_utf8, sizeof(invalid_utf8), ok, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    CHECK(grpc_json_write_response(
              wrong_wire, sizeof(wrong_wire), ok, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    CHECK(grpc_json_write_response(extra, sizeof(extra), ok, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::Invalid);
    CHECK(
        grpc_json_write_response(repeated, sizeof(repeated), ok, 1, out, sizeof(out), &n, &http) ==
        GrpcJsonError::Invalid);
    CHECK_EQ(grpc_json_http_status(3), 400);
    CHECK_EQ(grpc_json_http_status(5), 404);
    CHECK_EQ(grpc_json_http_status(7), 403);
    CHECK_EQ(grpc_json_http_status(8), 429);
    CHECK_EQ(grpc_json_http_status(4), 504);
    CHECK_EQ(grpc_json_http_status(14), 503);
    CHECK_EQ(grpc_json_http_status(1), 502);
}

TEST(grpc_json, maximum_escaped_response) {
    u8 frame[kGrpcJsonMaxFrame] = {0, 0, 0, 4, 3, 10, 0x80, 8};
    const hpack::Header ok[] = {{{"grpc-status", 11}, {"0", 1}}};
    u8 out[kGrpcJsonMaxResponse];
    i64 n = 17, http = 18;
    memset(out, 0x5a, sizeof(out));
    CHECK(grpc_json_write_response(frame, sizeof(frame), ok, 1, out, sizeof(out) - 1, &n, &http) ==
          GrpcJsonError::ShortOutput);
    CHECK_EQ(n, 17);
    CHECK_EQ(http, 18);
    CHECK_EQ(out[0], 0x5a);
    CHECK(grpc_json_write_response(frame, sizeof(frame), ok, 1, out, sizeof(out), &n, &http) ==
          GrpcJsonError::None);
    CHECK_EQ(n, kGrpcJsonMaxResponse);
    CHECK_EQ(http, 200);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
