#include "rut/runtime/grpc_protocol.h"
#include "rut/runtime/grpc_web.h"
#include "test.h"

#include <string.h>

using namespace rut;

TEST(grpc_web, types) {
    CHECK(grpc_web_content_type({"application/grpc-web", 20}));
    CHECK(grpc_web_content_type({"application/grpc-web+proto", 26}));
    CHECK(grpc_web_content_type({"APPLICATION/GRPC-WEB", 20}));
    CHECK(grpc_web_content_type({"Application/Grpc-Web+Proto", 26}));
    CHECK(!grpc_web_content_type({"application/grpc-web-text", 25}));
    CHECK(!grpc_web_content_type({"application/grpc-web+json", 25}));
    CHECK(!grpc_web_content_type({"application/grpc-webx", 21}));
    CHECK(!grpc_content_type({"application/grpc-web", 20}));
    CHECK(!grpc_content_type({"application/grpc-web+proto", 26}));
    CHECK(!grpc_web_content_type({"application/grpc", 16}));
    CHECK(!grpc_web_content_type({"application/grpc+proto", 22}));
}

TEST(grpc_web, request) {
    const u8 data[] = {0, 0, 0, 0, 3, 0, 0xff, 42};
    GrpcWebFrame frame{};
    range_int<0, 8> n;
    do {
        CHECK(grpc_web_parse_request(data, n.value(), &frame) == GrpcWebError::ShortFrame);
    } while (n.try_set((n + range_constant<1>()).value()));
    CHECK(grpc_web_parse_request(data, 8, &frame) == GrpcWebError::None);
    CHECK_EQ(frame.offset, 5);
    CHECK_EQ(frame.length, 3);
    CHECK_EQ(memcmp(data + frame.offset, data + 5, 3), 0);
    const u8 extra[] = {0, 0, 0, 0, 0, 0};
    CHECK(grpc_web_parse_request(extra, 6, &frame) == GrpcWebError::MultipleFrames);
    const u8 compressed[] = {1, 0, 0, 0, 0};
    const u8 trailers[] = {0x80, 0, 0, 0, 0};
    const u8 oversized[] = {0, 0, 0, 0x10, 1};
    const u8 max_wire_length[] = {0, 0xff, 0xff, 0xff, 0xff};
    CHECK(grpc_web_parse_request(compressed, 5, &frame) == GrpcWebError::Compressed);
    CHECK(grpc_web_parse_request(trailers, 5, &frame) == GrpcWebError::ClientTrailer);
    CHECK(grpc_web_parse_request(oversized, 5, &frame) == GrpcWebError::Oversized);
    CHECK(grpc_web_parse_request(max_wire_length, 5, &frame) == GrpcWebError::Oversized);
    u8 max[4101] = {0, 0, 0, 0x10, 0};
    range_int<0, 4101> cut;
    do {
        CHECK(grpc_web_parse_request(max, cut.value(), &frame) == GrpcWebError::ShortFrame);
    } while (cut.try_set((cut + range_constant<1>()).value()));
    CHECK(grpc_web_parse_request(max, sizeof(max), &frame) == GrpcWebError::None);
    CHECK_EQ(frame.offset, 5);
    CHECK_EQ(frame.length, 4096);
}

TEST(grpc_web, response) {
    const hpack::Header fields[] = {{{"grpc-status", 11}, {"0", 1}},
                                    {{"grpc-message", 12}, {"hi%20ok", 7}}};
    const u8 response[] = {0, 0, 0, 0, 1, 42};
    const u8 expected[] = {0,   0,    0,    0,   1,   42,  0x80, 0,   0,   0,   37,  'g',
                           'r', 'p',  'c',  '-', 's', 't', 'a',  't', 'u', 's', ':', ' ',
                           '0', '\r', '\n', 'g', 'r', 'p', 'c',  '-', 'm', 'e', 's', 's',
                           'a', 'g',  'e',  ':', ' ', 'h', 'i',  '%', '2', '0', 'o', 'k'};
    u8 out[sizeof(expected)];
    range_int<0, sizeof(expected)> cap;
    do {
        memset(out, 0x5a, sizeof(out));
        i64 written = 99;
        CHECK(grpc_web_write_response(
                  fields, 2, response, sizeof(response), out, cap.value(), &written) ==
              GrpcWebError::ShortOutput);
        CHECK_EQ(written, 99);
        for (u8 byte : out) CHECK_EQ(byte, 0x5a);
    } while (cap.try_set((cap + range_constant<1>()).value()));
    i64 written = 0;
    CHECK(grpc_web_write_response(
              fields, 2, response, sizeof(response), out, sizeof(out), &written) ==
          GrpcWebError::None);
    CHECK_EQ(written, range_constant<sizeof(expected)>().value());
    CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
}

TEST(grpc_web, reject_invalid_trailers) {
    u8 out[128];
    i64 written = 0;
    hpack::Header fields[] = {{{"grpc-status", 11}, {"16", 2}},
                              {{"grpc-message", 12}, {"bad%2", 5}}};
    CHECK(grpc_web_write_response(fields, 2, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    fields[1].value = {"bad\r\n", 5};
    CHECK(grpc_web_write_response(fields, 2, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    fields[1] = fields[0];
    CHECK(grpc_web_write_response(fields, 2, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    fields[0].value = {"01", 2};
    CHECK(grpc_web_write_response(fields, 1, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    fields[0].value = {"17", 2};
    CHECK(grpc_web_write_response(fields, 1, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    fields[0].value = {"16", 2};
    CHECK(grpc_web_write_response(fields, 1, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::None);
    CHECK_EQ(written, 20);
    CHECK_EQ(memcmp(out, "\x80\x00\x00\x00\x0fgrpc-status: 16", 20), 0);
}

TEST(grpc_web, message_boundaries_and_response_rules) {
    char message[1025];
    memset(message, 'a', sizeof(message));
    hpack::Header headers[] = {{{"grpc-status", 11}, {"1", 1}},
                               {{"grpc-message", 12}, {message, 1024}}};
    u8 out[kGrpcWebMaxResponse];
    i64 written = 0;
    CHECK(grpc_web_write_response(headers, 2, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::None);
    CHECK_EQ(written, 1059);
    headers[1].value = {message, 1025};
    CHECK(grpc_web_write_response(headers, 2, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    const u8 empty_frame[] = {0, 0, 0, 0, 0};
    CHECK(grpc_web_write_response(
              headers, 1, empty_frame, sizeof(empty_frame), out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    CHECK(grpc_web_write_response(nullptr, 0, nullptr, 0, out, sizeof(out), &written) ==
          GrpcWebError::InvalidTrailers);
    headers[0].value = {"0", 1};
    CHECK(grpc_web_write_response(
              headers, 1, empty_frame, sizeof(empty_frame), out, sizeof(out), &written) ==
          GrpcWebError::None);
    const u8 expected[] = {0,   0,   0,   0,   0,   0x80, 0,   0,   0,   14,  'g', 'r',
                           'p', 'c', '-', 's', 't', 'a',  't', 'u', 's', ':', ' ', '0'};
    CHECK_EQ(written, range_constant<sizeof(expected)>().value());
    CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
