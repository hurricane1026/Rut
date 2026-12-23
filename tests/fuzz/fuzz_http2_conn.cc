#include "rut/common/range_int.h"
#include "rut/runtime/http2_conn.h"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

using namespace rut;

namespace {

void fuzz_on_headers(void* /*ctx*/,
                     Http2Conn& /*c*/,
                     Http2WireStreamId /*sid*/,
                     const hpack::Header* hs,
                     i64 n,
                     bool /*end_stream*/) {
    ParsedRequest req;
    [[maybe_unused]] const bool ok = h2_headers_to_request(hs, n, &req);
}

void fuzz_on_data(void* /*ctx*/,
                  Http2Conn& /*c*/,
                  Http2WireStreamId /*sid*/,
                  const u8* /*data*/,
                  i64 /*len*/,
                  bool /*end_stream*/) {}

void fuzz_on_reset(void* /*ctx*/, Http2Conn& /*c*/, Http2WireStreamId /*sid*/, Http2Error /*err*/) {
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    StrLength len;
    if (!len.try_set(size) || len.value() < 2 || len.value() > 32768) return 0;

    const u8 mode = data[0];
    const bool prepend_preface = (mode & 1u) != 0u;
    const bool client_mode = (mode & 2u) != 0u;
    const i64 chunk_step = 1 + (range_int{mode >> 2u}.value() % 32);

    std::vector<u8> wire;
    if (!client_mode && prepend_preface) {
        wire.insert(
            wire.end(), kClientPreface, kClientPreface + range_int{kClientPrefaceLen}.value());
    }
    wire.insert(wire.end(), data + 1, data + size);

    Http2Conn conn;
    if (client_mode) {
        conn.init_client();
        [[maybe_unused]] Http2Stream* s = conn.open_stream(1);
    } else {
        conn.init();
    }
    conn.on_headers = fuzz_on_headers;
    conn.on_data = fuzz_on_data;
    conn.on_reset = fuzz_on_reset;

    std::vector<u8> buf;
    StrLength total;
    if (!total.try_set(wire.size())) return 0;
    for (i64 off = 0; off < total.value(); off += chunk_step) {
        const i64 take = (total.value() - off) < chunk_step ? (total.value() - off) : chunk_step;
        buf.insert(buf.end(), wire.begin() + off, wire.begin() + off + take);
        u8 out[4096];
        i64 out_len = 0;
        StrLength blen;
        if (!blen.try_set(buf.size())) return 0;
        const Http2Result res = conn.process(buf.data(), blen.value(), out, sizeof(out), &out_len);
        if (res.consumed < 0 || res.consumed > blen.value())
            RUT_TRAP("Http2Conn::process consumed out of bounds");
        if (out_len < 0 || out_len > 4096) RUT_TRAP("Http2Conn::process out_len out of bounds");
        if (res.consumed > 0) buf.erase(buf.begin(), buf.begin() + res.consumed);
        if (res.close) break;
    }
    return 0;
}
