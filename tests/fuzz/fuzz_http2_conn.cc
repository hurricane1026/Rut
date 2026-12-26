#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/http2_conn.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

namespace {

constexpr size_t kMaxH2Input = 32768;
constexpr size_t kPrefaceCap = range_int{kClientPrefaceLen}.to_u64();
constexpr size_t kMaxH2Wire = kPrefaceCap + kMaxH2Input;

using WireLen = range_int<0, __int128_t{kMaxH2Wire} + 1>;

struct FuzzByteBuf {
    u8 data[kMaxH2Wire]{};
    WireLen len{};

    void append(const u8* src, WireLen count) {
        WireLen next;
        if (!next.try_set((len + count).value())) RUT_TRAP("fuzz H2 buffer overflow");
        checked_index_range<kMaxH2Wire> copy_range;
        if (!decltype(copy_range)::try_make(count.value(), &copy_range))
            RUT_TRAP("fuzz H2 append count out of range");
        for (const auto i : copy_range) {
            range_int<0, kMaxH2Wire> dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("fuzz H2 append index overflow");
            dst.at(data) = src[i.index()];
        }
        len = next;
    }

    void consume_prefix(WireLen count) {
        if (count.value() == 0) return;
        if (count.value() > len.value()) RUT_TRAP("fuzz H2 consume past end");
        const auto rem_val = (len - count).max(range_constant<0>()).value();
        WireLen rem;
        if (!rem.try_set(rem_val)) RUT_TRAP("fuzz H2 consume remainder invalid");
        checked_index_range<kMaxH2Wire> move_range;
        if (!decltype(move_range)::try_make(rem.value(), &move_range))
            RUT_TRAP("fuzz H2 consume range out of bounds");
        for (const auto i : move_range) {
            range_int<0, kMaxH2Wire> src_idx;
            if (!src_idx.try_set((count + i).value())) RUT_TRAP("fuzz H2 move index overflow");
            i.at(data) = src_idx.at(data);
        }
        len = rem;
    }
};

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
    range_int<0, __int128_t{kMaxH2Input} + 1> len;
    if (!len.try_set(size) || len.value() < 2) return 0;

    const u8 mode = data[0];
    const bool prepend_preface = (mode & 1u) != 0u;
    const bool client_mode = (mode & 2u) != 0u;
    const auto chunk_step =
        range_constant<1>() + bounded_remainder<32>(shift_right_bits<2u>(range_int{mode}.to_u64()));

    FuzzByteBuf wire;
    if (!client_mode && prepend_preface) {
        WireLen preface_len;
        if (!preface_len.try_set(range_int{kClientPrefaceLen}.value())) return 0;
        wire.append(kClientPreface, preface_len);
    }
    WireLen payload_len;
    if (!payload_len.try_set((len - range_constant<1>()).value())) return 0;
    wire.append(data + 1, payload_len);

    Http2Conn conn;
    if (client_mode) {
        conn.init_client();
        if (!conn.open_stream(1)) RUT_TRAP("fuzz H2 open_stream failed");
    } else {
        conn.init();
    }
    conn.on_headers = fuzz_on_headers;
    conn.on_data = fuzz_on_data;
    conn.on_reset = fuzz_on_reset;

    FuzzByteBuf buf;
    WireLen off{};
    constexpr i64 kOutCap = 4096;
    constexpr i64 kFixedNowSec = 1000;
    while (off.value() < wire.len.value()) {
        const auto rem = (wire.len - off).max(range_constant<0>());
        WireLen take;
        if (!take.try_set(rem.value() < chunk_step.value() ? rem.value() : chunk_step.value()))
            RUT_TRAP("fuzz H2 take bound failed");
        buf.append(wire.data + off.index(), take);
        if (!off.try_set((off + take).value())) RUT_TRAP("fuzz H2 off advance overflow");

        u8 out[kOutCap];
        i64 out_len_raw = 0;
        const Http2Result res = conn.process(
            buf.data, buf.len.value(), out, kOutCap, &out_len_raw, nullptr, kFixedNowSec);
        WireLen consumed;
        if (!consumed.try_set(res.consumed) || consumed.value() > buf.len.value())
            RUT_TRAP("Http2Conn::process consumed out of bounds");
        range_int<0, kOutCap + 1> out_len;
        if (!out_len.try_set(out_len_raw)) RUT_TRAP("Http2Conn::process out_len out of bounds");
        buf.consume_prefix(consumed);
        if (res.close) break;
    }
    return 0;
}
