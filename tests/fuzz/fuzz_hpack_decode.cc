#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_parser.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

namespace {

constexpr size_t kMaxHpackInput = 16384;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    range_int<0, __int128_t{kMaxHpackInput} + 1> len;
    if (!len.try_set(size) || len.value() == 0) return 0;

    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 scratch[Http2Conn::kHeaderScratchCap];
    hpack::Header hdrs[Http2Conn::kMaxHeadersPerReq];

    // Feed up to 2 back-to-back header blocks sharing the same DynamicTable to
    // stress eviction, indexed-name aliasing, and cross-block state invariants.
    range_int<1, __int128_t{kMaxHpackInput} + 1> denom;
    if (!denom.try_set(len.value())) return 0;
    const auto split = bounded_remainder(range_int{data[0]}.to_u64(), denom);
    const auto after_first = (len - range_constant<1>()).max(range_constant<0>());
    const auto tail_len = (after_first - split).max(range_constant<0>());
    const auto first_end = range_constant<1>() + split;

    const u8* blocks[2] = {data + 1, data + first_end.index()};
    range_int<0, __int128_t{kMaxHpackInput} + 1> blens[2]{};
    if (!blens[0].try_set(split.value()) || !blens[1].try_set(tail_len.value())) return 0;

    checked_index_range<2> block_range;
    const bool two_blocks = (split.value() > 0 && tail_len.value() > 0);
    if (!decltype(block_range)::try_make(two_blocks ? 2 : 1, &block_range)) return 0;
    if (!two_blocks) {
        blocks[0] = data;
        blens[0] = len;
    }

    for (const auto b : block_range) {
        i64 nh = 0;
        if (!hpack::decode_header_block(dyn,
                                        b.at(blocks),
                                        b.at(blens).value(),
                                        scratch,
                                        sizeof(scratch),
                                        hdrs,
                                        Http2Conn::kMaxHeadersPerReq,
                                        &nh))
            break;

        // Exercise H2 request validation and H2->H1 synthesis round-trip invariant.
        ParsedRequest h2_req;
        if (h2_headers_to_request(hdrs, nh, &h2_req) && h2_proxy_request_forwardable(hdrs, nh)) {
            u8 synth[Http2Conn::kBodySynthCap];
            const i64 synth_len_raw = h2_synth_h1_request(hdrs, nh, synth, sizeof(synth));
            range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> synth_len;
            if (synth_len.try_set(synth_len_raw) && synth_len.value() > 0) {
                HttpParser h1_parser;
                ParsedRequest h1_req;
                const ParseStatus s = h1_parser.parse(synth, synth_len.value(), &h1_req);
                if (s != ParseStatus::Complete ||
                    range_int{h1_parser.header_end}.value() != synth_len.value())
                    RUT_TRAP("Synthesized H2->H1 request failed strict H1 round-trip");
            }
        }
    }
    return 0;
}
