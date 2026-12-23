#include "rut/common/range_int.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_parser.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    StrLength len;
    if (!len.try_set(size) || len.value() == 0 || len.value() > 16384) return 0;

    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 scratch[Http2Conn::kHeaderScratchCap];
    hpack::Header hdrs[Http2Conn::kMaxHeadersPerReq];

    // Feed up to 2 back-to-back header blocks sharing the same DynamicTable to
    // stress eviction, indexed-name aliasing, and cross-block state invariants.
    const i64 split = range_int{data[0]}.value() % len.value();
    const u8* blocks[2] = {data + 1, data + 1 + split};
    i64 blens[2] = {split, len.value() - 1 - split};
    const i64 nblocks = (split > 0 && blens[1] > 0) ? 2 : 1;
    if (nblocks == 1) {
        blocks[0] = data;
        blens[0] = len.value();
    }

    for (i64 b = 0; b < nblocks; b++) {
        i64 nh = 0;
        if (!hpack::decode_header_block(dyn,
                                        blocks[b],
                                        blens[b],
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
            const i64 synth_len = h2_synth_h1_request(hdrs, nh, synth, sizeof(synth));
            if (synth_len > 0) {
                HttpParser h1_parser;
                ParsedRequest h1_req;
                const ParseStatus s = h1_parser.parse(synth, synth_len, &h1_req);
                if (s != ParseStatus::Complete ||
                    range_int{h1_parser.header_end}.value() != synth_len)
                    RUT_TRAP("Synthesized H2->H1 request failed strict H1 round-trip");
            }
        }
    }
    return 0;
}
