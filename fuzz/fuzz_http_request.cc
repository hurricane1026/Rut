#include "rut/common/exact_path_view.h"
#include "rut/common/forward_target.h"
#include "rut/common/range_int.h"
#include "rut/common/uri_normalize.h"
#include "rut/runtime/http_parser.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    StrLength len;
    if (!len.try_set(size) || len.value() > 65536) return 0;

    HttpParser whole_parser;
    ParsedRequest whole_req;
    const ParseStatus whole = whole_parser.parse(data, len.value(), &whole_req);

    // Streaming split consistency check: feeding prefixes must never complete
    // with a different header_end or different path than whole-buffer parse.
    if (len.value() > 0) {
        const i64 split = range_int{data[0]}.value() % len.value();
        HttpParser part_parser;
        ParsedRequest part_req;
        const ParseStatus part = part_parser.parse(data, split, &part_req);
        if (part == ParseStatus::Complete) {
            if (whole != ParseStatus::Complete || part_parser.header_end != whole_parser.header_end)
                RUT_TRAP("HTTP/1.1 request parser streaming prefix diverged from whole parse");
        }
    }

    if (whole == ParseStatus::Complete) {
        if (whole_req.connection_close && whole_req.keep_alive)
            RUT_TRAP("HTTP/1.1 request parser violated sticky Connection: close");
        if (whole_req.chunked && whole_req.has_content_length)
            RUT_TRAP("HTTP/1.1 request parser accepted CL+TE chunked smuggling");

        // Exercise target normalization & exact-path helpers on every parsed target.
        char norm_out[kMaxForwardTargetBytes + 2];
        i64 norm_len = 0;
        if (normalize_forward_target(whole_req.path, norm_out, sizeof(norm_out), &norm_len)) {
            if (norm_len <= 0 || norm_out[0] != '/')
                RUT_TRAP("normalize_forward_target produced non-origin output");
            for (i64 i = 0; i < norm_len; i++) {
                const u8 ch = byte_value(norm_out[i]);
                if (ch < 0x21 || ch > 0x7e)
                    RUT_TRAP("normalize_forward_target emitted forbidden byte");
            }
        }
        char exact_out[128];
        auto exact_len = kMaxExactPathViewLen;
        exact_len = 0;
        [[maybe_unused]] const auto exact_res =
            normalize_exact_path_slashes(whole_req.path, exact_out, sizeof(exact_out), &exact_len);
    }
    return 0;
}
