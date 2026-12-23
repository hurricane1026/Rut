#include "rut/common/range_int.h"
#include "rut/runtime/http_parser.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

namespace {

constexpr size_t kMaxResponseInput = 65536;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    range_int<0, __int128_t{kMaxResponseInput} + 1> len;
    if (!len.try_set(size)) return 0;

    HttpResponseParser whole_parser;
    ParsedResponse whole_resp;
    const ParseStatus whole = whole_parser.parse(data, len.value(), &whole_resp);

    if (whole == ParseStatus::Complete) {
        if (whole_resp.status_code < 100 || whole_resp.status_code > 599)
            RUT_TRAP("HTTP/1.1 response parser admitted out-of-range status code");
        if (whole_resp.connection_close && whole_resp.keep_alive)
            RUT_TRAP("HTTP/1.1 response parser violated sticky Connection: close");
        const auto header_end = range_int{whole_parser.header_end};
        if (header_end.value() <= 0 || header_end.value() > len.value())
            RUT_TRAP("HTTP/1.1 response parser header_end out of bounds");

        // Verify exact prefix at header_end parses identically.
        HttpResponseParser exact_parser;
        ParsedResponse exact_resp;
        const ParseStatus exact = exact_parser.parse(data, header_end.value(), &exact_resp);
        if (exact != ParseStatus::Complete || exact_parser.header_end != whole_parser.header_end ||
            exact_resp.status_code != whole_resp.status_code)
            RUT_TRAP("HTTP/1.1 response parser diverged at exact header_end");
    }
    return 0;
}
