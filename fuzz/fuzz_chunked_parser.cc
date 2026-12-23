#include "rut/common/range_int.h"
#include "rut/runtime/chunked_parser.h"
#include <cstddef>
#include <cstdint>
#include <string>

using namespace rut;

namespace {

[[nodiscard]] ChunkStatus run_chunked(
    const u8* data, i64 len, i64 step, std::string* body, i64* total_consumed) {
    body->clear();
    *total_consumed = 0;
    ChunkedParser p;
    p.reset();
    i64 pos = 0;
    ChunkStatus last = ChunkStatus::NeedMore;
    while (pos < len) {
        const i64 chunk = (len - pos) < step ? (len - pos) : step;
        i64 sub = 0;
        while (sub < chunk) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            last = p.feed(data + pos + sub, chunk - sub, &consumed, &out_start, &out_len);
            if (consumed < 0 || consumed > chunk - sub)
                RUT_TRAP("ChunkedParser consumed out of range");
            if (last == ChunkStatus::Data) {
                if (out_start < 0 || out_len < 0 || out_start + out_len > chunk - sub)
                    RUT_TRAP("ChunkedParser output slice out of bounds");
                StrLength olen;
                if (!olen.try_set(out_len)) RUT_TRAP("invalid out_len");
                body->append(reinterpret_cast<const char*>(data + pos + sub + out_start),
                             olen.to_u64());
                sub += consumed;
            } else {
                sub += consumed;
                break;
            }
            if (consumed == 0) break;
        }
        pos += sub;
        if (last == ChunkStatus::Done || last == ChunkStatus::Error) break;
    }
    *total_consumed = pos;
    if (last == ChunkStatus::Data) last = ChunkStatus::NeedMore;
    return last;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    StrLength len;
    if (!len.try_set(size) || len.value() < 2 || len.value() > 32768) return 0;

    const i64 step = 1 + (range_int{data[0]}.value() % 17);
    const u8* payload = data + 1;
    const i64 payload_len = len.value() - 1;

    std::string whole_body, split_body;
    i64 whole_consumed = 0, split_consumed = 0;
    const ChunkStatus ws =
        run_chunked(payload, payload_len, payload_len, &whole_body, &whole_consumed);
    const ChunkStatus ss = run_chunked(payload, payload_len, step, &split_body, &split_consumed);

    if (ws != ss) RUT_TRAP("ChunkedParser whole vs streaming status diverged");
    if (ws == ChunkStatus::Done && (whole_consumed != split_consumed || whole_body != split_body))
        RUT_TRAP("ChunkedParser whole vs streaming output diverged");
    return 0;
}
