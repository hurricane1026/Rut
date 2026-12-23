#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/chunked_parser.h"
#include <cstddef>
#include <cstdint>

using namespace rut;

namespace {

constexpr size_t kMaxChunkedInput = 32768;

struct ChunkBodyBuf {
    u8 data[kMaxChunkedInput]{};
    range_int<0, __int128_t{kMaxChunkedInput} + 1> len{};

    void clear() { len = {}; }

    void append(const u8* src, range_int<0, __int128_t{kMaxChunkedInput} + 1> count) {
        range_int<0, __int128_t{kMaxChunkedInput} + 1> next;
        if (!next.try_set((len + count).value()))
            RUT_TRAP("ChunkedParser output exceeded fuzz buffer");
        checked_index_range<kMaxChunkedInput> copy_range;
        if (!decltype(copy_range)::try_make(count.value(), &copy_range))
            RUT_TRAP("ChunkedParser output count out of range");
        for (const auto i : copy_range) {
            range_int<0, kMaxChunkedInput> dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("ChunkedParser output index overflow");
            dst.at(data) = src[i.index()];
        }
        len = next;
    }

    [[nodiscard]] bool equals(const ChunkBodyBuf& other) const {
        if (len.value() != other.len.value()) return false;
        checked_index_range<kMaxChunkedInput> cmp_range;
        if (!decltype(cmp_range)::try_make(len.value(), &cmp_range)) return false;
        for (const auto i : cmp_range) {
            if (i.at(data) != i.at(other.data)) return false;
        }
        return true;
    }
};

using PayloadLen = range_int<0, __int128_t{kMaxChunkedInput} + 1>;

[[nodiscard]] ChunkStatus run_chunked(const u8* data,
                                      PayloadLen len,
                                      range_int<1, __int128_t{kMaxChunkedInput} + 1> step,
                                      ChunkBodyBuf* body,
                                      PayloadLen* total_consumed) {
    body->clear();
    *total_consumed = {};
    ChunkedParser p;
    p.reset();
    PayloadLen pos{};
    ChunkStatus last = ChunkStatus::NeedMore;
    while (pos.value() < len.value()) {
        const auto rem = (len - pos).max(range_constant<0>());
        PayloadLen chunk;
        if (!chunk.try_set(rem.value() < step.value() ? rem.value() : step.value()))
            RUT_TRAP("ChunkedParser chunk bound failed");
        PayloadLen sub{};
        while (sub.value() < chunk.value()) {
            const auto avail = (chunk - sub).max(range_constant<0>());
            PayloadLen offset;
            if (!offset.try_set((pos + sub).value())) RUT_TRAP("ChunkedParser offset overflow");
            i64 consumed_raw = 0;
            i64 out_start_raw = 0;
            i64 out_len_raw = 0;
            last = p.feed(
                data + offset.index(), avail.value(), &consumed_raw, &out_start_raw, &out_len_raw);
            PayloadLen consumed;
            if (!consumed.try_set(consumed_raw) || consumed.value() > avail.value())
                RUT_TRAP("ChunkedParser consumed out of range");
            if (last == ChunkStatus::Data) {
                PayloadLen out_start;
                PayloadLen out_len;
                PayloadLen out_end;
                if (!out_start.try_set(out_start_raw) || !out_len.try_set(out_len_raw) ||
                    !out_end.try_set((out_start + out_len).value()) ||
                    out_end.value() > avail.value())
                    RUT_TRAP("ChunkedParser output slice out of bounds");
                PayloadLen slice_off;
                if (!slice_off.try_set((offset + out_start).value()))
                    RUT_TRAP("ChunkedParser slice offset overflow");
                body->append(data + slice_off.index(), out_len);
                if (!sub.try_set((sub + consumed).value()))
                    RUT_TRAP("ChunkedParser sub advance overflow");
            } else {
                if (!sub.try_set((sub + consumed).value()))
                    RUT_TRAP("ChunkedParser sub advance overflow");
                break;
            }
            if (consumed.value() == 0) break;
        }
        if (!pos.try_set((pos + sub).value())) RUT_TRAP("ChunkedParser pos advance overflow");
        if (last == ChunkStatus::Done || last == ChunkStatus::Error) break;
    }
    *total_consumed = pos;
    if (last == ChunkStatus::Data) last = ChunkStatus::NeedMore;
    return last;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    PayloadLen len;
    if (!len.try_set(size) || len.value() < 2) return 0;

    const auto step = range_constant<1>() + bounded_remainder<17>(range_int{data[0]}.to_u64());
    const u8* payload = data + 1;
    PayloadLen payload_len;
    if (!payload_len.try_set((len - range_constant<1>()).value())) return 0;
    range_int<1, __int128_t{kMaxChunkedInput} + 1> whole_step;
    if (!whole_step.try_set(payload_len.value())) return 0;
    range_int<1, __int128_t{kMaxChunkedInput} + 1> split_step;
    if (!split_step.try_set(step.value())) return 0;

    ChunkBodyBuf whole_body;
    ChunkBodyBuf split_body;
    PayloadLen whole_consumed{};
    PayloadLen split_consumed{};
    const ChunkStatus ws =
        run_chunked(payload, payload_len, whole_step, &whole_body, &whole_consumed);
    const ChunkStatus ss =
        run_chunked(payload, payload_len, split_step, &split_body, &split_consumed);

    if (ws != ss) RUT_TRAP("ChunkedParser whole vs streaming status diverged");
    if (ws == ChunkStatus::Done &&
        (whole_consumed.value() != split_consumed.value() || !whole_body.equals(split_body)))
        RUT_TRAP("ChunkedParser whole vs streaming output diverged");
    return 0;
}
