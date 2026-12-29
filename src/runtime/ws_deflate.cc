#include "rut/runtime/ws_deflate.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#if RUT_ENABLE_WEBSOCKET
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/ws_frame.h"
#include "rut/runtime/ws_terminate.h"

// Keep the pinned C codec's headers private, with the same ABI definitions as
// its static target. Z_SOLO removes its default malloc/calloc/free implementation.
#define Z_SOLO
#define Z_PREFIX
#define ZLIB_CONST
#include <string.h>
#include <zconf.h>
#include <zlib.h>

namespace rut {
struct WsDeflateCodec {
    z_stream decoder{};
    z_stream encoder{};
    WsDeflateOptions options{};
    i64 used = sizeof(WsDeflateCodec);
    i64 decoded = 0;
    i64 decoded_limit = 0;
    WsDeflateWireBytes wire_bytes;
    bool decoding = false;
    bool failed = false;
    u8 scratch[4096]{};
};

namespace {
[[nodiscard]] voidpf codec_alloc(voidpf opaque, uInt items, uInt size) {
    auto& codec = *static_cast<WsDeflateCodec*>(opaque);
    i64 bytes = 0;
    if (mul_overflow(items, size, &bytes)) return nullptr;
    constexpr i64 kAlignment = 16;
    constexpr i64 kCapacity = SlicePool::kBulkSliceSize;
    range_int<0, kCapacity + 1> used;
    if (!used.try_set(codec.used)) return nullptr;
    const auto aligned = align_up<kAlignment>(used);
    const i64 start = aligned.value();
    if (start > kCapacity || bytes > (range_constant<kCapacity>() - aligned).value())
        return nullptr;
    range_int<0, kCapacity + 1> admitted_bytes;
    if (!admitted_bytes.try_set(bytes)) return nullptr;
    u8* const kResult = reinterpret_cast<u8*>(&codec) + start;
    memset(kResult, 0, admitted_bytes.to_u64());
    codec.used = (aligned + admitted_bytes).value();
    return kResult;
}
void codec_free(voidpf, voidpf) {}

WsDeflateStatus inflate_bytes(
    WsDeflateCodec& codec, const u8* input, u32 length, u8* output, bool& boundary) {
    auto& stream = codec.decoder;
    stream.next_in = input;
    stream.avail_in = length;
    for (;;) {
        u8 excess = 0;
        range_int<0, kWsMaxMessageCapacity + 1> decoded;
        range_int<0, kWsMaxMessageCapacity + 1> limit;
        if (!decoded.try_set(codec.decoded) || !limit.try_set(codec.decoded_limit) ||
            decoded.value() > limit.value())
            return WsDeflateStatus::Error;
        const auto available = (limit - decoded).max(range_constant<0>());
        const u32 remaining = available.to<u32>();
        const bool kAtLimit = remaining == 0;
        stream.next_out = kAtLimit ? &excess : output + decoded.index();
        stream.avail_out = kAtLimit ? 1u : remaining;
        const u32 kBeforeInput = stream.avail_in;
        const u32 kBeforeOutput = stream.avail_out;
        const int kStatus = inflate(&stream, Z_BLOCK);
        u32 produced;
        produced = 0;
        if (!(range_int{kBeforeOutput} - range_int{stream.avail_out}).to(&produced))
            return WsDeflateStatus::Error;
        if (kAtLimit && produced != 0) return WsDeflateStatus::Limit;
        if (produced > remaining) return WsDeflateStatus::Error;
        codec.decoded = (decoded + range_int{produced}).value();
        range_int<0, __int128_t{INT32_MAX} + 1> data_type;
        boundary = data_type.try_set(stream.data_type) && (data_type.to_u64() & 128u) != 0 &&
                   (data_type.to_u64() & 63u) == 0;
        if (kStatus == Z_STREAM_END) {
            // RFC 7692 permits BFINAL=1 followed by further blocks. Keep the
            // received history while resetting the raw stream's framing state.
            if (inflateResetKeep(&stream) != Z_OK) return WsDeflateStatus::Error;
            boundary = false;
            if (stream.avail_in != 0) continue;
        } else if (kStatus != Z_OK && kStatus != Z_BUF_ERROR) {
            return WsDeflateStatus::Error;
        }
        if (stream.avail_in == 0 && (stream.avail_out != 0 || boundary)) return WsDeflateStatus::Ok;
        if (stream.avail_in == kBeforeInput && produced == 0)
            return stream.avail_in == 0 ? WsDeflateStatus::Ok : WsDeflateStatus::Error;
    }
}
}  // namespace

[[nodiscard]] bool WsDeflateSlot::create(SlicePool& pool, WsDeflateOptions options) {
    if (storage_ || options.receive_window < 8 || options.receive_window > 15 ||
        options.send_window < 8 || options.send_window > 15)
        return false;
    SliceLease storage = pool.alloc_bulk_lease();
    if (!storage) return false;
    auto* codec = new (storage.data()) WsDeflateCodec{};
    codec->options = options;
    codec->decoder.zalloc = codec_alloc;
    codec->decoder.zfree = codec_free;
    codec->decoder.opaque = codec;
    codec->encoder.zalloc = codec_alloc;
    codec->encoder.zfree = codec_free;
    codec->encoder.opaque = codec;
    // zlib takes an int; negating the validated 8..15 window selects raw DEFLATE.
    const int kReceiveWindow = (range_constant<0>() - range_int{options.receive_window}).to<int>();
    const int kDecode = inflateInit2(&codec->decoder, kReceiveWindow);
    if (kDecode != Z_OK) {
        storage.release(pool);
        return false;
    }
    // zlib's encoder needs at least a 9-bit window. At negotiated 8 bits,
    // Huffman-only coding emits no backward distances and respects that bound.
    const int kWindow = options.send_window == 8
                            ? -9
                            : (range_constant<0>() - range_int{options.send_window}).to<int>();
    const int kStrategy = options.send_window == 8 ? Z_HUFFMAN_ONLY : Z_DEFAULT_STRATEGY;
    if (deflateInit2(&codec->encoder, Z_DEFAULT_COMPRESSION, Z_DEFLATED, kWindow, 5, kStrategy) !=
        Z_OK) {
        inflateEnd(&codec->decoder);
        storage.release(pool);
        return false;
    }
    storage_.store_into_empty(storage.transfer());
    return true;
}

void WsDeflateSlot::destroy(SlicePool& pool) {
    SliceLease storage = storage_.take();
    if (!storage) return;
    auto* codec = storage.as<WsDeflateCodec>();
    deflateEnd(&codec->encoder);
    inflateEnd(&codec->decoder);
    codec->~WsDeflateCodec();
    storage.release(pool);
}

i64 ws_deflate_storage_used(const WsDeflateCodec& codec) {
    return codec.used;
}

bool ws_deflate_matches(const WsDeflateCodec& codec, WsDeflateOptions options) {
    return !codec.failed && codec.options.receive_window == options.receive_window &&
           codec.options.send_window == options.send_window &&
           codec.options.receive_no_context_takeover == options.receive_no_context_takeover;
}

bool ws_inflate_begin(WsDeflateCodec& codec, i64 decoded_limit) {
    if (codec.failed || codec.decoding || !ws_valid_message_capacity(decoded_limit)) return false;
    if (codec.options.receive_no_context_takeover && inflateReset(&codec.decoder) != Z_OK)
        return false;
    codec.decoded = 0;
    codec.wire_bytes = {};
    codec.decoded_limit = decoded_limit;
    codec.decoding = true;
    return true;
}

WsDeflateStatus ws_inflate_chunk(WsDeflateCodec& codec,
                                 const u8* input,
                                 i64 length,
                                 bool final,
                                 u8* output,
                                 i64 capacity,
                                 i64* output_len,
                                 const u8* mask_key,
                                 u64 mask_offset) {
    if (!output_len) return WsDeflateStatus::Error;
    range_int<0, __int128_t{UINT32_MAX} + 1> input_size;
    range_int<0, __int128_t{UINT32_MAX} + 1> output_capacity;
    if (!input_size.try_set(length) || !output_capacity.try_set(capacity))
        return WsDeflateStatus::Error;
    *output_len = 0;
    if (!codec.decoding || !output || capacity < codec.decoded_limit || (!input && length))
        return WsDeflateStatus::Error;
    const auto wire_end = codec.wire_bytes + input_size;
    const WsDeflateWireBytes wire_limit = ws_deflate_wire_limit(codec.decoded_limit);
    if (wire_end.value() < 0 || wire_end.value() > wire_limit ||
        !codec.wire_bytes.try_set(wire_end.value())) {
        codec.decoding = false;
        codec.failed = true;
        return WsDeflateStatus::Limit;
    }
    bool boundary = false;
    auto cursor = range_int{u32{0}};
    do {
        constexpr auto kScratchSize =
            range_int<0, sizeof(codec.scratch) + 1>::constant<sizeof(codec.scratch)>();
        range_int<0, sizeof(codec.scratch) + 1> take;
        if (!take.try_set((input_size - cursor).min(kScratchSize).value())) {
            codec.decoding = false;
            codec.failed = true;
            return WsDeflateStatus::Error;
        }
        const u8* source = input ? input + cursor.index() : nullptr;
        if (mask_key && take.value() > 0) {
            memcpy(codec.scratch, source, take.to_u64());
            const auto phase =
                bounded_remainder<4>(mask_offset) + bounded_remainder<4>(cursor.to_u64());
            ws_unmask_chunk(codec.scratch, take.to_u64(), mask_key, phase.to_u64());
            source = codec.scratch;
        }
        const auto kStatus = inflate_bytes(
            codec, source, take.to<decltype(codec.decoder.avail_in)>(), output, boundary);
        if (kStatus != WsDeflateStatus::Ok) {
            codec.decoding = false;
            codec.failed = true;
            return kStatus;
        }
        const i64 next_cursor = (cursor + take).value();
        if (next_cursor < 0 || next_cursor > input_size || !cursor.try_set(next_cursor)) {
            codec.decoding = false;
            codec.failed = true;
            return WsDeflateStatus::Error;
        }
    } while (cursor.value() < input_size.value());
    if (final) {
        static constexpr u8 kTail[] = {0, 0, 0xff, 0xff};
        const auto kStatus = inflate_bytes(codec, kTail, sizeof(kTail), output, boundary);
        codec.decoding = false;
        if (kStatus != WsDeflateStatus::Ok || !boundary) {
            codec.failed = true;
            return kStatus != WsDeflateStatus::Ok ? kStatus : WsDeflateStatus::Error;
        }
    }
    *output_len = codec.decoded;
    return WsDeflateStatus::Ok;
}

WsDeflateStatus ws_deflate_payload(
    WsDeflateCodec& codec, const u8* input, i64 length, u8* output, i64 capacity, i64* output_len) {
    if (!output_len) return WsDeflateStatus::Error;
    range_int<0, __int128_t{UINT32_MAX} + 1> input_size;
    range_int<0, __int128_t{UINT32_MAX} + 1> output_capacity;
    if (!input_size.try_set(length) || !output_capacity.try_set(capacity))
        return WsDeflateStatus::Error;
    *output_len = 0;
    if ((!input && length) || !output || length > kWsMaxMessageCapacity)
        return WsDeflateStatus::Error;
    if (capacity < 4) return WsDeflateStatus::Limit;
    auto& stream = codec.encoder;
    if (deflateReset(&stream) != Z_OK) return WsDeflateStatus::Error;
    stream.next_in = input;
    stream.avail_in = input_size.to<u32>();
    stream.next_out = output;
    stream.avail_out = output_capacity.to<u32>();
    const int kStatus = deflate(&stream, Z_SYNC_FLUSH);
    if (kStatus != Z_OK) return WsDeflateStatus::Error;
    if (stream.avail_in || stream.avail_out == 0) return WsDeflateStatus::Limit;
    static constexpr u8 kTail[] = {0, 0, 0xff, 0xff};
    constexpr auto kTailSize = range_int<sizeof(kTail), sizeof(kTail) + 1>{};
    const auto payload_size = output_capacity - (range_int{stream.avail_out} + kTailSize);
    range_int<0> written;
    if (!written.try_set(payload_size.value()) ||
        memcmp(output + written.index(), kTail, sizeof(kTail)) != 0)
        return WsDeflateStatus::Error;
    *output_len = written.value();
    return WsDeflateStatus::Ok;
}
}  // namespace rut
#endif
