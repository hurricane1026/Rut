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
    u32 used = sizeof(WsDeflateCodec);
    u32 decoded = 0;
    u32 decoded_limit = 0;
    WsDeflateWireBytes wire_bytes;
    bool decoding = false;
    bool failed = false;
    u8 scratch[4096]{};
};

namespace {
[[nodiscard]] voidpf codec_alloc(voidpf opaque, uInt items, uInt size) {
    auto& codec = *static_cast<WsDeflateCodec*>(opaque);
    u32 bytes;
    if (mul_overflow(items, size, &bytes)) return nullptr;
    constexpr i64 kAlignment = 16;
    constexpr auto kPadding = range_int<kAlignment - 1, kAlignment>::constant<kAlignment - 1>();
    const auto padded = range_int(codec.used) + kPadding;
    const auto aligned = padded.divided_by<kAlignment>().scaled_by<kAlignment>();
    const i64 start = aligned.value();
    constexpr i64 kCapacity = SlicePool::kBulkSliceSize;
    if (start > kCapacity || bytes > kCapacity - start) return nullptr;
    u8* const kResult = reinterpret_cast<u8*>(&codec) + start;
    memset(kResult, 0, bytes);
    codec.used = (aligned + range_int(bytes)).min(range_int<kCapacity, kCapacity + 1>{}).to<u32>();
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
        const auto decoded = range_int{codec.decoded};
        u32 remaining;
        if (!(range_int{codec.decoded_limit} - decoded).to(&remaining))
            return WsDeflateStatus::Error;
        const bool kAtLimit = remaining == 0;
        stream.next_out = kAtLimit ? &excess : output + decoded.index();
        stream.avail_out = kAtLimit ? 1u : remaining;
        const u32 kBeforeInput = stream.avail_in;
        const u32 kBeforeOutput = stream.avail_out;
        const int kStatus = inflate(&stream, Z_BLOCK);
        u32 produced;
        if (!(range_int{kBeforeOutput} - range_int{stream.avail_out}).to(&produced))
            return WsDeflateStatus::Error;
        if (kAtLimit && produced != 0) return WsDeflateStatus::Limit;
        if (!(decoded + range_int{produced}).to(&codec.decoded)) return WsDeflateStatus::Error;
        boundary = (stream.data_type & 128) != 0 && (stream.data_type & 63) == 0;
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

WsDeflateCodec* ws_deflate_create(SlicePool& pool, WsDeflateOptions options) {
    if (options.receive_window < 8 || options.receive_window > 15 || options.send_window < 8 ||
        options.send_window > 15)
        return nullptr;
    u8* const kStorage = pool.alloc_bulk();
    if (!kStorage) return nullptr;
    auto* codec = new (kStorage) WsDeflateCodec{};
    codec->options = options;
    codec->decoder.zalloc = codec_alloc;
    codec->decoder.zfree = codec_free;
    codec->decoder.opaque = codec;
    codec->encoder.zalloc = codec_alloc;
    codec->encoder.zfree = codec_free;
    codec->encoder.opaque = codec;
    const int kDecode = inflateInit2(&codec->decoder, -range_int{options.receive_window}.to<i32>());
    if (kDecode != Z_OK) {
        pool.free(kStorage);
        return nullptr;
    }
    // zlib's encoder needs at least a 9-bit window. At negotiated 8 bits,
    // Huffman-only coding emits no backward distances and respects that bound.
    const int kWindow = options.send_window == 8 ? 9 : options.send_window;
    const int kStrategy = options.send_window == 8 ? Z_HUFFMAN_ONLY : Z_DEFAULT_STRATEGY;
    if (deflateInit2(&codec->encoder, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -kWindow, 5, kStrategy) !=
        Z_OK) {
        inflateEnd(&codec->decoder);
        pool.free(kStorage);
        return nullptr;
    }
    return codec;
}

void ws_deflate_destroy(SlicePool& pool, WsDeflateCodec* codec) {
    if (!codec) return;
    deflateEnd(&codec->encoder);
    inflateEnd(&codec->decoder);
    codec->~WsDeflateCodec();
    pool.free(reinterpret_cast<u8*>(codec));
}

u32 ws_deflate_storage_used(const WsDeflateCodec& codec) {
    return codec.used;
}

bool ws_deflate_matches(const WsDeflateCodec& codec, WsDeflateOptions options) {
    return !codec.failed && codec.options.receive_window == options.receive_window &&
           codec.options.send_window == options.send_window &&
           codec.options.receive_no_context_takeover == options.receive_no_context_takeover;
}

bool ws_inflate_begin(WsDeflateCodec& codec, u32 decoded_limit) {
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
                                 u32 length,
                                 bool final,
                                 u8* output,
                                 u32 capacity,
                                 u32* output_len,
                                 const u8* mask_key,
                                 u64 mask_offset) {
    if (!output_len) return WsDeflateStatus::Error;
    *output_len = 0;
    if (!codec.decoding || !output || capacity < codec.decoded_limit || (!input && length))
        return WsDeflateStatus::Error;
    const auto wire_end = codec.wire_bytes + range_int{length};
    const WsDeflateWireBytes wire_limit = ws_deflate_wire_limit(codec.decoded_limit);
    if (wire_end.value() < 0 || wire_end.value() > wire_limit ||
        !codec.wire_bytes.try_set(wire_end.value())) {
        codec.decoding = false;
        codec.failed = true;
        return WsDeflateStatus::Limit;
    }
    bool boundary = false;
    auto cursor = range_int{u32{0}};
    const auto input_size = range_int{length};
    do {
        constexpr auto kScratchSize =
            range_int<0, sizeof(codec.scratch) + 1>::constant<sizeof(codec.scratch)>();
        u32 take;
        if (!(input_size - cursor).min(kScratchSize).to(&take)) {
            codec.decoding = false;
            codec.failed = true;
            return WsDeflateStatus::Error;
        }
        const u8* source = input ? input + cursor.index() : nullptr;
        if (mask_key && take) {
            memcpy(codec.scratch, source, take);
            const auto phase =
                bounded_remainder<4>(mask_offset) + bounded_remainder<4>(cursor.to_u64());
            ws_unmask_chunk(codec.scratch, take, mask_key, phase.to_u64());
            source = codec.scratch;
        }
        const auto kStatus = inflate_bytes(codec, source, take, output, boundary);
        if (kStatus != WsDeflateStatus::Ok) {
            codec.decoding = false;
            codec.failed = true;
            return kStatus;
        }
        const i64 next_cursor = (cursor + range_int{take}).value();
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
    WsDeflateCodec& codec, const u8* input, u32 length, u8* output, u32 capacity, u32* output_len) {
    if (!output_len) return WsDeflateStatus::Error;
    *output_len = 0;
    if ((!input && length) || !output || length > kWsMaxMessageCapacity)
        return WsDeflateStatus::Error;
    if (capacity < 4) return WsDeflateStatus::Limit;
    auto& stream = codec.encoder;
    if (deflateReset(&stream) != Z_OK) return WsDeflateStatus::Error;
    stream.next_in = input;
    stream.avail_in = length;
    stream.next_out = output;
    stream.avail_out = capacity;
    const int kStatus = deflate(&stream, Z_SYNC_FLUSH);
    if (kStatus != Z_OK) return WsDeflateStatus::Error;
    if (stream.avail_in || stream.avail_out == 0) return WsDeflateStatus::Limit;
    static constexpr u8 kTail[] = {0, 0, 0xff, 0xff};
    constexpr auto kTailSize = range_int<sizeof(kTail), sizeof(kTail) + 1>{};
    const auto payload_size = range_int{capacity} - (range_int{stream.avail_out} + kTailSize);
    u32 written;
    if (!payload_size.to(&written) ||
        memcmp(output + range_int{written}.index(), kTail, sizeof(kTail)) != 0)
        return WsDeflateStatus::Error;
    *output_len = written;
    return WsDeflateStatus::Ok;
}
}  // namespace rut
#endif
