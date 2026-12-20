#pragma once

#include "rut/common/types.h"
#include "rut/runtime/slice_lease.h"

namespace rut {
struct SlicePool;
struct WsDeflateCodec;

struct WsDeflateOptions {
    u8 receive_window = 15;
    u8 send_window = 15;
    bool receive_no_context_takeover = false;
};

enum class WsDeflateStatus : u8 { Ok, Limit, Error };

// A leg owns one existing bulk slice containing both codec states and all their
// allocation storage. The opaque codec never allocates from the process heap.
struct WsDeflateSlot {
    [[nodiscard]] bool create(SlicePool& pool, WsDeflateOptions options);
    void destroy(SlicePool& pool);
    [[nodiscard]] WsDeflateCodec* get() const RUT_LIFETIMEBOUND {
        return storage_.as<WsDeflateCodec>();
    }
    [[nodiscard]] explicit operator bool() const { return !storage_.empty(); }

private:
    SliceSlot storage_{};
};
[[nodiscard]] i64 ws_deflate_storage_used(const WsDeflateCodec& codec);
bool ws_deflate_matches(const WsDeflateCodec& codec, WsDeflateOptions options);

// Wire work has its own bound, so streams made of empty blocks cannot bypass
// the decoded-message budget. It admits normal incompressible DEFLATE overhead.
inline constexpr auto kWsDeflateMaxInput = range_int{UINT32_MAX};
inline constexpr i64 kWsDeflateMaxWireBytes =
    (kWsDeflateMaxInput + kWsDeflateMaxInput.divided_by<8>() + range_constant<1024>()).value();
using WsDeflateWireBytes = range_int<0, __int128_t{kWsDeflateMaxWireBytes} + 1>;

// Invalid limits return zero; valid limits retain the full wire-work bound.
[[nodiscard]] constexpr WsDeflateWireBytes ws_deflate_wire_limit(i64 decoded_limit) {
    range_int<0, __int128_t{UINT32_MAX} + 1> decoded;
    if (!decoded.try_set(decoded_limit)) return {};
    return decoded + decoded.divided_by<8>() + range_constant<1024>();
}

[[nodiscard]] bool ws_inflate_begin(WsDeflateCodec& codec, i64 decoded_limit);
// Input may be a fragment or part of a fragment. Final appends RFC 7692's removed
// four-byte sync-flush tail and validates the block boundary. Output accumulates
// from offset zero in caller-owned message storage; output_len reports the total.
// An optional mask is applied using the offset within the current wire frame.
// A decode failure poisons this codec; the connection must retire it.
[[nodiscard]] WsDeflateStatus ws_inflate_chunk(WsDeflateCodec& codec,
                                               const u8* input,
                                               i64 length,
                                               bool final,
                                               u8* output,
                                               i64 capacity,
                                               i64* output_len,
                                               const u8* mask_key = nullptr,
                                               u64 mask_offset = 0);

// Encoders start a fresh dictionary per message, which is also legal when
// context takeover is allowed. Limit leaves no published output: callers can
// choose an uncompressed frame without changing the payload-size contract.
[[nodiscard]] WsDeflateStatus ws_deflate_payload(
    WsDeflateCodec& codec, const u8* input, i64 length, u8* output, i64 capacity, i64* output_len);
}  // namespace rut
