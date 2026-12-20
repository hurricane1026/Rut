#pragma once

#include "rut/common/types.h"
#include "rut/runtime/http_parser.h"  // ParseStatus
#include <utility>

// RFC 6455 WebSocket framing primitives (§5). Pure, zero-allocation parse/serialize
// for the 2..14-octet frame header, in-place payload unmasking, and frame-header
// construction. This is the codec foundation for WebSocket terminate mode; message-
// level fragmentation reassembly, flow control, and the tunnel pump live in a later
// layer that consumes these helpers.
namespace rut {

// Frame opcodes (RFC 6455 §5.2). The 0x8 bit marks a control frame.
enum class WsOpcode : u8 {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
};

// Largest possible frame header: 2 base + 8 (64-bit extended length) + 4 (mask key).
static constexpr u32 kWsMaxHeaderSize = 14;
// Control frames (Close/Ping/Pong) MUST be <=125 bytes and not fragmented (§5.5).
static constexpr u64 kWsMaxControlPayload = 125;

// True for Close/Ping/Pong (the 0x8 opcode bit).
[[nodiscard]] inline bool ws_opcode_is_control(WsOpcode op) {
    const u64 code = std::to_underlying(op);
    return (code & 0x8u) != 0;
}

constexpr bool ws_opcode_valid(WsOpcode op) {
    return op == WsOpcode::Continuation || op == WsOpcode::Text || op == WsOpcode::Binary ||
           op == WsOpcode::Close || op == WsOpcode::Ping || op == WsOpcode::Pong;
}

// A parsed frame header — everything before the payload (§5.2).
struct WsFrameHeader {
    bool fin;
    bool masked;
    WsOpcode opcode;
    u8 mask_key[4];   // valid iff masked
    i64 payload_len;  // decoded length, in [0, INT64_MAX]
    u32 header_len;   // octets this header consumed (2..14); payload starts at buf+header_len
    bool compressed = false;  // RFC 7692 RSV1, only on the first data fragment
};

// Parse a frame header from `buf` (incremental). Returns:
//   Complete   — `*out` fully populated; payload follows at buf + out->header_len.
//   Incomplete — the header is not fully present yet; call again after more bytes.
//   Error      — protocol violation (unnegotiated RSV bits, a reserved/invalid opcode, a
//                control frame with FIN=0 or payload>125, the 64-bit length's top bit
//                set, or a mask-direction violation). The caller must fail the tunnel.
// `require_mask` enforces §5.1: pass true for client->server frames (MUST be masked)
// and false for server->client frames (MUST NOT be masked).
// `allow_compressed` requires a negotiated RFC 7692 decoder. It permits RSV1
// only on initial Text/Binary frames; RSV2/3 and compressed controls still fail.
[[nodiscard]] ParseStatus ws_parse_header(
    const u8* buf, i64 len, bool require_mask, WsFrameHeader* out, bool allow_compressed = false);

// Unmask (or mask — the operation is its own inverse) `len` payload bytes in place with
// the 4-byte key (§5.3). Safe for len == 0.
void ws_unmask(u8* payload, u64 len, const u8 mask_key[4]);

// Apply a frame's mask to a payload chunk beginning at `offset` bytes into that
// frame. The offset is relative to the payload, not to the message: each new
// continuation frame starts at zero with its own mask key.
void ws_unmask_chunk(u8* payload, u64 len, const u8 mask_key[4], u64 offset);

// Serialize a frame header into `out` (caller guarantees >= kWsMaxHeaderSize bytes).
// When `masked`, writes `mask_key` (the caller masks the payload separately via
// ws_unmask). Returns the number of header octets written (2..14), or 0 if the inputs
// would form a frame ws_parse_header rejects — a reserved opcode, a control frame that is
// fragmented (fin=false), carries >125 bytes, or is a Close with a 1-byte body, or any payload
// length with the reserved 64-bit high bit set — in which case nothing is written.
// Callers must treat a 0 return as a refusal.
u32 ws_write_header(u8* out,
                    WsOpcode op,
                    bool fin,
                    bool masked,
                    const u8 mask_key[4],
                    u64 payload_len,
                    bool compressed = false);

// ── Message reassembly (RFC 6455 §5.4) ─────────────────────────────
// A data *message* is one Text/Binary frame (FIN=0 when fragmented) followed by zero or
// more Continuation frames, ending with FIN=1. Control frames (Close/Ping/Pong) may
// interleave between fragments but are handled per-frame and must NOT be fed here.
// `WsMessageAssembler` tracks the in-progress message and enforces maxMessageSize; the
// caller copies each frame's (already-unmasked) payload into its own message buffer.

enum class WsMessageStatus : u8 {
    Complete,  // a full message is ready (out params populated)
    NeedMore,  // fragment accepted; awaiting more frames
    Error,     // protocol violation or maxMessageSize exceeded — fail the tunnel
};

struct WsMessageAssembler {
    bool in_fragmented = false;                // mid-way through a fragmented message
    WsOpcode message_opcode = WsOpcode::Text;  // opcode of the message being assembled
    i64 accumulated_len = 0;                   // payload bytes seen so far this message

    void reset() {
        in_fragmented = false;
        message_opcode = WsOpcode::Text;
        accumulated_len = 0;
    }
};

// Feed one DATA or CONTINUATION frame header (control frames are rejected here). On
// Complete, *out_opcode = the message opcode (Text/Binary) and *out_total_len = the full
// reassembled payload length. `max_message_size` == 0 means unbounded.
[[nodiscard]] WsMessageStatus ws_message_feed(WsMessageAssembler& m,
                                              const WsFrameHeader& h,
                                              u64 max_message_size,
                                              WsOpcode* out_opcode,
                                              i64* out_total_len);

}  // namespace rut
