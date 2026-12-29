#include "rut/runtime/ws_frame.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/http_parser.h"
#include "safecpp/checked_index_range.h"

namespace rut {

[[nodiscard]] ParseStatus ws_parse_header(
    const u8* buf, i64 len, bool require_mask, WsFrameHeader* out, bool allow_compressed) {
    if (len < 2) return ParseStatus::Incomplete;

    const u64 b0 = buf[0];
    const u64 b1 = buf[1];

    // RFC 7692 owns RSV1 only; no negotiated extension owns RSV2 or RSV3.
    if ((b0 & 0x30u) != 0) return ParseStatus::Error;

    const WsOpcode opcode{bounded_remainder<16>(b0).to<u8>()};
    if (!ws_opcode_valid(opcode)) return ParseStatus::Error;
    const bool kCompressed = (b0 & 0x40u) != 0;
    if (kCompressed &&
        (!allow_compressed || (opcode != WsOpcode::Text && opcode != WsOpcode::Binary)))
        return ParseStatus::Error;
    const bool fin = (b0 & 0x80u) != 0;
    const bool masked = (b1 & 0x80u) != 0;
    const u8 len7 = bounded_remainder<128>(b1).to<u8>();

    // §5.5: control frames must not be fragmented and carry <=125 bytes (which also
    // forbids the 126/127 extended-length forms).
    if (ws_opcode_is_control(opcode)) {
        if (!fin) return ParseStatus::Error;
        if (len7 > 125) return ParseStatus::Error;
        // §5.5.1: a Close body, if present, MUST start with a 2-byte status code, so a
        // 1-byte payload is malformed. (0 = no body is fine; 2..125 carry code+reason.)
        if (opcode == WsOpcode::Close && len7 == 1) return ParseStatus::Error;
    }

    // §5.1 mask-direction enforcement: client->server MUST be masked, server->client
    // MUST NOT be.
    if (require_mask != masked) return ParseStatus::Error;

    i64 payload_len = 0;
    u8 offset = 2;
    if (len7 < 126) {
        payload_len = range_int{len7}.to<i64>();
    } else if (len7 == 126) {
        if (len < 4) return ParseStatus::Incomplete;
        payload_len = (range_int{buf[2]}.scaled_by<256>() + range_int{buf[3]}).to<i64>();
        offset = 4;
        // §5.2: the minimal number of length bytes MUST be used — a 16-bit length below
        // 126 is a non-canonical encoding.
        if (payload_len < 126) return ParseStatus::Error;
    } else {  // len7 == 127
        if (len < 10) return ParseStatus::Incomplete;
        // §5.2: the most significant bit of a 64-bit length MUST be 0.
        u64 wire_length = 0;
        __builtin_memcpy(&wire_length, buf + 2, sizeof(wire_length));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        wire_length = __builtin_bswap64(wire_length);
#endif
        range_int<0> length;
        if (!length.try_set(wire_length)) return ParseStatus::Error;
        payload_len = length.to<i64>();
        offset = 10;
        // Minimal-length rule: a 64-bit length that fits in 16 bits is non-canonical.
        if (payload_len <= 0xFFFF) return ParseStatus::Error;
    }

    u32 header_length = offset;
    if (masked) {
        const auto kMaskedLength = range_int(offset) + range_int<4, 5>{};
        if (len < kMaskedLength.value()) return ParseStatus::Incomplete;
        header_length = kMaskedLength.to<u32>();
        __builtin_memmove(out->mask_key, buf + range_int{offset}.index(), sizeof(out->mask_key));
    } else {
        for (range_int<0, 4> i;;) {
            i.at(out->mask_key) = 0;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
    }

    out->fin = fin;
    out->masked = masked;
    out->opcode = opcode;
    out->payload_len = payload_len;
    out->header_len = header_length;
    out->compressed = kCompressed;
    return ParseStatus::Complete;
}

void ws_unmask(u8* payload, u64 len, const u8 mask_key[4]) {
    ws_unmask_chunk(payload, len, mask_key, 0);
}

void ws_unmask_chunk(u8* payload, u64 len, const u8 mask_key[4], u64 offset) {
    constexpr u64 kKeySize = 4;
    const auto phase = bounded_remainder<kKeySize>(offset);
    for (::safecpp::range_int<0> i; i < len; ++i) {
        const auto combined = phase + bounded_remainder<kKeySize>(i.to_u64());
        payload[i.index()] ^= mask_key[bounded_remainder<kKeySize>(combined.to_u64()).index()];
    }
}

u32 ws_write_header(u8* out,
                    WsOpcode op,
                    bool fin,
                    bool masked,
                    const u8 mask_key[4],
                    u64 payload_len,
                    bool compressed) {
    // Refuse to serialize anything ws_parse_header would reject, so the writer can never
    // put a protocol-invalid frame on the wire. Return 0 (never a valid header length —
    // the minimum is 2) to signal "rejected, nothing written". This mirrors the parser's
    // control-frame validation exactly (§5.5/§5.5.1) plus the 64-bit reserved bit (§5.2).
    if (!ws_opcode_valid(op)) return 0;
    if (compressed && op != WsOpcode::Text && op != WsOpcode::Binary) return 0;
    if (ws_opcode_is_control(op)) {
        if (!fin) return 0;                                // control frames are never fragmented
        if (payload_len > kWsMaxControlPayload) return 0;  // and never use extended length
        if (op == WsOpcode::Close && payload_len == 1)
            return 0;  // Close body needs the 2-byte code
    }
    if (payload_len >= (u64{1} << 63u)) return 0;  // 64-bit length MSB is reserved zero

    const u64 flags = (fin ? u64{0x80} : 0) | (compressed ? u64{0x40} : 0);
    out[0] = bounded_remainder<256>(flags | range_int{std::to_underlying(op)}.to_u64()).to<u8>();
    const u64 mask_bit = masked ? 0x80u : 0x00u;
    u8 offset;
    if (payload_len <= 125) {
        out[1] = bounded_remainder<256>(mask_bit | payload_len).to<u8>();
        offset = 2;
    } else if (payload_len <= 0xFFFF) {
        out[1] = bounded_remainder<256>(mask_bit | 126u).to<u8>();
        out[2] = bounded_remainder<256>(shift_right_bits<8u>(payload_len)).to<u8>();
        out[3] = bounded_remainder<256>(payload_len).to<u8>();
        offset = 4;
    } else {
        out[1] = bounded_remainder<256>(mask_bit | 127u).to<u8>();
        u64 wire_length = payload_len;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        wire_length = __builtin_bswap64(wire_length);
#endif
        __builtin_memcpy(out + 2, &wire_length, sizeof(wire_length));
        offset = 10;
    }
    if (masked) {
        __builtin_memmove(out + range_int{offset}.index(), mask_key, 4);
        return (range_int(offset) + range_int<4, 5>{}).to<u32>();
    }
    return offset;
}

WsMessageStatus ws_message_feed(WsMessageAssembler& m,
                                const WsFrameHeader& h,
                                u64 max_message_size,
                                WsOpcode* out_opcode,
                                i64* out_total_len) {
    // Control frames are handled per-frame, never reassembled (§5.4).
    if (!ws_opcode_valid(h.opcode) || ws_opcode_is_control(h.opcode) || h.payload_len < 0)
        return WsMessageStatus::Error;

    if (h.opcode == WsOpcode::Continuation) {
        // A continuation is only meaningful once a message has been started.
        if (!m.in_fragmented || h.compressed) return WsMessageStatus::Error;
    } else {
        // A new Text/Binary frame must not arrive in the middle of another message.
        if (m.in_fragmented) return WsMessageStatus::Error;
        m.message_opcode = h.opcode;
        m.accumulated_len = 0;
        m.in_fragmented = true;
    }

    i64 total = 0;
    range_int<0> checked_total;
    if (m.accumulated_len < 0 || add_overflow(m.accumulated_len, h.payload_len, &total) ||
        !checked_total.try_set(total) ||
        (max_message_size != 0 && checked_total.to_u64() > max_message_size)) {
        m.reset();
        return WsMessageStatus::Error;
    }
    m.accumulated_len = total;

    if (h.fin) {
        *out_opcode = m.message_opcode;
        *out_total_len = m.accumulated_len;
        m.reset();
        return WsMessageStatus::Complete;
    }
    return WsMessageStatus::NeedMore;
}

}  // namespace rut
