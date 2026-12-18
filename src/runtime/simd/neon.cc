#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

#include <arm_neon.h>

namespace rut::simd {

[[nodiscard]] static inline bool neon_any(uint8x16_t v) {
    return vmaxvq_u8(v) != 0;
}

// Compress a 16-byte comparison-result vector (0xFF per match lane,
// 0x00 per no-match) into a 64-bit bitmask with 4 bits per source byte.
// Source byte i contributes nibble [4i..4i+3] of the result: 0xF if
// the byte matched, 0x0 otherwise.
//
// Trick: reinterpret the 16 u8 lanes as 8 u16 lanes (each pair of
// adjacent bytes packed into one 16-bit lane). vshrn_n_u16(_, 4)
// shifts each 16-bit lane right by 4 and narrows to 8 bits, which
// for our 0xFF/0x00 input produces 0xFF/0x0F/0xF0/0x00 patterns —
// exactly the 4-bits-per-source-byte layout we want, packed into 8
// output bytes (= 64 bits). vget_lane_u64 reads the result as a
// scalar.
//
// To find the first matching source byte position: __builtin_ctzll
// the resulting mask, then divide by 4. (Same idea as
// _mm_movemask_epi8 + tzcnt on x86, but ARM doesn't have a direct
// movemask; this shrn-trick is the canonical replacement, used by
// simdjson and others.)
[[nodiscard]] static inline u64 neon_movemask(uint8x16_t v) {
    uint16x8_t v16 = vreinterpretq_u16_u8(v);
    uint8x8_t narrowed = vshrn_n_u16(v16, 4);
    return vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
}

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    ScanCursor pos = start;
    const uint8x16_t vcr = vdupq_n_u8('\r');

    while (pos + range_constant<16>() <= len) {
        uint8x16_t chunk = vld1q_u8(buf + pos.index());
        uint8x16_t cmp = vceqq_u8(chunk, vcr);
        if (neon_any(cmp)) {
            // Found at least one \r — check each position
            for (const auto i : scan_lanes<16>()) {
                const auto idx = pos + i;
                if (idx + range_constant<3>() >= len) break;
                if (buf[idx.index()] == '\r' && buf[(idx + range_constant<1>()).index()] == '\n' &&
                    buf[(idx + range_constant<2>()).index()] == '\r' &&
                    buf[(idx + range_constant<3>()).index()] == '\n') {
                    return (idx + range_constant<4>()).value();
                }
            }
        }
        advance_scan<16>(pos);
    }
    for (; pos + range_constant<3>() < len; advance_scan<1>(pos)) {
        if (buf[pos.index()] == '\r' && buf[(pos + range_constant<1>()).index()] == '\n' &&
            buf[(pos + range_constant<2>()).index()] == '\r' &&
            buf[(pos + range_constant<3>()).index()] == '\n')
            return (pos + range_constant<4>()).value();
    }
    return 0;
}

[[nodiscard]] i64 scan_header_value(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const uint8x16_t vcr = vdupq_n_u8('\r');
    const uint8x16_t v20 = vdupq_n_u8(0x20);
    const uint8x16_t vht = vdupq_n_u8(0x09);
    const uint8x16_t vdel = vdupq_n_u8(0x7F);

    while (pos + range_constant<16>() <= end) {
        uint8x16_t chunk = vld1q_u8(buf + pos.index());
        uint8x16_t cr_match = vceqq_u8(chunk, vcr);
        // vcltq_u8 is unsigned < (NEON advantage over SSE2)
        uint8x16_t lt20 = vcltq_u8(chunk, v20);
        uint8x16_t is_ht = vceqq_u8(chunk, vht);
        uint8x16_t bad_ctl = vbicq_u8(lt20, is_ht);  // lt20 AND NOT is_ht
        uint8x16_t is_del = vceqq_u8(chunk, vdel);
        uint8x16_t bad = vorrq_u8(bad_ctl, is_del);

        const u64 cr_mask = neon_movemask(cr_match);
        const u64 bad_mask = neon_movemask(bad);

        if (cr_mask) {
            const auto cr_byte = first_scan_lane<64>(cr_mask).divided_by<4>();
            const u64 pre_cr_nibbles = scan_prefix_mask(cr_byte.scaled_by<4>());
            const u64 real_bad = bad_mask & pre_cr_nibbles & ~cr_mask;
            if (real_bad) return -1;
            return (pos + cr_byte).value();
        }
        if (bad_mask) return -1;
        advance_scan<16>(pos);
    }
    while (pos < end) {
        if (buf[pos.index()] == '\r') return pos.value();
        if (!kHeaderValueTable[buf[pos.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return end;
}

[[nodiscard]] i64 scan_uri(const u8* buf,
                           ScanExtent position,
                           ScanExtent limit,
                           i64* canon_end_out) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const uint8x16_t vsp = vdupq_n_u8(' ');
    const uint8x16_t v21 = vdupq_n_u8(0x21);
    const uint8x16_t v7f = vdupq_n_u8(0x7F);
    const uint8x16_t v80 = vdupq_n_u8(0x80);
    const uint8x16_t vq = vdupq_n_u8('?');
    const uint8x16_t vh = vdupq_n_u8('#');

    ScanMarker canon_end{end};  // sentinel: '?'/'#' not yet found

    while (pos + range_constant<16>() <= end) {
        uint8x16_t chunk = vld1q_u8(buf + pos.index());
        uint8x16_t sp_match = vceqq_u8(chunk, vsp);
        uint8x16_t high = vcgeq_u8(chunk, v80);
        uint8x16_t bad = vorrq_u8(vorrq_u8(vcltq_u8(chunk, v21), vceqq_u8(chunk, v7f)), high);
        uint8x16_t qf_match = vorrq_u8(vceqq_u8(chunk, vq), vceqq_u8(chunk, vh));

        const u64 sp_mask = neon_movemask(sp_match);
        const u64 bad_mask = neon_movemask(bad);
        const u64 qf_mask = neon_movemask(qf_match);

        // Bitmask layout: bits [4i..4i+3] correspond to source byte i,
        // all set if matched. To compare positions we use the
        // first-set-bit (ctzll) and divide by 4 to get the byte index.
        if (sp_mask) {
            const auto sp_byte = first_scan_lane<64>(sp_mask).divided_by<4>();
            const u64 pre_sp_nibbles = scan_prefix_mask(sp_byte.scaled_by<4>());
            const u64 real_bad = bad_mask & pre_sp_nibbles & ~sp_mask;
            if (real_bad) return -1;
            if (canon_end == end) {
                const u64 qf_before_sp = qf_mask & pre_sp_nibbles;
                canon_end =
                    qf_before_sp
                        ? ScanMarker{pos + first_scan_lane<64>(qf_before_sp).divided_by<4>()}
                        : ScanMarker{pos + sp_byte};
            }
            *canon_end_out = canon_end.value();
            return (pos + sp_byte).value();
        }
        if (bad_mask) return -1;
        if (qf_mask && canon_end == end) {
            canon_end = (pos + first_scan_lane<64>(qf_mask).divided_by<4>());
        }
        advance_scan<16>(pos);
    }
    while (pos < end) {
        u8 b = buf[pos.index()];
        if (b == ' ') {
            *canon_end_out = ((canon_end != end) ? canon_end : ScanMarker{pos}).value();
            return pos.value();
        }
        if (!kUriTable[b]) return -1;
        if ((b == '?' || b == '#') && canon_end == end) canon_end = pos;
        advance_scan<1>(pos);
    }
    *canon_end_out = canon_end.value();
    return end;
}

[[nodiscard]] i64 scan_header_name(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const uint8x16_t vcolon = vdupq_n_u8(':');

    while (pos + range_constant<16>() <= end) {
        uint8x16_t chunk = vld1q_u8(buf + pos.index());
        uint8x16_t cmp = vceqq_u8(chunk, vcolon);
        if (neon_any(cmp)) {
            for (const auto i : scan_lanes<16>()) {
                const auto idx = pos + i;
                if (idx >= end) break;
                if (buf[idx.index()] == ':') return idx.value();
                if (!kTokenTable[buf[idx.index()]]) return -1;
            }
        }
        for (const auto lane : scan_lanes<16>()) {
            const auto j = pos + lane;
            if (!kTokenTable[buf[j.index()]]) return -1;
        }
        advance_scan<16>(pos);
    }
    while (pos < end) {
        if (buf[pos.index()] == ':') return pos.value();
        if (!kTokenTable[buf[pos.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return -1;
}

}  // namespace rut::simd
