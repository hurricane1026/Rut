#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

#include <immintrin.h>  // AVX-512

namespace rut::simd {

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    ScanCursor pos = start;
    const __m512i vcr = _mm512_set1_epi8('\r');

    while (pos + range_constant<64>() <= len) {
        __m512i chunk = _mm512_loadu_si512(buf + pos.index());
        u64 mask = _mm512_cmpeq_epi8_mask(chunk, vcr);
        while (mask) {
            const auto bit = first_scan_lane<64>(mask);
            const auto idx = pos + bit;
            if (idx + range_constant<3>() < len &&
                buf[(idx + range_constant<1>()).index()] == '\n' &&
                buf[(idx + range_constant<2>()).index()] == '\r' &&
                buf[(idx + range_constant<3>()).index()] == '\n') {
                return (idx + range_constant<4>()).value();
            }
            mask ^= bit_mask_at<u64>(bit);
        }
        advance_scan<64>(pos);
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
    const __m512i vcr = _mm512_set1_epi8('\r');
    const __m512i v20 = _mm512_set1_epi8(0x20);
    const __m512i vht = _mm512_set1_epi8(0x09);
    const __m512i vdel = _mm512_set1_epi8(0x7F);

    while (pos + range_constant<64>() <= end) {
        __m512i chunk = _mm512_loadu_si512(buf + pos.index());

        // AVX-512BW has unsigned compare — much cleaner
        u64 cr_mask = _mm512_cmpeq_epi8_mask(chunk, vcr);
        u64 lt20 = _mm512_cmplt_epu8_mask(chunk, v20);  // unsigned < 0x20
        u64 is_ht = _mm512_cmpeq_epi8_mask(chunk, vht);
        u64 is_del = _mm512_cmpeq_epi8_mask(chunk, vdel);
        u64 bad_mask = (lt20 & ~is_ht) | is_del;

        if (cr_mask | bad_mask) {
            if (cr_mask) {
                const auto cr_pos = first_scan_lane<64>(cr_mask);
                u64 pre_cr = scan_prefix_mask(cr_pos);
                u64 real_bad = (bad_mask & pre_cr) & ~cr_mask;
                if (real_bad) return -1;
                return (pos + cr_pos).value();
            }
            if (bad_mask & ~cr_mask) return -1;
        }
        advance_scan<64>(pos);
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
    const __m512i vsp = _mm512_set1_epi8(' ');
    const __m512i v21 = _mm512_set1_epi8(0x21);
    const __m512i v7f = _mm512_set1_epi8(0x7F);
    const __m512i vq = _mm512_set1_epi8('?');
    const __m512i vh = _mm512_set1_epi8('#');

    ScanMarker canon_end{end};  // sentinel: '?'/'#' not yet found

    while (pos + range_constant<64>() <= end) {
        __m512i chunk = _mm512_loadu_si512(buf + pos.index());
        u64 sp_mask = _mm512_cmpeq_epi8_mask(chunk, vsp);
        // Reject bytes < 0x21, == 0x7F, or >= 0x80 (high bit set)
        u64 high_mask = _mm512_movepi8_mask(chunk);  // extract sign bit = high bit
        u64 bad_mask =
            _mm512_cmplt_epu8_mask(chunk, v21) | _mm512_cmpeq_epi8_mask(chunk, v7f) | high_mask;
        u64 qf_mask = _mm512_cmpeq_epi8_mask(chunk, vq) | _mm512_cmpeq_epi8_mask(chunk, vh);

        if (sp_mask) {
            const auto sp_pos = first_scan_lane<64>(sp_mask);
            u64 pre_sp = scan_prefix_mask(sp_pos);
            u64 real_bad = (bad_mask & pre_sp) & ~sp_mask;
            if (real_bad) return -1;
            if (canon_end == end) {
                u64 qf_before_sp = qf_mask & pre_sp;
                canon_end =
                    qf_before_sp ? (pos + first_scan_lane<64>(qf_before_sp)) : (pos + sp_pos);
            }
            *canon_end_out = canon_end.value();
            return (pos + sp_pos).value();
        }
        if (bad_mask) return -1;
        if (qf_mask && canon_end == end) {
            canon_end = (pos + first_scan_lane<64>(qf_mask));
        }
        advance_scan<64>(pos);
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
    const __m512i vcolon = _mm512_set1_epi8(':');

    while (pos + range_constant<64>() <= end) {
        __m512i chunk = _mm512_loadu_si512(buf + pos.index());
        u64 mask = _mm512_cmpeq_epi8_mask(chunk, vcolon);
        if (mask) {
            const auto colon_pos = first_scan_lane<64>(mask);
            for (const auto lane : scan_lanes<64>(colon_pos.value())) {
                const auto j = pos + lane;
                if (!kTokenTable[buf[j.index()]]) return -1;
            }
            return (pos + colon_pos).value();
        }
        for (const auto lane : scan_lanes<64>()) {
            const auto j = pos + lane;
            if (!kTokenTable[buf[j.index()]]) return -1;
        }
        advance_scan<64>(pos);
    }
    while (pos < end) {
        if (buf[pos.index()] == ':') return pos.value();
        if (!kTokenTable[buf[pos.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return -1;
}

}  // namespace rut::simd
