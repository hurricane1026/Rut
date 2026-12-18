#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

#include <emmintrin.h>  // SSE2

namespace rut::simd {

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    ScanCursor pos = start;
    const __m128i vcr = _mm_set1_epi8('\r');

    while (pos + range_constant<16>() <= len) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos.index()));
        auto mask = scan_mask<16>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr)));
        while (mask) {
            const auto bit = first_scan_lane<16>(mask);
            const auto idx = pos + bit;
            if (idx + range_constant<3>() < len &&
                buf[(idx + range_constant<1>()).index()] == '\n' &&
                buf[(idx + range_constant<2>()).index()] == '\r' &&
                buf[(idx + range_constant<3>()).index()] == '\n') {
                return (idx + range_constant<4>()).value();
            }
            const ModularBits mask_bits{mask};
            mask = (mask_bits & (mask_bits - ModularBits{decltype(mask){1}})).bits();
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
    const __m128i vcr = _mm_set1_epi8('\r');
    const __m128i vht = _mm_set1_epi8(0x09);
    const __m128i vdel = _mm_set1_epi8(0x7F);
    // Unsigned comparison via xor-0x80 trick: (x ^ 0x80) <s (0x20 ^ 0x80)
    // This correctly handles obs-text bytes 0x80-0xFF as valid.
    const __m128i v80 = _mm_set1_epi8(static_cast<char>(0x80));
    const __m128i v20_biased = _mm_set1_epi8(static_cast<char>(0x20 ^ 0x80));

    while (pos + range_constant<16>() <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos.index()));
        auto cr_mask = scan_mask<16>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr)));
        __m128i biased = _mm_xor_si128(chunk, v80);
        __m128i bad = _mm_or_si128(
            _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vht), _mm_cmplt_epi8(biased, v20_biased)),
            _mm_cmpeq_epi8(chunk, vdel));
        auto bad_mask = scan_mask<16>(_mm_movemask_epi8(bad));

        if (cr_mask | bad_mask) {
            if (cr_mask) {
                const auto cr_pos = first_scan_lane<16>(cr_mask);
                auto real_bad = (bad_mask & scan_prefix_mask(cr_pos)) & ~cr_mask;
                if (real_bad) return -1;
                return (pos + cr_pos).value();
            }
            if (bad_mask & ~cr_mask) return -1;
        }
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
    const __m128i vsp = _mm_set1_epi8(' ');
    const __m128i v21 = _mm_set1_epi8(0x21);
    const __m128i v7f = _mm_set1_epi8(0x7F);
    const __m128i vq = _mm_set1_epi8('?');
    const __m128i vh = _mm_set1_epi8('#');

    ScanMarker canon_end{end};  // sentinel: '?'/'#' not yet found

    while (pos + range_constant<16>() <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos.index()));
        const __m128i bad = _mm_or_si128(_mm_cmplt_epi8(chunk, v21), _mm_cmpeq_epi8(chunk, v7f));
        const __m128i delimiters =
            _mm_or_si128(_mm_cmpeq_epi8(chunk, vq), _mm_cmpeq_epi8(chunk, vh));
        // The bad-byte mask includes space, so clean path blocks need one movemask.
        if (scan_mask<16>(_mm_movemask_epi8(_mm_or_si128(bad, delimiters))) == 0) {
            advance_scan<16>(pos);
            continue;
        }
        auto sp_mask = scan_mask<16>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsp)));
        const auto bad_mask = scan_mask<16>(_mm_movemask_epi8(bad));
        const auto qf_mask = scan_mask<16>(_mm_movemask_epi8(delimiters));

        if (sp_mask) {
            const auto sp_pos = first_scan_lane<16>(sp_mask);
            auto pre_sp = scan_prefix_mask(sp_pos);
            auto real_bad = (bad_mask & pre_sp) & ~sp_mask;
            if (real_bad) return -1;
            if (canon_end == end) {
                auto qf_before_sp = qf_mask & pre_sp;
                auto lane = sp_pos;
                if (qf_before_sp) lane = first_scan_lane<16>(qf_before_sp);
                canon_end = pos + lane;
            }
            *canon_end_out = canon_end.value();
            return (pos + sp_pos).value();
        }
        if (bad_mask) return -1;
        if (qf_mask && canon_end == end) {
            canon_end = pos + first_scan_lane<16>(qf_mask);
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
    const __m128i vcolon = _mm_set1_epi8(':');

    while (pos + range_constant<16>() <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos.index()));
        auto mask = scan_mask<16>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcolon)));
        if (mask) {
            const auto colon_pos = first_scan_lane<16>(mask);
            for (const auto lane : scan_lanes<16>(colon_pos.value())) {
                const auto j = pos + lane;
                if (!kTokenTable[buf[j.index()]]) return -1;
            }
            return (pos + colon_pos).value();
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
