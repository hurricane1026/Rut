#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

#include <immintrin.h>  // AVX2

namespace rut::simd {

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    ScanCursor pos = start;
    const __m256i vcr = _mm256_set1_epi8('\r');

    while (pos + range_constant<32>() <= len) {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + pos.index()));
        auto mask = scan_mask<32>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vcr)));
        while (mask) {
            const auto bit = first_scan_lane<32>(mask);
            const auto idx = pos + bit;
            if (idx + range_constant<3>() < len &&
                buf[(idx + range_constant<1>()).index()] == '\n' &&
                buf[(idx + range_constant<2>()).index()] == '\r' &&
                buf[(idx + range_constant<3>()).index()] == '\n') {
                return (idx + range_constant<4>()).value();
            }
            mask &= ~(decltype(mask){1} << bit.value());
        }
        advance_scan<32>(pos);
    }
    // SSE2-width tail (16 bytes)
    const __m128i vcr128 = _mm_set1_epi8('\r');
    while (pos + range_constant<16>() <= len) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos.index()));
        auto mask128 = scan_mask<16>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr128)));
        while (mask128) {
            const auto bit = first_scan_lane<16>(mask128);
            const auto idx = pos + bit;
            if (idx + range_constant<3>() < len &&
                buf[(idx + range_constant<1>()).index()] == '\n' &&
                buf[(idx + range_constant<2>()).index()] == '\r' &&
                buf[(idx + range_constant<3>()).index()] == '\n')
                return (idx + range_constant<4>()).value();
            const ModularBits mask_bits{mask128};
            mask128 = (mask_bits & (mask_bits - ModularBits{decltype(mask128){1}})).bits();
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
    const __m256i vcr = _mm256_set1_epi8('\r');
    const __m256i vht = _mm256_set1_epi8(0x09);
    const __m256i vdel = _mm256_set1_epi8(0x7F);
    // Unsigned comparison via xor-0x80 trick: (x ^ 0x80) <s (0x20 ^ 0x80)
    // This correctly handles obs-text bytes 0x80-0xFF as valid.
    const __m256i v80 = _mm256_set1_epi8(static_cast<char>(0x80));
    const __m256i v20_biased = _mm256_set1_epi8(static_cast<char>(0x20 ^ 0x80));

    while (pos + range_constant<32>() <= end) {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + pos.index()));
        auto cr_mask = scan_mask<32>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vcr)));
        // bad: (< 0x20 unsigned && != HT) || == DEL
        __m256i biased = _mm256_xor_si256(chunk, v80);
        __m256i lt20 = _mm256_cmpgt_epi8(v20_biased, biased);  // unsigned chunk < 0x20
        __m256i bad = _mm256_or_si256(_mm256_andnot_si256(_mm256_cmpeq_epi8(chunk, vht), lt20),
                                      _mm256_cmpeq_epi8(chunk, vdel));
        auto bad_mask = scan_mask<32>(_mm256_movemask_epi8(bad));

        if (cr_mask | bad_mask) {
            if (cr_mask) {
                const auto cr_pos = first_scan_lane<32>(cr_mask);
                const u64 real_bad = (bad_mask & scan_prefix_mask(cr_pos)) & ~cr_mask;
                if (real_bad) return -1;
                return (pos + cr_pos).value();
            }
            if (bad_mask & ~cr_mask) return -1;
        }
        advance_scan<32>(pos);
    }
    // Scalar tail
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
    const __m256i vsp = _mm256_set1_epi8(' ');
    const __m256i v21 = _mm256_set1_epi8(0x21);
    const __m256i v7f = _mm256_set1_epi8(0x7F);
    const __m256i vq = _mm256_set1_epi8('?');
    const __m256i vh = _mm256_set1_epi8('#');

    ScanMarker canon_end{end};  // sentinel: '?'/'#' not yet found

    while (pos + range_constant<32>() <= end) {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + pos.index()));
        auto sp_mask = scan_mask<32>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vsp)));
        auto bad_mask = scan_mask<32>(_mm256_movemask_epi8(
            _mm256_or_si256(_mm256_cmpgt_epi8(v21, chunk), _mm256_cmpeq_epi8(chunk, v7f))));
        auto qf_mask = scan_mask<32>(_mm256_movemask_epi8(
            _mm256_or_si256(_mm256_cmpeq_epi8(chunk, vq), _mm256_cmpeq_epi8(chunk, vh))));

        if (sp_mask) {
            const auto sp_pos = first_scan_lane<32>(sp_mask);
            const u64 pre_sp = scan_prefix_mask(sp_pos);
            const u64 real_bad = (bad_mask & pre_sp) & ~sp_mask;
            if (real_bad) return -1;
            if (canon_end == end) {
                const u64 qf_before_sp = qf_mask & pre_sp;
                canon_end =
                    qf_before_sp ? (pos + first_scan_lane<32>(qf_before_sp)) : (pos + sp_pos);
            }
            *canon_end_out = canon_end.value();
            return (pos + sp_pos).value();
        }
        if (bad_mask) return -1;
        if (qf_mask && canon_end == end) {
            canon_end = (pos + first_scan_lane<32>(qf_mask));
        }
        advance_scan<32>(pos);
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
    const __m256i vcolon = _mm256_set1_epi8(':');

    while (pos + range_constant<32>() <= end) {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + pos.index()));
        auto mask = scan_mask<32>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vcolon)));
        if (mask) {
            const auto colon_pos = first_scan_lane<32>(mask);
            for (const auto lane : scan_lanes<32>(colon_pos.value())) {
                const auto j = pos + lane;
                if (!kTokenTable[buf[j.index()]]) return -1;
            }
            return (pos + colon_pos).value();
        }
        for (ScanCursor j = pos; j < (pos + range_constant<32>()).value(); advance_scan<1>(j)) {
            if (!kTokenTable[buf[j.index()]]) return -1;
        }
        advance_scan<32>(pos);
    }
    while (pos < end) {
        if (buf[pos.index()] == ':') return pos.value();
        if (!kTokenTable[buf[pos.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return -1;
}

}  // namespace rut::simd
