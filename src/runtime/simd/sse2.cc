#include "char_tables.h"
#include "simd.h"

#include <emmintrin.h>  // SSE2

namespace rut::simd {

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const i64 len = length.value();
    const i64 from = from_offset.value();
    i64 start = from > 3 ? from - 3 : 0;
    i64 pos = start;
    const __m128i vcr = _mm_set1_epi8('\r');

    while (pos + 16 <= len) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr));
        while (mask) {
            u32 bit = static_cast<u32>(__builtin_ctz(static_cast<u32>(mask)));
            i64 idx = pos + range_int{bit}.template to<i64>();
            if (idx + 3 < len && buf[idx + 1] == '\n' && buf[idx + 2] == '\r' &&
                buf[idx + 3] == '\n') {
                return idx + 4;
            }
            mask &= mask - 1;
        }
        pos += 16;
    }
    for (; pos + 3 < len; pos++) {
        if (buf[pos] == '\r' && buf[pos + 1] == '\n' && buf[pos + 2] == '\r' &&
            buf[pos + 3] == '\n')
            return pos + 4;
    }
    return 0;
}

[[nodiscard]] i64 scan_header_value(const u8* buf, ScanExtent position, ScanExtent limit) {
    const i64 end = limit.value();
    i64 pos = position.value();
    const __m128i vcr = _mm_set1_epi8('\r');
    const __m128i vht = _mm_set1_epi8(0x09);
    const __m128i vdel = _mm_set1_epi8(0x7F);
    // Unsigned comparison via xor-0x80 trick: (x ^ 0x80) <s (0x20 ^ 0x80)
    // This correctly handles obs-text bytes 0x80-0xFF as valid.
    const __m128i v80 = _mm_set1_epi8(static_cast<char>(0x80));
    const __m128i v20_biased = _mm_set1_epi8(static_cast<char>(0x20 ^ 0x80));

    while (pos + 16 <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int cr_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr));
        __m128i biased = _mm_xor_si128(chunk, v80);
        __m128i bad = _mm_or_si128(
            _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vht), _mm_cmplt_epi8(biased, v20_biased)),
            _mm_cmpeq_epi8(chunk, vdel));
        int bad_mask = _mm_movemask_epi8(bad);

        if (cr_mask | bad_mask) {
            if (cr_mask) {
                u32 cr_pos = static_cast<u32>(__builtin_ctz(static_cast<u32>(cr_mask)));
                int real_bad = (bad_mask & ((1 << cr_pos) - 1)) & ~cr_mask;
                if (real_bad) return -1;
                return pos + range_int{cr_pos}.to<i64>();
            }
            if (bad_mask & ~cr_mask) return -1;
        }
        pos += 16;
    }
    while (pos < end) {
        if (buf[pos] == '\r') return pos;
        if (!kHeaderValueTable[buf[pos]]) return -1;
        pos++;
    }
    return end;
}

[[nodiscard]] i64 scan_uri(const u8* buf,
                           ScanExtent position,
                           ScanExtent limit,
                           i64* canon_end_out) {
    const i64 end = limit.value();
    i64 pos = position.value();
    const __m128i vsp = _mm_set1_epi8(' ');
    const __m128i v21 = _mm_set1_epi8(0x21);
    const __m128i v7f = _mm_set1_epi8(0x7F);
    const __m128i vq = _mm_set1_epi8('?');
    const __m128i vh = _mm_set1_epi8('#');

    i64 canon_end = end;  // sentinel: '?'/'#' not yet found

    while (pos + 16 <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        const __m128i bad = _mm_or_si128(_mm_cmplt_epi8(chunk, v21), _mm_cmpeq_epi8(chunk, v7f));
        const __m128i delimiters =
            _mm_or_si128(_mm_cmpeq_epi8(chunk, vq), _mm_cmpeq_epi8(chunk, vh));
        // The bad-byte mask includes space, so clean path blocks need one movemask.
        if (_mm_movemask_epi8(_mm_or_si128(bad, delimiters)) == 0) {
            pos += 16;
            continue;
        }
        int sp_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsp));
        const int bad_mask = _mm_movemask_epi8(bad);
        const int qf_mask = _mm_movemask_epi8(delimiters);

        if (sp_mask) {
            u32 sp_pos = static_cast<u32>(__builtin_ctz(static_cast<u32>(sp_mask)));
            int pre_sp = (1 << sp_pos) - 1;
            int real_bad = (bad_mask & pre_sp) & ~sp_mask;
            if (real_bad) return -1;
            if (canon_end == end) {
                int qf_before_sp = qf_mask & pre_sp;
                i64 lane = range_int{sp_pos}.to<i64>();
                if (qf_before_sp) {
                    range_int<1, 65536> mask;
                    if (!mask.try_set(qf_before_sp)) return -1;
                    range_int<0, 16> first;
                    if (!first.try_set(__builtin_ctz(mask.to<decltype(sp_mask)>()))) return -1;
                    lane = first.value();
                }
                canon_end = pos + lane;
            }
            *canon_end_out = canon_end;
            return pos + range_int{sp_pos}.to<i64>();
        }
        if (bad_mask) return -1;
        if (qf_mask && canon_end == end) {
            range_int<1, 65536> mask;
            range_int<0, 16> first;
            if (!mask.try_set(qf_mask) ||
                !first.try_set(__builtin_ctz(mask.to<decltype(sp_mask)>())))
                return -1;
            canon_end = pos + first.value();
        }
        pos += 16;
    }
    while (pos < end) {
        u8 b = buf[pos];
        if (b == ' ') {
            *canon_end_out = (canon_end != end) ? canon_end : pos;
            return pos;
        }
        if (!kUriTable[b]) return -1;
        if ((b == '?' || b == '#') && canon_end == end) canon_end = pos;
        pos++;
    }
    *canon_end_out = canon_end;
    return end;
}

[[nodiscard]] i64 scan_header_name(const u8* buf, ScanExtent position, ScanExtent limit) {
    const i64 end = limit.value();
    i64 pos = position.value();
    const __m128i vcolon = _mm_set1_epi8(':');

    while (pos + 16 <= end) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcolon));
        if (mask) {
            u32 colon_pos = static_cast<u32>(__builtin_ctz(static_cast<u32>(mask)));
            for (i64 j = pos; j < pos + range_int{colon_pos}.template to<i64>(); j++) {
                if (!kTokenTable[buf[j]]) return -1;
            }
            return pos + range_int{colon_pos}.to<i64>();
        }
        for (i64 j = pos; j < pos + 16; j++) {
            if (!kTokenTable[buf[j]]) return -1;
        }
        pos += 16;
    }
    while (pos < end) {
        if (buf[pos] == ':') return pos;
        if (!kTokenTable[buf[pos]]) return -1;
        pos++;
    }
    return -1;
}

}  // namespace rut::simd
