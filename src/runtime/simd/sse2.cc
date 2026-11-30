#include "char_tables.h"
#include "simd.h"

#include <emmintrin.h>  // SSE2

namespace rut::simd {

namespace {
[[nodiscard]] bool block_position(i64 pos, u32 offset, u32 end, u32* result) {
    range_int<0, __int128_t{UINT32_MAX} + 1> base;
    range_int<0, 16> lane;
    return base.try_set(pos) && lane.try_set(offset) && (base + lane).to(result) && *result <= end;
}
}  // namespace

u32 find_header_end(const u8* buf, u32 len, u32 from) {
    i64 start = from > 3 ? range_int{from}.template to<i64>() - 3 : 0;
    i64 pos = start;
    const __m128i vcr = _mm_set1_epi8('\r');

    while (pos + 16 <= range_int{len}.template to<i64>()) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcr));
        while (mask) {
            u32 bit = static_cast<u32>(__builtin_ctz(static_cast<u32>(mask)));
            i64 idx = pos + range_int{bit}.template to<i64>();
            if (idx + 3 < range_int{len}.template to<i64>() && buf[idx + 1] == '\n' &&
                buf[idx + 2] == '\r' && buf[idx + 3] == '\n') {
                return static_cast<u32>(idx + 4);
            }
            mask &= mask - 1;
        }
        pos += 16;
    }
    for (; pos + 3 < range_int{len}.template to<i64>(); pos++) {
        if (buf[pos] == '\r' && buf[pos + 1] == '\n' && buf[pos + 2] == '\r' &&
            buf[pos + 3] == '\n')
            return static_cast<u32>(pos + 4);
    }
    return 0;
}

u32 scan_header_value(const u8* buf, u32 pos_in, u32 end) {
    i64 pos = pos_in;
    const __m128i vcr = _mm_set1_epi8('\r');
    const __m128i vht = _mm_set1_epi8(0x09);
    const __m128i vdel = _mm_set1_epi8(0x7F);
    // Unsigned comparison via xor-0x80 trick: (x ^ 0x80) <s (0x20 ^ 0x80)
    // This correctly handles obs-text bytes 0x80-0xFF as valid.
    const __m128i v80 = _mm_set1_epi8(static_cast<char>(0x80));
    const __m128i v20_biased = _mm_set1_epi8(static_cast<char>(0x20 ^ 0x80));

    while (pos + 16 <= range_int{end}.template to<i64>()) {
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
                if (real_bad) return static_cast<u32>(-1);
                u32 result = 0;
                return block_position(pos, cr_pos, end, &result) ? result : UINT32_MAX;
            }
            if (bad_mask & ~cr_mask) return static_cast<u32>(-1);
        }
        pos += 16;
    }
    while (pos < range_int{end}.template to<i64>()) {
        if (buf[pos] == '\r') return pos;
        if (!kHeaderValueTable[buf[pos]]) return static_cast<u32>(-1);
        pos++;
    }
    return end;
}

u32 scan_uri(const u8* buf, u32 pos_in, u32 end, u32* canon_end_out) {
    i64 pos = pos_in;
    const __m128i vsp = _mm_set1_epi8(' ');
    const __m128i v21 = _mm_set1_epi8(0x21);
    const __m128i v7f = _mm_set1_epi8(0x7F);
    const __m128i vq = _mm_set1_epi8('?');
    const __m128i vh = _mm_set1_epi8('#');

    u32 canon_end = end;  // sentinel: '?'/'#' not yet found

    while (pos + 16 <= range_int{end}.template to<i64>()) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int sp_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsp));
        int bad_mask =
            _mm_movemask_epi8(_mm_or_si128(_mm_cmplt_epi8(chunk, v21), _mm_cmpeq_epi8(chunk, v7f)));
        int qf_mask =
            _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(chunk, vq), _mm_cmpeq_epi8(chunk, vh)));

        if (sp_mask) {
            u32 sp_pos = static_cast<u32>(__builtin_ctz(static_cast<u32>(sp_mask)));
            int pre_sp = (1 << sp_pos) - 1;
            int real_bad = (bad_mask & pre_sp) & ~sp_mask;
            if (real_bad) return static_cast<u32>(-1);
            if (canon_end == end) {
                int qf_before_sp = qf_mask & pre_sp;
                u32 lane = sp_pos;
                if (qf_before_sp) {
                    range_int<1, 65536> mask;
                    if (!mask.try_set(qf_before_sp)) return UINT32_MAX;
                    range_int<0, 16> first;
                    if (!first.try_set(__builtin_ctz(mask.to<u32>()))) return UINT32_MAX;
                    lane = first.to<u32>();
                }
                if (!block_position(pos, lane, end, &canon_end)) return UINT32_MAX;
            }
            u32 result = 0;
            if (!block_position(pos, sp_pos, end, &result)) return UINT32_MAX;
            *canon_end_out = canon_end;
            return result;
        }
        if (bad_mask) return static_cast<u32>(-1);
        if (qf_mask && canon_end == end) {
            range_int<1, 65536> mask;
            range_int<0, 16> first;
            if (!mask.try_set(qf_mask) || !first.try_set(__builtin_ctz(mask.to<u32>())) ||
                !block_position(pos, first.to<u32>(), end, &canon_end))
                return UINT32_MAX;
        }
        pos += 16;
    }
    while (pos < range_int{end}.template to<i64>()) {
        u8 b = buf[pos];
        if (b == ' ') {
            *canon_end_out = (canon_end != end) ? canon_end : pos;
            return static_cast<u32>(pos);
        }
        if (!kUriTable[b]) return static_cast<u32>(-1);
        if ((b == '?' || b == '#') && canon_end == end) canon_end = static_cast<u32>(pos);
        pos++;
    }
    *canon_end_out = canon_end;
    return end;
}

u32 scan_header_name(const u8* buf, u32 pos_in, u32 end) {
    i64 pos = pos_in;
    const __m128i vcolon = _mm_set1_epi8(':');

    while (pos + 16 <= range_int{end}.template to<i64>()) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos));
        int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcolon));
        if (mask) {
            u32 colon_pos = static_cast<u32>(__builtin_ctz(static_cast<u32>(mask)));
            for (i64 j = pos; j < pos + range_int{colon_pos}.template to<i64>(); j++) {
                if (!kTokenTable[buf[j]]) return static_cast<u32>(-1);
            }
            u32 result = 0;
            return block_position(pos, colon_pos, end, &result) ? result : UINT32_MAX;
        }
        for (i64 j = pos; j < pos + 16; j++) {
            if (!kTokenTable[buf[j]]) return static_cast<u32>(-1);
        }
        pos += 16;
    }
    while (pos < range_int{end}.template to<i64>()) {
        if (buf[pos] == ':') return static_cast<u32>(pos);
        if (!kTokenTable[buf[pos]]) return static_cast<u32>(-1);
        pos++;
    }
    return static_cast<u32>(-1);
}

}  // namespace rut::simd
