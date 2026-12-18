#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

#include <arm_sve.h>

namespace rut::simd {

// SVE intrinsics intentionally use the overloaded ACLE form
// (svcmpeq, svcmplt, ...) without explicit type suffixes. clang-18
// and onward enforce the spec'd overload set strictly: the suffixed
// _u8 / _n_u8 variants exist but the type-deducing overloaded names
// are the recommended portable form across compilers and ACLE
// revisions. The compiler picks the right unsigned-byte overload
// from the svuint8_t + scalar argument types.

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    ScanCursor pos = start;
    const auto vl = scan_stride(svcntb());  // vector length in bytes

    while (pos < len) {
        const auto window = (range_int{len} - pos).max(range_constant<0>()).min(vl);
        svbool_t pred = svwhilelt_b8(range_constant<0>().value(), window.value());
        svuint8_t chunk = svld1_u8(pred, buf + pos.index());
        svbool_t cr_match = svcmpeq(pred, chunk, static_cast<u8>('\r'));

        if (svptest_any(pred, cr_match)) {
            // Found \r — check each match position
            for (const auto lane : scan_lanes<UINT32_MAX>(window.value())) {
                const auto idx = pos + lane;
                if (idx + range_constant<3>() < len && buf[idx.index()] == '\r' &&
                    buf[(idx + range_constant<1>()).index()] == '\n' &&
                    buf[(idx + range_constant<2>()).index()] == '\r' &&
                    buf[(idx + range_constant<3>()).index()] == '\n') {
                    return (idx + range_constant<4>()).value();
                }
            }
        }
        advance_scan(pos, vl);
    }
    return 0;
}

[[nodiscard]] i64 scan_header_value(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const auto vl = scan_stride(svcntb());

    while (pos < end) {
        const auto window = (range_int{end} - pos).max(range_constant<0>()).min(vl);
        svbool_t pred = svwhilelt_b8(range_constant<0>().value(), window.value());
        svuint8_t chunk = svld1_u8(pred, buf + pos.index());

        svbool_t cr_match = svcmpeq(pred, chunk, static_cast<u8>('\r'));
        svbool_t lt20 = svcmplt(pred, chunk, static_cast<u8>(0x20));  // unsigned compare
        svbool_t is_ht = svcmpeq(pred, chunk, static_cast<u8>(0x09));
        svbool_t bad_ctl = svbic_z(pred, lt20, is_ht);  // lt20 AND NOT is_ht
        svbool_t is_del = svcmpeq(pred, chunk, static_cast<u8>(0x7F));
        svbool_t bad = svorr_z(pred, bad_ctl, is_del);

        if (svptest_any(pred, svorr_z(pred, cr_match, bad))) {
            // Scalar fallback for this vector window
            for (const auto lane : scan_lanes<UINT32_MAX>(window.value())) {
                const auto i = pos + lane;
                if (buf[i.index()] == '\r') return i.value();
                if (!kHeaderValueTable[buf[i.index()]]) return -1;
            }
        }
        advance_scan(pos, vl);
    }
    return end;
}

[[nodiscard]] i64 scan_uri(const u8* buf,
                           ScanExtent position,
                           ScanExtent limit,
                           i64* canon_end_out) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const auto vl = scan_stride(svcntb());
    ScanMarker canon_end{end};  // sentinel: '?'/'#' not yet found

    while (pos < end) {
        const auto window = (range_int{end} - pos).max(range_constant<0>()).min(vl);
        svbool_t pred = svwhilelt_b8(range_constant<0>().value(), window.value());
        svuint8_t chunk = svld1_u8(pred, buf + pos.index());

        svbool_t sp_match = svcmpeq(pred, chunk, static_cast<u8>(' '));
        svbool_t lt21 = svcmplt(pred, chunk, static_cast<u8>(0x21));
        svbool_t is_del = svcmpeq(pred, chunk, static_cast<u8>(0x7F));
        svbool_t ge80 = svcmpge(pred, chunk, static_cast<u8>(0x80));
        svbool_t bad = svorr_z(pred, svorr_z(pred, lt21, is_del), ge80);
        svbool_t qf_match = svorr_z(pred,
                                    svcmpeq(pred, chunk, static_cast<u8>('?')),
                                    svcmpeq(pred, chunk, static_cast<u8>('#')));

        if (svptest_any(pred, svorr_z(pred, svorr_z(pred, sp_match, bad), qf_match))) {
            for (const auto lane : scan_lanes<UINT32_MAX>(window.value())) {
                const auto i = pos + lane;
                u8 b = buf[i.index()];
                if (b == ' ') {
                    *canon_end_out = ((canon_end != end) ? canon_end : ScanMarker{i}).value();
                    return i.value();
                }
                if (!kUriTable[b]) return -1;
                if ((b == '?' || b == '#') && canon_end == end) canon_end = i;
            }
        }
        advance_scan(pos, vl);
    }
    *canon_end_out = canon_end.value();
    return end;
}

[[nodiscard]] i64 scan_header_name(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
    const auto vl = scan_stride(svcntb());

    while (pos < end) {
        const auto window = (range_int{end} - pos).max(range_constant<0>()).min(vl);
        svbool_t pred = svwhilelt_b8(range_constant<0>().value(), window.value());
        svuint8_t chunk = svld1_u8(pred, buf + pos.index());

        svbool_t colon_match = svcmpeq(pred, chunk, static_cast<u8>(':'));

        if (svptest_any(pred, colon_match)) {
            for (const auto lane : scan_lanes<UINT32_MAX>(window.value())) {
                const auto i = pos + lane;
                if (buf[i.index()] == ':') return i.value();
                if (!kTokenTable[buf[i.index()]]) return -1;
            }
        }
        // No colon — validate all bytes
        for (const auto lane : scan_lanes<UINT32_MAX>(window.value())) {
            const auto j = pos + lane;
            if (!kTokenTable[buf[j.index()]]) return -1;
        }
        advance_scan(pos, vl);
    }
    return -1;
}

}  // namespace rut::simd
