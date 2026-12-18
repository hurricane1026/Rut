#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

namespace rut::simd {

using ScanByteIndex = range_int<0, UINT32_MAX>;

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    const auto last = length - range_constant<1>();
    for (ScanCursor i = start; i + range_constant<3>() < len; advance_scan<1>(i)) {
        ScanByteIndex b0, b1, b2, b3;
        if (!b0.try_set_at_most(i, last) || !b1.try_set_at_most(i + range_constant<1>(), last) ||
            !b2.try_set_at_most(i + range_constant<2>(), last) ||
            !b3.try_set_at_most(i + range_constant<3>(), last))
            RUT_TRAP("HTTP header terminator index exceeds buffer bound");
        if (buf[b0.index()] == '\r' && buf[b1.index()] == '\n' && buf[b2.index()] == '\r' &&
            buf[b3.index()] == '\n') {
            return (i + range_constant<4>()).value();
        }
    }
    return 0;
}

[[nodiscard]] i64 scan_header_value(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    const auto last = limit - range_constant<1>();
    ScanCursor pos{scan_bound(position)};
    ScanByteIndex idx;
    while (idx.try_set_at_most(pos, last)) {
        if (buf[idx.index()] == '\r') return idx.value();
        if (!kHeaderValueTable[buf[idx.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return end;
}

[[nodiscard]] i64 scan_uri(const u8* buf,
                           ScanExtent position,
                           ScanExtent limit,
                           i64* canon_end_out) {
    const auto end = scan_bound(limit);
    const auto last = limit - range_constant<1>();
    ScanCursor pos{scan_bound(position)};
    ScanMarker canon_end{end};
    ScanByteIndex idx;
    while (idx.try_set_at_most(pos, last)) {
        const u8 b = buf[idx.index()];
        if (b == ' ') {
            *canon_end_out = ((canon_end != end) ? canon_end : ScanMarker{idx}).value();
            return idx.value();
        }
        if (!kUriTable[b]) return -1;
        if ((b == '?' || b == '#') && canon_end == end) canon_end = idx;
        advance_scan<1>(pos);
    }
    *canon_end_out = canon_end.value();
    return end;
}

[[nodiscard]] i64 scan_header_name(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto last = limit - range_constant<1>();
    ScanCursor pos{scan_bound(position)};
    ScanByteIndex idx;
    while (idx.try_set_at_most(pos, last)) {
        if (buf[idx.index()] == ':') return idx.value();
        if (!kTokenTable[buf[idx.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return -1;
}

}  // namespace rut::simd
