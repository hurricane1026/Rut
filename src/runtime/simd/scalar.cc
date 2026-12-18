#include "char_tables.h"
#include "scan_bounds.h"
#include "simd.h"

namespace rut::simd {

[[nodiscard]] i64 find_header_end(const u8* buf, ScanExtent length, ScanExtent from_offset) {
    const auto len = scan_bound(length);
    const auto from = scan_bound(from_offset);
    const auto start = (range_int{from} - range_constant<3>()).max(range_constant<0>());
    for (ScanCursor i = start; i + range_constant<3>() < len; advance_scan<1>(i)) {
        if (buf[i.index()] == '\r' && buf[(i + range_constant<1>()).index()] == '\n' &&
            buf[(i + range_constant<2>()).index()] == '\r' &&
            buf[(i + range_constant<3>()).index()] == '\n') {
            return (i + range_constant<4>()).value();
        }
    }
    return 0;
}

[[nodiscard]] i64 scan_header_value(const u8* buf, ScanExtent position, ScanExtent limit) {
    const auto end = scan_bound(limit);
    ScanCursor pos{scan_bound(position)};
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
    ScanMarker canon_end{end};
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
    while (pos < end) {
        if (buf[pos.index()] == ':') return pos.value();
        if (!kTokenTable[buf[pos.index()]]) return -1;
        advance_scan<1>(pos);
    }
    return -1;
}

}  // namespace rut::simd
