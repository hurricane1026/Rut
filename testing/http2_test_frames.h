#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/runtime/http2_frame.h"

namespace rut::test {

// Walk only complete frames in the bytes provided by the test.
class Http2TestFrames {
    const u8* cursor_;
    i64 remaining_;

public:
    Http2TestFrames(const u8* data, i64 length) : cursor_(data), remaining_(length) {}

    bool next(Http2FrameHeader& header, const u8*& payload) {
        i64 total = 0;
        if (remaining_ < kFrameHeaderSize ||
            parse_frame_header(cursor_, remaining_, &header) != ParseStatus::Complete ||
            add_overflow(kFrameHeaderSize, header.length.value(), &total) || total > remaining_ ||
            !try_subtract_from(&remaining_, total))
            return false;
        payload = cursor_ + kFrameHeaderSize;
        cursor_ += total;
        return true;
    }
};

inline u16 http2_test_status(Str field) {
    if (field.len != 3) return 0;
    u16 status = 0;
    for (const char* digit = field.ptr; digit != field.ptr + 3; ++digit) {
        u16 value = 0;
        if (sub_overflow(*digit, '0', &value) || value > 9 || mul_overflow(status, 10u, &status) ||
            !try_add_to(&status, value))
            return 0;
    }
    return status;
}

}  // namespace rut::test
