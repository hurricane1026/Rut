#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_frame.h"
#include "test_buffer.h"

namespace rut::test {

// Walk only complete frames in the bytes provided by the test.
class Http2TestFrames {
    const u8* cursor_;
    i64 remaining_;

public:
    Http2TestFrames(const u8* data, i64 length) : cursor_(data), remaining_(length) {}

    [[nodiscard]] bool has_remaining() const { return remaining_ != 0; }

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

template <size_t Capacity, typename Offset>
void append_test_http2_settings(u8 (&buffer)[Capacity],
                                Offset& used,
                                const Http2Settings& settings) {
    // Capacity matches the upper bound of Http2SettingsFrameBytes.
    u8 encoded[kFrameHeaderSize + 255u * 6u];
    const auto length = write_settings_frame(encoded, settings);
    append_test_bytes(buffer, used, encoded, length.to_u64());
}

template <size_t Capacity, typename Offset>
void append_test_hpack_header(u8 (&buffer)[Capacity], Offset& used, const hpack::Header& header) {
    // Literal encoding can use one name index and two string length prefixes.
    constexpr size_t kMaxPrefixBytes = 3u * 6u;
    size_t end = 0;
    if (add_overflow(used, 0, &end) || !try_add_to(&end, header.name.len.value()) ||
        !try_add_to(&end, header.value.len.value()) || !try_add_to(&end, kMaxPrefixBytes) ||
        end > Capacity)
        test_arithmetic_failure();
    const i64 length = hpack::encode_header(buffer + used, header.name, header.value);
    if (length <= 0 || !try_add_to(&used, length) || used > end) test_arithmetic_failure();
}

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
