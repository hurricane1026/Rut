#pragma once

#include "rut/common/types.h"

namespace rut {

enum class ChunkStatus : u8 {
    NeedMore,  // Need more input bytes
    Data,      // Decoded data available: out_start/out_len set
    Done,      // Final 0-length chunk seen
    Error,     // Malformed chunk encoding
};

struct ChunkedParser {
    static constexpr i64 kMaxExtensionBytes = 4096;
    static constexpr i64 kMaxTrailerBytes = 16384;
    static constexpr i64 kMaxTrailerCount = 64;
    static constexpr i64 kMaxTrailerNameBytes = 256;
    static constexpr i64 kTrailerNameCaptureCap = 20;

    enum class State : u8 {
        Size,           // Parsing hex chunk size
        SizeLF,         // Expecting \n after \r in size line
        Extension,      // Skipping chunk extension (after ';')
        Data,           // Reading chunk data bytes
        DataCR,         // Expecting \r after chunk data
        DataLF,         // Expecting \n after \r
        Trailer,        // Start of trailer line: \r means empty line (end)
        TrailerLF,      // Expecting \n after \r at start of line (final \r\n)
        TrailerName,    // Inside a trailer field-name before ':'
        TrailerLine,    // Inside a trailer field-value after ':', skip until \r\n
        TrailerLineLF,  // Expecting \n after \r in a trailer line
        Complete,
    };

    State state;
    bool has_digits;       // at least one hex digit seen in current size field
    i8 trailer_count;      // number of trailer field lines parsed
    i16 extension_bytes;   // bytes consumed in current chunk extension
    i16 trailer_bytes;     // total bytes consumed across trailer field lines
    i64 chunk_remaining;   // bytes left in current chunk data
    i16 trailer_name_len;  // length of current trailer field-name
    u8 trailer_name_buf[kTrailerNameCaptureCap];

    void reset() {
        state = State::Size;
        has_digits = false;
        trailer_count = 0;
        extension_bytes = 0;
        trailer_bytes = 0;
        chunk_remaining = 0;
        trailer_name_len = 0;
    }

    // Process input[0..in_len). Returns status.
    // On Data: sets *out_start and *out_len to the decoded body region
    //   within input[] (zero-copy). Caller forwards input[out_start..+out_len).
    // *consumed: how many input bytes were consumed (advance past this).
    // Call repeatedly until NeedMore or Done.
    [[nodiscard]] ChunkStatus feed(
        const u8* input, i64 in_len, i64* consumed, i64* out_start, i64* out_len);
};

}  // namespace rut
