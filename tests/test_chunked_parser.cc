#include "rut/common/http_header_validation.h"
#include "rut/runtime/chunked_parser.h"
#include "test.h"

using namespace rut;

// ============================================================================
// Helpers
// ============================================================================

// Feed all of `input` through the parser, collecting decoded body into `body`.
// Returns the final ChunkStatus (Done or Error).
static ChunkStatus feed_all(
    ChunkedParser* p, const u8* input, u32 in_len, u8* body, u32* body_len) {
    *body_len = 0;
    u32 offset = 0;

    while (offset < in_len) {
        i64 consumed = 0;
        i64 out_start = 0;
        i64 out_len = 0;

        ChunkStatus s = p->feed(input + offset, in_len - offset, &consumed, &out_start, &out_len);

        if (s == ChunkStatus::Data) {
            for (u32 i = 0; i < out_len; i++) {
                body[*body_len + i] = input[offset + out_start + i];
            }
            *body_len += out_len;
            offset += consumed;
        } else if (s == ChunkStatus::NeedMore) {
            offset += consumed;
            break;
        } else {
            // Done or Error
            offset += consumed;
            return s;
        }
    }
    return ChunkStatus::NeedMore;
}

static bool mem_eq(const u8* a, const char* b, u32 len) {
    for (u32 i = 0; i < len; i++) {
        if (a[i] != static_cast<u8>(b[i])) return false;
    }
    return true;
}

static u32 str_len(const char* s) {
    u32 n = 0;
    while (s[n]) n++;
    return n;
}

// ============================================================================
// Tests
// ============================================================================

TEST(chunked, single) {
    ChunkedParser p;
    p.reset();

    const char* raw = "5\r\nhello\r\n0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 5u);
    CHECK(mem_eq(body, "hello", 5));
}

TEST(chunked, multiple) {
    ChunkedParser p;
    p.reset();

    const char* raw = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 11u);
    CHECK(mem_eq(body, "hello world", 11));
}

TEST(chunked, accepts_large_chunk_size_incrementally) {
    ChunkedParser p;
    p.reset();
    const u8 header[] = "100000000\r\n";  // 4 GiB, without allocating the body.
    i64 consumed = 0, out_start = 0, out_len = 0;
    CHECK_EQ(p.feed(header, sizeof(header) - 1, &consumed, &out_start, &out_len),
             ChunkStatus::NeedMore);
    CHECK_EQ(consumed, sizeof(header) - 1);
    CHECK_EQ(p.chunk_remaining, i64{0x1'0000'0000});

    const u8 byte = 'x';
    CHECK_EQ(p.feed(&byte, 1, &consumed, &out_start, &out_len), ChunkStatus::Data);
    CHECK_EQ(out_len, 1u);
    CHECK_EQ(p.chunk_remaining, i64{0xFFFF'FFFF});
}

TEST(chunked, rejects_chunk_size_over_i64) {
    ChunkedParser p;
    p.reset();
    const u8 input[] = "8000000000000000\r\n";
    i64 consumed = 0, out_start = 0, out_len = 0;
    CHECK_EQ(p.feed(input, sizeof(input) - 1, &consumed, &out_start, &out_len), ChunkStatus::Error);
}

TEST(chunked, hex_upper) {
    ChunkedParser p;
    p.reset();

    const char* raw = "A\r\n0123456789\r\n0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 10u);
    CHECK(mem_eq(body, "0123456789", 10));
}

TEST(chunked, hex_lower) {
    ChunkedParser p;
    p.reset();

    const char* raw = "a\r\n0123456789\r\n0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 10u);
    CHECK(mem_eq(body, "0123456789", 10));
}

TEST(chunked, extension) {
    ChunkedParser p;
    p.reset();

    const char* raw = "5;ext=val\r\nhello\r\n0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 5u);
    CHECK(mem_eq(body, "hello", 5));
}

TEST(chunked, trailer) {
    ChunkedParser p;
    p.reset();

    const char* raw = "0\r\nTrailer: value\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 0u);
}

TEST(chunked, empty) {
    ChunkedParser p;
    p.reset();

    const char* raw = "0\r\n\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 0u);
}

TEST(chunked, incremental) {
    // Feed bytes one at a time.
    ChunkedParser p;
    p.reset();

    const char* raw = "5\r\nhello\r\n0\r\n\r\n";
    auto len = str_len(raw);
    const auto* input = reinterpret_cast<const u8*>(raw);

    u8 body[256];
    u32 body_len = 0;
    u32 offset = 0;
    ChunkStatus final_status = ChunkStatus::NeedMore;

    while (offset < len) {
        i64 consumed = 0;
        i64 out_start = 0;
        i64 out_len = 0;

        ChunkStatus s = p.feed(input + offset, 1, &consumed, &out_start, &out_len);

        if (s == ChunkStatus::Data) {
            for (u32 i = 0; i < out_len; i++) {
                body[body_len + i] = input[offset + out_start + i];
            }
            body_len += out_len;
            offset += consumed;
        } else if (s == ChunkStatus::NeedMore) {
            offset += consumed;
            // If consumed == 0 and we fed 1 byte, still advance.
            if (consumed == 0) offset++;
        } else {
            offset += consumed;
            final_status = s;
            break;
        }
    }

    CHECK_EQ(static_cast<u8>(final_status), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 5u);
    CHECK(mem_eq(body, "hello", 5));
}

TEST(chunked, large) {
    ChunkedParser p;
    p.reset();

    // Build: "3e8\r\n" + 1000 bytes + "\r\n0\r\n\r\n"
    static u8 buf[2048];
    u32 pos = 0;

    // "3e8\r\n" (0x3e8 = 1000)
    buf[pos++] = '3';
    buf[pos++] = 'e';
    buf[pos++] = '8';
    buf[pos++] = '\r';
    buf[pos++] = '\n';

    // 1000 bytes of data
    for (u32 i = 0; i < 1000; i++) {
        buf[pos++] = static_cast<u8>('A' + (i % 26));
    }

    // "\r\n0\r\n\r\n"
    buf[pos++] = '\r';
    buf[pos++] = '\n';
    buf[pos++] = '0';
    buf[pos++] = '\r';
    buf[pos++] = '\n';
    buf[pos++] = '\r';
    buf[pos++] = '\n';

    u8 body[1024];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, buf, pos, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    CHECK_EQ(body_len, 1000u);

    // Verify first few bytes
    CHECK_EQ(body[0], static_cast<u8>('A'));
    CHECK_EQ(body[1], static_cast<u8>('B'));
    CHECK_EQ(body[25], static_cast<u8>('Z'));
    CHECK_EQ(body[26], static_cast<u8>('A'));
}

TEST(chunked, split_across_calls) {
    const char* raw = "5\r\nhello\r\n0\r\n\r\n";
    auto len = str_len(raw);
    const auto* input = reinterpret_cast<const u8*>(raw);

    // Split at every possible byte boundary and verify correctness.
    for (u32 split = 1; split < len; split++) {
        ChunkedParser p;
        p.reset();

        u8 body[256];
        u32 body_len = 0;
        ChunkStatus final_status = ChunkStatus::NeedMore;

        // Feed first part.
        u32 offset = 0;
        while (offset < split) {
            i64 consumed = 0;
            i64 out_start = 0;
            i64 out_len = 0;
            u32 remaining = split - offset;

            ChunkStatus s = p.feed(input + offset, remaining, &consumed, &out_start, &out_len);

            if (s == ChunkStatus::Data) {
                for (u32 i = 0; i < out_len; i++) {
                    body[body_len + i] = input[offset + out_start + i];
                }
                body_len += out_len;
            } else if (s == ChunkStatus::Done || s == ChunkStatus::Error) {
                final_status = s;
                break;
            }
            offset += consumed;
            if (consumed == 0) break;
        }

        if (final_status != ChunkStatus::NeedMore) {
            // Might have completed in the first part; verify.
            if (final_status == ChunkStatus::Done) {
                CHECK_EQ(body_len, 5u);
                CHECK(mem_eq(body, "hello", 5));
            }
            continue;
        }

        // Feed second part.
        offset = split;
        while (offset < len) {
            i64 consumed = 0;
            i64 out_start = 0;
            i64 out_len = 0;
            u32 remaining = len - offset;

            ChunkStatus s = p.feed(input + offset, remaining, &consumed, &out_start, &out_len);

            if (s == ChunkStatus::Data) {
                for (u32 i = 0; i < out_len; i++) {
                    body[body_len + i] = input[offset + out_start + i];
                }
                body_len += out_len;
            } else if (s == ChunkStatus::Done || s == ChunkStatus::Error) {
                final_status = s;
                offset += consumed;
                break;
            }
            offset += consumed;
            if (consumed == 0) break;
        }

        CHECK_EQ(static_cast<u8>(final_status), static_cast<u8>(ChunkStatus::Done));
        CHECK_EQ(body_len, 5u);
        CHECK(mem_eq(body, "hello", 5));
    }
}

TEST(chunked, invalid_hex) {
    ChunkedParser p;
    p.reset();

    const char* raw = "XY\r\n";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Error));
}

TEST(chunked, missing_crlf) {
    ChunkedParser p;
    p.reset();

    const char* raw = "5\r\nhelloX";
    auto len = str_len(raw);
    u8 body[256];
    u32 body_len = 0;

    ChunkStatus s = feed_all(&p, reinterpret_cast<const u8*>(raw), len, body, &body_len);

    // After consuming "hello", parser expects \r but gets X.
    // feed_all returns Data for "hello" first, then on next call gets Error.
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Error));
}

TEST(chunked, accepts_wide_chunk_size) {
    ChunkedParser p;
    p.reset();

    const char* raw = "FFFFFFFF1\r\n";
    auto len = str_len(raw);
    i64 consumed = 0, out_start = 0, out_len = 0;
    CHECK_EQ(p.feed(reinterpret_cast<const u8*>(raw), len, &consumed, &out_start, &out_len),
             ChunkStatus::NeedMore);
    CHECK_EQ(p.chunk_remaining, i64{0xFFFF'FFFF1});
}

// ============================================================================
// Main
// Empty size (no hex digits before \r or ;)
TEST(chunk, empty_size_cr) {
    // "\r\n\r\n" — no hex digits before \r → Error
    const u8 input[] = "\r\n\r\n";
    ChunkedParser p;
    p.reset();
    i64 consumed = 0, out_start = 0, out_len = 0;
    CHECK_EQ(static_cast<u8>(p.feed(input, 4, &consumed, &out_start, &out_len)),
             static_cast<u8>(ChunkStatus::Error));
}

TEST(chunk, empty_size_semicolon) {
    // ";ext\r\n\r\n" — no hex digits before ; → Error
    const u8 input[] = ";ext\r\n\r\n";
    ChunkedParser p;
    p.reset();
    i64 consumed = 0, out_start = 0, out_len = 0;
    CHECK_EQ(static_cast<u8>(p.feed(input, 8, &consumed, &out_start, &out_len)),
             static_cast<u8>(ChunkStatus::Error));
}

// === Error edge cases for coverage ===

TEST(error, size_lf_missing) {
    // "3\rX" — \r in size line followed by non-\n → Error in SizeLF
    const u8 input[] = "3\rX";
    ChunkedParser p;
    p.reset();
    i64 consumed = 0, out_start = 0, out_len = 0;
    // First feed: "3" → Size, "\r" → SizeLF state
    // "X" → not \n → Error
    ChunkStatus s = p.feed(input, 3, &consumed, &out_start, &out_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Error));
}

TEST(error, data_lf_missing) {
    // After reading chunk data, \r must be followed by \n
    // "3\r\nabc\rX" — data "abc" complete, DataCR→DataLF expects \n, gets X
    const u8 input[] = "3\r\nabc\rX";
    ChunkedParser p;
    p.reset();
    u8 body[64];
    u32 body_len = 0;
    ChunkStatus s = feed_all(&p, input, 8, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Error));
}

TEST(error, trailer_lf_missing) {
    // "0\r\n\rX" — trailer expects \r\n, but \r followed by non-\n
    const u8 input[] = "0\r\n\rX";
    ChunkedParser p;
    p.reset();
    i64 consumed = 0, out_start = 0, out_len = 0;
    // Feed everything
    u32 offset = 0;
    ChunkStatus s = ChunkStatus::NeedMore;
    while (offset < 5) {
        s = p.feed(input + offset, 5 - offset, &consumed, &out_start, &out_len);
        offset += consumed;
        if (s == ChunkStatus::Error || s == ChunkStatus::Done) break;
    }
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Error));
}

TEST(error, trailer_end_lf_missing) {
    // "0\r\n\r\nX" feed after complete → Done
    const u8 input[] = "0\r\n\r\n";
    ChunkedParser p;
    p.reset();
    u8 body[64];
    u32 body_len = 0;
    ChunkStatus s = feed_all(&p, input, 5, body, &body_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
    // Feed more after completion
    i64 consumed = 0, out_start = 0, out_len = 0;
    const u8 extra[] = "extra data";
    s = p.feed(extra, 10, &consumed, &out_start, &out_len);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ChunkStatus::Done));
}

// ============================================================================

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(chunked_parser, negative_input_length_fails_without_mutating_parser_or_output) {
    ChunkedParser p;
    p.reset();
    const u8 input[] = {'0'};
    i64 consumed = 99, out_start = 77, out_len = 55;
    CHECK_EQ(p.feed(input, -1, &consumed, &out_start, &out_len), ChunkStatus::Error);
    CHECK_EQ(consumed, 0);
    CHECK_EQ(out_start, 77);
    CHECK_EQ(out_len, 55);
    CHECK_EQ(p.state, ChunkedParser::State::Size);
    CHECK_EQ(p.chunk_remaining, 0);
    CHECK_FALSE(p.has_digits);
}

// ============================================================================
// Adversarial Chunked Parser Security Suite (#1503)
// ============================================================================

static ChunkStatus feed_all_i64(
    ChunkedParser* p, const u8* input, i64 in_len, u8* body, i64* body_len, i64* total_consumed) {
    *body_len = 0;
    if (total_consumed) *total_consumed = 0;
    i64 offset = 0;

    while (offset < in_len) {
        i64 consumed = 0;
        i64 out_start = 0;
        i64 out_len = 0;
        const ChunkStatus s =
            p->feed(input + offset, in_len - offset, &consumed, &out_start, &out_len);
        if (s == ChunkStatus::Data) {
            for (i64 i = 0; i < out_len; i++) body[*body_len + i] = input[offset + out_start + i];
            *body_len += out_len;
            offset += consumed;
        } else if (s == ChunkStatus::NeedMore) {
            offset += consumed;
            break;
        } else {
            offset += consumed;
            if (total_consumed) *total_consumed = offset;
            return s;
        }
    }
    if (total_consumed) *total_consumed = offset;
    return ChunkStatus::NeedMore;
}

TEST(chunked_security, exhaustive_256_byte_matrix_extension_and_trailer) {
    // 1. Extension bytes: HTAB, SP..0x7E, 0x80..0xFF allowed; bare LF, NUL,
    // other C0 controls, standalone CR (followed by non-LF), and DEL rejected.
    for (i64 b = 0; b < 256; b++) {
        const u8 raw[] = {'1',
                          ';',
                          'a',
                          static_cast<u8>(b),
                          'b',
                          '\r',
                          '\n',
                          'x',
                          '\r',
                          '\n',
                          '0',
                          '\r',
                          '\n',
                          '\r',
                          '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, static_cast<i64>(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = (b == '\t') || (b >= 0x20 && b != 0x7f);
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
            CHECK_EQ(body_len, 1);
            CHECK_EQ(body[0], static_cast<u8>('x'));
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 2. Trailer line first byte: must be a valid HTTP tchar (rejects bare LF,
    // NUL, obs-fold SP/HTAB, ':', controls, DEL, high bytes).
    for (i64 b = 0; b < 256; b++) {
        if (b == '\r') continue;  // '\r' terminates empty trailer section.
        const u8 raw[] = {
            '0', '\r', '\n', static_cast<u8>(b), 'x', ':', ' ', '1', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, static_cast<i64>(sizeof(raw)), body, &body_len, nullptr);
        if (is_http_tchar(static_cast<u8>(b))) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 3. Trailer field-name interior byte before ':': must be tchar or ':' only.
    for (i64 b = 0; b < 256; b++) {
        const u8 raw[] = {
            '0', '\r', '\n', 'X', static_cast<u8>(b), 'T', ':', ' ', '1', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, static_cast<i64>(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = is_http_tchar(static_cast<u8>(b)) || b == ':';
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 4. Trailer line value bytes after ':': rejects bare LF, NUL, other C0 controls, and DEL.
    for (i64 b = 0; b < 256; b++) {
        const u8 raw[] = {'0',
                          '\r',
                          '\n',
                          'X',
                          '-',
                          'T',
                          ':',
                          ' ',
                          'a',
                          static_cast<u8>(b),
                          'b',
                          '\r',
                          '\n',
                          '\r',
                          '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, static_cast<i64>(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = (b == '\t') || (b >= 0x20 && b != 0x7f);
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }
}

TEST(chunked_security, exhaustive_256_byte_matrix_all_remaining_states) {
    auto is_hex = [](i64 b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    };

    // 1. State::Size first byte: only hex digits accepted.
    for (i64 b = 0; b < 256; b++) {
        const u8 raw[] = {static_cast<u8>(b), '\r', '\n'};
        ChunkedParser p;
        p.reset();
        i64 consumed = 0, out_start = 0, out_len = 0;
        const ChunkStatus s = p.feed(raw, 1, &consumed, &out_start, &out_len);
        if (is_hex(b)) {
            CHECK_EQ(s, ChunkStatus::NeedMore);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 2. State::Size after hex digit: only hex digits, ';', or '\r' accepted.
    for (i64 b = 0; b < 256; b++) {
        const u8 raw[] = {'0', static_cast<u8>(b)};
        ChunkedParser p;
        p.reset();
        i64 consumed = 0, out_start = 0, out_len = 0;
        const ChunkStatus s = p.feed(raw, 2, &consumed, &out_start, &out_len);
        if (is_hex(b) || b == ';' || b == '\r') {
            CHECK_EQ(s, ChunkStatus::NeedMore);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 3. State::SizeLF, DataCR, DataLF, TrailerLF, TrailerLineLF: exact single-byte transitions.
    for (i64 b = 0; b < 256; b++) {
        // SizeLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', static_cast<u8>(b)};
            ChunkedParser p;
            p.reset();
            i64 consumed = 0, out_start = 0, out_len = 0;
            const ChunkStatus s = p.feed(raw, 3, &consumed, &out_start, &out_len);
            CHECK_EQ(s, b == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // DataCR: only '\r'.
        {
            const u8 raw[] = {'1', '\r', '\n', 'x', static_cast<u8>(b)};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 5, body, &body_len, nullptr);
            CHECK_EQ(s, b == '\r' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // DataLF: only '\n'.
        {
            const u8 raw[] = {'1', '\r', '\n', 'x', '\r', static_cast<u8>(b)};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 6, body, &body_len, nullptr);
            CHECK_EQ(s, b == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // TrailerLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', '\n', '\r', static_cast<u8>(b)};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 5, body, &body_len, nullptr);
            CHECK_EQ(s, b == '\n' ? ChunkStatus::Done : ChunkStatus::Error);
        }
        // TrailerLineLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', '\n', 'X', ':', '1', '\r', static_cast<u8>(b)};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 8, body, &body_len, nullptr);
            CHECK_EQ(s, b == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
    }
}

TEST(chunked_security, smuggling_overflow_trailer_colon_and_pipelined_precision) {
    const char* kBadChunks[] = {
        "5\nhello\n0\n\n",
        "5;ext=1\nSMUGGLED\r\nhello\r\n0\r\n\r\n",
        "0\r\n\n\r\n",
        "0\r\nNotAHeader\r\n\r\n",
        "0\r\nBad Name: 1\r\n\r\n",
        "0\r\nName : 1\r\n\r\n",
        "0\r\nX-A: 1\nX-B: 2\r\n\r\n",
        "0\r\n folded: 1\r\n\r\n",
        "0\r\n: empty\r\n\r\n",
        " 5\r\nhello\r\n0\r\n\r\n",
        "+5\r\nhello\r\n0\r\n\r\n",
        "-5\r\nhello\r\n0\r\n\r\n",
        "5 \r\nhello\r\n0\r\n\r\n",
        "8000000000000000\r\n",
        "10000000000000000\r\n",
        "ffffffffffffffff\r\n",
    };

    for (const char* raw : kBadChunks) {
        const auto* bytes = reinterpret_cast<const u8*>(raw);
        const i64 len = static_cast<i64>(str_len(raw));

        // Whole-buffer feed must reject.
        ChunkedParser whole;
        whole.reset();
        u8 body[64];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&whole, bytes, len, body, &body_len, nullptr), ChunkStatus::Error);

        // Byte-by-byte streaming feed must also reject.
        ChunkedParser inc;
        inc.reset();
        ChunkStatus final_status = ChunkStatus::NeedMore;
        for (i64 i = 0; i < len; i++) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            const ChunkStatus s = inc.feed(bytes + i, 1, &consumed, &out_start, &out_len);
            if (s == ChunkStatus::Error || s == ChunkStatus::Done) {
                final_status = s;
                break;
            }
        }
        CHECK_EQ(final_status, ChunkStatus::Error);
    }

    // Pipelined successor precision: multi-chunk + multi-trailer followed immediately
    // by a second HTTP request must consume the EXACT chunked byte count and zero bytes
    // of the pipelined successor, both whole-buffer and byte-by-byte.
    const char* chunked_part = "5\r\nhello\r\n3\r\nbye\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    const char* pipelined =
        "5\r\nhello\r\n3\r\nbye\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
    const i64 expected_consumed = static_cast<i64>(str_len(chunked_part));
    const i64 total_len = static_cast<i64>(str_len(pipelined));
    const auto* pipe_bytes = reinterpret_cast<const u8*>(pipelined);

    ChunkedParser whole;
    whole.reset();
    u8 body[64];
    i64 body_len = 0;
    i64 consumed_total = 0;
    REQUIRE_EQ(feed_all_i64(&whole, pipe_bytes, total_len, body, &body_len, &consumed_total),
               ChunkStatus::Done);
    CHECK_EQ(body_len, 8);
    CHECK(mem_eq(body, "hellobye", 8));
    CHECK_EQ(consumed_total, expected_consumed);
    CHECK_EQ(pipelined[consumed_total], 'G');

    // Byte-by-byte incremental must stop at the exact same offset.
    ChunkedParser inc;
    inc.reset();
    i64 inc_body_len = 0;
    i64 inc_offset = 0;
    ChunkStatus inc_status = ChunkStatus::NeedMore;
    while (inc_offset < total_len) {
        i64 consumed = 0, out_start = 0, out_len = 0;
        inc_status = inc.feed(pipe_bytes + inc_offset, 1, &consumed, &out_start, &out_len);
        if (inc_status == ChunkStatus::Data) {
            for (i64 i = 0; i < out_len; i++)
                body[inc_body_len + i] = pipe_bytes[inc_offset + out_start + i];
            inc_body_len += out_len;
        }
        inc_offset += consumed;
        if (inc_status == ChunkStatus::Done || inc_status == ChunkStatus::Error) break;
    }
    CHECK_EQ(inc_status, ChunkStatus::Done);
    CHECK_EQ(inc_body_len, 8);
    CHECK(mem_eq(body, "hellobye", 8));
    CHECK_EQ(inc_offset, expected_consumed);
}
