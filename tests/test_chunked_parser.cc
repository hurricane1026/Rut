#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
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

    const char* raw = "0\r\nX-Trailer: value\r\n\r\n";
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

template <size_t BodyCap>
[[nodiscard]] static ChunkStatus feed_all_i64(ChunkedParser* p,
                                              const u8* input,
                                              i64 in_len,
                                              u8 (&body)[BodyCap],
                                              i64* body_len,
                                              i64* total_consumed) {
    *body_len = 0;
    if (total_consumed) *total_consumed = 0;
    range_int<0> input_len;
    if (!input_len.try_set(in_len)) RUT_TRAP("chunked input length out of range");
    range_int<0> offset;
    range_int<0, __int128_t{BodyCap} + 1> out_pos;
    constexpr auto kBodyCap = range_int<0, __int128_t{BodyCap} + 1>::template constant<BodyCap>();

    while (offset.value() < input_len.value()) {
        range_int<0> remaining;
        if (!remaining.try_set((input_len - offset).value()) || remaining.value() == 0)
            RUT_TRAP("chunked remaining length out of range");
        i64 consumed = 0;
        i64 out_start = 0;
        i64 out_len = 0;
        const ChunkStatus s =
            p->feed(input + offset.index(), remaining.value(), &consumed, &out_start, &out_len);
        range_int<0> step;
        if (!step.try_set(consumed) || step.value() > remaining.value())
            RUT_TRAP("chunked consumed count out of range");
        if (s == ChunkStatus::Data) {
            range_int<0> src_off;
            range_int<0, __int128_t{BodyCap} + 1> copy_len;
            if (!src_off.try_set(out_start) || !copy_len.try_set(out_len) ||
                src_off.value() > remaining.value())
                RUT_TRAP("chunked data slice out of range");
            range_int<0> src_avail;
            if (!src_avail.try_set((remaining - src_off).value()) ||
                copy_len.value() > src_avail.value())
                RUT_TRAP("chunked data slice exceeds input");
            range_int<0, __int128_t{BodyCap} + 1> dst_avail;
            if (!dst_avail.try_set((kBodyCap - out_pos).value()) ||
                copy_len.value() > dst_avail.value())
                RUT_TRAP("chunked data slice exceeds body buffer");
            i64 raw_src_base = 0;
            if (add_overflow(offset.value(), src_off.value(), &raw_src_base))
                RUT_TRAP("chunked source base overflow");
            checked_index_range<BodyCap> copy_range;
            if (!decltype(copy_range)::try_make(copy_len.value(), &copy_range))
                RUT_TRAP("chunked copy range out of bounds");
            for (const auto i : copy_range) {
                range_int<0, BodyCap> dst_idx;
                i64 raw_src_idx = 0;
                range_int<0> src_idx;
                if (!dst_idx.try_set((out_pos + i).value()) ||
                    add_overflow(raw_src_base, i.value(), &raw_src_idx) ||
                    !src_idx.try_set(raw_src_idx) || src_idx.value() >= input_len.value())
                    RUT_TRAP("chunked copy index out of bounds");
                dst_idx.at(body) = input[src_idx.index()];
            }
            if (!out_pos.try_set((out_pos + copy_len).value()))
                RUT_TRAP("chunked output position overflow");
            i64 raw_next_offset = 0;
            if (add_overflow(offset.value(), step.value(), &raw_next_offset) ||
                !offset.try_set(raw_next_offset))
                RUT_TRAP("chunked input offset overflow");
        } else if (s == ChunkStatus::NeedMore) {
            i64 raw_next_offset = 0;
            if (add_overflow(offset.value(), step.value(), &raw_next_offset) ||
                !offset.try_set(raw_next_offset))
                RUT_TRAP("chunked input offset overflow");
            break;
        } else {
            i64 raw_next_offset = 0;
            if (add_overflow(offset.value(), step.value(), &raw_next_offset) ||
                !offset.try_set(raw_next_offset))
                RUT_TRAP("chunked input offset overflow");
            *body_len = out_pos.value();
            if (total_consumed) *total_consumed = offset.value();
            return s;
        }
    }
    *body_len = out_pos.value();
    if (total_consumed) *total_consumed = offset.value();
    return ChunkStatus::NeedMore;
}

namespace {

[[nodiscard]] i64 test_len_i64(size_t value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("test length out of range");
    return len.value();
}

}  // namespace

TEST(chunked_security, exhaustive_256_byte_matrix_extension_and_trailer) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();

    // 1. Extension bytes: HTAB, SP..0x7E, 0x80..0xFF allowed; bare LF, NUL,
    // other C0 controls, standalone CR (followed by non-LF), and DEL rejected.
    for (const auto b : kBytes) {
        const u8 byte = b.to<u8>();
        const u8 raw[] = {
            '1', ';', 'a', byte, 'b', '\r', '\n', 'x', '\r', '\n', '0', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, test_len_i64(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
            CHECK_EQ(body_len, 1);
            CHECK_EQ(range_constant<0>().at(body), byte_value('x'));
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 2. Trailer line first byte: must be a valid HTTP tchar (rejects bare LF,
    // NUL, obs-fold SP/HTAB, ':', controls, DEL, high bytes).
    for (const auto b : kBytes) {
        if (b.value() == '\r') continue;  // '\r' terminates empty trailer section.
        const u8 byte = b.to<u8>();
        const u8 raw[] = {'0', '\r', '\n', byte, 'x', ':', ' ', '1', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, test_len_i64(sizeof(raw)), body, &body_len, nullptr);
        if (is_http_tchar(byte)) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 3. Trailer field-name interior byte before ':': must be tchar or ':' only.
    for (const auto b : kBytes) {
        const u8 byte = b.to<u8>();
        const u8 raw[] = {'0', '\r', '\n', 'X', byte, 'T', ':', ' ', '1', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, test_len_i64(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = is_http_tchar(byte) || b.value() == ':';
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 4. Trailer line value bytes after ':': rejects bare LF, NUL, other C0 controls, and DEL.
    for (const auto b : kBytes) {
        const u8 byte = b.to<u8>();
        const u8 raw[] = {
            '0', '\r', '\n', 'X', '-', 'T', ':', ' ', 'a', byte, 'b', '\r', '\n', '\r', '\n'};
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        const ChunkStatus s =
            feed_all_i64(&p, raw, test_len_i64(sizeof(raw)), body, &body_len, nullptr);
        const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
        if (expect_ok) {
            CHECK_EQ(s, ChunkStatus::Done);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }
}

TEST(chunked_security, exhaustive_256_byte_matrix_all_remaining_states) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    auto is_hex = [](range_int<0, 256> b) -> bool {
        const i64 v = b.value();
        return (v >= '0' && v <= '9') || (v >= 'a' && v <= 'f') || (v >= 'A' && v <= 'F');
    };

    // 1. State::Size first byte: only hex digits accepted.
    for (const auto b : kBytes) {
        const u8 raw[] = {b.to<u8>(), '\r', '\n'};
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
    for (const auto b : kBytes) {
        const u8 raw[] = {'0', b.to<u8>()};
        ChunkedParser p;
        p.reset();
        i64 consumed = 0, out_start = 0, out_len = 0;
        const ChunkStatus s = p.feed(raw, 2, &consumed, &out_start, &out_len);
        if (is_hex(b) || b.value() == ';' || b.value() == '\r') {
            CHECK_EQ(s, ChunkStatus::NeedMore);
        } else {
            CHECK_EQ(s, ChunkStatus::Error);
        }
    }

    // 3. State::SizeLF, DataCR, DataLF, TrailerLF, TrailerLineLF: exact single-byte transitions.
    for (const auto b : kBytes) {
        const u8 byte = b.to<u8>();
        // SizeLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', byte};
            ChunkedParser p;
            p.reset();
            i64 consumed = 0, out_start = 0, out_len = 0;
            const ChunkStatus s = p.feed(raw, 3, &consumed, &out_start, &out_len);
            CHECK_EQ(s, b.value() == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // DataCR: only '\r'.
        {
            const u8 raw[] = {'1', '\r', '\n', 'x', byte};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 5, body, &body_len, nullptr);
            CHECK_EQ(s, b.value() == '\r' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // DataLF: only '\n'.
        {
            const u8 raw[] = {'1', '\r', '\n', 'x', '\r', byte};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 6, body, &body_len, nullptr);
            CHECK_EQ(s, b.value() == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
        }
        // TrailerLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', '\n', '\r', byte};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 5, body, &body_len, nullptr);
            CHECK_EQ(s, b.value() == '\n' ? ChunkStatus::Done : ChunkStatus::Error);
        }
        // TrailerLineLF: only '\n'.
        {
            const u8 raw[] = {'0', '\r', '\n', 'X', ':', '1', '\r', byte};
            ChunkedParser p;
            p.reset();
            u8 body[8];
            i64 body_len = 0;
            const ChunkStatus s = feed_all_i64(&p, raw, 8, body, &body_len, nullptr);
            CHECK_EQ(s, b.value() == '\n' ? ChunkStatus::NeedMore : ChunkStatus::Error);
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
        const i64 len = test_len_i64(str_len(raw));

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
        checked_index_range<64> byte_indices;
        REQUIRE(decltype(byte_indices)::try_make(len, &byte_indices));
        for (const auto i : byte_indices) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            const ChunkStatus s = inc.feed(bytes + i.index(), 1, &consumed, &out_start, &out_len);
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
    const i64 expected_consumed = test_len_i64(str_len(chunked_part));
    range_int<0> total_len;
    REQUIRE(total_len.try_set(test_len_i64(str_len(pipelined))));
    const auto* pipe_bytes = reinterpret_cast<const u8*>(pipelined);

    ChunkedParser whole;
    whole.reset();
    u8 body[64];
    i64 body_len = 0;
    i64 consumed_total = 0;
    REQUIRE_EQ(
        feed_all_i64(&whole, pipe_bytes, total_len.value(), body, &body_len, &consumed_total),
        ChunkStatus::Done);
    CHECK_EQ(body_len, 8);
    CHECK(mem_eq(body, "hellobye", 8));
    CHECK_EQ(consumed_total, expected_consumed);
    range_int<0> next_idx;
    REQUIRE(next_idx.try_set(consumed_total));
    REQUIRE(next_idx.value() < total_len.value());
    CHECK_EQ(pipelined[next_idx.index()], 'G');

    // Byte-by-byte incremental must stop at the exact same offset.
    ChunkedParser inc;
    inc.reset();
    range_int<0, 65> inc_body_pos;
    range_int<0> inc_offset;
    ChunkStatus inc_status = ChunkStatus::NeedMore;
    while (inc_offset.value() < total_len.value()) {
        i64 consumed = 0, out_start = 0, out_len = 0;
        inc_status = inc.feed(pipe_bytes + inc_offset.index(), 1, &consumed, &out_start, &out_len);
        range_int<0, 2> step;
        REQUIRE(step.try_set(consumed));
        if (inc_status == ChunkStatus::Data) {
            range_int<0, 2> src_off;
            range_int<0, 65> copy_len;
            REQUIRE(src_off.try_set(out_start));
            REQUIRE(copy_len.try_set(out_len));
            checked_index_range<64> copy_range;
            REQUIRE(decltype(copy_range)::try_make(copy_len.value(), &copy_range));
            i64 raw_src_base = 0;
            REQUIRE(!add_overflow(inc_offset.value(), src_off.value(), &raw_src_base));
            for (const auto i : copy_range) {
                range_int<0, 64> dst_idx;
                i64 raw_src_idx = 0;
                range_int<0> src_idx;
                REQUIRE(dst_idx.try_set((inc_body_pos + i).value()));
                REQUIRE(!add_overflow(raw_src_base, i.value(), &raw_src_idx));
                REQUIRE(src_idx.try_set(raw_src_idx));
                REQUIRE(src_idx.value() < total_len.value());
                dst_idx.at(body) = pipe_bytes[src_idx.index()];
            }
            REQUIRE(inc_body_pos.try_set((inc_body_pos + copy_len).value()));
        }
        i64 next_offset = 0;
        REQUIRE(!add_overflow(inc_offset.value(), step.value(), &next_offset));
        REQUIRE(inc_offset.try_set(next_offset));
        if (inc_status == ChunkStatus::Done || inc_status == ChunkStatus::Error) break;
    }
    CHECK_EQ(inc_status, ChunkStatus::Done);
    CHECK_EQ(inc_body_pos.value(), 8);
    CHECK(mem_eq(body, "hellobye", 8));
    CHECK_EQ(inc_offset.value(), expected_consumed);
}

TEST(chunked_security, bounded_extensions_trailers_and_forbidden_trailer_names) {
    auto append_literal = [](u8* dst, i64 cap, range_int<0, 32768>* pos, const char* lit, i64 n) {
        range_int<0, 32768> len;
        range_int<0, 32768> limit;
        if (!len.try_set(n) || !limit.try_set(cap)) RUT_TRAP("append_literal bad len");
        const auto start = *pos;
        if (!pos->try_set_at_most(*pos + len, limit)) RUT_TRAP("append_literal overflow");
        __builtin_memcpy(dst + start.index(), lit, len.to_u64());
    };

    // 1. Chunk extension bound: exact kMaxExtensionBytes accepted; +1 rejected.
    {
        static u8 ext_buf[ChunkedParser::kMaxExtensionBytes + 32];
        auto build_ext = [&](i64 ext_len) -> i64 {
            range_int<0, 32768> pos;
            append_literal(ext_buf, sizeof(ext_buf), &pos, "0;", 2);
            checked_index_range<ChunkedParser::kMaxExtensionBytes + 8> ext_range;
            if (!decltype(ext_range)::try_make(ext_len, &ext_range)) RUT_TRAP("bad ext_len");
            for (const auto i : ext_range) {
                range_int<0, sizeof(ext_buf)> slot;
                if (!slot.try_set((pos + i).value())) RUT_TRAP("bad slot");
                slot.at(ext_buf) = byte_value('a');
            }
            range_int<0, 32768> ext_delta;
            if (!ext_delta.try_set(ext_len) || !pos.try_set((pos + ext_delta).value())) {
                RUT_TRAP("bad ext_delta");
            }
            append_literal(ext_buf, sizeof(ext_buf), &pos, "\r\n\r\n", 4);
            return pos.value();
        };

        ChunkedParser ok_p;
        ok_p.reset();
        u8 body[16];
        i64 body_len = 0;
        const i64 ok_len = build_ext(ChunkedParser::kMaxExtensionBytes);
        CHECK_EQ(feed_all_i64(&ok_p, ext_buf, ok_len, body, &body_len, nullptr), ChunkStatus::Done);

        ChunkedParser bad_p;
        bad_p.reset();
        const i64 bad_len = build_ext(ChunkedParser::kMaxExtensionBytes + 1);
        CHECK_EQ(feed_all_i64(&bad_p, ext_buf, bad_len, body, &body_len, nullptr),
                 ChunkStatus::Error);
    }

    // 2. Trailer count bound: exact kMaxTrailerCount accepted; +1 rejected.
    {
        static u8 tr_buf[4096];
        auto build_trailers = [&](i64 count) -> i64 {
            range_int<0, 32768> pos;
            append_literal(tr_buf, sizeof(tr_buf), &pos, "0\r\n", 3);
            checked_index_range<ChunkedParser::kMaxTrailerCount + 4> tr_range;
            if (!decltype(tr_range)::try_make(count, &tr_range)) RUT_TRAP("bad trailer count");
            for ([[maybe_unused]] const auto i : tr_range) {
                append_literal(tr_buf, sizeof(tr_buf), &pos, "X-T: 1\r\n", 8);
            }
            append_literal(tr_buf, sizeof(tr_buf), &pos, "\r\n", 2);
            return pos.value();
        };

        ChunkedParser ok_p;
        ok_p.reset();
        u8 body[16];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&ok_p,
                              tr_buf,
                              build_trailers(ChunkedParser::kMaxTrailerCount),
                              body,
                              &body_len,
                              nullptr),
                 ChunkStatus::Done);

        ChunkedParser bad_p;
        bad_p.reset();
        CHECK_EQ(feed_all_i64(&bad_p,
                              tr_buf,
                              build_trailers(ChunkedParser::kMaxTrailerCount + 1),
                              body,
                              &body_len,
                              nullptr),
                 ChunkStatus::Error);
    }

    // 3. Trailer name length bound: exact kMaxTrailerNameBytes accepted; +1 rejected.
    {
        static u8 name_buf[ChunkedParser::kMaxTrailerNameBytes + 32];
        auto build_name = [&](i64 nlen) -> i64 {
            range_int<0, 32768> pos;
            append_literal(name_buf, sizeof(name_buf), &pos, "0\r\n", 3);
            checked_index_range<ChunkedParser::kMaxTrailerNameBytes + 4> nr;
            if (!decltype(nr)::try_make(nlen, &nr)) RUT_TRAP("bad trailer name len");
            for (const auto i : nr) {
                range_int<0, sizeof(name_buf)> slot;
                if (!slot.try_set((pos + i).value())) RUT_TRAP("bad name slot");
                slot.at(name_buf) = byte_value('x');
            }
            range_int<0, 32768> delta;
            if (!delta.try_set(nlen) || !pos.try_set((pos + delta).value())) {
                RUT_TRAP("bad name delta");
            }
            append_literal(name_buf, sizeof(name_buf), &pos, ": 1\r\n\r\n", 7);
            return pos.value();
        };

        ChunkedParser ok_p;
        ok_p.reset();
        u8 body[16];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&ok_p,
                              name_buf,
                              build_name(ChunkedParser::kMaxTrailerNameBytes),
                              body,
                              &body_len,
                              nullptr),
                 ChunkStatus::Done);

        ChunkedParser bad_p;
        bad_p.reset();
        CHECK_EQ(feed_all_i64(&bad_p,
                              name_buf,
                              build_name(ChunkedParser::kMaxTrailerNameBytes + 1),
                              body,
                              &body_len,
                              nullptr),
                 ChunkStatus::Error);
    }

    // 4. Trailer total byte cap: > kMaxTrailerBytes rejected.
    {
        static u8 big_tr[ChunkedParser::kMaxTrailerBytes + 64];
        range_int<0, 32768> pos;
        append_literal(big_tr, sizeof(big_tr), &pos, "0\r\nX-Big: ", 10);
        constexpr auto kFill = checked_index_range<ChunkedParser::kMaxTrailerBytes>::constant<
            ChunkedParser::kMaxTrailerBytes>();
        for (const auto i : kFill) {
            range_int<0, sizeof(big_tr)> slot;
            REQUIRE(slot.try_set((pos + i).value()));
            slot.at(big_tr) = byte_value('v');
        }
        REQUIRE(pos.try_set((pos + range_constant<ChunkedParser::kMaxTrailerBytes>()).value()));
        append_literal(big_tr, sizeof(big_tr), &pos, "\r\n\r\n", 4);

        ChunkedParser bad_p;
        bad_p.reset();
        u8 body[16];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&bad_p, big_tr, pos.value(), body, &body_len, nullptr),
                 ChunkStatus::Error);
    }

    // 5. Forbidden RFC 9110 §6.5.1 trailer names rejected both whole-buffer and byte-by-byte.
    constexpr const char* kForbiddenTrailers[] = {
        "0\r\nTransfer-Encoding: chunked\r\n\r\n",
        "0\r\nContent-Length: 5\r\n\r\n",
        "0\r\nHost: evil.example\r\n\r\n",
        "0\r\nConnection: close\r\n\r\n",
        "0\r\nKeep-Alive: timeout=5\r\n\r\n",
        "0\r\nProxy-Connection: keep-alive\r\n\r\n",
        "0\r\nProxy-Authenticate: Basic\r\n\r\n",
        "0\r\nProxy-Authorization: Basic abc\r\n\r\n",
        "0\r\nTE: trailers\r\n\r\n",
        "0\r\nTrailer: X-Other\r\n\r\n",
        "0\r\nUpgrade: websocket\r\n\r\n",
        "0\r\nAuthorization: Bearer secret\r\n\r\n",
    };
    for (const char* raw : kForbiddenTrailers) {
        const auto* bytes = reinterpret_cast<const u8*>(raw);
        const i64 len = test_len_i64(str_len(raw));
        ChunkedParser whole;
        whole.reset();
        u8 body[16];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&whole, bytes, len, body, &body_len, nullptr), ChunkStatus::Error);

        ChunkedParser inc;
        inc.reset();
        ChunkStatus st = ChunkStatus::NeedMore;
        checked_index_range<128> idx;
        REQUIRE(decltype(idx)::try_make(len, &idx));
        for (const auto i : idx) {
            i64 c = 0, os = 0, ol = 0;
            st = inc.feed(bytes + i.index(), 1, &c, &os, &ol);
            if (st == ChunkStatus::Error || st == ChunkStatus::Done) break;
        }
        CHECK_EQ(st, ChunkStatus::Error);
    }

    // 6. Benign trailers remain accepted.
    {
        const char* ok = "0\r\nX-Checksum: deadbeef\r\nGrpc-Status: 0\r\nGrpc-Message: ok\r\n\r\n";
        ChunkedParser p;
        p.reset();
        u8 body[16];
        i64 body_len = 0;
        CHECK_EQ(feed_all_i64(&p,
                              reinterpret_cast<const u8*>(ok),
                              test_len_i64(str_len(ok)),
                              body,
                              &body_len,
                              nullptr),
                 ChunkStatus::Done);
    }
}
