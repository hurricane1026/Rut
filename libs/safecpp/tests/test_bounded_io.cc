#include "safecpp/bounded_io_span.h"

#include <stdio.h>
#include <stdlib.h>

using namespace safecpp;

namespace {

template <typename Count>
concept CanLimit = requires(bounded_reader& reader, Count n) { reader.try_limit(n); };
template <typename Out>
concept CanReadInto = requires(bounded_reader& reader, Out out) { reader.try_read(out); };

static_assert(!CanLimit<bool> && !CanLimit<double> && !CanLimit<__int128_t>);
static_assert(CanLimit<int> && CanLimit<size_t>);
static_assert(!CanReadInto<std::span<const u8>> && !CanReadInto<std::span<int>>);
static_assert(!CanReadInto<u8*> && CanReadInto<std::span<u8, 2>>);
static_assert(!__is_constructible(bounded_writer, std::span<const u8>));
static_assert(!__is_constructible(bounded_reader, u8 (&&)[4]));
static_assert(!__is_constructible(bounded_reader, const bounded_reader&));
static_assert(!__is_constructible(bounded_writer, bounded_writer&&));

constexpr bool limits() {
    u8 buf[4]{};
    bounded_reader reader(buf);
    return !reader.try_limit(UINT64_MAX) && !reader.try_limit(INT64_MIN) &&
           reader.remaining() == 4 && reader.try_limit(2) && !reader.try_limit(3) &&
           reader.remaining() == 2 && reader.try_limit(0) && reader.remaining() == 0;
}
static_assert(limits());

#define CHECK(expr) do { if (!(expr)) { \
    ::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); ::abort(); \
} } while (false)

// Exhaust small cursor and peer extents independently. Canary bytes outside
// both subviews also catch advancing on a rejected transfer.
template <bool Read>
void check_ranges() {
    for (size_t cap = 0; cap <= 6; ++cap) {
        for (size_t used = 0; used <= cap; ++used) {
            for (size_t peer = 0; peer <= 6; ++peer) {
                for (int n = -1; n <= 7; ++n) {
                    const u8 src[] = {90, 1, 2, 3, 4, 5, 6, 91};
                    u8 dst[8]{};
                    const auto in = std::span{src}.subspan(1, Read ? cap : peer);
                    auto out = std::span{dst}.subspan(1, Read ? peer : cap);
                    const bool fits = n >= 0 && size_t(n) <= cap - used && size_t(n) <= peer;
                    const auto copied = fits ? size_t(n) : 0;
                    if constexpr (Read) {
                        bounded_reader reader(in);
                        u8 scratch[6]{};
                        CHECK(reader.try_read(scratch, used));
                        CHECK(reader.try_read(out, n) == fits);
                        CHECK(reader.remaining() == cap - used - copied);
                        if (!fits && used < cap) {
                            CHECK(reader.try_read(scratch, 1));
                            CHECK(scratch[0] == src[1 + used]);
                        }
                    } else {
                        bounded_writer writer(out);
                        const u8 zero[6]{};
                        CHECK(writer.try_write(zero, used));
                        CHECK(writer.try_write(in, n) == fits);
                        CHECK(writer.remaining() == cap - used - copied);
                    }
                    const size_t start = 1 + (Read ? 0 : used);
                    for (size_t i = 0; i < sizeof dst; ++i) {
                        const auto expected = i >= start && i < start + copied
                            ? src[1 + (Read ? used : 0) + (i - start)] : 0;
                        CHECK(dst[i] == expected);
                    }
                }
            }
        }
    }
}

void check_short_read() {
    const u8 scratch[256] = {3, 4, 5, 6};
    auto decode = [&](i64 received, std::span<u8> out) {
        bounded_reader reader(scratch);
        u8 length[1];
        if (!reader.try_limit(received) || !reader.try_read(length)) return false;
        return reader.try_read(out, length[0]);
    };
    u8 result[] = {7, 8, 9};
    CHECK(!decode(-1, result));
    CHECK(!decode(0, result));
    CHECK(!decode(3, result));
    CHECK(!decode(257, result));
    CHECK(!decode(4, std::span{result}.first<2>()));
    CHECK(result[0] == 7 && result[1] == 8 && result[2] == 9);
    CHECK(decode(4, result));
    CHECK(result[0] == 4 && result[1] == 5 && result[2] == 6);
}

void check_edges() {
    const std::span<u8> empty;
    bounded_reader reader(empty);
    bounded_writer writer(empty);
    CHECK(reader.try_read(empty) && writer.try_write(empty));
    CHECK(!reader.try_read(empty, 1) && !writer.try_write(empty, UINT64_MAX));

    u8 bytes[] = {0, 1, 2, 3, 4};
    bounded_reader overlap(std::span{bytes}.subspan<1>());
    CHECK(overlap.try_read(std::span{bytes}.first<4>()));
    CHECK(bytes[0] == 1 && bytes[1] == 2 && bytes[2] == 3 && bytes[3] == 4 && bytes[4] == 4);
    bounded_writer tail(std::span{bytes}.last<2>());
    CHECK(!tail.try_write(bytes, UINT64_MAX));
    CHECK(!tail.try_write(bytes, INT64_MIN));
    CHECK(tail.try_write(std::span{bytes}.first<2>()));
    CHECK(bytes[3] == 1 && bytes[4] == 2 && tail.remaining() == 0);
}

}  // namespace

int main() {
    check_ranges<true>();
    check_ranges<false>();
    check_edges();
    check_short_read();
}
