#include "safecpp/semantic_int.h"

#include <stdio.h>
#include <stdlib.h>

using namespace safecpp;

namespace {

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        ::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ::exit(1);
    }
}

#define EXPECT(expr) expect((expr), #expr, __LINE__)

struct RequestTokenTag {};
struct IoFlagsTag {};

void test_bytes_elements_offsets() {
    byte_count b1, b2, sum, diff;
    EXPECT(byte_count::try_from(16, &b1));
    EXPECT(byte_count::try_from(32, &b2));
    EXPECT(!byte_count::try_from(-1, &b1));
    EXPECT(byte_count::try_add(b1, b2, &sum) && sum.raw() == 48);
    EXPECT(byte_count::try_sub(b2, b1, &diff) && diff.raw() == 16);
    EXPECT(!byte_count::try_sub(b1, b2, &diff));

    byte_count huge;
    EXPECT(byte_count::try_from(INT64_MAX, &huge));
    EXPECT(!byte_count::try_add(huge, byte_count::constant<1>(), &sum));

    // Checked element <-> byte conversions.
    element_count<u32> elems;
    EXPECT(element_count<u32>::try_from(5, &elems));
    byte_count elem_bytes;
    EXPECT(try_elements_to_bytes(elems, &elem_bytes) && elem_bytes.raw() == 20);

    element_count<u32> roundtrip;
    EXPECT(try_bytes_to_elements<u32>(elem_bytes, &roundtrip) && roundtrip == elems);

    byte_count unaligned;
    EXPECT(byte_count::try_from(22, &unaligned));
    EXPECT(!try_bytes_to_elements<u32>(unaligned, &roundtrip));
    EXPECT(bytes_to_elements_floor<u32>(unaligned).raw() == 5);

    element_count<u64> huge_elems;
    EXPECT(element_count<u64>::try_from(INT64_MAX / 2, &huge_elems));
    EXPECT(!try_elements_to_bytes(huge_elems, &elem_bytes));

    // Affine byte offsets.
    byte_offset off = byte_offset::constant<10>();
    byte_offset end;
    EXPECT(byte_offset::try_advance(off, b1, &end) && end.raw() == 26);
    byte_count dist;
    EXPECT(byte_offset::try_distance(off, end, &dist) && dist == b1);
    EXPECT(!byte_offset::try_distance(end, off, &dist));

    byte_offset back;
    EXPECT(byte_offset::try_retreat(end, b1, &back) && back == off);
    EXPECT(!byte_offset::try_retreat(off, b2, &back));
}

void test_durations_and_timestamps() {
    duration_ms d_ms = duration_ms::constant<250>();
    duration_us d_us;
    duration_ns d_ns;
    duration_s d_s;

    EXPECT(try_duration_cast_exact(d_ms, &d_us) && d_us.raw() == 250'000);
    EXPECT(try_duration_cast_exact(d_ms, &d_ns) && d_ns.raw() == 250'000'000);
    // 250ms is not an exact whole number of seconds.
    EXPECT(!try_duration_cast_exact(d_ms, &d_s));
    EXPECT(try_duration_cast_trunc(d_ms, &d_s) && d_s.raw() == 0);

    duration_ms two_sec = duration_ms::constant<2000>();
    EXPECT(try_duration_cast_exact(two_sec, &d_s) && d_s.raw() == 2);

    // Overflow during up-scaling must fail cleanly.
    duration_s huge_s = duration_s::constant<INT64_MAX>();
    EXPECT(!try_duration_cast_exact(huge_s, &d_ns));
    EXPECT(!try_duration_cast_trunc(huge_s, &d_ns));

    // Affine timestamps.
    monotonic_ns t0, t1;
    EXPECT(monotonic_ns::try_from(1'000'000, &t0));
    EXPECT(monotonic_ns::try_advance(t0, d_ns, &t1) && t1.raw() == 251'000'000);

    duration_ns elapsed;
    EXPECT(monotonic_ns::try_elapsed(t0, t1, &elapsed) && elapsed == d_ns);
    EXPECT(!monotonic_ns::try_elapsed(t1, t0, &elapsed));

    duration_ns signed_delta;
    EXPECT(monotonic_ns::try_delta(t1, t0, &signed_delta) && signed_delta.raw() == -250'000'000);
    // Advancing before epoch (negative timestamp) is rejected.
    EXPECT(!monotonic_ns::try_advance(t0, duration_ns::constant<-2'000'000>(), &t1));
}

void test_fd_token_and_flags() {
    file_descriptor fd = file_descriptor::invalid();
    EXPECT(!fd.is_valid());
    EXPECT(!file_descriptor::try_from_raw(-1, &fd));
    EXPECT(file_descriptor::try_from_raw(7, &fd) && fd.is_valid() && fd.raw() == 7);

    opaque_token<RequestTokenTag> tok1{42}, tok2{42}, tok3{99};
    EXPECT(tok1.is_valid());
    EXPECT(!opaque_token<RequestTokenTag>::invalid().is_valid());
    EXPECT(tok1 == tok2 && tok1 != tok3);

    using IoFlags = flag_bits<IoFlagsTag, u32>;
    constexpr IoFlags kRead{1u << 0u};
    constexpr IoFlags kWrite{1u << 1u};
    constexpr IoFlags kBoth = kRead | kWrite;
    EXPECT(kBoth.has_all(kRead) && kBoth.has_all(kWrite));
    EXPECT((kBoth & kRead) == kRead);
    EXPECT((kBoth ^ kRead) == kWrite);
}

}  // namespace

int main() {
    test_bytes_elements_offsets();
    test_durations_and_timestamps();
    test_fd_token_and_flags();
    return 0;
}
