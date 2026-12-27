#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/modular_int.h"

#include <stdint.h>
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

// Constexpr verification of checked arithmetic & conversion boundaries.
constexpr bool test_constexpr_arithmetic() {
    i64 out = 0;
    if (add_overflow(INT64_MAX, i64{0}, &out) || out != INT64_MAX) return false;
    if (!add_overflow(INT64_MAX, i64{1}, &out)) return false;
    if (!add_overflow(INT64_MIN, i64{-1}, &out)) return false;
    if (!sub_overflow(INT64_MIN, i64{1}, &out)) return false;
    if (!sub_overflow(INT64_MAX, i64{-1}, &out)) return false;
    if (!mul_overflow(INT64_MIN, i64{-1}, &out)) return false;
    if (mul_overflow(INT64_MAX, i64{0}, &out) || out != 0) return false;

    u64 uout = 0;
    if (!add_overflow(UINT64_MAX, u64{1}, &uout)) return false;
    if (!sub_overflow(u64{0}, u64{1}, &uout)) return false;
    if (!mul_overflow(UINT64_MAX, u64{2}, &uout)) return false;

    // try_signed_magnitude exact boundaries including INT64_MIN.
    i64 mag = 0;
    if (!try_signed_magnitude(0, false, &mag) || mag != 0) return false;
    if (!try_signed_magnitude(0, true, &mag) || mag != 0) return false;
    if (!try_signed_magnitude(static_cast<u64>(INT64_MAX), false, &mag) || mag != INT64_MAX)
        return false;
    if (!try_signed_magnitude(static_cast<u64>(INT64_MAX), true, &mag) || mag != -INT64_MAX)
        return false;
    if (!try_signed_magnitude(u64{1} << 63u, true, &mag) || mag != INT64_MIN) return false;
    if (try_signed_magnitude(u64{1} << 63u, false, &mag)) return false;
    if (try_signed_magnitude((u64{1} << 63u) + 1u, true, &mag)) return false;
    if (try_signed_magnitude(UINT64_MAX, true, &mag)) return false;

    // ModularBits wraparound, bitops, and equality.
    ModularBits<u32> a{0xFFFFFFFFu};
    ModularBits<u32> b{1u};
    if ((a + b).bits() != 0u) return false;
    if ((b - ModularBits<u32>{2u}).bits() != 0xFFFFFFFFu) return false;
    if ((ModularBits<u32>{0x10000u} * ModularBits<u32>{0x10000u}).bits() != 0u) return false;
    if ((~ModularBits<u32>{0u}).bits() != 0xFFFFFFFFu) return false;
    if (((ModularBits<u32>{0xF0u} ^ ModularBits<u32>{0x0Fu}) & ModularBits<u32>{0xFFu}).bits() !=
        0xFFu)
        return false;

    // checked_index_range constexpr iteration & bounds.
    checked_index_range<8> empty_r;
    if (!checked_index_range<8>::try_make(0, &empty_r)) return false;
    i64 count = 0;
    for (auto idx : empty_r) {
        (void)idx;
        ++count;
    }
    if (count != 0) return false;

    checked_index_range<8> full_r = checked_index_range<8>::constant<8>();
    i64 sum = 0;
    for (auto idx : full_r) sum += idx.value();
    if (sum != 28) return false;

    checked_index_range<8> bad_r;
    if (checked_index_range<8>::try_make(-1, &bad_r)) return false;
    if (checked_index_range<8>::try_make(9, &bad_r)) return false;
    if (checked_index_range<8>::try_make(1, nullptr)) return false;

    // nonnegative_interval_has_size boundaries.
    if (!nonnegative_interval_has_size(0, 0, 0)) return false;
    if (!nonnegative_interval_has_size(0, INT64_MAX, INT64_MAX)) return false;
    if (nonnegative_interval_has_size(-1, 5, 6)) return false;
    if (nonnegative_interval_has_size(5, 3, -2)) return false;
    if (nonnegative_interval_has_size(0, 5, 4)) return false;
    return true;
}

static_assert(test_constexpr_arithmetic());

void test_byte_span_boundaries() {
    alignas(16) char pool[32]{};

    // Valid full, interior, and empty-at-end spans (both u32, u64, and signed i64 overloads).
    u32 off32 = 999;
    EXPECT(byte_span_offset_within<u32>(pool, 32u, pool, 32u, &off32) && off32 == 0u);
    EXPECT(byte_span_offset_within<u32>(pool, 32u, pool + 10, 22u, &off32) && off32 == 10u);
    EXPECT(byte_span_offset_within<u32>(pool, 32u, pool + 32, 0u, &off32) && off32 == 32u);
    EXPECT(!byte_span_offset_within<u32>(pool, 32u, pool + 10, 23u, &off32));
    EXPECT(!byte_span_offset_within<u32>(pool, 32u, pool + 32, 1u, &off32));
    EXPECT(!byte_span_offset_within<u32>(nullptr, 32u, pool, 1u, &off32));
    EXPECT(!byte_span_offset_within<u32>(pool, 32u, nullptr, 1u, &off32));

    u64 off64 = 999;
    EXPECT(byte_span_offset_within<u64>(pool, u64{32}, pool + 4, u64{28}, &off64) && off64 == 4u);
    EXPECT(!byte_span_offset_within<u64>(pool, u64{32}, pool + 4, UINT64_MAX, &off64));

    i64 offi = 999;
    EXPECT(byte_span_offset_within(pool, i64{32}, pool + 5, i64{27}, &offi) && offi == 5);
    EXPECT(byte_span_offset_within(pool, i64{32}, pool + 32, i64{0}, &offi) && offi == 32);
    EXPECT(!byte_span_offset_within(pool, i64{32}, pool + 5, i64{-1}, &offi));
    EXPECT(!byte_span_offset_within(pool, i64{-1}, pool, i64{0}, &offi));
    EXPECT(!byte_span_offset_within(pool, i64{32}, pool + 5, i64{28}, &offi));
    EXPECT(!byte_span_offset_within(pool, i64{32}, pool, i64{1}, static_cast<i64*>(nullptr)));

    EXPECT(byte_span_within(pool, i64{32}, pool + 8, i64{24}));
    EXPECT(!byte_span_within(pool, i64{32}, pool + 8, i64{25}));
    EXPECT(!byte_span_within(pool, u64{32}, nullptr, u64{0}));

    // Address wraparound rejection.
    uintptr_t end_addr = 0;
    EXPECT(raw_byte_span_address_end(pool, 32, &end_addr) &&
           end_addr == reinterpret_cast<uintptr_t>(pool) + 32);
    EXPECT(!raw_byte_span_address_end(reinterpret_cast<const void*>(UINTPTR_MAX - 7), 16,
                                      &end_addr));
}

}  // namespace

int main() {
    EXPECT(test_constexpr_arithmetic());
    test_byte_span_boundaries();
    return 0;
}
