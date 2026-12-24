#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/linear_type.h"
#include "safecpp/modular_int.h"
#include "safecpp/range_int.h"
#include "safecpp/unique_ptr.h"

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

class SAFECPP_CONSUMABLE(unknown) LinearToken {
    int id_ = 0;

public:
    SAFECPP_RETURN_TYPESTATE(unconsumed)
    explicit LinearToken(int id) : id_(id) {}

    LinearToken(const LinearToken&) = delete;
    LinearToken& operator=(const LinearToken&) = delete;

    SAFECPP_CALLABLE_WHEN(consumed)
    ~LinearToken() {}

    [[nodiscard]] SAFECPP_CALLABLE_WHEN(unconsumed) int id() const { return id_; }

    SAFECPP_CALLABLE_WHEN(unconsumed)
    SAFECPP_SET_TYPESTATE(consumed)
    void release() { id_ = 0; }
};

void test_range_int() {
    range_int<0, 10> a;
    EXPECT(a.try_set(4));
    EXPECT(!a.try_set(10));
    EXPECT(!a.try_set(-1));
    EXPECT(a.value() == 4);

    const auto sum = a + range_constant<5>();
    EXPECT(sum.value() == 9);

    const auto aligned = align_up<8>(range_int<0, 64>{range_constant<13>()});
    EXPECT(aligned.value() == 16);

    const auto rem = bounded_remainder<7>(u64{100});
    EXPECT(rem.value() == 2);

    const auto quot = bounded_quotient<4>(u64{100});
    EXPECT(quot.value() == 25);

    int arr[4] = {10, 20, 30, 40};
    range_int<0, 4> idx;
    EXPECT(idx.try_set(2));
    EXPECT(idx.at(arr) == 30);
}

void test_checked_arithmetic_and_conversion() {
    i64 out = 0;
    EXPECT(!add_overflow(i64{10}, i64{20}, &out) && out == 30);
    EXPECT(add_overflow(INT64_MAX, i64{1}, &out));

    i64 total = 5;
    EXPECT(try_add_to(&total, 7) && total == 12);
    EXPECT(!try_add_to(&total, INT64_MAX) && total == 12);
    EXPECT(try_subtract_from(&total, 2) && total == 10);

    unsigned char result = 0;
    EXPECT(try_unsigned_divide(1000u, 4u, &result) && result == 250);
    EXPECT(!try_unsigned_divide(1000u, 0u, &result) && result == 250);
    EXPECT(!try_unsigned_divide(1000u, 2u, &result) && result == 250);
    EXPECT(try_unsigned_remainder(1000u, 17u, &result) && result == 14);
    EXPECT(!try_unsigned_remainder(1000u, 0u, &result) && result == 14);
    EXPECT(!try_unsigned_remainder(999u, 1000u, &result) && result == 14);

    i64 signed_val = 0;
    EXPECT(try_u64_to_i64(u64{42}, &signed_val) && signed_val == 42);
    EXPECT(!try_u64_to_i64(u64{1} << 63u, &signed_val));
    EXPECT(try_signed_magnitude(u64{1} << 63u, true, &signed_val) && signed_val == INT64_MIN);
}

void test_modular_types() {
    ModularBits<u64> x{10};
    ModularBits<u64> y{20};
    EXPECT((x + y).bits() == 30);
    EXPECT((x - y).bits() == UINT64_MAX - 9u);

    auto seq = wrap_seq<ClockSeqTag>(u64{UINT64_MAX});
    const auto next = seq.next(1);
    EXPECT(next.raw() == 0);
    EXPECT(next.distance_since(seq) == 1);

    TelemetryCounter<u64> counter{5};
    counter.inc(3);
    EXPECT(counter.raw() == 8);
}

void test_checked_index_range() {
    checked_index_range<8> rng;
    EXPECT(checked_index_range<8>::try_make(5, &rng));
    EXPECT(!checked_index_range<8>::try_make(9, &rng));
    i64 count = 0;
    i64 sum = 0;
    for (auto i : rng) {
        EXPECT(try_add_to(&count, 1));
        EXPECT(try_add_to(&sum, i.value()));
    }
    EXPECT(count == 5 && sum == 10);
}

void test_byte_span() {
    char buf[16]{};
    i64 off = -1;
    EXPECT(nonnegative_interval_has_size(2, 7, 5));
    EXPECT(!nonnegative_interval_has_size(7, 2, 5));
    EXPECT(byte_span_offset_within(buf, i64{16}, buf + 4, i64{8}, &off) && off == 4);
    EXPECT(!byte_span_offset_within(buf, i64{16}, buf + 12, i64{8}, &off));
    EXPECT(byte_span_within(buf, i64{16}, buf + 16, i64{0}));
}

void test_linear_typestate() {
    LinearToken tok{7};
    EXPECT(tok.id() == 7);
    tok.release();
}

struct BorrowSlot {
    bool occupied = true;
    i64 value = 7;
};

void recycle_borrow_slot(BorrowSlot* slot) noexcept {
    slot->occupied = false;
}

void test_unique_ptr_and_borrow() {
    using PlainOwner = UniquePtr<BorrowSlot, recycle_borrow_slot>;
    using Owner = BorrowablePtr<BorrowSlot, recycle_borrow_slot>;
    using Guard = Borrow<BorrowSlot>;

    static_assert(sizeof(UniquePtr<BorrowSlot>) == sizeof(void*));
    static_assert(sizeof(PlainOwner) == sizeof(void*));
    static_assert(sizeof(Owner) == 2 * sizeof(void*));
    static_assert(sizeof(Guard) == sizeof(void*));
    static_assert(!__is_constructible(Owner, const Owner&));
    static_assert(!__is_constructible(Guard, const Guard&));
    static_assert(!__is_constructible(Guard, Guard&&));

    BorrowSlot slot;
    auto plain = PlainOwner::adopt(&slot);
    EXPECT(static_cast<bool>(plain));
    {
        auto owner = plain.into_borrowable();
        EXPECT(!plain);
        EXPECT(owner.get() == &slot);
        owner->value = 42;
        {
            const auto first = owner.borrow();
            const auto second = owner.borrow();
            EXPECT(first->value == 42);
            EXPECT((*second).value == 42);
        }
        auto moved = owner.take();
        EXPECT(!owner);
        EXPECT(moved->value == 42);
        EXPECT(slot.occupied);
    }
    EXPECT(!slot.occupied);
}

}  // namespace

int main() {
    test_range_int();
    test_checked_arithmetic_and_conversion();
    test_modular_types();
    test_checked_index_range();
    test_byte_span();
    test_linear_typestate();
    test_unique_ptr_and_borrow();
    ::printf("safecpp header tests passed\n");
    return 0;
}
