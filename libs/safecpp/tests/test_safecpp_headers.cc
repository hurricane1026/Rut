#include "safecpp/async_ownership.h"
#include "safecpp/bounded_io.h"
#include "safecpp/bounded_io_span.h"
#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/complete_reset.h"
#include "safecpp/initialized_memory.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/linear_type.h"
#include "safecpp/modular_int.h"
#include "safecpp/non_null.h"
#include "safecpp/object_lifetime.h"
#include "safecpp/range_int.h"
#include "safecpp/semantic_int.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/unique_ptr.h"
#include "safecpp/validated_view.h"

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

template <typename Cursor>
concept CanRead = requires(Cursor& cursor, u8 (&bytes)[2]) { cursor.try_read(bytes); };

template <typename Cursor>
concept CanWrite = requires(Cursor& cursor, const u8 (&bytes)[2]) { cursor.try_write(bytes); };

static_assert(CanRead<bounded_reader> && !CanWrite<bounded_reader>);
static_assert(CanWrite<bounded_writer> && !CanRead<bounded_writer>);
static_assert(!__is_constructible(bounded_reader, const u8*));
static_assert(!__is_constructible(bounded_writer, const u8 (&)[2]));

void test_bounded_io() {
    const u8 input[] = {1, 2, 3, 4};
    u8 pair[] = {9, 9};
    bounded_reader reader(input);
    EXPECT(reader.try_limit(3));
    EXPECT(!reader.try_limit(4) && !reader.try_limit(-1));
    EXPECT(!reader.try_read(pair, -1));
    EXPECT(!reader.try_read(pair, 3));
    EXPECT(reader.remaining() == 3 && pair[0] == 9 && pair[1] == 9);
    EXPECT(reader.try_read(pair) && pair[0] == 1 && pair[1] == 2);
    EXPECT(!reader.try_read(pair));
    EXPECT(reader.remaining() == 1 && pair[0] == 1 && pair[1] == 2);
    EXPECT(reader.try_read(pair, 1) && pair[0] == 3 && pair[1] == 2);
    EXPECT(reader.try_read(pair, 0) && reader.remaining() == 0);
    EXPECT(!reader.try_read(pair, 1));

    u8 output[] = {0, 0, 0, 7};
    bounded_writer writer(output);
    EXPECT(writer.try_limit(3));
    EXPECT(!writer.try_write(pair, 3));
    EXPECT(!writer.try_write(input, INT64_MAX));
    EXPECT(!writer.try_write(input, -1));
    EXPECT(writer.remaining() == 3 && output[0] == 0);
    EXPECT(writer.try_write(input, 1));
    EXPECT(!writer.try_write(input, 3));
    EXPECT(writer.remaining() == 2 && output[1] == 0 && output[2] == 0);
    EXPECT(writer.try_write(pair));
    EXPECT(writer.try_write(input, 0) && writer.remaining() == 0);
    EXPECT(!writer.try_write(input, 1));
    EXPECT(output[0] == 1 && output[1] == 3 && output[2] == 2 && output[3] == 7);

    u8 bytes[] = {1, 2, 3, 4};
    bounded_writer overlap(bytes);
    EXPECT(overlap.try_write(pair, 1));
    EXPECT(overlap.try_write(bytes, 3));
    EXPECT(bytes[0] == 3 && bytes[1] == 3 && bytes[2] == 2 && bytes[3] == 3);
}

void test_linear_typestate() {
    LinearToken tok{7};
    EXPECT(tok.id() == 7);
    tok.release();
}

void test_non_null() {
    int value = 42;
    auto nn = make_non_null(value);
    EXPECT(*nn == 42 && nn.get() == &value);

    non_null<const int*> cnn = nn;
    EXPECT(cnn.ref() == 42);

    int arr[2] = {3, 4};
    auto arr_nn = non_null<int*>::from_array(arr);
    EXPECT(*arr_nn == 3);

    auto checked = non_null<int*>::assume_non_null(&value);
    EXPECT(checked == nn);

    nullable_ptr<int*> empty;
    EXPECT(empty.is_null() && !empty.has_value());
    EXPECT(*empty.value_or(nn) == 42);

    nullable_ptr<int*> present{nn};
    EXPECT(present.has_value() && static_cast<bool>(present));
    int* out = nullptr;
    EXPECT(present.try_unwrap(&out) && out == &value);
    EXPECT(present.try_apply([](non_null<int*> p) noexcept { *p = 99; }));
    EXPECT(value == 99);
    present.reset();
    EXPECT(present.is_null());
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
    test_bounded_io();
    test_linear_typestate();
    test_non_null();
    test_unique_ptr_and_borrow();
    ::printf("safecpp header tests passed\n");
    return 0;
}
