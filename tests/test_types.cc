#include "../testing/posix.h"
#include "safecpp/checked_index_range.h"
// Tests for common/types.h: Str, FixedVec, ListNode
#include "rut/common/byte_span.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/integer_conversion.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "test.h"

#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace rut;

static_assert([] {
    i64 value = INT64_MAX;
    if (try_sum(value, 1, &value) || value != INT64_MAX) return false;
    if (try_product(value, 2, &value) || value != INT64_MAX) return false;
    if (!try_difference(value, INT64_MAX, &value) || value != 0) return false;
    if (!try_sum(value, INT64_MIN, &value) || value != INT64_MIN) return false;
    if (try_difference(value, 1, &value) || value != INT64_MIN) return false;
    if (try_product(value, -1, &value) || value != INT64_MIN) return false;
    u8 narrow = 7;
    if (try_sum(255, 1, &narrow) || narrow != 7) return false;
    return try_product(narrow, 3, &narrow) && narrow == 21;
}());

static_assert([] {
    i64 value = 17;
    if (try_signed_divide(INT64_MIN, i64{-1}, &value) || value != 17) return false;
    if (try_signed_divide(value, i64{0}, &value) || value != 17) return false;
    if (try_signed_remainder(value, i64{0}, &value) || value != 17) return false;
    if (!try_signed_remainder(INT64_MIN, i64{-1}, &value) || value != 0) return false;
    if (!try_signed_divide(i64{-17}, i64{3}, &value) || value != -5) return false;
    if (!try_signed_remainder(value, i64{3}, &value) || value != -2) return false;
    return try_signed_divide(value, i64{-1}, &value) && value == 2;
}());

template <typename Word, typename Distance>
concept SupportsRightShift =
    requires(Word word, Distance distance) { bounded_shift_right(word, distance); };

static_assert(SupportsRightShift<u8, range_int<0, 8>>);
static_assert(!SupportsRightShift<u8, range_int<0, 9>>);
static_assert(!SupportsRightShift<u64, range_int<-1, 1>>);
static_assert(!SupportsRightShift<u64, range_int<0, 65>>);
static_assert(!SupportsRightShift<i64, range_int<0, 64>>);
static_assert(bounded_shift_right(u8{0x80}, range_constant<7>()) == 1);
static_assert(bounded_shift_right(UINT64_MAX, range_constant<0>()) == UINT64_MAX);
static_assert(bounded_shift_right(UINT64_MAX, range_constant<63>()) == 1);
static_assert(bounded_shift_right(~__uint128_t{0}, range_constant<127>()) == 1);

template <typename Word, typename Position>
concept SupportsBitMask = requires(Position pos) { bit_mask_at<Word>(pos); };

static_assert(bit_mask_at<u8>(range_constant<7>()) == 0x80u);
static_assert(bit_mask_at<u16>(range_constant<15>()) == 0x8000u);
static_assert(!SupportsBitMask<u16, range_int<0, 17>>);
static_assert(SupportsBitMask<unsigned, range_int<0, 32>>);
static_assert(SupportsBitMask<u64, range_int<0, 64>>);
static_assert(!SupportsBitMask<unsigned, range_int<0, 33>>);
static_assert(!SupportsBitMask<u64, range_int<-1, 64>>);
static_assert(!SupportsBitMask<u64, range_int<0, 65>>);
static_assert(!SupportsBitMask<i64, range_int<0, 63>>);
static_assert(bit_mask_at<unsigned>(range_constant<0>()) == 1u);
static_assert(bit_mask_at<unsigned>(range_constant<31>()) == 0x80000000u);
static_assert(bit_mask_at<u64>(range_constant<63>()) == 0x8000000000000000ull);
static_assert(bit_mask_at<__uint128_t>(range_constant<127>()) >> 64u == 0x8000000000000000ull);

template <typename T, unsigned Shift>
constexpr bool supports_wrapping_shift =
    requires(ModularBits<T> value) { value.template shift_left<Shift>(); };
static_assert(!supports_wrapping_shift<u8, 8> && !supports_wrapping_shift<u16, 16> &&
              !supports_wrapping_shift<decltype(UINT32_MAX), 32> &&
              !supports_wrapping_shift<u64, 64>);
static_assert(ModularBits{u8{0x80}}.shift_left<1>().bits() == 0 &&
              ModularBits{u16{0x8000}}.shift_left<1>().bits() == 0 &&
              ModularBits{decltype(UINT32_MAX){0x80000000u}}.shift_left<1>().bits() == 0 &&
              ModularBits{UINT64_MAX}.shift_left<13>().bits() == 0xffffffffffffe000ull);
static_assert([] {
    u64 count = UINT64_MAX;
    if (!try_subtract_from(&count, UINT64_MAX) || count != 0 || try_subtract_from(&count, u64{1}) ||
        count != 0)
        return false;
    i64 signed_count = INT64_MIN;
    if (try_subtract_from(&signed_count, i64{1}) || signed_count != INT64_MIN) return false;
    return nonnegative_interval_has_size(0, INT64_MAX, INT64_MAX) &&
           nonnegative_interval_has_size(INT64_MAX, INT64_MAX, 0) &&
           !nonnegative_interval_has_size(INT64_MIN, INT64_MAX, -1) &&
           !nonnegative_interval_has_size(1, 0, -1) &&
           !nonnegative_interval_has_size(0, INT64_MAX, INT64_MIN);
}());

static_assert([] {
    range_int<INT64_MAX - 2, INT64_MAX> near_max;
    if (!near_max.try_increment() || near_max.try_increment() || near_max != INT64_MAX - 1)
        return false;
    range_int<-1, 2> cursor;
    if (!cursor.try_increment() || cursor != 0 || !cursor.try_increment() ||
        cursor.try_increment() || cursor != 1)
        return false;
    if (!cursor.try_decrement() || cursor != 0) return false;
    if (!cursor.try_decrement() || cursor != -1 || cursor.try_decrement() || cursor != -1)
        return false;
    range_int<0> length;
    return !length.try_decrement() && length == 0 && length.try_set(INT64_MAX) &&
           length.try_decrement() && length == INT64_MAX - 1;
}());

constexpr bool unsigned_abi_conversion_checks() {
    unsigned int narrow = 17;
    range_int<-1, 2> signed_value;
    if (signed_value.try_to_unsigned(&narrow) || narrow != 17) return false;
    if (!signed_value.try_set(1) || !signed_value.try_to_unsigned(&narrow) || narrow != 1)
        return false;
    range_int<0> wide;
    if (!wide.try_set(UINT32_MAX) || !wide.try_to_unsigned(&narrow) || narrow != UINT32_MAX)
        return false;
    const auto above_u32 = range_int{UINT32_MAX} + range_int<1, 2>{};
    if (!wide.try_set(above_u32.value())) return false;
    if (wide.try_to_unsigned(&narrow) || narrow != UINT32_MAX) return false;
    unsigned long long large = 0;
    return wide.try_to_unsigned(&large) && large == (1ULL << 32);
}
static_assert(unsigned_abi_conversion_checks());

static_assert(Str{"...!", sizeof("...!") - 1}.len == size_t{4});
static_assert([] {
    range_int<0, 8> length;
    if (!length.try_set(size_t{7})) return false;
    return !length.try_set(SIZE_MAX) && length == size_t{7};
}());

static_assert(__is_same(decltype(range_constant<-7>()), range_int<-7, -6>));
static_assert(__is_same(decltype(range_constant<0>()), range_int<0, 1>));
static_assert(__is_same(decltype(range_constant<INT64_MAX>()),
                        range_int<INT64_MAX, kI64ExclusiveEnd>));
static_assert(range_constant<42>().value() == 42);
static_assert((range_constant<-7>() + range_constant<42>()).value() == 35);
static_assert(range_constant<INT64_MAX>().value() == INT64_MAX);

template <i64 Alignment, typename T>
concept CanAlignUp = requires(T value) { align_up<Alignment>(value); };

static_assert(CanAlignUp<1, range_int<0>>);
static_assert(CanAlignUp<3, range_int<0, kI64ExclusiveEnd - 2>>);
static_assert(!CanAlignUp<0, range_int<0>>);
static_assert(!CanAlignUp<-1, range_int<0>>);
static_assert(!CanAlignUp<INT64_MIN, range_int<0>>);
static_assert(!CanAlignUp<3, range_int<-1, 10>>);
static_assert(!CanAlignUp<3, range_int<0, kI64ExclusiveEnd - 1>>);
static_assert(align_up<3>(range_int<0, 1>{}).value() == 0);
static_assert(align_up<3>(range_int<3, 4>{}).value() == 3);
static_assert(align_up<3>(range_int<4, 5>{}).value() == 6);
static_assert(align_up<8>(range_int<INT64_MAX - 7, INT64_MAX - 6>{}).value() == INT64_MAX - 7);

template <typename Destination, typename Value, typename Limit>
concept CanSetAtMost = requires(Destination destination, Value value, Limit limit) {
    destination.try_set_at_most(value, limit);
};
static_assert(CanSetAtMost<range_int<0, 11>, range_int<0, 21>, range_int<0, 11>>);
static_assert(!CanSetAtMost<range_int<0, 11>, range_int<-1, 21>, range_int<0, 11>>);
static_assert(!CanSetAtMost<range_int<0, 11>, range_int<0, 21>, range_int<0, 12>>);

constexpr bool bounded_limit_set_checks() {
    range_int<0, 11> result;
    if (!result.try_set(7)) return false;
    range_int<0, 21> value;
    if (!value.try_set(8)) return false;
    if (result.try_set_at_most(value, range_int<6, 7>{})) return false;
    if (result.value() != 7) return false;
    if (result.try_set_at_most(range_int<8, 10>{}, range_int<0, 8>{})) return false;
    if (result.value() != 7) return false;
    if (!result.try_set_at_most(range_int<3, 5>{}, range_int<4, 7>{})) return false;
    if (result.value() != 3) return false;
    if (!value.try_set(6)) return false;
    if (!result.try_set_at_most(value, range_int<6, 7>{})) return false;
    return result.value() == 6;
}
static_assert(bounded_limit_set_checks());

TEST(range_int, align_up_checks_admission_before_rounding) {
    range_int<0, kI64ExclusiveEnd - 4095> input;
    REQUIRE(input.try_set(INT64_MAX - 4095));
    CHECK_EQ(align_up<4096>(input).value(), INT64_MAX - 4095);
    CHECK_FALSE(input.try_set(INT64_MAX - 4094));
    CHECK_EQ(input.value(), INT64_MAX - 4095);
    CHECK_FALSE(input.try_set(-1));
    CHECK_EQ(input.value(), INT64_MAX - 4095);
    REQUIRE(input.try_set(4097));
    CHECK_EQ(align_up<4096>(input).value(), 8192);
}

TEST(byte_span, checks_pool_boundaries) {
    const char bytes[10]{};
    const char* pool = bytes + 1;
    CHECK(byte_span_within(pool, u32{8}, pool, u32{8}));
    CHECK_FALSE(byte_span_within(pool, u32{8}, pool, u32{9}));
    CHECK_FALSE(byte_span_within(pool, u32{8}, pool + 1, u32{8}));
    CHECK(byte_span_within(pool, u32{8}, pool + 8, u32{0}));
    CHECK_FALSE(byte_span_within(pool, u32{8}, pool + 8, u32{1}));
    CHECK_FALSE(byte_span_within(pool, u32{8}, bytes, u32{1}));
    CHECK_FALSE(byte_span_within(pool, u32{8}, nullptr, u32{0}));
    CHECK(byte_span_within(pool, u16{8}, pool + 7, u16{1}));
}

TEST(byte_span, publishes_only_contained_offsets) {
    const char bytes[10]{};
    const char* buffer = bytes + 1;
    u32 offset = UINT32_MAX;
    CHECK(byte_span_offset_within(buffer, 8u, buffer + 1, 7u, &offset));
    CHECK_EQ(offset, 1u);
    CHECK_FALSE(byte_span_offset_within(buffer, 8u, buffer + 1, u32{UINT32_MAX}, &offset));
    CHECK_FALSE(byte_span_offset_within(buffer, 8u, bytes, 1u, &offset));
    CHECK_EQ(offset, 1u);
    CHECK(byte_span_offset_within(buffer, 8u, buffer + 8, 0u, &offset));
    CHECK_EQ(offset, 8u);
}

TEST(strict_local_response, signed_counts_are_checked_before_indexing) {
    const ExactStrictLocalResponseBinding bindings[kMaxExactStrictLocalResponseBindings]{};
    const StrictLocalResponsePolicySpec policies[kMaxStrictLocalResponsePolicies]{};
    const u16 method_ids[kStrictLocalResponseMethodSlots]{};
    CHECK_FALSE(exact_strict_local_response_binding_range_is_neutral(bindings, -1));
    CHECK_FALSE(strict_local_response_policy_table_valid(policies, -1, method_ids));
    CHECK_FALSE(strict_local_response_policy_table_valid(policies, 0, method_ids, -1));
    CHECK_FALSE(strict_local_response_source_table_valid(
        policies, 0, method_ids, method_ids, bindings, -1));
    CHECK_FALSE(strict_local_response_source_table_valid(
        policies, 0, method_ids, method_ids, bindings, 0, -1));
    CHECK(
        strict_local_response_source_table_valid(policies, 0, method_ids, method_ids, bindings, 0));
}

#if UINTPTR_MAX > UINT32_MAX
TEST(byte_span, publishes_offsets_above_four_gibibytes) {
    // Model a wide address interval without allocating or reading memory.
    constexpr uintptr_t kBase = 4096;
    constexpr size_t kOffset = (u64{1} << 32) + 1;
    const auto* buffer = reinterpret_cast<const void*>(kBase);
    const auto* data = reinterpret_cast<const void*>(kBase + kOffset);
    size_t offset = 0;
    CHECK(byte_span_offset_within(buffer, kOffset + 1, data, size_t{1}, &offset));
    CHECK_EQ(offset, kOffset);
    CHECK_FALSE(byte_span_offset_within(buffer, kOffset, data, size_t{1}, &offset));
    CHECK_FALSE(byte_span_offset_within(buffer, size_t{SIZE_MAX}, data, size_t{SIZE_MAX}, &offset));
    CHECK_EQ(offset, kOffset);

    constexpr i64 kSignedOffset = (i64{1} << 32) + 1;
    i64 signed_offset = -1;
    CHECK(byte_span_offset_within(buffer, kSignedOffset + 1, data, i64{1}, &signed_offset));
    CHECK_EQ(signed_offset, kSignedOffset);
    CHECK_FALSE(byte_span_offset_within(buffer, kSignedOffset + 1, data, i64{-1}, &signed_offset));
    CHECK_EQ(signed_offset, kSignedOffset);
    auto narrow_offset = 7u;
    CHECK_FALSE(byte_span_offset_within(buffer, kSignedOffset + 1, data, i64{1}, &narrow_offset));
    CHECK_EQ(narrow_offset, 7u);
}
#endif

TEST(byte_span, checks_64_bit_length_arithmetic) {
    const char pool[3]{};
    constexpr u64 kLimit32 = u64{1} << 32;
    constexpr u64 kLimit64Signed = u64{1} << 63;
    constexpr u64 kLargest = UINT64_MAX;
    CHECK(byte_span_within(pool, kLimit32, pool + 1, kLimit32 - 1));
    CHECK_FALSE(byte_span_within(pool, kLimit32, pool + 2, kLimit32 - 1));
    CHECK(byte_span_within(pool, kLimit64Signed, pool + 1, u64{1}));
    CHECK_FALSE(byte_span_within(pool, kLimit64Signed - 1, pool, kLimit64Signed));
    CHECK(byte_span_within(pool, kLargest, pool, kLargest));
    CHECK_FALSE(byte_span_within(pool, kLargest, pool + 1, kLargest));
    CHECK_FALSE(byte_span_within(pool + 1, kLargest, pool, u64{0}));
    CHECK(byte_span_within(pool, size_t{3}, pool + 2, size_t{1}));
}

#if UINTPTR_MAX == UINT64_MAX
TEST(byte_span, compares_full_width_integer_offsets) {
    // Model numeric addresses without allocating or dereferencing memory.
    const auto* base = reinterpret_cast<const char*>(uintptr_t{1});
    const auto* data = reinterpret_cast<const char*>(UINTPTR_MAX);
    constexpr u64 kCapacity = UINT64_MAX;
    CHECK(byte_span_within(base, kCapacity, data, u64{1}));
    CHECK_FALSE(byte_span_within(base, kCapacity, data, u64{2}));

    u64 offset = 0;
    CHECK(byte_span_offset_within(base, kCapacity, data, u64{1}, &offset));
    CHECK_EQ(offset, kCapacity - 1);
    CHECK_FALSE(byte_span_offset_within(base, kCapacity, data, u64{2}, &offset));
    CHECK_EQ(offset, kCapacity - 1);
}
#endif

// === Str ===

TEST(str, eq_same) {
    Str a = {"hello", 5};
    Str b = {"hello", 5};
    CHECK(a.eq(b));
    CHECK(b.eq(a));
}

TEST(str, eq_different_content) {
    Str a = {"hello", 5};
    Str b = {"world", 5};
    CHECK(!a.eq(b));
}

TEST(str, eq_different_length) {
    Str a = {"hello", 5};
    Str b = {"hell", 4};
    CHECK(!a.eq(b));
    CHECK(!b.eq(a));
}

TEST(str, eq_empty) {
    Str a = {"", 0};
    Str b = {"", 0};
    CHECK(a.eq(b));
}

TEST(str, signed_length_boundaries_fail_closed) {
    Str valid{"x", 1};
    const Str null_nonempty{nullptr, 1};
    const Str maximum{"x", INT64_MAX};
    const Str empty_null{nullptr, 0};
    const Str empty_literal{"", 0};
    CHECK_FALSE(null_nonempty.eq(valid));
    CHECK_FALSE(Str::try_make("x", i64{-1}, &valid));
    CHECK_FALSE(Str::try_make("x", i64{INT64_MIN}, &valid));
    CHECK(valid.eq({"x", 1}));
    CHECK_FALSE(valid.try_set_len(i64{-1}));
    CHECK_EQ(valid.len.value(), 1);
    CHECK_FALSE(maximum.eq(valid));
    CHECK(empty_null.eq(empty_literal));
    CHECK(valid.slice(INT64_MIN, 1).ptr == nullptr);
    CHECK(valid.slice(0, INT64_MAX).ptr == nullptr);
    CHECK(valid.slice(1, 0).ptr == nullptr);
}

TEST(str, literal_and_layout_are_wide) {
    constexpr Str literal = lit_str("wide");
    static_assert(literal.len.value() == 4);
    static_assert(sizeof(Str) == 16 && __builtin_offsetof(Str, len) == 8);
    CHECK(literal.eq({"wide", 4}));
}

static void check_trap(test::TestCase* _tc, const char* diagnostic, auto action) {
    int diagnostics[2];
    REQUIRE_EQ(pipe(diagnostics), 0);
    const pid_t child = fork();
    if (child < 0) {
        close(diagnostics[0]);
        close(diagnostics[1]);
    }
    REQUIRE(child >= 0);
    if (child == 0) {
        close(diagnostics[0]);
        const rlimit no_core{};
        if (dup2(diagnostics[1], STDERR_FILENO) < 0 || setrlimit(RLIMIT_CORE, &no_core) != 0)
            _exit(2);
        close(diagnostics[1]);
        action();
        _exit(0);
    }
    close(diagnostics[1]);
    int status = 0;
    REQUIRE_EQ(waitpid(child, &status, 0), child);
    char message[512]{};
    const ssize_t count = read(diagnostics[0], message, sizeof(message) - 1);
    close(diagnostics[0]);
    CHECK(count > 0);
    CHECK(strstr(message, diagnostic) != nullptr);
    CHECK(rut::test::is_signaled_wait_status(status));
    CHECK(!rut::test::is_signaled_wait_status(status) || WTERMSIG(status) == SIGILL ||
          WTERMSIG(status) == SIGTRAP);
}

TEST(str, invalid_trusted_construction_traps) {
    check_trap(_tc, "Str construction with invalid length", [] {
        volatile i64 invalid = -1;
        Str value{"x", invalid};
        _exit(value.ptr == nullptr ? 3 : 0);
    });
}

TEST(fixed_vec, checked_tail_access) {
    FixedVec<i64, 2> values{};
    check_trap(_tc, "Invalid FixedVec length", [&] { _exit(values.last_index() == 0 ? 3 : 4); });
    REQUIRE(values.push(10));
    CHECK_EQ(values.last_index(), 0u);
    values.back() = 11;
    CHECK_EQ(values[0], 11);
    REQUIRE(values.push(12));
    CHECK(!values.push(13));
    const auto& full = values;
    CHECK_EQ(full.last_index(), 1u);
    CHECK_EQ(full.back(), 12);
    values.len = 3;
    check_trap(_tc, "Invalid FixedVec length", [&] { _exit(values.last_index() == 0 ? 3 : 4); });
}

TEST(str, eq_prefix_mismatch) {
    Str a = {"abc", 3};
    Str b = {"abd", 3};
    CHECK(!a.eq(b));
}

TEST(str, empty) {
    Str a = {"", 0};
    CHECK(a.empty());
    Str b = {"x", 1};
    CHECK(!b.empty());
}

TEST(str, slice_middle) {
    Str s = {"hello world", 11};
    Str sub = s.slice(6, 11);
    CHECK_EQ(sub.len.value(), 5u);
    CHECK_EQ(sub.ptr[0], 'w');
    CHECK_EQ(sub.ptr[4], 'd');
}

TEST(str, slice_prefix) {
    Str s = {"abcdef", 6};
    Str sub = s.slice(0, 3);
    CHECK_EQ(sub.len.value(), 3u);
    CHECK_EQ(sub.ptr[0], 'a');
    CHECK_EQ(sub.ptr[2], 'c');
}

TEST(str, slice_empty) {
    Str s = {"abc", 3};
    Str sub = s.slice(1, 1);
    CHECK_EQ(sub.len.value(), 0u);
    CHECK(sub.empty());
}

TEST(str, slice_full) {
    Str s = {"abc", 3};
    Str sub = s.slice(0, 3);
    CHECK(sub.eq(s));
}

TEST(str, slice_invalid_range_is_empty) {
    Str s = {"abc", 3};
    Str reversed = s.slice(2, 1);
    CHECK(reversed.ptr == nullptr);
    CHECK_EQ(reversed.len.value(), 0u);
    Str beyond = s.slice(0, 4);
    CHECK(beyond.ptr == nullptr);
    CHECK_EQ(beyond.len.value(), 0u);
    Str empty = {nullptr, 0};
    Str empty_slice = empty.slice(0, 0);
    CHECK(empty_slice.ptr == nullptr);
    CHECK_EQ(empty_slice.len.value(), 0u);
}

// === FixedVec ===

TEST(fixedvec, push_and_access) {
    FixedVec<i32, 4> v;
    CHECK(v.empty());
    CHECK(!v.full());
    CHECK(v.push(10));
    CHECK(v.push(20));
    CHECK(v.push(30));
    CHECK_EQ(v.len, 3u);
    CHECK_EQ(v[0], 10);
    CHECK_EQ(v[1], 20);
    CHECK_EQ(v[2], 30);
}

TEST(fixedvec, push_at_capacity) {
    FixedVec<i32, 2> v;
    CHECK(v.push(1));
    CHECK(v.push(2));
    CHECK(v.full());
    CHECK(!v.push(3));  // rejected
    CHECK_EQ(v.len, 2u);
}

TEST(fixedvec, const_access) {
    FixedVec<i32, 4> v;
    v.push(42);
    const auto& cv = v;
    CHECK_EQ(cv[0], 42);
}

TEST(fixedvec, begin_end_iteration) {
    FixedVec<i32, 8> v;
    v.push(1);
    v.push(2);
    v.push(3);
    i32 sum = 0;
    for (auto* it = v.begin(); it != v.end(); ++it) test::add_test_count(sum, *it);
    CHECK_EQ(sum, 6);
}

TEST(fixedvec, empty_and_full) {
    FixedVec<u8, 1> v;
    CHECK(v.empty());
    CHECK(!v.full());
    v.push(0xFF);
    CHECK(!v.empty());
    CHECK(v.full());
}

TEST(fixedvec, mutate_via_index) {
    FixedVec<i32, 4> v;
    v.push(0);
    v[0] = 99;
    CHECK_EQ(v[0], 99);
}

// === ListNode ===

TEST(listnode, init_is_self_loop) {
    ListNode n;
    n.init();
    CHECK_EQ(n.prev, &n);
    CHECK_EQ(n.next, &n);
    CHECK(n.empty());
}

TEST(listnode, insert_after_one) {
    ListNode head;
    head.init();
    ListNode a;
    a.init();
    head.insert_after(&a);
    CHECK(!head.empty());
    CHECK_EQ(head.next, &a);
    CHECK_EQ(a.prev, &head);
    CHECK_EQ(a.next, &head);
    CHECK_EQ(head.prev, &a);
}

TEST(listnode, insert_after_two) {
    ListNode head;
    head.init();
    ListNode a, b;
    a.init();
    b.init();
    head.insert_after(&a);
    head.insert_after(&b);
    // Order: head → b → a → head
    CHECK_EQ(head.next, &b);
    CHECK_EQ(b.next, &a);
    CHECK_EQ(a.next, &head);
}

TEST(listnode, remove_middle) {
    ListNode head;
    head.init();
    ListNode a, b;
    a.init();
    b.init();
    head.insert_after(&a);
    head.insert_after(&b);
    // head → b → a → head. Remove b.
    b.remove();
    CHECK_EQ(head.next, &a);
    CHECK_EQ(a.prev, &head);
}

TEST(listnode, remove_last_makes_empty) {
    ListNode head;
    head.init();
    ListNode a;
    a.init();
    head.insert_after(&a);
    a.remove();
    CHECK(head.empty());
}

TEST(listnode, insert_three_remove_middle) {
    ListNode head;
    head.init();
    ListNode a, b, c;
    a.init();
    b.init();
    c.init();
    head.insert_after(&a);
    a.insert_after(&b);
    b.insert_after(&c);
    // head → a → b → c → head
    CHECK_EQ(head.next, &a);
    CHECK_EQ(a.next, &b);
    CHECK_EQ(b.next, &c);
    CHECK_EQ(c.next, &head);

    b.remove();
    // head → a → c → head
    CHECK_EQ(a.next, &c);
    CHECK_EQ(c.prev, &a);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(error, positive_errno_and_negative_completion_boundary) {
    const auto original_errno = errno;
    errno = EAGAIN;
    const auto error = Error::from_errno(Error::Source::Socket);
    CHECK_EQ(error.code, EAGAIN);
    CHECK_EQ(error.negative_result(), -EAGAIN);
    CHECK_EQ(errno, EAGAIN);
    const auto decoded = Error::from_negative_result(-EAGAIN, Error::Source::IoUring);
    CHECK_EQ(decoded.code, EAGAIN);
    CHECK(decoded.source == Error::Source::IoUring);
    CHECK_EQ(decoded.negative_result(), -EAGAIN);
    const auto largest = Error::make(INT32_MAX, Error::Source::Socket);
    CHECK_EQ(largest.negative_result(), -INT32_MAX);
    CHECK_EQ(Error::from_negative_result(-INT32_MAX, Error::Source::IoUring).code, INT32_MAX);
    errno = original_errno;
}

TEST(error, malformed_negative_results_do_not_negate_minimum) {
    CHECK_EQ(Error::from_negative_result(INT32_MIN, Error::Source::IoUring).code, EPROTO);
    CHECK_EQ(Error::from_negative_result(INT64_MIN, Error::Source::IoUring).code, EPROTO);
    CHECK_EQ(Error::from_negative_result(0, Error::Source::IoUring).code, EPROTO);
    CHECK_EQ(Error::from_negative_result(EAGAIN, Error::Source::IoUring).code, EPROTO);
    CHECK_EQ(Error::make(INT32_MIN, Error::Source::Socket).negative_result(), -EPROTO);
    CHECK_EQ(Error::make(-EAGAIN, Error::Source::Socket).negative_result(), -EPROTO);
    CHECK_EQ(Error::make(0, Error::Source::Socket).negative_result(), -EPROTO);
}

constexpr bool signed_magnitude_boundaries() {
    i64 out = 17;
    if (!try_signed_magnitude(0, false, &out) || out != 0) return false;
    if (!try_signed_magnitude(0, true, &out) || out != 0) return false;
    if (!try_signed_magnitude(INT64_MAX, false, &out) || out != INT64_MAX) return false;
    if (!try_signed_magnitude(INT64_MAX, true, &out) || out != -INT64_MAX) return false;
    constexpr u64 kMinimumMagnitude = u64{1} << 63;
    if (!try_signed_magnitude(kMinimumMagnitude, true, &out) || out != INT64_MIN) return false;
    if (try_signed_magnitude(kMinimumMagnitude, false, &out) || out != INT64_MIN) return false;
    if (try_signed_magnitude(UINT64_MAX, true, &out) || out != INT64_MIN) return false;
    if (try_signed_magnitude(UINT64_MAX, false, &out) || out != INT64_MIN) return false;
    return true;
}
static_assert(signed_magnitude_boundaries());

using CheckedIndex = checked_index_range<4>;
static_assert(__is_same(decltype(*CheckedIndex{}.begin()), CheckedIndex::body_type));

constexpr bool checked_index_range_constexpr_checks() {
    checked_index_range<4> empty;
    if (empty.size() != 0 || empty.begin() != empty.end()) return false;

    checked_index_range<4> zero;
    if (!decltype(zero)::try_make(i64{2}, &zero)) return false;
    if (!decltype(zero)::try_make(i64{0}, &zero)) return false;
    if (zero.size() != 0 || zero.begin() != zero.end()) return false;
    i64 zero_visited = 0;
    for (const auto index : zero)
        test::add_test_count(zero_visited, test::checked_test_sum<i64>(index.value(), 1));
    if (zero_visited != 0) return false;

    checked_index_range<4> one;
    if (!decltype(one)::try_make(i64{1}, &one)) return false;
    if (one.size() != 1) return false;
    i64 one_value = -1;
    for (const auto index : one) one_value = index.value();
    if (one_value != 0) return false;

    checked_index_range<4> full;
    if (!decltype(full)::try_make(i64{4}, &full)) return false;
    i64 sum = 0;
    i64 expected = 0;
    for (const auto index : full) {
        if (index.value() != expected) return false;
        test::add_test_count(sum, index.value());
        test::add_test_count(expected);
    }
    if (sum != 6 || expected != 4) return false;

    i64 controlled = 0;
    for (const auto index : full) {
        if (index.value() == 1) continue;
        if (index.value() == 3) break;
        test::add_test_count(controlled, index.value());
    }
    if (controlled != 2) return false;

    i64 nested = 0;
    for (const auto outer : one) {
        for (const auto inner : full)
            test::add_test_count(nested, test::checked_test_sum<i64>(outer.value(), inner.value()));
    }
    if (nested != 6) return false;

    checked_index_range<1> capacity_one;
    if (!decltype(capacity_one)::try_make(i64{1}, &capacity_one)) return false;
    i64 capacity_one_value = -1;
    for (const auto index : capacity_one) capacity_one_value = index.value();
    return capacity_one_value == 0;
}
static_assert(checked_index_range_constexpr_checks());

static_assert([] {
    using Maximum = checked_index_range<INT64_MAX>;
    using Body = Maximum::body_type;
    static_assert(Body::template constant<INT64_MAX - 1>().value() == INT64_MAX - 1);
    const auto terminal = Body::template constant<INT64_MAX - 1>() + range_constant<1>();
    return terminal.value() == INT64_MAX;
}());

TEST(checked_index_range, rejects_invalid_count_without_mutating_output) {
    checked_index_range<4> range;
    REQUIRE(checked_index_range<4>::try_make(i64{2}, &range));
    CHECK_FALSE(checked_index_range<4>::try_make(i64{-1}, &range));
    CHECK_EQ(range.size().value(), 2);
    CHECK_FALSE(checked_index_range<4>::try_make(i64{5}, &range));
    CHECK_EQ(range.size().value(), 2);
    CHECK_FALSE(checked_index_range<4>::try_make(UINT64_MAX, &range));
    CHECK_EQ(range.size().value(), 2);
    CHECK_FALSE(checked_index_range<4>::try_make(i64{2}, nullptr));
    CHECK_EQ(range.size().value(), 2);
}

TEST(checked_index_range, supports_unsigned_capacity_and_control_flow) {
    checked_index_range<4> range;
    REQUIRE(checked_index_range<4>::try_make(u64{4}, &range));
    i64 sum = 0;
    for (const auto index : range) {
        if (index.value() == 1) continue;
        if (index.value() == 3) break;
        test::add_test_count(sum, index.value());
    }
    CHECK_EQ(sum, 2);

    i64 nested = 0;
    for (const auto outer : range) {
        for (const auto inner : range)
            test::add_test_count(nested, test::checked_test_sum<i64>(outer.value(), inner.value()));
    }
    CHECK_EQ(nested, 48);
}

TEST(checked_index_range, maximum_count_is_constructible_without_iteration) {
    using Maximum = checked_index_range<INT64_MAX>;
    Maximum range;
    REQUIRE(Maximum::try_make(u64{INT64_MAX}, &range));
    CHECK_EQ(range.size().value(), INT64_MAX);
    CHECK_FALSE(Maximum::try_make(u64{INT64_MAX} + 1, &range));
    Maximum max_small;
    REQUIRE(Maximum::try_make(i64{2}, &max_small));
    i64 sum = 0;
    for (const auto index : max_small) test::add_test_count(sum, index.value());
    CHECK_EQ(sum, 1);

    FixedVec<u8, 4> malformed{};
    malformed.len = 5;
    checked_index_range<4> small_range;
    REQUIRE(checked_index_range<4>::try_make(i64{1}, &small_range));
    CHECK_FALSE(checked_index_range<4>::try_make(malformed.len, &small_range));
    CHECK_EQ(small_range.size().value(), 1);
    CHECK_EQ(range.size().value(), INT64_MAX);
}

TEST(integer_conversion, signed_magnitude_preserves_endpoints_and_failure_output) {
    CHECK(signed_magnitude_boundaries());
}

TEST(fixedvec, corrupt_count_refuses_before_writing) {
    FixedVec<u8, 4> v{};
    v.data[0] = 17;
    v.len = UINT32_MAX;
    CHECK_FALSE(v.push(42));
    CHECK_EQ(v.len, UINT32_MAX);
    CHECK_EQ(v.data[0], 17);
}

TEST(fixedvec, assignment_count_mutation_is_readmitted_before_increment) {
    using NativeCount = decltype(FixedVec<u8, 4>::len);
    struct Value {
        NativeCount* owner = nullptr;
        NativeCount next = 0;
        Value& operator=(const Value& other) {
            owner = other.owner;
            next = other.next;
            if (owner) *owner = next;
            return *this;
        }
    };
    FixedVec<Value, 4> v{};
    Value in_range{&v.len, 2};
    REQUIRE(v.push(in_range));
    CHECK_EQ(v.len, 3u);
    v.len = 0;
    Value terminal{&v.len, 4};
    CHECK_FALSE(v.push(terminal));
    CHECK_EQ(v.len, 4u);
    v.len = 0;
    Value invalid{&v.len, UINT32_MAX};
    CHECK_FALSE(v.push(invalid));
    CHECK_EQ(v.len, UINT32_MAX);
}

namespace {
// Compile the full u32 capacity endpoint without allocating a multi-GiB object.
[[maybe_unused]] bool fixedvec_max_capacity_instantiation(FixedVec<u8, UINT32_MAX>& v) {
    return v.push(0);
}
}  // namespace

template <typename T>
concept MutableCounter = requires(T x) {
    ++x;
    x++;
    --x;
    x--;
};
static_assert(!MutableCounter<range_int<0, 1>>);
static_assert(MutableCounter<range_int<0, 2>>);
static_assert(MutableCounter<range_int<INT64_MIN, __int128_t{INT64_MAX} + 1>>);
static_assert([] {
    range_int<-2, 3> x = range_constant<0>();
    if (&++x != &x || x != 1) return false;
    const auto old = x++;
    if (old != 1 || x != 2) return false;
    if (&--x != &x || x != 1) return false;
    const auto previous = x--;
    return previous == 1 && x == 0;
}());
static_assert([] {
    using Full = range_int<INT64_MIN, __int128_t{INT64_MAX} + 1>;
    Full high = range_constant<INT64_MAX - 1>();
    if ((++high).value() != INT64_MAX) return false;
    Full low = range_constant<INT64_MIN + 1>();
    return (--low).value() == INT64_MIN;
}());
static_assert([] {
    range_int<INT64_MAX - 1, __int128_t{INT64_MAX} + 1> high;
    ++high;
    --high;
    return high == INT64_MAX - 1;
}());
static_assert([] {
    range_int<INT64_MIN, INT64_MIN + 2> low;
    ++low;
    --low;
    return low == INT64_MIN;
}());

TEST(range_int, mutating_steps_keep_endpoint_and_previous_values) {
    auto value = range_int<-2, 3>::constant<0>();
    CHECK(&++value == &value);
    CHECK_EQ(value.value(), 1);
    CHECK_EQ((value++).value(), 1);
    CHECK_EQ(value.value(), 2);
    CHECK(&--value == &value);
    CHECK_EQ(value.value(), 1);
    CHECK_EQ((value--).value(), 1);
    CHECK_EQ(value.value(), 0);
    using Full = range_int<INT64_MIN, __int128_t{INT64_MAX} + 1>;
    volatile i64 high_raw = INT64_MAX - 1;
    volatile i64 low_raw = INT64_MIN + 1;
    Full high{high_raw}, low{low_raw};
    CHECK_EQ((++high).value(), INT64_MAX);
    CHECK_EQ((--low).value(), INT64_MIN);
}

TEST(range_int, invalid_mutating_steps_trap_before_arithmetic) {
    using Full = range_int<INT64_MIN, __int128_t{INT64_MAX} + 1>;
    check_trap(_tc, "increment exceeds upper bound", [] {
        volatile i64 raw = INT64_MAX;
        Full value{raw};
        ++value;
    });
    check_trap(_tc, "decrement exceeds lower bound", [] {
        volatile i64 raw = INT64_MIN;
        Full value{raw};
        --value;
    });
    check_trap(_tc, "increment exceeds upper bound", [] {
        auto value = range_int<0, 2>::constant<1>();
        value++;
    });
    check_trap(_tc, "decrement exceeds lower bound", [] {
        auto value = range_int<0, 2>::constant<0>();
        value--;
    });
}

static_assert(bounded_remainder(UINT64_MAX, range_int<1, 9>::constant<8>()).value() == 7);
static_assert(bounded_remainder(UINT64_MAX, range_int<1, 2>{}).value() == 0);
static_assert(bounded_remainder(UINT64_MAX,
                                range_int<1, __int128_t{INT64_MAX} + 1>::constant<INT64_MAX>())
                  .value() == 1);
static_assert(__is_same(decltype(bounded_remainder(UINT64_MAX, range_int<1, 9>{})),
                        range_int<0, 8>));

TEST(range_int, runtime_positive_modulus_preserves_full_unsigned_input) {
    volatile u64 raw = UINT64_MAX;
    range_int<1, 9> modulus;
    CHECK_FALSE(modulus.try_set(0));
    CHECK_EQ(modulus.value(), 1);
    CHECK_EQ(bounded_remainder(raw, modulus).value(), 0);
    REQUIRE(modulus.try_set(7));
    CHECK_EQ(bounded_remainder(raw, modulus).value(), 1);
    REQUIRE(modulus.try_set(8));
    CHECK_EQ(bounded_remainder(raw, modulus).value(), 7);
    CHECK_EQ(bounded_remainder(u64{0}, modulus).value(), 0);
}

template <typename T, typename Count>
concept AcceptsDynamicWrappingShift =
    requires(ModularBits<T> value, Count count) { value.shift_left(count); };
static_assert(AcceptsDynamicWrappingShift<u8, range_int<0, 8>>);
static_assert(!AcceptsDynamicWrappingShift<u8, range_int<-1, 8>>);
static_assert(!AcceptsDynamicWrappingShift<u8, range_int<0, 9>>);
static_assert(!AcceptsDynamicWrappingShift<i64, range_int<0, 64>>);

template <detail::WrappingInteger T>
[[nodiscard]] constexpr bool dynamic_shift_matches_modulo_width() {
    constexpr auto kBits = sizeof(T) * __CHAR_BIT__;
    const T maximum = (ModularBits{T{0}} - ModularBits{T{1}}).bits();
    const T values[] = {T{0}, T{1}, maximum};
    for (range_int<0, kBits + 1> n; n < kBits; ++n) {
        range_int<0, kBits> distance;
        if (!distance.try_set(n.value())) return false;
        for (const T value : values) {
            const T low_bits = maximum >> 1u;
            T expected = value;
            for (::safecpp::range_int<0> i; i < distance.to_u64(); ++i) {
                if (safecpp::mul_overflow(expected & low_bits, 2u, &expected)) return false;
            }
            if (ModularBits{value}.shift_left(distance).bits() != expected) return false;
        }
    }
    return true;
}

static_assert(dynamic_shift_matches_modulo_width<u8>());
static_assert(dynamic_shift_matches_modulo_width<u16>());
static_assert(dynamic_shift_matches_modulo_width<decltype(0u)>());
static_assert(dynamic_shift_matches_modulo_width<u64>());
static_assert(dynamic_shift_matches_modulo_width<unsigned __int128>());

TEST(types, dynamic_wrapping_shift_enforces_count_domains_and_modulo_width) {
    CHECK(dynamic_shift_matches_modulo_width<u8>());
    CHECK(dynamic_shift_matches_modulo_width<u16>());
    CHECK(dynamic_shift_matches_modulo_width<decltype(0u)>());
    CHECK(dynamic_shift_matches_modulo_width<u64>());
    CHECK(dynamic_shift_matches_modulo_width<unsigned __int128>());
}

template <i64 Count>
concept AcceptsConstantIndices = requires { checked_index_range<32>::template constant<Count>(); };
static_assert(AcceptsConstantIndices<0> && AcceptsConstantIndices<1> && AcceptsConstantIndices<32>);
static_assert(!AcceptsConstantIndices<-1> && !AcceptsConstantIndices<33>);
static_assert(checked_index_range<INT64_MAX>::constant<INT64_MAX>().size().value() == INT64_MAX);
static_assert([] {
    constexpr auto empty = checked_index_range<32>::constant<0>();
    if (!(empty.begin() == empty.end())) return false;
    range_int<0, 33> seen;
    for (const auto index : checked_index_range<32>::constant<32>()) {
        if (index.value() != seen.value()) return false;
        ++seen;
    }
    return seen == 32;
}());
