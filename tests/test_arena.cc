#include <string.h>
// Arena tests — comprehensive code path coverage for both backends.
// MmapArena: mmap-backed, variable-size blocks (compiler use).
// SliceArena: SlicePool-backed, fixed 16KB blocks (runtime hot path).
#include "fault_injection.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/response_body_chain.h"
#include "rut/runtime/slab_pool.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

using namespace rut;
using rut::test_fault::ScopedMemoryFault;

static_assert(__is_standard_layout(MmapArena));
static_assert(__is_standard_layout(SliceArena));

static_assert(align_up<4096>(ArenaBytes::constant<kArenaMaxBytes>()).value() == kArenaMaxBytes);
static_assert((ArenaBytes::constant<kArenaMaxBytes>() + ArenaBytes::constant<kArenaMaxBytes>())
                  .value() == 2 * kArenaMaxBytes);

template <size_t NumBlocks, size_t BlockSize, typename Count>
static u8* acquire_test_block(u8 (&storage)[NumBlocks][BlockSize], Count& used) {
    range_int<0, NumBlocks> slot;
    if (!slot.try_set(used)) return nullptr;
    test::add_test_count(used);
    return slot.at(storage);
}

template <size_t Scale, size_t Divisor, size_t Length>
static void fill_test_body_pattern(u8 (&bytes)[Length]) {
    for (auto i : checked_index_range<Length>::template constant<Length>()) {
        u64 pattern = 0;
        if (mul_overflow(i.value(), Scale, &pattern) ||
            !try_add_to(&pattern, divide_const<Divisor>(i.to_u64())))
            test::test_arithmetic_failure();
        i.at(bytes) = bounded_remainder<256>(pattern).template to<u8>();
    }
}

struct ShortArenaBackend {
    alignas(16) u8 storage[64];
    u32 acquire_count = 0;
    u32 release_count = 0;
    i64 reported_size = 1;
    i64 released_size = 0;

    ShortArenaBackend() {
        for (u8& byte : storage) byte = 0xa5;
    }

    core::Expected<void, Error> init() { return {}; }
    u8* acquire(i64, i64* out_size) {
        *out_size = reported_size;
        test::add_test_count(acquire_count);
        return storage;
    }
    void release(u8*, i64 size) {
        released_size = size;
        test::add_test_count(release_count);
    }
};

struct UndersizedArenaBackend {
    alignas(16) u8 storage[2][128];
    u32 acquire_count = 0;
    u32 release_count = 0;

    UndersizedArenaBackend() {
        for (auto& buffer : storage)
            for (u8& byte : buffer) byte = 0xa5;
    }

    core::Expected<void, Error> init() { return {}; }
    u8* acquire(i64, i64* out_size) {
        *out_size = 40;  // Fits the header, but not a larger requested block.
        return acquire_test_block(storage, acquire_count);
    }
    void release(u8*, i64) { test::add_test_count(release_count); }
};

struct RecordingArenaBackend {
    alignas(16) u8 storage[128]{};
    i64 requested = 0;
    i64 released = 0;
    u32 calls = 0;
    core::Expected<void, Error> init() { return {}; }
    u8* acquire(i64 needed, i64* out_size) {
        requested = needed;
        test::add_test_count(calls);
        if (calls != 1) return nullptr;
        *out_size = sizeof(storage);
        return storage;
    }
    void release(u8*, i64 size) { released = size; }
};

TEST(arena, bounded_and_wide_range_requests) {
    Arena<RecordingArenaBackend> arena;
    CHECK_EQ(arena.alloc(range_int<8, 9>{}), nullptr);
    REQUIRE(arena.init().has_value());
    REQUIRE(arena.alloc(range_int<8, 9>{}) != nullptr);
    range_int<0> wide;
    REQUIRE(wide.try_set(9));
    REQUIRE(arena.alloc(wide) != nullptr);
    CHECK_EQ(arena.space_used(), 24u);
    REQUIRE(wide.try_set(kArenaMaxBytes + 1));
    CHECK_EQ(arena.alloc(wide), nullptr);
    CHECK_EQ(arena.space_used(), 24u);
    arena.destroy();
}

TEST(arena, array_count_is_checked_and_wide_before_backend) {
    Arena<RecordingArenaBackend> arena;
    REQUIRE(arena.init().has_value());
    const auto* original = arena.current;
    const u64 total = arena.space_allocated();
    CHECK_EQ(arena.alloc_array<u8>(i64{-1}), nullptr);
    CHECK_EQ(arena.alloc_array<u8>(UINT64_MAX), nullptr);
    CHECK_EQ(arena.alloc_array<u64>(INT64_MAX), nullptr);
    CHECK_EQ(arena.alloc_array<u64>(UINT64_MAX), nullptr);
    CHECK_EQ(arena.alloc_array<u64>(u64{kArenaMaxBytes} / sizeof(u64)), nullptr);
    CHECK_EQ(arena.alloc_array<u8>(u64{kArenaMaxBytes} + 1), nullptr);
    CHECK_EQ(arena.backend.calls, 1u);
    CHECK_EQ(arena.alloc_array<u8>((u64{1} << 32) + 1), nullptr);
    CHECK_GT(arena.backend.requested, i64{1} << 32);
    CHECK_EQ(arena.current, original);
    CHECK_EQ(arena.space_allocated(), total);
    arena.destroy();
    CHECK_EQ(arena.backend.released, 128);
}

TEST(arena, array_bounded_count_and_raw_count_allocate_bytes) {
    Arena<RecordingArenaBackend> arena;
    REQUIRE(arena.init().has_value());
    auto* bounded = arena.alloc_array<u64>(range_constant<3>());
    REQUIRE(bounded != nullptr);
    CHECK_EQ(bounded[0], 0u);
    CHECK_EQ(bounded[2], 0u);
    auto* raw = arena.alloc_array<u64>(u64{3});
    REQUIRE(raw != nullptr);
    CHECK_EQ(raw[0], 0u);
    CHECK_EQ(raw[2], 0u);
    range_int<0, kArenaMaxBytes> wider_count;
    REQUIRE(wider_count.try_set(2));
    REQUIRE(arena.alloc_array<u64>(wider_count) != nullptr);
    REQUIRE(arena.alloc_array<u64>({}) != nullptr);
    CHECK_EQ(arena.space_used(), 64u);
    arena.destroy();
}

struct ThreeBytes {
    u8 value[3] = {1, 2, 3};
};

TEST(arena, array_odd_element_size_uses_unaligned_byte_count) {
    Arena<RecordingArenaBackend> arena;
    REQUIRE(arena.init().has_value());
    auto* values = arena.alloc_array<ThreeBytes>(u64{3});
    REQUIRE(values != nullptr);
    CHECK_EQ(values[0].value[0], 1u);
    CHECK_EQ(values[2].value[2], 3u);
    CHECK_EQ(arena.current->data()[9], 0u);
    CHECK_EQ(arena.space_used(), 16u);
    arena.destroy();
}

struct TotalOverflowBackend {
    alignas(16) u8 storage[128][128]{};
    u32 calls = 0;
    u32 releases = 0;
    core::Expected<void, Error> init() { return {}; }
    u8* acquire(i64, i64* out_size) {
        *out_size = kArenaMaxBytes;
        return acquire_test_block(storage, calls);
    }
    void release(u8*, i64) { test::add_test_count(releases); }
};

TEST(arena, total_overflow_releases_block_without_publication) {
    Arena<TotalOverflowBackend> arena;
    REQUIRE(arena.init().has_value());
    for (::safecpp::range_int<1, 128> i; i < 127; ++i) {
        REQUIRE(arena.current->used.try_set(arena.current->capacity()));
        REQUIRE(arena.alloc(8) != nullptr);
    }
    auto* original = arena.current;
    const u64 total = arena.space_allocated();
    REQUIRE(arena.current->used.try_set(arena.current->capacity()));
    CHECK_EQ(arena.alloc(8), nullptr);
    CHECK_EQ(arena.current, original);
    CHECK_EQ(arena.space_allocated(), total);
    CHECK_EQ(arena.backend.releases, 1u);
    for (u8 byte : arena.backend.storage[127]) CHECK_EQ(byte, 0);
    arena.destroy();
    CHECK_EQ(arena.backend.releases, 128u);
    CHECK_EQ(arena.space_allocated(), 0u);
}

// This fake stores only block headers and the second small payload. The large
// reported first block is never accessed beyond its header.
struct WideTotalBackend {
    alignas(16) u8 storage[2][128]{};
    u32 calls = 0;
    u32 releases = 0;
    core::Expected<void, Error> init() { return {}; }
    u8* acquire(i64, i64* out_size) {
        constexpr i64 kSmallBlockSize = sizeof(storage[1]);
        *out_size = calls == 0 ? kArenaMaxBytes : kSmallBlockSize;
        return acquire_test_block(storage, calls);
    }
    void release(u8*, i64) { test::add_test_count(releases); }
};

TEST(arena, total_and_used_can_exceed_single_block_limit) {
    Arena<WideTotalBackend> arena;
    REQUIRE(arena.init().has_value());
    REQUIRE(arena.current->used.try_set(arena.current->capacity()));
    REQUIRE(arena.alloc(64) != nullptr);
    CHECK_EQ(arena.space_allocated(), u64{kArenaMaxBytes} + 128);
    CHECK_EQ(arena.space_used(),
             u64{kArenaMaxBytes} - Arena<WideTotalBackend>::Block::kHeaderSize + 64);
    arena.destroy();
    CHECK_EQ(arena.backend.releases, 2u);
}

TEST(arena, mmap_rejects_sizes_outside_cap) {
    MmapBackend backend;
    CHECK(!backend.init(UINT64_MAX).has_value());
    CHECK_EQ(backend.default_block_size.value(), 4096);
    REQUIRE(backend.init(0).has_value());
    CHECK_EQ(backend.default_block_size.value(), 256);
    REQUIRE(backend.init(255).has_value());
    CHECK_EQ(backend.default_block_size.value(), 256);
    REQUIRE(backend.init(256).has_value());
    CHECK_EQ(backend.default_block_size.value(), 256);
    CHECK(backend.init(kArenaMaxBytes).has_value());
    CHECK(!backend.init(u64{kArenaMaxBytes} + 1).has_value());
    CHECK_EQ(backend.default_block_size.value(), kArenaMaxBytes);
    REQUIRE(backend.init(4096).has_value());
    i64 reported = 42;
    errno = 0;
    CHECK_EQ(backend.acquire(kArenaMaxBytes + 1, &reported), nullptr);
    CHECK_EQ(errno, EOVERFLOW);
    CHECK_EQ(reported, 42);
    errno = 0;
    CHECK_EQ(backend.acquire(INT64_MAX, &reported), nullptr);
    CHECK_EQ(errno, EOVERFLOW);
    CHECK_EQ(reported, 42);
    const i64 invalid_sizes[] = {-1, -INT64_MAX - 1};
    for (const i64 invalid : invalid_sizes) {
        errno = 0;
        CHECK_EQ(backend.acquire(invalid, &reported), nullptr);
        CHECK_EQ(errno, EOVERFLOW);
        CHECK_EQ(reported, 42);
    }
    errno = 0;
    CHECK_EQ(backend.acquire(UINT64_MAX, &reported), nullptr);
    CHECK_EQ(errno, EOVERFLOW);
    CHECK_EQ(reported, 42);
    auto* memory = backend.acquire(i64{1}, &reported);
    REQUIRE(memory != nullptr);
    CHECK_GE(reported, 4096);
    errno = 0;
    backend.release(memory, -1);
    CHECK_EQ(errno, EOVERFLOW);
    memory[0] = 0x5a;
    CHECK_EQ(memory[0], 0x5a);
    errno = 0;
    backend.release(memory, kArenaMaxBytes + 1);
    CHECK_EQ(errno, EOVERFLOW);
    CHECK_EQ(memory[0], 0x5a);
    backend.release(memory, reported);
#ifdef __linux__
    unsigned char resident = 0;
    errno = 0;
    CHECK_EQ(mincore(memory, 4096, &resident), -1);
    CHECK_EQ(errno, ENOMEM);
#endif
}

TEST(block, short_backend_block_is_rejected_before_header_write) {
    Arena<ShortArenaBackend> arena;
    CHECK(!arena.init().has_value());
    CHECK_EQ(arena.backend.acquire_count, 1u);
    CHECK_EQ(arena.backend.release_count, 1u);
    CHECK_EQ(arena.current, nullptr);
    CHECK_EQ(arena.space_allocated(), 0);
    for (u8 byte : arena.backend.storage) CHECK_EQ(byte, 0xa5);
}

TEST(block, backend_over_cap_block_size_is_rejected) {
    Arena<ShortArenaBackend> arena;
    arena.backend.reported_size = kArenaMaxBytes + 1;
    CHECK(!arena.init().has_value());
    CHECK_EQ(arena.backend.release_count, 1u);
    CHECK_EQ(arena.backend.released_size, kArenaMaxBytes + 1);
    CHECK_EQ(arena.current, nullptr);
    CHECK_EQ(arena.space_allocated(), 0);
    for (u8 byte : arena.backend.storage) CHECK_EQ(byte, 0xa5);
}

TEST(block, backend_negative_block_size_is_rejected) {
    Arena<ShortArenaBackend> arena;
    arena.backend.reported_size = -1;
    CHECK(!arena.init().has_value());
    CHECK_EQ(arena.backend.release_count, 1u);
    CHECK_EQ(arena.current, nullptr);
    CHECK_EQ(arena.space_allocated(), 0);
    for (u8 byte : arena.backend.storage) CHECK_EQ(byte, 0xa5);
}

TEST(block, undersized_backend_block_is_rejected_without_accounting) {
    Arena<UndersizedArenaBackend> arena;
    REQUIRE(arena.init().has_value());
    const u64 allocated = arena.space_allocated();
    CHECK_EQ(arena.alloc(64), nullptr);
    CHECK_EQ(arena.space_allocated(), allocated);
    CHECK_EQ(arena.backend.acquire_count, 2u);
    CHECK_EQ(arena.backend.release_count, 1u);
    CHECK_EQ(arena.current,
             reinterpret_cast<Arena<UndersizedArenaBackend>::Block*>(arena.backend.storage[0]));
    for (u8 byte : arena.backend.storage[1]) CHECK_EQ(byte, 0xa5);
    arena.destroy();
    CHECK_EQ(arena.backend.release_count, 2u);
}

// ============================================================
// Block internals
// ============================================================

TEST(block, data_starts_after_header) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* b = a.current;
    u64 hdr = (sizeof(MmapArena::Block) + 15) & ~u64(15);
    u8* expected = reinterpret_cast<u8*>(b) + hdr;
    CHECK_EQ(b->data(), expected);
    a.destroy();
}

TEST(block, capacity_equals_size_minus_header) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* b = a.current;
    u64 hdr = (sizeof(MmapArena::Block) + 15) & ~u64(15);
    u64 expected = 0;
    REQUIRE(!sub_overflow(b->size.to_u64(), hdr, &expected));
    CHECK_EQ(b->capacity(), expected);
    a.destroy();
}

TEST(block, remaining_decreases_after_alloc) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    u64 r0 = a.current->remaining();
    a.alloc(100);
    u64 r1 = a.current->remaining();
    u64 consumed = 0;
    REQUIRE(!sub_overflow(r0, r1, &consumed));
    CHECK_EQ(consumed, 104u);  // 100 aligned to 104
    a.destroy();
}

TEST(block, chain_integrity) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    MmapArena::Block* first = a.current;
    CHECK(first->prev == nullptr);

    // Force new block
    a.alloc(first->capacity());
    a.alloc(64);

    MmapArena::Block* second = a.current;
    CHECK(second != first);
    CHECK_EQ(second->prev, first);
    CHECK(first->prev == nullptr);
    a.destroy();
}

TEST(block, three_block_chain) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    MmapArena::Block* b0 = a.current;

    // Force 3 blocks by allocating more than one block can hold each time
    i64 request1 = b0->capacity();
    REQUIRE(try_add_to(&request1, 64));
    a.alloc(request1);  // overflow → b1
    MmapArena::Block* b1 = a.current;
    CHECK_NE(b1, b0);

    i64 request2 = b1->capacity();
    REQUIRE(try_add_to(&request2, 64));
    a.alloc(request2);  // overflow → b2
    MmapArena::Block* b2 = a.current;
    CHECK_NE(b2, b1);

    // Verify chain: b2→b1→b0→nullptr
    CHECK_EQ(b2->prev, b1);
    CHECK_EQ(b1->prev, b0);
    CHECK(b0->prev == nullptr);
    a.destroy();
}

// ============================================================
// Basic allocation (from clapdb ArenaTest.AllocateTest)
// ============================================================

TEST(arena, mapped_array_growth_preserves_constructed_prefix) {
    MappedArray<i64> entries;
    REQUIRE(entries.init_lazy(2));
    entries.construct_to(1);
    entries[0] = 17;
    {
        ScopedMemoryFault fault(1);
        CHECK(!entries.reserve_trivial(4));
    }
    CHECK_EQ(entries.size(), 2u);
    CHECK_EQ(entries[0], 17);

    REQUIRE(entries.reserve_trivial(4));
    CHECK_EQ(entries.size(), 4u);
    CHECK_EQ(entries.constructed(), 1u);
    CHECK_EQ(entries[0], 17);
    entries.construct_to(3);
    CHECK_EQ(entries[2], 0);
}

TEST(arena, init_succeeds) {
    MmapArena a;
    CHECK(a.init(4096).has_value());
    CHECK(a.current != nullptr);
    CHECK_GT(a.space_allocated(), 0u);
    a.destroy();
}

TEST(arena, init_reports_mmap_failure) {
    ScopedMemoryFault fault(1);
    MmapArena a;
    auto rc = a.init(4096);
    CHECK(!rc.has_value());
    CHECK_EQ(rc.error().code, ENOMEM);
    CHECK(rc.error().source == Error::Source::Arena);
    CHECK(a.current == nullptr);
    CHECK_EQ(a.space_allocated(), 0u);
}

TEST(arena, init_min_256) {
    MmapArena a;
    REQUIRE(a.init(1).has_value());
    CHECK_GE(a.current->size.to_u64(), 256u);
    a.destroy();
}

TEST(arena, small_alloc) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    void* p = a.alloc(64);
    CHECK(p != nullptr);
    CHECK_EQ(a.space_used(), 64u);
    a.destroy();
}

TEST(arena, alloc_returns_sequential_addresses) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    u8* p1 = static_cast<u8*>(a.alloc(16));
    u8* p2 = static_cast<u8*>(a.alloc(32));
    u8* p3 = static_cast<u8*>(a.alloc(8));
    CHECK_EQ(p2 - p1, 16);
    CHECK_EQ(p3 - p2, 32);
    a.destroy();
}

TEST(arena, multiple_allocs_in_one_block) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    void* p1 = a.alloc(100);
    void* p2 = a.alloc(200);
    void* p3 = a.alloc(300);
    CHECK(p1 && p2 && p3);
    CHECK_NE(p1, p2);
    CHECK_NE(p2, p3);
    // 100→104, 200→200, 300→304 (aligned)
    CHECK_EQ(a.space_used(), 104u + 200u + 304u);
    a.destroy();
}

// ============================================================
// Alignment (from clapdb AlignTest)
// ============================================================

TEST(arena, alignment_8byte) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    void* p1 = a.alloc(1);
    void* p2 = a.alloc(1);
    CHECK_EQ(remainder_const<8>(reinterpret_cast<u64>(p1)), 0u);
    CHECK_EQ(remainder_const<8>(reinterpret_cast<u64>(p2)), 0u);
    CHECK_EQ(static_cast<u8*>(p2) - static_cast<u8*>(p1), 8);
    a.destroy();
}

TEST(arena, alignment_various_sizes) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    for (::safecpp::range_int<1, 66> sz; sz <= 64; ++sz) {
        void* p = a.alloc(sz.to_u64());
        CHECK_EQ(remainder_const<8>(reinterpret_cast<u64>(p)), 0u);
    }
    a.destroy();
}

TEST(arena, zero_size_alloc) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    void* p = a.alloc(0);
    CHECK(p != nullptr);
    a.destroy();
}

// ============================================================
// Block overflow (from clapdb ArenaTest.NewBlockTest)
// ============================================================

TEST(arena, requests_outside_signed_block_range_do_not_acquire_or_advance) {
    Arena<UndersizedArenaBackend> arena;
    REQUIRE(arena.init().has_value());
    auto* first = arena.current;
    constexpr i64 kSignedMax = INT64_MAX;
    CHECK_EQ(arena.alloc(-1), nullptr);
    CHECK_EQ(arena.alloc(kArenaMaxBytes + 1), nullptr);
    CHECK_EQ(arena.alloc(kArenaMaxBytes), nullptr);  // Block header exceeds the cap.
    CHECK_EQ(arena.alloc(kSignedMax), nullptr);      // Alignment exceeds i64.
    CHECK_EQ(arena.alloc(kSignedMax - 7), nullptr);  // Block header exceeds i64.
    CHECK_EQ(arena.alloc(u64{kSignedMax}), nullptr);
    CHECK_EQ(arena.alloc(UINT64_MAX), nullptr);
    CHECK_EQ(arena.backend.acquire_count, 1u);
    CHECK_EQ(arena.current, first);
    CHECK_EQ(first->used, 0);
    CHECK(arena.alloc(8) != nullptr);
    arena.destroy();
}

TEST(arena, overflow_to_new_block) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    u64 cap = a.current->capacity();
    a.alloc(cap);
    a.alloc(64);
    CHECK(a.current->prev != nullptr);
    CHECK_GE(a.space_allocated(), 256u * 2);
    a.destroy();
}

TEST(arena, overflow_mmap_failure_keeps_existing_block_usable) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    MmapArena::Block* first = a.current;
    const u64 initial_allocated = a.space_allocated();
    REQUIRE(a.alloc(first->capacity()) != nullptr);

    {
        ScopedMemoryFault fault(1);
        CHECK(a.alloc(64) == nullptr);
    }

    CHECK_EQ(a.current, first);
    CHECK_EQ(a.space_allocated(), initial_allocated);
    a.reset();
    CHECK_EQ(a.current, first);
    CHECK(a.alloc(32) != nullptr);
    a.destroy();
}

TEST(arena, large_alloc_gets_own_block) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    void* p = a.alloc(1024);
    CHECK(p != nullptr);
    CHECK_GE(a.current->size.to_u64(), 1024u + sizeof(MmapArena::Block));
    a.destroy();
}

TEST(arena, many_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<100>::constant<100>())
        CHECK(a.alloc(200) != nullptr);
    int blocks = 0;
    for (MmapArena::Block* b = a.current; b; b = b->prev) test::add_test_count(blocks);
    CHECK_GT(blocks, 1);
    a.destroy();
}

TEST(arena, alloc_exact_block_capacity) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    u64 cap = a.current->capacity();
    u64 aligned_cap = cap & ~u64{7};
    void* p = a.alloc(aligned_cap);
    CHECK(p != nullptr);
    REQUIRE(try_subtract_from(&cap, aligned_cap));
    CHECK_EQ(a.current->remaining(), cap);
    a.destroy();
}

// ============================================================
// Reset (from clapdb ArenaTest.ResetTest, FreeBlocksExceptFirstTest)
// ============================================================

TEST(arena, reset_single_block_only) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    MmapArena::Block* first = a.current;
    a.alloc(100);
    a.alloc(200);
    CHECK_GT(a.space_used(), 0u);
    a.reset();
    CHECK_EQ(a.current, first);
    CHECK_EQ(a.current->used.value(), 0);
    CHECK_EQ(a.space_used(), 0u);
    a.destroy();
}

TEST(arena, reset_reuses_first_block) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    MmapArena::Block* first = a.current;
    a.alloc(100);
    a.reset();
    // Alloc again — should use same first block
    void* p = a.alloc(64);
    CHECK(p != nullptr);
    CHECK_EQ(a.current, first);
    a.destroy();
}

TEST(arena, reset_frees_extra_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    u64 initial = a.space_allocated();
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        a.alloc(4000);
    CHECK_GT(a.space_allocated(), initial);
    a.reset();
    CHECK_EQ(a.space_allocated(), initial);
    CHECK(a.current->prev == nullptr);
    a.destroy();
}

TEST(arena, reset_total_allocated_tracking) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    u64 initial = a.space_allocated();
    // Create 3 extra blocks
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        a.alloc(a.current->capacity());
        a.alloc(64);
    }
    u64 peak = a.space_allocated();
    CHECK_GT(peak, initial);
    a.reset();
    CHECK_EQ(a.space_allocated(), initial);
    a.destroy();
}

TEST(arena, reset_then_alloc_10_cycles) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    for ([[maybe_unused]] const auto cycle : ::safecpp::checked_index_range<10>::constant<10>()) {
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<20>::constant<20>())
            CHECK(a.alloc(100) != nullptr);
        a.reset();
        CHECK_EQ(a.space_used(), 0u);
    }
    a.destroy();
}

// ============================================================
// Typed alloc (from clapdb ArenaTest.CreateTest, CreateArrayTest)
// ============================================================

struct Point {
    i32 x, y;
};

TEST(arena, alloc_t_pod) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* p = a.alloc_t<Point>(10, 20);
    CHECK(p != nullptr);
    CHECK_EQ(p->x, 10);
    CHECK_EQ(p->y, 20);
    a.destroy();
}

struct Counter {
    i32 value;
    Counter() : value(42) {}
};

TEST(arena, alloc_t_with_constructor) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* c = a.alloc_t<Counter>();
    CHECK(c != nullptr);
    CHECK_EQ(c->value, 42);
    a.destroy();
}

struct Large {
    u8 data[512];
};

TEST(arena, alloc_t_large_struct) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* l = a.alloc_t<Large>();
    CHECK(l != nullptr);
    // Write pattern and verify
    for (::safecpp::range_int<0, 513> i; i < 512; ++i)
        l->data[i.index()] = ::rut::test::checked_test_integer<u8>(i.to<int>() & 0xFF);
    for (::safecpp::range_int<0, 513> i; i < 512; ++i)
        CHECK_EQ(l->data[i.index()], ::rut::test::checked_test_integer<u8>(i.to<int>() & 0xFF));
    a.destroy();
}

TEST(arena, alloc_t_multiple_types) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* p = a.alloc_t<Point>(1, 2);
    auto* c = a.alloc_t<Counter>();
    auto* l = a.alloc_t<Large>();
    CHECK(p && c && l);
    CHECK_EQ(p->x, 1);
    CHECK_EQ(c->value, 42);
    a.destroy();
}

TEST(arena, alloc_array_int) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* arr = a.alloc_array<i32>(10);
    CHECK(arr != nullptr);
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        CHECK_EQ(arr[i.index()], 0);
    for (auto i : checked_index_range<10>::constant<10>())
        arr[i.index()] = i.scaled_by<10>().to<std::remove_reference_t<decltype(*arr)>>();
    for (auto i : checked_index_range<10>::constant<10>())
        CHECK_EQ(arr[i.index()], i.scaled_by<10>().value());
    a.destroy();
}

TEST(arena, alloc_array_struct) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* arr = a.alloc_array<Point>(5);
    CHECK(arr != nullptr);
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        CHECK_EQ(arr[i.index()].x, 0);
        CHECK_EQ(arr[i.index()].y, 0);
    }
    a.destroy();
}

TEST(arena, alloc_array_zero_count) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* arr = a.alloc_array<i32>(0);
    CHECK(arr != nullptr);  // zero-count returns valid pointer
    a.destroy();
}

// ============================================================
// Destroy (from clapdb ArenaTest.DstrTest, FreeBlocksTest)
// ============================================================

TEST(arena, destroy_frees_all) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<20>::constant<20>())
        a.alloc(200);
    a.destroy();
    CHECK(a.current == nullptr);
    CHECK_EQ(a.space_allocated(), 0);
}

TEST(arena, double_destroy_safe) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.alloc(100);
    a.destroy();
    a.destroy();
    CHECK(a.current == nullptr);
}

TEST(arena, destroy_single_block) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.alloc(64);
    a.destroy();
    CHECK(a.current == nullptr);
    CHECK_EQ(a.space_allocated(), 0);
}

// ============================================================
// Metrics (from clapdb ArenaTest.SpaceTest, RemainsTest)
// ============================================================

TEST(arena, space_used_single_block) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.alloc(100);  // → 104
    a.alloc(8);
    CHECK_EQ(a.space_used(), 104u + 8u);
    a.destroy();
}

TEST(arena, space_used_across_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    u64 cap = a.current->capacity();
    a.alloc(cap);  // fill first block
    a.alloc(64);   // second block
    // First block: cap used. Second block: 64 used.
    REQUIRE(try_add_to(&cap, 64u));
    CHECK_EQ(a.space_used(), cap);
    a.destroy();
}

TEST(arena, space_allocated_grows_with_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    u64 a0 = a.space_allocated();
    a.alloc(a.current->capacity());
    a.alloc(64);
    u64 a1 = a.space_allocated();
    CHECK_GT(a1, a0);
    a.destroy();
}

TEST(arena, space_used_reports_invalid_accounting) {
    MmapArena arena;
    MmapArena::Block block{};
    REQUIRE(block.size.try_set(MmapArena::Block::kHeaderSize));
    REQUIRE(block.used.try_set(1));
    arena.current = &block;
    CHECK_EQ(arena.space_used(), MmapArena::kInvalidSpaceUsed);
    CHECK(!block.used.try_set(-1));
    CHECK_EQ(block.used.value(), 1);
    const i64 corrupted = -1;
    __builtin_memcpy(&block.used, &corrupted, sizeof(corrupted));
    CHECK_EQ(arena.space_used(), MmapArena::kInvalidSpaceUsed);
    REQUIRE(block.used.try_set(0));
    const i64 too_large = kArenaMaxBytes + 1;
    __builtin_memcpy(&block.size, &too_large, sizeof(too_large));
    CHECK_EQ(arena.space_used(), MmapArena::kInvalidSpaceUsed);
    REQUIRE(block.size.try_set(MmapArena::Block::kHeaderSize));
    __builtin_memcpy(&block.used, &too_large, sizeof(too_large));
    CHECK_EQ(arena.space_used(), MmapArena::kInvalidSpaceUsed);
}
TEST(arena, space_used_sum_overflow_is_rejected) {
    MmapArena arena;
    MmapArena::Block blocks[129]{};
    MmapArena::Block* previous = nullptr;
    for (auto& block : blocks) {
        REQUIRE(block.size.try_set(kArenaMaxBytes));
        REQUIRE(block.used.try_set(kArenaMaxBytes - MmapArena::Block::kHeaderSize));
        block.prev = previous;
        previous = &block;
    }
    arena.current = previous;
    CHECK_EQ(arena.space_used(), MmapArena::kInvalidSpaceUsed);
}
TEST(arena, space_used_zero_after_reset) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.alloc(500);
    CHECK_GT(a.space_used(), 0u);
    a.reset();
    CHECK_EQ(a.space_used(), 0u);
    a.destroy();
}

// ============================================================
// Stress tests
// ============================================================

TEST(arena, stress_10k_small_allocs) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10000>::constant<10000>())
        CHECK(a.alloc(8) != nullptr);
    CHECK_EQ(a.space_used(), 80000u);
    a.destroy();
}

TEST(arena, stress_mixed_sizes) {
    MmapArena a;
    REQUIRE(a.init(1024).has_value());
    for (const auto i : ::safecpp::checked_index_range<1000>::constant<1000>()) {
        const auto sz = (bounded_remainder<7>(test::checked_test_integer<u64>(i.to<int>())) +
                         range_constant<1>())
                            .scaled_by<8>();  // 8,16,24,32,40,48,56
        CHECK(a.alloc(sz) != nullptr);
    }
    a.destroy();
}

TEST(arena, stress_alloc_reset_1000_cycles) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    for ([[maybe_unused]] const auto cycle :
         ::safecpp::checked_index_range<1000>::constant<1000>()) {
        a.alloc(128);
        a.alloc(256);
        a.alloc(64);
        a.reset();
    }
    CHECK_EQ(a.space_used(), 0u);
    a.destroy();
}

TEST(arena, stress_large_allocs_across_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    // Each alloc forces a new block
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<50>::constant<50>())
        CHECK(a.alloc(4000) != nullptr);
    int blocks = 0;
    for (MmapArena::Block* b = a.current; b; b = b->prev) test::add_test_count(blocks);
    CHECK_GE(blocks, 50);
    a.destroy();
}

TEST(arena, stress_reset_preserves_first_block_across_cycles) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    MmapArena::Block* first = a.current;
    for ([[maybe_unused]] const auto cycle : ::safecpp::checked_index_range<100>::constant<100>()) {
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
            a.alloc(100);
        a.reset();
        CHECK_EQ(a.current, first);
    }
    a.destroy();
}

// ============================================================
// Data integrity — write then read back
// ============================================================

TEST(arena, data_integrity_after_alloc) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    auto* buf = static_cast<u8*>(a.alloc(256));
    REQUIRE(buf != nullptr);
    for (const auto i : ::safecpp::checked_index_range<256>::constant<256>())
        buf[i.index()] = ::safecpp::bounded_remainder<256>(i.to_u64()).to<u8>();
    for (const auto i : ::safecpp::checked_index_range<256>::constant<256>())
        CHECK_EQ(buf[i.index()], ::safecpp::bounded_remainder<256>(i.to_u64()).to<u8>());
    a.destroy();
}

TEST(arena, data_integrity_across_blocks) {
    MmapArena a;
    REQUIRE(a.init(256).has_value());
    // Fill first block, force second
    u64 cap = a.current->capacity();
    auto* buf1 = static_cast<u8*>(a.alloc(cap));
    for (::safecpp::range_int<0> i; i < cap; ++i)
        buf1[i.index()] = ::rut::test::checked_test_integer<u8>(i.to_u64() & 0xFF);

    auto* buf2 = static_cast<u8*>(a.alloc(128));
    for (auto i : checked_index_range<128>::constant<128>())
        buf2[i.index()] = (i + range_constant<100>()).to<u8>();

    // Verify first block data still intact
    for (::safecpp::range_int<0> i; i < cap; ++i)
        CHECK_EQ(buf1[i.index()], ::rut::test::checked_test_integer<u8>(i.to_u64() & 0xFF));
    // Verify second block
    for (auto i : checked_index_range<128>::constant<128>())
        CHECK_EQ(buf2[i.index()], (i + range_constant<100>()).value());
    a.destroy();
}

// === Null guard tests (Copilot round 6) ===

// alloc() on uninitialized MmapArena (current==nullptr) must return nullptr, not crash.
// Without the null guard, this would segfault.
TEST(arena, alloc_before_init_returns_null) {
    MmapArena a;
    a.current = nullptr;
    CHECK(a.alloc(64) == nullptr);
}

// alloc() after destroy (current==nullptr) must return nullptr.
TEST(arena, alloc_after_destroy_returns_null) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.destroy();
    CHECK(a.alloc(64) == nullptr);
}

// reset() after destroy (current==nullptr) must not crash.
TEST(arena, reset_after_destroy_no_crash) {
    MmapArena a;
    REQUIRE(a.init(4096).has_value());
    a.destroy();
    a.reset();  // must be a no-op, not a crash
    CHECK(a.current == nullptr);
}

// reset() on uninitialized MmapArena must not crash.
TEST(arena, reset_before_init_no_crash) {
    MmapArena a;
    a.current = nullptr;
    a.reset();
    CHECK(a.current == nullptr);
}

// ============================================================
// SliceArena tests (Arena<SlicePoolBackend>)
// ============================================================

// Helper: create a small SlicePool for tests.
// 16 slices = 256KB — enough for arena tests.
struct PoolCtx {
    SlicePool pool;

    bool init() {
        return pool.init(16, 16).has_value();  // 16 slices, all precommitted
    }
    void destroy() { pool.destroy(); }
};

TEST(arena, slice_backend_rejects_invalid_sizes_and_returns_linear_leases) {
    PoolCtx pc;
    REQUIRE(pc.init());
    SlicePoolBackend backend;
    REQUIRE(backend.init(&pc.pool).has_value());
    const auto before = pc.pool.available();
    auto rejected = [&](auto needed) {
        SliceLease lease = backend.acquire(needed);
        if (!lease) return true;
        lease.release(pc.pool);
        return false;
    };
    CHECK(rejected(i64{-1}));
    CHECK(rejected(-INT64_MAX - 1));
    CHECK(rejected(UINT64_MAX));
    CHECK(rejected(SlicePool::kBulkSliceSize));
    CHECK_EQ(pc.pool.available(), before);
    SliceLease memory = backend.acquire(i64{1});
    if (memory) {
        CHECK_EQ(memory.capacity(), SlicePool::kSliceSize);
        CHECK_EQ(pc.pool.in_use(), 1u);
        memory.release(pc.pool);
    } else {
        CHECK(false);
    }
    CHECK_EQ(pc.pool.available(), before);
    pc.destroy();
}

// Fixture: manages PoolCtx + SliceArena lifecycle.
// Tests that need custom pool sizes or pre-init pool counts stay as TEST().
struct SliceArenaF {
    PoolCtx pc;
    SliceArena a;
    bool ok;

    void SetUp() {
        ok = pc.init();
        if (ok) ok = a.init(&pc.pool).has_value();
    }
    void TearDown() {
        a.destroy();
        pc.destroy();
    }
};

TEST_F(SliceArenaF, sensitive_reset_clears_used_and_unmarks) {
    REQUIRE(self.ok);
    auto* root = reinterpret_cast<u8*>(self.a.alloc(64));
    REQUIRE(root != nullptr);
    memset(root, 0x5a, 64);
    self.a.mark_sensitive();
    CHECK(self.a.backend.sensitive);
    self.a.reset();
    for (auto i = range_int<0, 64>::constant<0>();;) {
        CHECK_EQ(root[i.index()], 0);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    CHECK_FALSE(self.a.backend.sensitive);
    auto* ordinary = reinterpret_cast<u8*>(self.a.alloc(64));
    REQUIRE(ordinary != nullptr);
    memset(ordinary, 0x37, 64);
    self.a.reset();
    CHECK_EQ(ordinary[0], 0x37);
}

TEST_F(SliceArenaF, sensitive_reset_clears_released_block) {
    REQUIRE(self.ok);
    REQUIRE(self.a.alloc(self.a.current->capacity()) != nullptr);
    auto* extra = reinterpret_cast<u8*>(self.a.alloc(64));
    REQUIRE(extra != nullptr);
    memset(extra, 0x5a, 64);
    self.a.mark_sensitive();
    self.a.reset();
    REQUIRE(self.a.alloc(self.a.current->capacity()) != nullptr);
    auto* reacquired = reinterpret_cast<u8*>(self.a.alloc(64));
    REQUIRE_EQ(reacquired, extra);
    for (auto i = range_int<0, 64>::constant<0>();;) {
        CHECK_EQ(reacquired[i.index()], 0);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
}

TEST(slice_arena, sensitive_bulk_is_cleared_before_reuse) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    SliceArena arena;
    REQUIRE(arena.init(&pool).has_value());
    auto* data = reinterpret_cast<u8*>(arena.alloc_bulk(20000));
    REQUIRE(data != nullptr);
    memset(data, 0x5a, 64);
    arena.mark_sensitive();
    arena.mark_sensitive();
    arena.reset();
    auto* reused = reinterpret_cast<u8*>(arena.alloc_bulk(20000));
    REQUIRE_EQ(reused, data);
    for (auto i = range_int<0, 64>::constant<0>();;) {
        CHECK_EQ(reused[i.index()], 0);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    arena.destroy();
    arena.destroy();
    pool.destroy();
}

TEST_F(SliceArenaF, basic_alloc) {
    REQUIRE(self.ok);
    CHECK(self.a.current != nullptr);

    void* p = self.a.alloc(64);
    CHECK(p != nullptr);
}

TEST_F(SliceArenaF, alloc_t) {
    REQUIRE(self.ok);

    struct Foo {
        u32 x;
        u32 y;
    };
    auto* f = self.a.alloc_t<Foo>(42, 99);
    REQUIRE(f != nullptr);
    CHECK_EQ(f->x, 42u);
    CHECK_EQ(f->y, 99u);
}

TEST_F(SliceArenaF, alloc_array) {
    REQUIRE(self.ok);

    auto* arr = self.a.alloc_array<u64>(100);
    REQUIRE(arr != nullptr);
    for (const auto i : ::safecpp::checked_index_range<100>::constant<100>())
        CHECK_EQ(arr[i.index()], 0ull);

    arr[0] = 42;
    arr[99] = 99;
    CHECK_EQ(arr[0], 42ull);
    CHECK_EQ(arr[99], 99ull);
}

TEST_F(SliceArenaF, chain_to_second_slice) {
    REQUIRE(self.ok);

    auto* first_block = self.a.current;
    u64 cap = first_block->capacity();

    REQUIRE(try_subtract_from(&cap, 8));
    void* p1 = self.a.alloc(cap);
    REQUIRE(p1 != nullptr);
    CHECK(self.a.current == first_block);

    void* p2 = self.a.alloc(64);
    REQUIRE(p2 != nullptr);
    CHECK(self.a.current != first_block);
    CHECK_EQ(self.a.current->prev, first_block);
}

TEST_F(SliceArenaF, chain_three_slices) {
    REQUIRE(self.ok);

    u64 cap = self.a.current->capacity();

    self.a.alloc(cap);
    auto* s1 = self.a.current;
    self.a.alloc(cap);
    auto* s2 = self.a.current;

    CHECK_NE(s1, s2);
    CHECK_EQ(s2->prev, s1);
}

TEST_F(SliceArenaF, single_alloc_exceeding_slice_fails) {
    REQUIRE(self.ok);

    // 16KB slice minus header ≈ 16368 bytes usable.
    void* p = self.a.alloc(SlicePool::kSliceSize);  // 16384 > usable capacity
    CHECK(p == nullptr);

    // Arena should still be usable after failed alloc
    void* p2 = self.a.alloc(32);
    CHECK(p2 != nullptr);
}

TEST_F(SliceArenaF, reset_then_reuse) {
    REQUIRE(self.ok);

    // Alloc, reset, alloc again — simulates request cycle
    for (const auto cycle : ::safecpp::checked_index_range<10>::constant<10>()) {
        auto* v =
            self.a.alloc_t<unsigned>(::rut::test::checked_test_integer<unsigned>(cycle.to<int>()));
        REQUIRE(v != nullptr);
        CHECK_EQ(*v, ::rut::test::checked_test_integer<unsigned>(cycle.to<int>()));
        self.a.reset();
    }
}

// --- Tests that need pre-init pool counts or custom pool configs stay as TEST() ---

TEST(slice_arena, init_reports_pool_grow_failure) {
    SlicePool pool;
    REQUIRE(pool.init(2, 0).has_value());

    ScopedMemoryFault fault(0, true);
    SliceArena a;
    auto rc = a.init(&pool);
    CHECK(!rc.has_value());
    CHECK_EQ(rc.error().code, ENOMEM);
    CHECK(rc.error().source == Error::Source::Arena);
    CHECK(a.current == nullptr);
    CHECK_EQ(a.space_allocated(), 0u);
    CHECK_EQ(pool.count, 0u);
    CHECK_EQ(pool.available(), 0u);

    pool.destroy();
}

TEST(slice_arena, overflow_pool_grow_failure_keeps_existing_slice_usable) {
    SlicePool pool;
    REQUIRE(pool.init(SlicePool::kGrowStep + 1, 0).has_value());

    SliceArena a;
    REQUIRE(a.init(&pool).has_value());
    SliceArena::Block* first = a.current;
    const u64 initial_allocated = a.space_allocated();
    const u64 cap = first->capacity();

    for (::safecpp::range_int<0, __int128_t{SlicePool::kGrowStep} + 1> i; i < SlicePool::kGrowStep;
         ++i) {
        REQUIRE(a.alloc(cap) != nullptr);
    }
    CHECK_EQ(pool.available(), 0u);
    CHECK_EQ(pool.count, SlicePool::kGrowStep);

    {
        ScopedMemoryFault fault(0, true);
        CHECK(a.alloc(64) == nullptr);
    }

    CHECK_EQ(pool.count, SlicePool::kGrowStep);
    CHECK_EQ(pool.available(), 0u);
    CHECK(a.current != nullptr);
    u64 expected_allocated = 0;
    REQUIRE(!mul_overflow(initial_allocated, SlicePool::kGrowStep, &expected_allocated));
    CHECK_EQ(a.space_allocated(), expected_allocated);
    a.reset();
    CHECK_EQ(a.current, first);
    CHECK(a.alloc(32) != nullptr);

    a.destroy();
    pool.destroy();
}

TEST(slice_arena, reset_returns_slices_to_pool) {
    PoolCtx pc;
    REQUIRE(pc.init());

    const auto free_before = range_int{pc.pool.available()};

    SliceArena a;
    REQUIRE(a.init(&pc.pool).has_value());
    CHECK_EQ(pc.pool.available(), (free_before - range_constant<1>()).value());

    u64 cap = a.current->capacity();
    a.alloc(cap);
    a.alloc(64);
    CHECK_EQ(pc.pool.available(), (free_before - range_constant<2>()).value());

    a.reset();
    CHECK_EQ(pc.pool.available(), (free_before - range_constant<1>()).value());
    CHECK(a.current != nullptr);
    CHECK(a.current->prev == nullptr);
    CHECK_EQ(a.current->used.value(), 0ll);

    void* p = a.alloc(32);
    CHECK(p != nullptr);

    a.destroy();
    CHECK_EQ(pc.pool.available(), free_before);
    pc.destroy();
}

TEST(slice_arena, destroy_returns_all_slices) {
    PoolCtx pc;
    REQUIRE(pc.init());

    u32 free_before = pc.pool.available();

    SliceArena a;
    REQUIRE(a.init(&pc.pool).has_value());

    u64 cap = a.current->capacity();
    a.alloc(cap);
    a.alloc(64);

    a.destroy();
    CHECK_EQ(pc.pool.available(), free_before);
    CHECK(a.current == nullptr);

    pc.destroy();
}

TEST(slice_arena, pool_exhaustion) {
    // Pool with only 2 slices
    SlicePool pool;
    REQUIRE(pool.init(2, 2).has_value());

    SliceArena a;
    REQUIRE(a.init(&pool).has_value());

    u64 cap = a.current->capacity();
    a.alloc(cap);
    void* p = a.alloc(64);
    CHECK(p != nullptr);

    REQUIRE(try_subtract_from(&cap, 64));
    a.alloc(cap);
    void* p2 = a.alloc(64);  // pool empty → nullptr
    CHECK(p2 == nullptr);

    a.destroy();
    pool.destroy();
}

TEST(slice_arena, multiple_arenas_same_pool) {
    PoolCtx pc;
    REQUIRE(pc.init());

    SliceArena a1, a2;
    REQUIRE(a1.init(&pc.pool).has_value());
    REQUIRE(a2.init(&pc.pool).has_value());

    auto* p1 = a1.alloc_t<u64>(111);
    auto* p2 = a2.alloc_t<u64>(222);
    REQUIRE(p1 != nullptr);
    REQUIRE(p2 != nullptr);
    CHECK_EQ(*p1, 111ull);
    CHECK_EQ(*p2, 222ull);

    a1.reset();
    CHECK_EQ(*p2, 222ull);  // a2's data still valid

    a1.destroy();
    a2.destroy();
    pc.destroy();
}

TEST(slice_pool, study_bulk_cache_setting_validates_complete_number_and_preserves_errno) {
    const int saved_errno = errno;
    errno = EBUSY;
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit(nullptr), 64u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("32"), 128u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("64"), 256u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("16"), 64u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit(""), 64u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("32junk"), 64u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("-32"), 64u);
    CHECK_EQ(SlicePool::parse_study_bulk_cache_limit("999999999999999999999999999999"), 64u);
    CHECK_EQ(errno, EBUSY);
    errno = saved_errno;
}

TEST(slice_pool, overwrite_loans_preserve_zeroed_normal_borrowers) {
    SlicePool pool;
    constexpr u32 kLarge = SlicePool::kBulkSliceSize;
    REQUIRE(pool.init(8, 0, SlicePool::kMaxCachedSlices, 4).has_value());
    CHECK_EQ(pool.bulk_buffer_size(), kLarge);
    CHECK_EQ(pool.bulk_max_count, 4u);
    u64 cache_bytes = 0;
    REQUIRE(!mul_overflow(pool.study_bulk_cache_limit, pool.bulk_buffer_size(), &cache_bytes));
    CHECK_EQ(cache_bytes, 16u * 1024u * 1024u);
    u8* old = pool.alloc_bulk();
    REQUIRE(old != nullptr);
    __builtin_memset(old, 0xA5, kLarge);
    pool.free_bulk_after_overwrite(old);
    u8* relay = pool.alloc_bulk_for_overwrite();
    REQUIRE_EQ(relay, old);
    CHECK_EQ(relay[kLarge - 1], 0xA5u);
    __builtin_memset(relay, 0x3C, 64);
    pool.free_bulk_after_overwrite(relay);
    u8* ordinary_loan = pool.alloc_bulk();
    REQUIRE_EQ(ordinary_loan, old);
    bool all_zero = true;
    for (::safecpp::range_int<0, __int128_t{kLarge} + 1> i; i < kLarge; ++i)
        all_zero &= ordinary_loan[i.index()] == 0;
    CHECK(all_zero);
    pool.free(ordinary_loan);
    CHECK_EQ(pool.study_bulk_borrowed, 0u);
    pool.destroy();
    REQUIRE(pool.init(8, 0, SlicePool::kMaxCachedSlices, 4).has_value());
    CHECK_EQ(pool.bulk_buffer_size(), SlicePool::kBulkSliceSize);
    CHECK_EQ(pool.study_bulk_cache_limit, SlicePool::kMaxCachedBulk);
    pool.destroy();
}

TEST(response_body_chain, bulk_overwrite_keeps_committed_payload_exact) {
    SlicePool pool;
    REQUIRE(pool.init(8, 0, SlicePool::kMaxCachedSlices, 4).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    CHECK_EQ(chain.write_avail(pool),
             ::rut::test::checked_test_difference<unsigned int>(pool.bulk_buffer_size(),
                                                                ResponseBodyChain::header_size()));
    u8* bytes = chain.write_ptr(pool);
    __builtin_memset(bytes, 0x5A, 200u * 1024u);
    REQUIRE(chain.record_direct_write(bytes, 200u * 1024u, pool));
    REQUIRE(chain.commit(4096));
    CHECK_FALSE(chain.commit(-1));
    CHECK_FALSE(chain.commit(pool.bulk_buffer_size()));
    CHECK_FALSE(chain.commit(ResponseBodyChain::kMaxBody));
    CHECK_EQ(chain.front_size(), 4096u);
    CHECK_EQ(chain.size, 4096);
    chain.release();
    u8* clean = pool.alloc_bulk();
    REQUIRE(clean != nullptr);
    CHECK_EQ(clean[4096], 0u);
    CHECK_EQ(clean[200u * 1024u], 0u);
    pool.free(clean);
    pool.destroy();
}

TEST(slice_pool, study_adaptive_bulk_cache_shrinks_only_unborrowed_idle_slots) {
    SlicePool pool;
    REQUIRE(pool.init(8, 0, 0, 128).has_value());
    pool.study_adaptive_cache = true;
    u8* loans[128];
    for (auto& loan : loans) {
        loan = pool.alloc_bulk();
        REQUIRE(loan != nullptr);
        __builtin_memset(loan, 0x6D, 4096);
    }
    CHECK_EQ(pool.study_bulk_borrowed, 128u);
    CHECK(pool.study_bulk_burst);
    for (auto* loan : loans) pool.free_written(loan, 4096);
    CHECK_EQ(pool.bulk_cached_count, 128u);
    u8* held = pool.alloc_bulk();
    REQUIRE(held != nullptr);
    pool.study_trim_bulk_idle_cache();
    CHECK_EQ(pool.bulk_cached_count, 127u);
    pool.free_written(held, 0);
    for (auto i : checked_index_range<8>::constant<8>()) {
        pool.study_trim_bulk_idle_cache();
        const auto remaining = range_constant<128>() - (i + range_constant<1>()).scaled_by<8>();
        CHECK_EQ(pool.bulk_cached_count, remaining.value());
    }
    CHECK(!pool.study_bulk_burst);
    CHECK_EQ(pool.study_bulk_borrowed, 0u);
    for (auto i : checked_index_range<128>::constant<128>()) {
        auto*& loan = i.at(loans);
        loan = pool.alloc_bulk();
        REQUIRE(loan != nullptr);
        for (auto j : checked_index_range<4096>::constant<4096>()) CHECK_EQ(loan[j.index()], 0u);
        checked_index_range<128> previous;
        REQUIRE(checked_index_range<128>::try_make(i.value(), &previous));
        for (auto j : previous) CHECK(loan != j.at(loans));
    }
    for (auto* loan : loans) pool.free_written(loan, 0);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<8>::constant<8>())
        pool.study_trim_bulk_idle_cache();
    CHECK_EQ(pool.bulk_cached_count, 64u);
    pool.destroy();
}

TEST(response_body_chain, private_dirty_prefix_preserves_public_zero) {
    SlicePool pool;
    pool.study_body_pool_reuse = true;
    REQUIRE(pool.init(8, 0, 0, 2).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    const u32 capacity = ResponseBodyChain::payload_capacity(pool, chain.tail);
    u64 total = 0;
    REQUIRE(!add_overflow(capacity, ResponseBodyChain::header_size(), &total));
    CHECK_EQ(total, SlicePool::kBulkSliceSize);
    __builtin_memset(chain.write_ptr(pool), 0x6D, capacity);
    REQUIRE(chain.commit(capacity));
    CHECK_EQ(chain.front_size(), capacity);
    chain.release();
    REQUIRE(chain.reserve_tail(pool, 0));
    __builtin_memset(chain.write_ptr(pool), 0x31, 1024);
    REQUIRE(chain.commit(1024));
    CHECK_EQ(chain.front_size(), 1024u);
    CHECK(chain.tail->dirty_end >= capacity);
    chain.release();
    u8* ordinary = pool.alloc_bulk();
    REQUIRE(ordinary != nullptr);
    for (::safecpp::range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> i;
         i < SlicePool::kBulkSliceSize;
         ++i)
        CHECK_EQ(ordinary[i.index()], 0u);
    pool.free(ordinary);
    pool.destroy();
}

static_assert(!__is_constructible(ResponseBodyChain::Link, const ResponseBodyChain::Link&));
static_assert(!__is_assignable(ResponseBodyChain&, const ResponseBodyChain&));

TEST(response_body_chain, transfer_moves_active_and_recycled_slices_together) {
    SlicePool pool;
    REQUIRE(pool.init(4, 4, SlicePool::kMaxCachedSlices, 1).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    chain.consume(0, false, true);
    REQUIRE(chain.recycled != nullptr);
    const auto available = pool.available();
    const u8 byte = 42;
    REQUIRE(chain.append(pool, &byte, 1));
    auto moved = chain.transfer();
    CHECK_EQ(chain.owner, nullptr);
    CHECK_EQ(chain.tail, nullptr);
    CHECK_EQ(chain.head, nullptr);
    CHECK_EQ(chain.recycled, nullptr);
    CHECK_EQ(chain.size, 0);
    chain.release();
    CHECK_EQ(pool.bulk_available(), 0u);
    REQUIRE(moved.data() != nullptr);
    CHECK_EQ(*moved.data(), byte);
    moved.release();
    CHECK_EQ(pool.available(), available);
    CHECK_EQ(pool.bulk_available(), 1u);
    pool.destroy();
}

TEST(response_body_chain, response_owned_bulk_reuse_preserves_dirty_high_water) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    u8* const raw = reinterpret_cast<u8*>(chain.tail);
    u8* const bytes = chain.write_ptr(pool);
    constexpr u32 kOld = 200 * 1024;
    __builtin_memset(bytes, 0x5a, kOld);
    REQUIRE(chain.commit(kOld));
    chain.consume(kOld, false, true);
    CHECK_EQ(chain.size, 0u);
    CHECK_EQ(chain.head, nullptr);
    CHECK_EQ(reinterpret_cast<u8*>(chain.recycled.get()), raw);
    CHECK_EQ(pool.bulk_available(), 0u);
    REQUIRE(chain.reserve_tail(pool, 0));
    CHECK_EQ(reinterpret_cast<u8*>(chain.tail), raw);
    CHECK_EQ(chain.front_size(), 0u);
    CHECK_EQ(chain.recycled, nullptr);
    __builtin_memset(chain.write_ptr(pool), 0x3c, 4096);
    REQUIRE(chain.record_direct_write(chain.write_ptr(pool), 4096, pool));
    REQUIRE(chain.commit(128));
    chain.release();
    CHECK_EQ(pool.bulk_available(), 1u);
    u8* reused = pool.alloc_bulk();
    REQUIRE_EQ(reused, raw);
    bool zero = true;
    for (::safecpp::range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> i;
         i < SlicePool::kBulkSliceSize;
         ++i)
        zero &= reused[i.index()] == 0;
    CHECK(zero);
    pool.free(reused);
    pool.destroy();
}

TEST(response_body_chain, invalid_dirty_extents_scrub_full_bulk_buffer) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    for (const i64 invalid : {-1LL, (1LL << 32) + 1}) {
        u8* raw = pool.alloc_bulk();
        REQUIRE(raw != nullptr);
        raw[SlicePool::kBulkSliceSize - 1] = 0x5a;
        pool.free_written(raw, invalid);
        u8* reused = pool.alloc_bulk();
        REQUIRE_EQ(reused, raw);
        CHECK_EQ(reused[SlicePool::kBulkSliceSize - 1], 0);
        pool.free(reused);
    }
    pool.study_body_pool_reuse = true;
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    u8* raw = reinterpret_cast<u8*>(chain.tail);
    raw[SlicePool::kBulkSliceSize - 1] = 0x5a;
    chain.tail->dirty_end = UINT32_MAX;
    chain.release();
    u8* reused = pool.alloc_bulk();
    REQUIRE_EQ(reused, raw);
    CHECK_EQ(reused[SlicePool::kBulkSliceSize - 1], 0);
    pool.free(reused);
    pool.destroy();
}

TEST(response_body_chain, pinned_tail_is_not_recycled_before_recv_settles) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool, 0));
    __builtin_memset(chain.write_ptr(pool), 0x5a, 128);
    REQUIRE(chain.commit(128));
    auto* const node = chain.tail;
    chain.consume(128, true, true);
    CHECK_EQ(chain.head, node);
    CHECK_EQ(chain.recycled, nullptr);
    CHECK_EQ(chain.front_size(), 0u);
    __builtin_memset(chain.write_ptr(pool), 0x3c, 16);
    REQUIRE(chain.record_direct_write(chain.write_ptr(pool), 16, pool));
    REQUIRE(chain.commit(16));
    chain.consume(16, false, true);
    CHECK_EQ(chain.recycled, node);
    CHECK_EQ(chain.head, nullptr);
    CHECK_EQ(pool.bulk_available(), 0u);
    chain.release_recycled();
    CHECK_EQ(pool.bulk_available(), 1u);
    CHECK_EQ(chain.owner, nullptr);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, body_cache_reuse_exposes_only_the_new_prefix) {
    SlicePool pool;
    pool.study_body_pool_reuse = true;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    ResponseBodyChain first;
    REQUIRE(first.reserve_tail(pool, 0));
    u8* const raw = reinterpret_cast<u8*>(first.tail);
    constexpr u32 old_bytes = 128 * 1024;
    __builtin_memset(first.write_ptr(pool), 0xa5, old_bytes);
    REQUIRE(first.commit(old_bytes));
    first.release();
    CHECK_EQ(pool.bulk_cached_count, 1u);

    ResponseBodyChain next;
    REQUIRE(next.reserve_tail(pool, 0));
    CHECK_EQ(reinterpret_cast<u8*>(next.tail), raw);
    CHECK_EQ(next.size, 0u);
    CHECK_EQ(next.front_size(), 0u);
    CHECK_EQ(next.tail->dirty_end, old_bytes);
    // Writable, uncommitted bytes may still contain the previous response.
    size_t last_old_byte = 0;
    REQUIRE(!sub_overflow(old_bytes, 1, &last_old_byte));
    CHECK_EQ(next.write_ptr(pool)[last_old_byte], 0xa5);
    __builtin_memset(next.write_ptr(pool), 0x3c, 7);
    REQUIRE(next.commit(7));
    REQUIRE_EQ(next.front_size(), 7u);
    for (const auto i : ::safecpp::checked_index_range<7>::constant<7>())
        CHECK_EQ(next.data()[i.index()], 0x3c);
    __builtin_memset(next.write_ptr(pool), 0x19, 11);
    REQUIRE(next.record_direct_write(next.write_ptr(pool), 11, pool));
    next.release();

    u8* const ordinary = pool.alloc_bulk();
    REQUIRE_EQ(ordinary, raw);
    bool zero = true;
    for (::safecpp::range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> i;
         i < SlicePool::kBulkSliceSize;
         ++i)
        zero &= ordinary[i.index()] == 0;
    CHECK(zero);
    pool.free(ordinary);
    pool.destroy();
}

TEST(response_body_chain, dirty_body_append_rollback_preserves_the_full_old_high_water) {
    SlicePool pool;
    pool.study_body_pool_reuse = true;
    REQUIRE(pool.init(1, 0, SlicePool::kMaxCachedSlices, 1).has_value());
    ResponseBodyChain previous;
    REQUIRE(previous.reserve_tail(pool, 0));
    __builtin_memset(previous.write_ptr(pool), 0x5a, 200 * 1024);
    REQUIRE(previous.commit(200 * 1024));
    previous.release();
    static u8 oversized[512 * 1024]{};
    ResponseBodyChain failed;
    CHECK_FALSE(failed.append(pool, oversized, sizeof(oversized), 0));
    CHECK_EQ(failed.head, nullptr);
    CHECK_EQ(failed.size, 0u);
    CHECK_EQ(pool.bulk_available(), 1u);
    u8* const ordinary = pool.alloc_bulk();
    REQUIRE(ordinary != nullptr);
    bool zero = true;
    for (::safecpp::range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> i;
         i < SlicePool::kBulkSliceSize;
         ++i)
        zero &= ordinary[i.index()] == 0;
    CHECK(zero);
    pool.free(ordinary);
    pool.destroy();
}

TEST(response_body_chain, body_cache_keeps_the_existing_idle_budget_and_index_bitmap) {
    constexpr u32 count = SlicePool::kMaxCachedBulk + 1;
    SlicePool pool;
    pool.study_body_pool_reuse = true;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, count).has_value());
    ResponseBodyChain chains[count];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        REQUIRE(chains[i.index()].reserve_tail(pool, 0));
        __builtin_memset(chains[i.index()].write_ptr(pool), 0xa5, 37);
        REQUIRE(chains[i.index()].commit(37));
    }
    for (auto& chain : chains) chain.release();
    CHECK_EQ(pool.bulk_available(), count);
    CHECK_EQ(pool.bulk_cached_count, SlicePool::kMaxCachedBulk);
    u8* borrowed[count];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        borrowed[i.index()] = pool.alloc_bulk();
        REQUIRE(borrowed[i.index()] != nullptr);
        for (const auto j : ::safecpp::checked_index_range<128>::constant<128>())
            CHECK_EQ(borrowed[i.index()][j.index()], 0u);
    }
    CHECK_EQ(pool.bulk_available(), 0u);
    CHECK_EQ(pool.bulk_cached_count, 0u);
    for (auto* block : borrowed) pool.free(block);
    CHECK_EQ(pool.bulk_cached_count, SlicePool::kMaxCachedBulk);
    pool.destroy();
}

TEST(response_body_chain, malformed_body_cache_marker_scrubs_the_entire_ordinary_loan) {
    constexpr u32 markers[] = {0u, SlicePool::kBulkSliceSize + 1u};
    for (const u32 marker : markers) {
        SlicePool pool;
        pool.study_body_pool_reuse = true;
        REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 1).has_value());
        ResponseBodyChain chain;
        REQUIRE(chain.reserve_tail(pool, 0));
        u8* const raw = reinterpret_cast<u8*>(chain.tail);
        __builtin_memset(chain.write_ptr(pool), 0x5a, chain.write_avail(pool));
        REQUIRE(chain.commit(chain.write_avail(pool)));
        chain.release();
        __builtin_memcpy(raw, &marker, sizeof(marker));
        u8* const ordinary = pool.alloc_bulk();
        REQUIRE_EQ(ordinary, raw);
        bool zero = true;
        for (::safecpp::range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> i;
             i < SlicePool::kBulkSliceSize;
             ++i)
            zero &= ordinary[i.index()] == 0;
        CHECK(zero);
        pool.free(ordinary);
        pool.destroy();
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(response_body_chain, fragmented_bytes_drain_without_copying_live_nodes) {
    SlicePool pool;
    REQUIRE(pool.init(80).has_value());
    ResponseBodyChain chain;
    u8 bytes[SlicePool::kSliceSize];
    fill_test_body_pattern<17, 251>(bytes);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<64>::constant<64>())
        REQUIRE(chain.append(pool, bytes, sizeof(bytes)));
    CHECK_EQ(chain.size, ResponseBodyChain::kMaxBody);
    CHECK(!chain.append(pool, bytes, 1));
    u32 offset = 0;
    while (chain.size != 0) {
        const u8* address = chain.data();
        const u32 available = chain.front_size();
        const u32 n = available > 137 ? 137 : available;
        for (::safecpp::range_int<0> i; i < n; ++i) {
            const auto position = test::checked_test_sum<u64>(offset, i.value());
            CHECK_EQ(address[i.index()], bounded_remainder<sizeof(bytes)>(position).at(bytes));
        }
        chain.consume(n);
        if (n < available) CHECK(chain.data() == address + n);
        REQUIRE(try_add_to(&offset, n));
    }
    CHECK_EQ(offset, ResponseBodyChain::kMaxBody);
    CHECK_EQ(pool.in_use(), 0u);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, cross_node_completion_preserves_the_receive_tail) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 0).has_value());
    ResponseBodyChain chain;
    u8 bytes[ResponseBodyChain::kPayload]{};
    REQUIRE(chain.append(pool, bytes, sizeof(bytes)));
    const u8 suffix[] = {7, 8, 9};
    REQUIRE(chain.append(pool, suffix, sizeof(suffix)));
    auto* const tail = chain.tail;
    REQUIRE(chain.head != tail);
    chain.consume(sizeof(bytes) - 1, true);
    chain.consume(2, true);
    REQUIRE_EQ(chain.head, tail);
    CHECK_EQ(chain.size, 2u);
    CHECK_EQ(chain.front_size(), 2u);
    CHECK_EQ(*chain.data(), 8u);
    CHECK_EQ(pool.in_use(), 1u);
    chain.consume(2, true);
    chain.consume(0, true);
    REQUIRE_EQ(chain.head, tail);
    CHECK_EQ(chain.size, 0u);
    CHECK_EQ(pool.in_use(), 1u);
    chain.consume(0, false);
    chain.consume(0, false);
    CHECK_EQ(chain.head, nullptr);
    CHECK_EQ(chain.tail, nullptr);
    CHECK_EQ(chain.owner, nullptr);
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(response_body_chain, maximum_consume_drains_available_bytes_and_preserves_the_pinned_tail) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 0).has_value());
    ResponseBodyChain chain;
    const u8 prefix[ResponseBodyChain::kPayload]{};
    const u8 suffix[] = {7, 8, 9};
    REQUIRE(chain.append(pool, prefix, sizeof(prefix)));
    REQUIRE(chain.append(pool, suffix, sizeof(suffix)));
    auto* const tail = chain.tail;
    REQUIRE_NE(chain.head, tail);
    chain.consume(sizeof(prefix) - 1, true);
    CHECK_EQ(chain.front_size(), 1);
    CHECK_EQ(pool.in_use(), 2u);

    chain.consume(INT64_MAX, true);
    REQUIRE_EQ(chain.head, tail);
    CHECK_EQ(chain.tail, tail);
    CHECK_EQ(tail->offset, tail->len);
    CHECK_EQ(chain.size, 0);
    CHECK_EQ(pool.in_use(), 1u);
    chain.consume(0, true);
    CHECK_EQ(chain.head, tail);
    chain.consume(0);
    CHECK_EQ(chain.head, nullptr);
    CHECK_EQ(chain.tail, nullptr);
    CHECK_EQ(chain.owner, nullptr);
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(response_body_chain, consume_rejects_invalid_current_node_accounting_without_mutation) {
    SlicePool pool;
    REQUIRE(pool.init(4, 0, SlicePool::kMaxCachedSlices, 0).has_value());
    ResponseBodyChain chain;
    const u8 prefix[ResponseBodyChain::kPayload]{};
    const u8 suffix[] = {7, 8, 9};
    REQUIRE(chain.append(pool, prefix, sizeof(prefix)));
    REQUIRE(chain.append(pool, suffix, sizeof(suffix)));
    auto* const head = chain.head.get();
    auto* const tail = chain.tail;
    REQUIRE_NE(head, tail);
    const auto valid_size = chain.size;
    const auto head_dirty = head->dirty_end;
    constexpr decltype(head->len) kHeadLength = sizeof(prefix);
    constexpr decltype(head->len) kOverBody = ResponseBodyChain::kMaxBody + 1;
    struct InvalidAccounting {
        i64 size;
        decltype(ResponseBodyChain::Node::len) length;
        decltype(ResponseBodyChain::Node::offset) offset;
        i64 request;
    };
    const InvalidAccounting invalid[] = {
        {valid_size.value(), kHeadLength, kHeadLength + 1, 1},
        {kHeadLength - 1, kHeadLength, 0, 1},
        {-1, kHeadLength, 0, 1},
        {kOverBody, kHeadLength, 0, 1},
        {valid_size.value(), kOverBody, 0, 1},
        {valid_size.value(), kHeadLength, kOverBody, 1},
        {valid_size.value(), kHeadLength, 0, -1},
    };
    for (const auto& accounting : invalid) {
        const auto previous_size = chain.size;
        if (!chain.size.try_set(accounting.size)) {
            CHECK(accounting.size < 0 || accounting.size > ResponseBodyChain::kMaxBody);
            CHECK_EQ(chain.size.value(), previous_size.value());
            continue;
        }
        head->len = accounting.length;
        head->offset = accounting.offset;
        chain.consume(accounting.request);
        REQUIRE_EQ(chain.head, head);
        CHECK_EQ(chain.tail, tail);
        CHECK_EQ(head->next, tail);
        CHECK_EQ(chain.owner, &pool);
        CHECK_EQ(chain.size, accounting.size);
        CHECK_EQ(head->len, accounting.length);
        CHECK_EQ(head->offset, accounting.offset);
        CHECK_EQ(head->dirty_end, head_dirty);
        CHECK_EQ(pool.in_use(), 2u);
    }

    // A prior node may be consumed before invalid accounting in the next one is discovered.
    REQUIRE(chain.size.try_set((valid_size - range_constant<1>()).value()));
    head->len = kHeadLength;
    head->offset = 0;
    chain.consume(INT64_MAX);
    REQUIRE_EQ(chain.head, tail);
    CHECK_EQ(chain.size, 2);
    CHECK_EQ(tail->offset, 0u);
    CHECK_EQ(tail->len, sizeof(suffix));
    CHECK_EQ(pool.in_use(), 1u);
    chain.release();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(response_body_chain, exhausted_reservation_is_atomic_and_reusable) {
    SlicePool pool;
    constexpr u32 kTestBulk = 4;
    REQUIRE(pool.init(2, 0, SlicePool::kMaxCachedSlices, kTestBulk).has_value());
    // Exercise slice exhaustion alone: take every bulk buffer first.
    u8* bulk[kTestBulk]{};
    for (u8*& b : bulk) REQUIRE((b = pool.alloc_bulk()) != nullptr);
    ResponseBodyChain chain;
    u8 bytes[SlicePool::kSliceSize]{};
    bytes[0] = 91;
    REQUIRE(chain.append(pool, bytes, 1));
    const u8* first = chain.data();
    // Needs two new slices; only one is available. No prefix may be appended.
    CHECK(!chain.append(pool, bytes, ResponseBodyChain::kPayload * 2));
    CHECK_EQ(chain.size, 1u);
    CHECK_EQ(pool.in_use(), 1u);
    CHECK(chain.data() == first);
    CHECK_EQ(chain.data()[0], 91);
    REQUIRE(chain.append(pool, bytes, sizeof(bytes)));
    CHECK_EQ(chain.size, 1u + sizeof(bytes));
    chain.release();
    CHECK_EQ(pool.in_use(), 0u);
    REQUIRE(chain.append(pool, bytes, 1));
    CHECK_EQ(chain.data()[0], 91);
    chain.release();
    for (u8* b : bulk) pool.free(b);
    pool.destroy();
}

TEST(response_body_chain, append_rejects_invalid_sizes_without_mutation) {
    SlicePool pool;
    REQUIRE(pool.init(8).has_value());
    ResponseBodyChain chain;
    const u8 byte = 0x5a;
    REQUIRE(chain.append(pool, &byte, 1));
    auto* const head = chain.head.get();
    auto* const tail = chain.tail;
    const auto available = pool.available();
    auto* const owner = chain.owner;
    const auto tail_len = tail->len;
    const auto tail_dirty = tail->dirty_end;
    const auto chain_tail_dirty = chain.tail_dirty_end;
    const u8 first_byte = chain.data()[0];
    const auto check_unchanged = [&] {
        CHECK_EQ(chain.owner, owner);
        CHECK_EQ(chain.head, head);
        CHECK_EQ(chain.tail, tail);
        CHECK_EQ(chain.tail->len, tail_len);
        CHECK_EQ(chain.tail->dirty_end, tail_dirty);
        CHECK_EQ(chain.tail_dirty_end, chain_tail_dirty);
        CHECK_EQ(pool.available(), available);
        CHECK_EQ(chain.data()[0], first_byte);
    };
    CHECK(chain.append(pool, nullptr, 0));
    CHECK_FALSE(chain.append(pool, nullptr, 1));
    CHECK_FALSE(chain.append(pool, &byte, -1));
    CHECK_FALSE(chain.append(pool, &byte, INT64_MAX));
    CHECK_FALSE(chain.size.try_set(-1));
    CHECK_EQ(chain.size, 1);
    check_unchanged();
    CHECK_FALSE(chain.size.try_set(INT64_MAX));
    CHECK_EQ(chain.size, 1);
    check_unchanged();
    CHECK_EQ(chain.head, head);
    CHECK_EQ(chain.tail, tail);
    CHECK_EQ(chain.size, 1);
    CHECK_EQ(chain.data()[0], byte);
    CHECK_EQ(pool.available(), available);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, append_exact_remaining_and_one_over_is_atomic) {
    SlicePool pool;
    REQUIRE(pool.init(80, 0, SlicePool::kMaxCachedSlices, 8).has_value());
    static u8 body[ResponseBodyChain::kMaxBody];
    __builtin_memset(body, 0x4c, sizeof(body));
    ResponseBodyChain chain;
    REQUIRE(chain.append(pool, body, ResponseBodyChain::kMaxBody - 1));
    REQUIRE(chain.append(pool, body, 1));
    auto* const head = chain.head.get();
    auto* const tail = chain.tail;
    const auto available = pool.available();
    CHECK_EQ(chain.size, ResponseBodyChain::kMaxBody);
    CHECK_FALSE(chain.append(pool, body, 1));
    CHECK_EQ(chain.head, head);
    CHECK_EQ(chain.tail, tail);
    CHECK_EQ(chain.size, ResponseBodyChain::kMaxBody);
    CHECK_EQ(pool.available(), available);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, append_full_tail_advances_to_reserved_node) {
    SlicePool pool;
    REQUIRE(pool.init(4).has_value());
    static u8 body[ResponseBodyChain::kPayload];
    __builtin_memset(body, 0x27, sizeof(body));
    ResponseBodyChain chain;
    REQUIRE(chain.append(pool, body, sizeof(body)));
    auto* const first = chain.tail;
    const u8 suffix[] = {0x31, 0x32};
    REQUIRE(chain.append(pool, suffix, sizeof(suffix)));
    REQUIRE(first != chain.tail);
    CHECK_EQ(first->len, ResponseBodyChain::kPayload);
    CHECK_EQ(chain.tail->len, sizeof(suffix));
    CHECK_EQ(ResponseBodyChain::payload(chain.tail)[0], suffix[0]);
    CHECK_EQ(ResponseBodyChain::payload(chain.tail)[1], suffix[1]);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, direct_dirty_extent_is_zeroed_without_logical_commit) {
    SlicePool pool;
    constexpr u32 kTestBulk = 1;
    REQUIRE(pool.init(2, 0, SlicePool::kMaxCachedSlices, kTestBulk).has_value());
    ResponseBodyChain chain;
    static u8 prefix[ResponseBodyChain::kPayload]{};
    REQUIRE(chain.append(pool, prefix, sizeof(prefix)));
    REQUIRE(chain.reserve_tail(pool));
    auto* node = chain.tail;
    REQUIRE(pool.is_bulk(reinterpret_cast<const u8*>(node)));
    u8* dst = chain.write_ptr(pool);
    constexpr u32 kDirty = 113;
    __builtin_memset(dst, 0xD3, kDirty);
    REQUIRE(chain.record_direct_write(dst, kDirty, pool));
    CHECK_EQ(chain.size, sizeof(prefix));
    CHECK_EQ(chain.tail->len, 0u);
    CHECK_EQ(chain.tail_dirty_end, kDirty);
    chain.release();

    u8* reused = pool.alloc_bulk();
    REQUIRE(reused != nullptr);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ResponseBodyChain::kHeader + kDirty; ++i)
        CHECK_EQ(reused[i.index()], 0u);
    pool.free(reused);
    pool.destroy();
}

TEST(response_body_chain, signed_direct_write_extent_rejects_invalid_lengths_atomically) {
    detail::PhysicalExtent tail = 3;
    detail::PhysicalExtent node = 4;
    CHECK_FALSE(detail::record_direct_write_extent(100, 100, -1, 0, &tail, &node));
    CHECK_FALSE(detail::record_direct_write_extent(100, 100, 16, -1, &tail, &node));
    CHECK_FALSE(detail::record_direct_write_extent(100, 100, 16, INT64_MAX, &tail, &node));
    CHECK_EQ(tail, 3u);
    CHECK_EQ(node, 4u);
    CHECK(detail::record_direct_write_extent(100, 105, 16, 11, &tail, &node));
    CHECK_EQ(tail, 16u);
    CHECK_EQ(node, 16u);
}

TEST(response_body_chain, reserve_tail_rejects_foreign_pool_with_spare_capacity) {
    SlicePool owner;
    SlicePool other;
    REQUIRE(owner.init(4).has_value());
    REQUIRE(other.init(4).has_value());
    ResponseBodyChain chain;
    const u8 byte = 0x5a;
    REQUIRE(chain.append(owner, &byte, 1));
    REQUIRE(chain.write_avail(owner) > 0);
    auto* const tail = chain.tail;
    const auto owner_available = owner.available();
    const auto other_available = other.available();

    CHECK_FALSE(chain.reserve_tail(other));
    CHECK_EQ(chain.owner, &owner);
    CHECK_EQ(chain.head, tail);
    CHECK_EQ(chain.tail, tail);
    CHECK_EQ(chain.size, 1);
    CHECK_EQ(chain.data()[0], byte);
    CHECK_EQ(owner.available(), owner_available);
    CHECK_EQ(other.available(), other_available);
    CHECK(chain.reserve_tail(owner));
    CHECK_EQ(chain.tail, tail);

    chain.release();
    owner.destroy();
    other.destroy();
}

TEST(response_body_chain, invalid_tail_length_has_no_write_capacity) {
    SlicePool pool;
    REQUIRE(pool.init(4).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool));
    const auto capacity = chain.write_avail(pool);
    REQUIRE(capacity > 0);
    auto* const original_tail = chain.tail;
    const auto original_available = pool.available();
    chain.tail->len = UINT32_MAX;
    CHECK_LT(chain.write_avail(pool), 0);
    const u8 byte = 0x5a;
    CHECK_FALSE(chain.append(pool, &byte, 1));
    CHECK_FALSE(chain.reserve_tail(pool));
    CHECK_EQ(chain.tail, original_tail);
    CHECK_EQ(chain.size, 0);
    CHECK_EQ(pool.available(), original_available);
    chain.tail->len = 0;
    CHECK_EQ(chain.write_avail(pool), capacity);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, rejected_direct_write_preserves_logical_and_physical_extents) {
    SlicePool pool;
    REQUIRE(pool.init(4).has_value());
    ResponseBodyChain chain;
    REQUIRE(chain.reserve_tail(pool));
    const u32 kRoom = chain.write_avail(pool);
    u8* first_bytes = chain.write_ptr(pool);
    REQUIRE(chain.commit(kRoom));
    REQUIRE(chain.reserve_tail(pool));
    u8* dst = chain.write_ptr(pool);
    const u32 kCapacity = chain.write_avail(pool);
    REQUIRE(chain.record_direct_write(dst + kCapacity - 2, 1, pool));
    CHECK(!chain.record_direct_write(first_bytes, 1, pool));
    CHECK(!chain.record_direct_write(dst + kCapacity - 1, 2, pool));
    size_t last_byte = 0;
    REQUIRE(!sub_overflow(kCapacity, 1, &last_byte));
    CHECK_EQ(chain.tail_dirty_end, last_byte);
    CHECK_EQ(chain.tail->dirty_end, last_byte);
    CHECK_EQ(chain.size, kRoom);
    CHECK_EQ(chain.tail->len, 0u);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, direct_dirty_extent_resets_when_tail_changes) {
    SlicePool pool;
    REQUIRE(pool.init(4).has_value());
    ResponseBodyChain chain;
    u8 prefix[ResponseBodyChain::kPayload];
    __builtin_memset(prefix, 0x31, sizeof(prefix));
    REQUIRE(chain.reserve_tail(pool));
    u8* dst = chain.write_ptr(pool);
    __builtin_memset(dst, 0xE7, 1);
    REQUIRE(chain.record_direct_write(dst, 1, pool));
    REQUIRE(chain.commit(1));
    REQUIRE(chain.append(pool, prefix, sizeof(prefix) - 1u));
    REQUIRE(chain.append(pool, prefix, 1));
    REQUIRE(chain.tail != nullptr);
    CHECK_EQ(chain.tail->len, 1u);
    CHECK_EQ(chain.tail_dirty_end, 0u);
    chain.release();
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

TEST(response_body_chain, proven_large_body_moves_into_bulk_nodes) {
    SlicePool pool;
    constexpr u32 kTestBulk = 8;
    REQUIRE(pool.init(80, 0, SlicePool::kMaxCachedSlices, kTestBulk).has_value());
    ResponseBodyChain chain;
    static u8 body[ResponseBodyChain::kMaxBody];
    fill_test_body_pattern<13, 97>(body);
    // The first receive fits one slice: it takes an ordinary slice.
    u32 stored = ResponseBodyChain::kPayload;
    REQUIRE(chain.append(pool, body, stored));
    CHECK_FALSE(pool.is_bulk(reinterpret_cast<const u8*>(chain.head.get())));
    CHECK_EQ(chain.front_size(), ResponseBodyChain::kPayload);
    // Once the body outgrew a slice, new nodes are bulk buffers.
    while (stored < sizeof(body)) {
        size_t remaining = 0;
        REQUIRE(!sub_overflow(sizeof(body), stored, &remaining));
        const auto n = remaining < SlicePool::kSliceSize ? remaining : SlicePool::kSliceSize;
        REQUIRE(chain.append(pool, body + stored, n));
        REQUIRE(try_add_to(&stored, n));
    }
    CHECK_EQ(chain.size, ResponseBodyChain::kMaxBody);
    REQUIRE(chain.head->next != nullptr);
    CHECK(pool.is_bulk(reinterpret_cast<const u8*>(chain.head->next.get())));
    CHECK_LT(pool.bulk_available(), kTestBulk);
    CHECK(!chain.append(pool, body, 1));  // the body bound is unchanged
    u32 offset = 0;
    u32 largest_front = 0;
    while (chain.size != 0) {
        const u32 front = chain.front_size();
        if (front > largest_front) largest_front = front;
        CHECK_EQ(__builtin_memcmp(chain.data(), body + offset, front), 0);
        chain.consume(front);
        REQUIRE(try_add_to(&offset, front));
    }
    CHECK_EQ(offset, ResponseBodyChain::kMaxBody);
    CHECK_GT(largest_front, SlicePool::kSliceSize);  // sends leave in bulk steps
    CHECK_EQ(pool.in_use(), 0u);
    CHECK_EQ(pool.bulk_available(), kTestBulk);
    chain.release();
    pool.destroy();
}

TEST(response_body_chain, tls_threshold_keeps_short_bodies_in_slices) {
    SlicePool pool;
    constexpr u32 kTestBulk = 2;
    REQUIRE(pool.init(80, 0, SlicePool::kMaxCachedSlices, kTestBulk).has_value());
    ResponseBodyChain chain;
    static u8 body[ResponseBodyChain::kBulkAfterTls + ResponseBodyChain::kPayload];
    fill_test_body_pattern<7, 131>(body);
    u32 stored = 0;
    while (stored < ResponseBodyChain::kBulkAfterTls) {
        REQUIRE(chain.append(
            pool, body + stored, ResponseBodyChain::kPayload, ResponseBodyChain::kBulkAfterTls));
        REQUIRE(try_add_to(&stored, ResponseBodyChain::kPayload));
    }
    CHECK_EQ(pool.bulk_available(), kTestBulk);  // still all slices
    REQUIRE(chain.append(
        pool, body + stored, ResponseBodyChain::kPayload, ResponseBodyChain::kBulkAfterTls));
    CHECK_EQ(pool.bulk_available(), kTestBulk - 1u);
    CHECK(pool.is_bulk(reinterpret_cast<const u8*>(chain.tail)));
    u32 offset = 0;
    while (chain.size != 0) {
        const u32 front = chain.front_size();
        CHECK_EQ(__builtin_memcmp(chain.data(), body + offset, front), 0);
        chain.consume(front);
        REQUIRE(try_add_to(&offset, front));
    }
    CHECK_EQ(offset, sizeof(body));
    CHECK_EQ(pool.bulk_available(), kTestBulk);
    chain.release();
    pool.destroy();
}

TEST(slab_pool, rejects_misaligned_and_foreign_pointers_before_freeing) {
    using Pool = SlabPool<u64, 4>;
    Pool pool;
    REQUIRE(pool.init().has_value());
    u64* slot = pool.alloc();
    REQUIRE(slot != nullptr);
    CHECK_EQ(pool.index_of(slot), 3u);

    auto* misaligned = reinterpret_cast<u64*>(reinterpret_cast<u8*>(slot) + 1);
    u64 foreign = 0;
    CHECK_EQ(pool.index_of(misaligned), Pool::kInvalidIndex);
    CHECK_EQ(pool.index_of(&foreign), Pool::kInvalidIndex);
    pool.free(misaligned);
    pool.free(&foreign);
    CHECK_EQ(pool.in_use(), 1u);

    pool.free(slot);
    CHECK_EQ(pool.in_use(), 0u);
    pool.destroy();
}

namespace {
struct alignas(64) CacheAlignedValue {
    u64 value;
    explicit CacheAlignedValue(u64 initial = 73) : value(initial) {}
};
struct alignas(256) WideAlignedValue {
    u64 value = 91;
};
}  // namespace

TEST(arena, typed_allocations_honor_overalignment_after_unaligned_payload) {
    MmapArena arena;
    REQUIRE(arena.init(4096).has_value());
    REQUIRE(arena.alloc(8));
    auto* value = arena.alloc_t<CacheAlignedValue>(123);
    REQUIRE(value);
    CHECK_EQ(remainder_const<alignof(CacheAlignedValue)>(reinterpret_cast<uintptr_t>(value)), 0u);
    CHECK_EQ(value->value, 123u);
    REQUIRE(arena.alloc(8));
    auto* values = arena.alloc_array<WideAlignedValue>(3);
    REQUIRE(values);
    CHECK_EQ(remainder_const<alignof(WideAlignedValue)>(reinterpret_cast<uintptr_t>(values)), 0u);
    CHECK_EQ(values[0].value, 91u);
    CHECK_EQ(values[2].value, 91u);
    values[1].value = 117;
    CHECK_EQ(values[0].value, 91u);
    CHECK_EQ(values[1].value, 117u);
    CHECK_EQ(values[2].value, 91u);
    const auto allocated = arena.space_allocated();
    CHECK(arena.alloc_array<WideAlignedValue>(kArenaMaxBytes / sizeof(WideAlignedValue)) ==
          nullptr);
    CHECK_EQ(arena.space_allocated(), allocated);
    arena.destroy();
}

TEST(arena, typed_overalignment_holds_across_block_growth_and_reset) {
    MmapArena arena;
    REQUIRE(arena.init(4096).has_value());
    REQUIRE(arena.alloc(4000));
    const auto allocated = arena.space_allocated();
    auto* value = arena.alloc_t<WideAlignedValue>();
    REQUIRE(value);
    CHECK(arena.space_allocated() > allocated);
    CHECK_EQ(remainder_const<alignof(WideAlignedValue)>(reinterpret_cast<uintptr_t>(value)), 0u);
    CHECK_EQ(value->value, 91u);
    arena.reset();
    auto* again = arena.alloc_t<CacheAlignedValue>();
    REQUIRE(again);
    CHECK_EQ(remainder_const<alignof(CacheAlignedValue)>(reinterpret_cast<uintptr_t>(again)), 0u);
    CHECK_EQ(again->value, 73u);
    arena.destroy();
}

TEST_F(SliceArenaF, typed_overalignment_for_objects_and_arrays) {
    REQUIRE(self.ok);
    REQUIRE(self.a.alloc(8));
    auto* object = self.a.alloc_t<CacheAlignedValue>(19);
    REQUIRE(object);
    CHECK_EQ(remainder_const<alignof(CacheAlignedValue)>(reinterpret_cast<uintptr_t>(object)), 0u);
    CHECK_EQ(object->value, 19u);
    auto* array = self.a.alloc_array<WideAlignedValue>(2);
    REQUIRE(array);
    CHECK_EQ(remainder_const<alignof(WideAlignedValue)>(reinterpret_cast<uintptr_t>(array)), 0u);
    CHECK_EQ(array[0].value, 91u);
    CHECK_EQ(array[1].value, 91u);
}
