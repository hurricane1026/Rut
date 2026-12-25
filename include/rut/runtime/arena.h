#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/slice_pool.h"
#include <utility>

#include <errno.h>
#include <sys/mman.h>  // mmap, munmap

namespace rut {

// Arena requests and individual blocks are capped
// at 2^56 bytes, inclusive. This is a project allocation policy, not an OS limit.
inline constexpr auto kArenaByteLimit = range_constant<0x100'0000'0000'0000LL>();
inline constexpr i64 kArenaMaxBytes = kArenaByteLimit.value();
using ArenaBytes = range_int<0, __int128_t{kArenaMaxBytes} + 1>;
static_assert(kArenaMaxBytes % 4096 == 0);

// ── Block Backends ─────────────────────────────────────────────────
// Arena is parameterized on a backend that controls where blocks come
// from. Two backends:
//   MmapBackend      — mmap/munmap, variable-size blocks. For compiler.
//   SlicePoolBackend — borrows 16KB slices from SlicePool. For runtime hot path.

struct MmapBackend {
    ArenaBytes default_block_size = range_int{u32{4096}};
    static_assert(sizeof(decltype(default_block_size)) == sizeof(i64));
    static_assert(alignof(decltype(default_block_size)) == alignof(i64));

    [[nodiscard]] core::Expected<void, Error> init(u64 block_size) {
        constexpr auto kMinBlockSize = range_constant<256>();
        ArenaBytes admitted;
        if (!admitted.try_set(block_size)) {
            errno = EOVERFLOW;
            return core::make_unexpected(Error::from_errno(Error::Source::Arena));
        }
        default_block_size = admitted.max(kMinBlockSize);
        return {};
    }

    template <detail::RangeSetSource Size>
        requires(!__is_same(Size, u64))
    [[nodiscard]] core::Expected<void, Error> init(Size block_size) {
        constexpr auto kMinBlockSize = range_constant<256>();
        ArenaBytes admitted;
        if (!admitted.try_set(block_size)) {
            errno = EOVERFLOW;
            return core::make_unexpected(Error::from_errno(Error::Source::Arena));
        }
        default_block_size = admitted.max(kMinBlockSize);
        return {};
    }

    // Acquire a block of at least `needed` bytes. Returns raw ptr + actual size.
    // The caller embeds a Block header at the start.
    [[nodiscard]] u8* acquire(i64 needed, i64* out_size) {
        ArenaBytes admitted;
        if (!admitted.try_set(needed)) {
            errno = EOVERFLOW;
            return nullptr;
        }
        const auto aligned = align_up<4096>(default_block_size.max(admitted));
        size_t native_size = 0;
        if (!aligned.try_to_unsigned(&native_size)) {
            errno = EOVERFLOW;
            return nullptr;
        }
        void* p =
            mmap(nullptr, native_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return nullptr;
        *out_size = aligned.value();
        return static_cast<u8*>(p);
    }

    template <typename Size>
        requires(__is_same(Size, u64))
    [[nodiscard]] u8* acquire(Size needed, i64* out_size) {
        ArenaBytes admitted;
        if (!admitted.try_set(needed)) {
            errno = EOVERFLOW;
            return nullptr;
        }
        return acquire(admitted.value(), out_size);
    }

    void release(u8* ptr, i64 size) {
        ArenaBytes admitted;
        if (!admitted.try_set(size)) {
            errno = EOVERFLOW;
            return;
        }
        size_t native_size = 0;
        if (!admitted.try_to_unsigned(&native_size)) {
            errno = EOVERFLOW;
            return;
        }
        munmap(ptr, native_size);
    }
};

void clear_sensitive_arena_bytes(void* data, u32 size);

struct SlicePoolBackend {
    SlicePool* pool = nullptr;
    bool sensitive = false;

    core::Expected<void, Error> init(SlicePool* p) {
        pool = p;
        sensitive = false;
        return {};
    }

    // Acquire a pool slice. Bulk blocks are opt-in for request-owned retained
    // outputs; ordinary runtime arenas keep their existing 16KB behavior.
    [[nodiscard]] SliceLease acquire(i64 needed, bool bulk = false);
    template <typename Size>
        requires(__is_same(Size, u64))
    [[nodiscard]] SliceLease acquire(Size needed, bool bulk = false) {
        range_int<0> admitted;
        if (!admitted.try_set(needed)) return SliceLease::empty();
        return acquire(admitted.value(), bulk);
    }
};

// ── Arena<Backend> ─────────────────────────────────────────────────
// Bump allocator with block chaining. Zero stdlib, no malloc, no new.
//
// Pure bump allocation. No destructors, no cleanup, no ownership tracking.
// Objects allocated from Arena must be trivially destructible, or the caller
// is responsible for calling destructors manually before reset/destroy.
//
// Block memory comes from the Backend (mmap or SlicePool).
//
// Usage (runtime):
//   Arena<SlicePoolBackend> arena;
//   arena.init(&shard_pool);
//   auto* hdr = arena.alloc_t<Header>();
//   arena.reset();  // returns extra slices to pool
//
// Usage (compiler):
//   Arena<MmapBackend> arena;
//   arena.init(4096);
//   auto* node = arena.alloc_t<AstNode>();
//   arena.destroy();  // munmap all blocks

template <typename Backend>
struct Arena;

}  // namespace rut

namespace safecpp::detail {

template <typename Backend>
struct RangeProofAccessor<::rut::Arena<Backend>> {
    friend struct ::rut::Arena<Backend>;

private:
    template <typename RangeInt>
    [[nodiscard]] static constexpr RangeInt make(i64 value) {
        return RangeInt(kRangeProof, value);
    }
};

}  // namespace safecpp::detail

namespace rut {

template <typename Backend>
struct Arena {
    struct Block {
        Block* prev;
        // Published blocks satisfy kHeaderSize <= size and 0 <= used <= size - kHeaderSize.
        ArenaBytes size;  // total block size (including this header)
        ArenaBytes used;  // payload bytes reserved so far, also the next allocation offset

        // A pool block owns its slice in the existing alignment padding.
        struct NoSlice {};
        using Storage = decltype([] {
            if constexpr (__is_same(Backend, SlicePoolBackend))
                return SliceSlot::Link<Block>{};
            else
                return NoSlice{};
        }());
        [[no_unique_address]] Storage storage;

        static_assert(sizeof(decltype(size)) == sizeof(i64));
        static_assert(alignof(decltype(size)) == alignof(i64));
        static_assert(sizeof(decltype(used)) == sizeof(i64));
        static_assert(alignof(decltype(used)) == alignof(i64));

        static constexpr i64 kHeaderSize = [] {
            constexpr i64 kBlockSize = sizeof(Block);
            static_assert(kBlockSize <= range_constant<UINT32_MAX>().value());
            return (kBlockSize + 15) / 16 * 16;
        }();
        u8* data() { return reinterpret_cast<u8*>(this) + kHeaderSize; }
        [[nodiscard]] i64 capacity() const {
            constexpr auto kHeader = range_constant<kHeaderSize>();
            return (size - kHeader).value();
        }
        [[nodiscard]] i64 remaining() const {
            constexpr auto kHeader = range_constant<kHeaderSize>();
            return (size - kHeader - used).value();
        }
    };

    static constexpr i64 kMaxPayloadBytes =
        (kArenaByteLimit - range_constant<Block::kHeaderSize>()).value();
    static_assert(Block::kHeaderSize % 8 == 0);

private:
    // Unknown platforms and custom backends keep checked i64 accounting.
    static constexpr bool kBoundedBacking = __is_same(Backend, SlicePoolBackend)
#if (defined(__linux__) || defined(__APPLE__)) && (defined(__x86_64__) || defined(__aarch64__))
                                            || __is_same(Backend, MmapBackend)
#endif
        ;
    using TotalBytes = decltype([] {
        if constexpr (kBoundedBacking)
            return ArenaBytes{};
        else
            return range_int<0>{};
    }());

    // Keep accounting writable only by Arena without changing its standard layout.
    class Accounting {
        friend struct Arena;
        TotalBytes value_;
        [[nodiscard]] Accounting& operator=(const Accounting&) = default;

    public:
        Accounting() = default;
    };
    static_assert(sizeof(Accounting) == sizeof(i64));
    static_assert(alignof(Accounting) == alignof(i64));

public:
    Block* current = nullptr;
    Backend backend{};
    Accounting accounting_;

    // Initialize with backend-specific args (forwarded to Backend::init).
    template <typename... Args>
    core::Expected<void, Error> init(Args&&... args) {
        if constexpr (__is_same(Backend, SlicePoolBackend)) {
            if (current) return core::make_unexpected(Error::make(EBUSY, Error::Source::Arena));
        }
        accounting_.value_ = {};
        current = nullptr;
        auto r = backend.init(std::forward<Args>(args)...);
        if (!r) return r;
        constexpr auto kHeader = range_constant<Block::kHeaderSize>();
        current = alloc_block(kHeader, nullptr);
        if (!current) return core::make_unexpected(Error::from_errno(Error::Source::Arena));
        return {};
    }

    // Bump allocate, 8-byte aligned.
    template <i64 Begin, __int128_t End>
        requires(Begin >= 0)
    [[nodiscard]] void* alloc(range_int<Begin, End> requested_size) {
        if (!current) return nullptr;
        if constexpr (End <= __int128_t{kMaxPayloadBytes} + 1) {
            return alloc_aligned(requested_size);
        } else {
            AllocationSize size;
            if (!size.try_set(requested_size.value())) return nullptr;
            return alloc_aligned(size);
        }
    }

    [[nodiscard]] void* alloc(i64 requested_size) {
        AllocationSize size;
        if (!current || !size.try_set(requested_size)) return nullptr;
        return alloc_aligned(size);
    }

    // Allocate request-owned retained storage, permitting one bulk pool block
    // when the ordinary slice cannot satisfy the request.
    [[nodiscard]] void* alloc_bulk(i64 requested_size)
        requires(__is_same(Backend, SlicePoolBackend))
    {
        AllocationSize size;
        if (!current || !size.try_set(requested_size)) return nullptr;
        return alloc_aligned(size, true);
    }

    template <typename Size>
        requires(__is_same(Size, unsigned long) || __is_same(Size, unsigned long long))
    [[nodiscard]] void* alloc(Size requested_size) {
        AllocationSize size;
        if (!current || !size.try_set(requested_size)) return nullptr;
        return alloc_aligned(size);
    }

    // Typed bump alloc + placement new.
    template <typename T, typename... Args>
    [[nodiscard]] T* alloc_t(Args&&... args) {
        constexpr auto kBytes = range_constant<sizeof(T)>();
        AllocationSize bytes;
        if (!bytes.try_set(kBytes.value())) return nullptr;
        void* p = alloc_typed<T>(bytes);
        if (!p) return nullptr;
        return ::new (p) T(std::forward<Args>(args)...);
    }

    // Array bump alloc, value-initialized via placement new.
    template <typename T, i64 Begin = 0, __int128_t End = kI64ExclusiveEnd>
        requires(Begin >= 0)
    [[nodiscard]] T* alloc_array(range_int<Begin, End> count) {
        constexpr auto kElementSize = range_constant<sizeof(T)>();
        if constexpr (End - 1 <=
                      range_constant<kMaxPayloadBytes / kElementSize.value()>().value()) {
            return alloc_array_aligned<T>(count * kElementSize);
        } else if constexpr (End - 1 <=
                             range_constant<INT64_MAX / kElementSize.value()>().value()) {
            const auto bytes = count * kElementSize;
            AllocationSize admitted;
            if (!admitted.try_set(bytes.value())) return nullptr;
            return alloc_array_aligned<T>(admitted);
        } else {
            return alloc_array<T>(count.value());
        }
    }

    template <typename T, detail::RangeSetSource Count>
    [[nodiscard]] T* alloc_array(Count count) {
        constexpr auto kElementSize = range_constant<sizeof(T)>();
        i64 bytes = 0;
        AllocationSize admitted;
        if (mul_overflow(count, kElementSize.value(), &bytes) || !admitted.try_set(bytes))
            return nullptr;
        return alloc_array_aligned<T>(admitted);
    }

    void mark_sensitive()
        requires(__is_same(Backend, SlicePoolBackend))
    {
        if (current) backend.sensitive = true;
    }

    // Free all blocks except first, reset pointer. O(blocks); releases both
    // ordinary and bulk pool blocks as appropriate.
    void reset() {
        if (!current) {
            if constexpr (__is_same(Backend, SlicePoolBackend)) backend.sensitive = false;
            return;
        }
        while (current->prev) {
            Block* prev = current->prev;
            release_block(current);
            current = prev;
        }
        if constexpr (__is_same(Backend, SlicePoolBackend)) {
            wipe_block(current);
            backend.sensitive = false;
        }
        current->used = {};
        // Only the original block remains. Its validated size is the total.
        accounting_.value_ = current->size;
    }

    // Free everything.
    void destroy() {
        while (current) {
            Block* prev = current->prev;
            release_block(current);
            current = prev;
        }
        current = nullptr;
        accounting_.value_ = {};
        if constexpr (__is_same(Backend, SlicePoolBackend)) backend.sensitive = false;
    }

    // Valid usage is below the allocated total because each block includes a header.
    // The sentinel makes budget checks fail closed when the accounting is invalid.
    static constexpr u64 kInvalidSpaceUsed = UINT64_MAX;

    [[nodiscard]] u64 space_used() const {
        range_int<0> used;
        for (const Block* b = current; b; b = b->prev) {
            ArenaBytes block_size;
            ArenaBytes block_used;
            if (!block_size.try_set(b->size.value()) || !block_used.try_set(b->used.value()) ||
                block_size.value() < Block::kHeaderSize)
                return kInvalidSpaceUsed;
            constexpr auto kHeader = range_constant<Block::kHeaderSize>();
            if (block_used.value() > (block_size - kHeader).value()) return kInvalidSpaceUsed;
            // The number of blocks is not bounded by the size of one block.
            i64 next_used = 0;
            if (add_overflow(used.value(), block_used.value(), &next_used) ||
                !used.try_set(next_used))
                return kInvalidSpaceUsed;
        }
        return used.to_u64();
    }

    [[nodiscard]] u64 space_allocated() const { return accounting_.value_.to_u64(); }

private:
    static constexpr i64 kAllocationAlignment = 8;
    using AllocationSize = range_int<0, __int128_t{kMaxPayloadBytes} + 1>;

    // Typed allocations must also honor over-aligned objects. Keep the ordinary
    // eight-byte allocation path unchanged; reserve bounded padding otherwise.
    template <typename T>
    [[nodiscard]] void* alloc_typed(AllocationSize bytes) {
        if (!current) return nullptr;
        constexpr auto kAlign = range_constant<alignof(T)>();
        if constexpr (kAlign.value() <= kAllocationAlignment) {
            return alloc_aligned(bytes);
        } else {
            static_assert(kAlign.value() <= kMaxPayloadBytes);
            AllocationSize padded;
            if (!padded.try_set((bytes + range_constant<alignof(T) - 1>()).value())) return nullptr;
            auto* base = reinterpret_cast<u8*>(alloc_aligned(padded));
            if (!base) return nullptr;
            const auto remainder = bounded_remainder<alignof(T)>(reinterpret_cast<uintptr_t>(base));
            const auto padding =
                bounded_remainder<alignof(T)>((range_constant<alignof(T)>() - remainder).to_u64());
            return base + padding.index();
        }
    }

    template <typename T>
    [[nodiscard]] T* alloc_array_aligned(AllocationSize bytes) {
        if (!current) return nullptr;
        auto* a = reinterpret_cast<T*>(alloc_typed<T>(bytes));
        if (!a) return nullptr;
        // Every caller supplies the exact, unaligned count * sizeof(T).
        const auto count = bytes.template divided_by<sizeof(T)>();
        T* end = a + count.index();
        for (T* p = a; p != end; ++p) {
            // NOLINTNEXTLINE(bugprone-multi-level-implicit-pointer-conversion)
            void* slot = p;
            ::new (slot) T{};
        }
        return a;
    }

    [[nodiscard]] void* alloc_aligned(AllocationSize request, bool bulk = false) {
        const auto kAlignedSize = align_up<kAllocationAlignment>(request);
        constexpr auto kHeader = range_constant<Block::kHeaderSize>();
        const auto capacity = current->size - kHeader;
        const auto next_used = current->used + kAlignedSize;
        ArenaBytes admitted_used;
        if (admitted_used.try_set_at_most(next_used, capacity)) {
            void* p = current->data() + current->used.index();
            current->used = admitted_used;
            return p;
        }
        const auto block_bytes = kHeader + kAlignedSize;
        // alloc_block releases undersized blocks before returning, so any returned block
        // has at least kAlignedSize bytes of payload.
        Block* b = alloc_block(block_bytes, current, bulk);
        if (!b) return nullptr;
        b->used = kAlignedSize;
        current = b;
        return b->data();
    }

    void wipe_block(Block* block)
        requires(__is_same(Backend, SlicePoolBackend))
    {
        if (!backend.sensitive) return;
        range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1> used;
        if (block->size.value() < Block::kHeaderSize || !used.try_set(block->used.value()) ||
            used.value() > block->capacity())
            RUT_TRAP("invalid sensitive arena block");
        clear_sensitive_arena_bytes(block->data(), used.to<u32>());
    }

    void release_block(Block* block) {
        if constexpr (__is_same(Backend, SlicePoolBackend)) {
            wipe_block(block);
            SliceLease lease = block->storage.take(*backend.pool);
            if (!lease) RUT_TRAP("arena block missing its slice");
            lease.release(*backend.pool);
        } else {
            backend.release(reinterpret_cast<u8*>(block), block->size.value());
        }
    }

    [[nodiscard]] Block* alloc_block(range_int<Block::kHeaderSize> needed,
                                     Block* prev,
                                     bool bulk = false) {
        ArenaBytes block_size;
        Block* b = nullptr;
        if constexpr (__is_same(Backend, SlicePoolBackend)) {
            SliceLease lease = backend.acquire(needed.value(), bulk);
            if (!lease) return nullptr;
            if (!block_size.try_set(lease.capacity()) || block_size.value() < needed.value()) {
                lease.release(*backend.pool);
                return nullptr;
            }
            b = ::new (lease.data()) Block;
            b->storage.store_into_empty(lease.transfer());
        } else {
            i64 actual_size = 0;
            u8* mem = backend.acquire(needed.value(), &actual_size);
            if (!mem) return nullptr;
            if (!block_size.try_set(actual_size) || block_size.value() < needed.value()) {
                backend.release(mem, actual_size);
                return nullptr;
            }
            b = reinterpret_cast<Block*>(mem);
        }
        TotalBytes admitted_total;
        if constexpr (kBoundedBacking) {
            // Live mmap blocks occupy disjoint VA on supported targets (at most
            // 2^56 bytes); a SlicePool has at most UINT32_MAX unique 16 KiB
            // loans plus kMaxBulkSlices bulk loans. This requires exclusive
            // ownership: callers must not
            // copy an active Arena, modify block links/sizes, or release its
            // backing blocks independently while they are live.
            const auto next_total = accounting_.value_ + block_size;
            admitted_total = safecpp::detail::RangeProofAccessor<Arena>::template make<ArenaBytes>(
                next_total.value());
        } else {
            i64 next_total = 0;
            if (add_overflow(accounting_.value_.value(), block_size.value(), &next_total) ||
                !admitted_total.try_set(next_total)) {
                backend.release(reinterpret_cast<u8*>(b), block_size.value());
                return nullptr;
            }
        }
        b->prev = prev;
        b->size = block_size;
        b->used = {};
        accounting_.value_ = admitted_total;
        return b;
    }
};

// ── Type Aliases ───────────────────────────────────────────────────
// MmapArena  — compiler/offline use (mmap-backed, variable-size blocks)
// SliceArena — runtime hot path (SlicePool-backed, 16KB blocks and opt-in bulk blocks)

using MmapArena = Arena<MmapBackend>;
using SliceArena = Arena<SlicePoolBackend>;
static_assert(SliceArena::Block::kHeaderSize == 32);

}  // namespace rut
