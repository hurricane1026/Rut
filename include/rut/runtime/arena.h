#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include <utility>

#include <errno.h>
#include <sys/mman.h>  // mmap, munmap

namespace rut {

// Forward declaration — only needed by SlicePoolBackend.
struct SlicePool;

// ── Block Backends ─────────────────────────────────────────────────
// Arena is parameterized on a backend that controls where blocks come
// from. Two backends:
//   MmapBackend      — mmap/munmap, variable-size blocks. For compiler.
//   SlicePoolBackend — borrows 16KB slices from SlicePool. For runtime hot path.

struct MmapBackend {
    range_int<0> default_block_size = range_int{u32{4096}};
    static_assert(sizeof(decltype(default_block_size)) == sizeof(i64));
    static_assert(alignof(decltype(default_block_size)) == alignof(i64));

private:
    [[nodiscard]] static bool to_native_size(i64 size, size_t* out) {
        return !add_overflow(size, 0, out);
    }

public:
    core::Expected<void, Error> init(u64 block_size) {
        range_int<0> admitted;
        if (!admitted.try_set(block_size < 256 ? u64{256} : block_size)) {
            errno = EOVERFLOW;
            return core::make_unexpected(Error::from_errno(Error::Source::Arena));
        }
        default_block_size = admitted;
        return {};
    }

    // Acquire a block of at least `needed` bytes. Returns raw ptr + actual size.
    // The caller embeds a Block header at the start.
    [[nodiscard]] u8* acquire(i64 needed, i64* out_size) {
        using PageInput = range_int<0, kI64ExclusiveEnd - 4095>;
        PageInput admitted;
        const i64 requested =
            default_block_size.value() > needed ? default_block_size.value() : needed;
        if (needed < 0 || !admitted.try_set(requested)) {
            errno = EOVERFLOW;
            return nullptr;
        }
        constexpr auto kPadding = range_int<4095, 4096>{};
        const auto aligned = (admitted + kPadding).divided_by<4096>().scaled_by<4096>();
        size_t native_size = 0;
        if (!to_native_size(aligned.value(), &native_size)) {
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
        range_int<0> admitted;
        if (!admitted.try_set(needed)) {
            errno = EOVERFLOW;
            return nullptr;
        }
        return acquire(admitted.value(), out_size);
    }

    void release(u8* ptr, i64 size) {
        range_int<0> admitted;
        if (!admitted.try_set(size)) {
            errno = EOVERFLOW;
            return;
        }
        size_t native_size = 0;
        if (!to_native_size(admitted.value(), &native_size)) {
            errno = EOVERFLOW;
            return;
        }
        munmap(ptr, native_size);
    }
};

struct SlicePoolBackend {
    SlicePool* pool = nullptr;

    core::Expected<void, Error> init(SlicePool* p) {
        pool = p;
        return {};
    }

    // Acquire a 16KB slice from the pool. `needed` must fit in one slice.
    [[nodiscard]] u8* acquire(i64 needed, i64* out_size);
    template <typename Size>
        requires(__is_same(Size, u64))
    [[nodiscard]] u8* acquire(Size needed, i64* out_size) {
        range_int<0> admitted;
        if (!admitted.try_set(needed)) return nullptr;
        return acquire(admitted.value(), out_size);
    }
    void release(u8* ptr, i64 size);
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
struct Arena {
    struct Block {
        Block* prev;
        // Published blocks satisfy kHeaderSize <= size and 0 <= used <= size - kHeaderSize.
        range_int<0> size;  // total block size (including this header)
        range_int<0> used;  // payload bytes reserved so far, also the next allocation offset

        static_assert(sizeof(decltype(size)) == sizeof(i64));
        static_assert(alignof(decltype(size)) == alignof(i64));
        static_assert(sizeof(decltype(used)) == sizeof(i64));
        static_assert(alignof(decltype(used)) == alignof(i64));

        static constexpr i64 kHeaderSize = [] {
            constexpr i64 kBlockSize = sizeof(Block);
            static_assert(kBlockSize <= UINT32_MAX);
            return (kBlockSize + 15) / 16 * 16;
        }();
        u8* data() { return reinterpret_cast<u8*>(this) + kHeaderSize; }
        [[nodiscard]] i64 capacity() const { return size.value() - kHeaderSize; }
        [[nodiscard]] i64 remaining() const { return capacity() - used.value(); }
    };

    Block* current = nullptr;
    Backend backend{};
    range_int<0> total_allocated;
    static_assert(sizeof(decltype(total_allocated)) == sizeof(i64));
    static_assert(alignof(decltype(total_allocated)) == alignof(i64));

    // Initialize with backend-specific args (forwarded to Backend::init).
    template <typename... Args>
    core::Expected<void, Error> init(Args&&... args) {
        total_allocated = {};
        current = nullptr;
        auto r = backend.init(std::forward<Args>(args)...);
        if (!r) return r;
        constexpr auto kHeader = range_int<Block::kHeaderSize, Block::kHeaderSize + 1>{};
        current = alloc_block(kHeader, nullptr);
        if (!current) return core::make_unexpected(Error::from_errno(Error::Source::Arena));
        return {};
    }

    // Bump allocate, 8-byte aligned.
    [[nodiscard]] void* alloc(range_int<0> requested_size) {
        AllocationSize size;
        if (!current || !size.try_set(requested_size.value())) return nullptr;
        return alloc_aligned(size);
    }

    [[nodiscard]] void* alloc(i64 requested_size) {
        AllocationSize size;
        if (!current || !size.try_set(requested_size)) return nullptr;
        return alloc_aligned(size);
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
        constexpr auto kBytes = range_int<sizeof(T), sizeof(T) + 1>{};
        void* p = alloc(kBytes);
        if (!p) return nullptr;
        return ::new (p) T(std::forward<Args>(args)...);
    }

    // Array bump alloc, value-initialized via placement new.
    template <typename T>
    [[nodiscard]] T* alloc_array(range_int<0> count) {
        if (count.to_u64() > u64{INT64_MAX} / sizeof(T)) return nullptr;
        i64 bytes = 0;
        constexpr auto kElementSize = range_int<sizeof(T), __int128_t{sizeof(T)} + 1>{};
        if (mul_overflow(count.value(), kElementSize.value(), &bytes)) return nullptr;
        auto* a = reinterpret_cast<T*>(alloc(bytes));
        if (!a) return nullptr;
        T* end = a + count.index();
        for (T* p = a; p != end; ++p) {
            // NOLINTNEXTLINE(bugprone-multi-level-implicit-pointer-conversion)
            void* slot = p;
            ::new (slot) T{};
        }
        return a;
    }

    template <typename T, detail::RangeSetSource Count>
    [[nodiscard]] T* alloc_array(Count count) {
        range_int<0> admitted;
        if (!admitted.try_set(count)) return nullptr;
        return alloc_array<T>(admitted);
    }

    // Free all blocks except first, reset pointer. O(blocks).
    void reset() {
        if (!current) return;
        while (current->prev) {
            Block* prev = current->prev;
            backend.release(reinterpret_cast<u8*>(current), current->size.value());
            current = prev;
        }
        current->used = {};
        // Only the original block remains. Its validated size is the total.
        total_allocated = current->size;
    }

    // Free everything.
    void destroy() {
        while (current) {
            Block* prev = current->prev;
            backend.release(reinterpret_cast<u8*>(current), current->size.value());
            current = prev;
        }
        current = nullptr;
        total_allocated = {};
    }

    // Valid usage is below the allocated total because each block includes a header.
    // The sentinel makes budget checks fail closed when the accounting is invalid.
    static constexpr u64 kInvalidSpaceUsed = UINT64_MAX;

    [[nodiscard]] u64 space_used() const {
        range_int<0> used;
        for (const Block* b = current; b; b = b->prev) {
            if (b->size.value() < Block::kHeaderSize || b->used.value() < 0 ||
                b->used.value() > b->capacity())
                return kInvalidSpaceUsed;
            i64 next_used = 0;
            if (add_overflow(used.value(), b->used.value(), &next_used) || !used.try_set(next_used))
                return kInvalidSpaceUsed;
        }
        return used.to_u64();
    }

    [[nodiscard]] u64 space_allocated() const { return total_allocated.to_u64(); }

private:
    static constexpr i64 kAllocationAlignment = 8;
    using AllocationSize = range_int<0, kI64ExclusiveEnd - (kAllocationAlignment - 1)>;

    [[nodiscard]] void* alloc_aligned(AllocationSize request) {
        constexpr auto kPadding =
            range_int<kAllocationAlignment - 1,
                      kAllocationAlignment>::constant<kAllocationAlignment - 1>();
        const auto padded = request + kPadding;
        const auto kAlignedSize = padded.template divided_by<kAllocationAlignment>()
                                      .template scaled_by<kAllocationAlignment>();
        if (kAlignedSize.value() <= current->remaining()) {
            i64 next_used = 0;
            if (add_overflow(current->used.value(), kAlignedSize.value(), &next_used))
                return nullptr;
            range_int<0> admitted_used;
            if (!admitted_used.try_set(next_used)) return nullptr;
            void* p = current->data() + current->used.index();
            current->used = admitted_used;
            return p;
        }
        i64 needed;
        if (add_overflow(Block::kHeaderSize, kAlignedSize.value(), &needed)) return nullptr;
        range_int<Block::kHeaderSize> block_bytes;
        if (!block_bytes.try_set(needed)) return nullptr;
        // alloc_block releases undersized blocks before returning, so any returned block
        // has at least kAlignedSize bytes of payload.
        Block* b = alloc_block(block_bytes, current);
        if (!b) return nullptr;
        b->used = kAlignedSize;
        current = b;
        return b->data();
    }

    [[nodiscard]] Block* alloc_block(range_int<Block::kHeaderSize> needed, Block* prev) {
        i64 actual_size = 0;
        u8* mem = backend.acquire(needed.value(), &actual_size);
        if (!mem) return nullptr;
        // Every block embeds its header before the payload. A backend that
        // reports a short block or a size outside the signed offset range
        // cannot be used.
        range_int<0> block_size;
        if (!block_size.try_set(actual_size) || block_size.value() < needed.value()) {
            backend.release(mem, actual_size);
            return nullptr;
        }
        i64 next_total = 0;
        range_int<0> admitted_total;
        if (add_overflow(total_allocated.value(), block_size.value(), &next_total) ||
            !admitted_total.try_set(next_total)) {
            backend.release(mem, actual_size);
            return nullptr;
        }
        auto* b = reinterpret_cast<Block*>(mem);
        b->prev = prev;
        b->size = block_size;
        b->used = {};
        total_allocated = admitted_total;
        return b;
    }
};

// ── Type Aliases ───────────────────────────────────────────────────
// MmapArena  — compiler/offline use (mmap-backed, variable-size blocks)
// SliceArena — runtime hot path (SlicePool-backed, 16KB fixed blocks)

using MmapArena = Arena<MmapBackend>;
using SliceArena = Arena<SlicePoolBackend>;

}  // namespace rut
