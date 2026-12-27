#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/slice_lease.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/mman.h>

namespace rut {

// SlicePool — fixed-size (16KB) memory slice allocator with lazy commit.
//
// Per-shard pool of 16KB slices for network I/O buffers. Free/unaccepted slots
// hold no slices and the pool retains only a bounded idle working set. Every
// event loop (io_uring, epoll, kqueue) binds a live connection's receive and send
// slices at accept and keeps them until close, so a live idle connection keeps two
// slices bound (virtual reservation; physical pages only once touched). The
// io_uring loop returns the dirty pages of connections idle for ~5 s or more
// without unbinding anything: it validates each bound slice with
// bound_slice_valid() and releases the batch with process_madvise(MADV_DONTNEED)
// (IoUringEventLoop::sweep_idle_trim).
//
// Memory strategy: reserve full VA range upfront (PROT_NONE — no physical
// pages), then mprotect slices to PROT_READ|PROT_WRITE on first use. This
// gives O(1) alloc, stable base pointer (no mremap), and physical memory
// proportional to active connections plus a bounded cache of returned slices.
//
// On Linux, PROT_NONE pages consume virtual address space but zero RSS and
// don't count against overcommit. VA is abundant on 64-bit (256TB).
//
// Usage:
//   SlicePool pool;
//   auto rc = pool.init(32768);  // max 32768 slices, ~0 RSS until used
//   u8* buf = pool.alloc();      // commits pages on first use
//   pool.free(buf);
//   pool.destroy();

struct SlicePool {
    struct PublishedBulk {
        SliceSlot storage;
        i64 generation;
    };
    using BulkHandle = PoolHandle<PublishedBulk>;

    static u32 parse_study_bulk_cache_limit(const char* value) {
        if (value == nullptr) return 64u;
        size_t raw_len = 0;
        range_int<0, 32> remaining;
        if (!::safecpp::bounded_strlen(value, 32, &raw_len) || !remaining.try_set(raw_len))
            return 64u;
        const char* cursor = value;
        while (remaining > 0 && (*cursor == ' ' || *cursor == '\t' || *cursor == '\n' ||
                                 *cursor == '\r' || *cursor == '\v' || *cursor == '\f')) {
            ++cursor;
            if (!remaining.try_set((remaining - range_constant<1>()).value())) return 64u;
        }
        if (remaining > 0 && *cursor == '+') {
            ++cursor;
            if (!remaining.try_set((remaining - range_constant<1>()).value())) return 64u;
        }
        while (remaining > 1 && *cursor == '0') {
            ++cursor;
            if (!remaining.try_set((remaining - range_constant<1>()).value())) return 64u;
        }
        if (remaining != 2) return 64u;
        if (cursor[0] == '3' && cursor[1] == '2') return 128u;
        if (cursor[0] == '6' && cursor[1] == '4') return 256u;
        return 64u;
    }
    u32 study_bulk_cache_limit = parse_study_bulk_cache_limit(::getenv("RUT_STUDY_BULK_CACHE_MIB"));
    bool study_adaptive_cache = ::getenv("RUT_STUDY_ADAPTIVE_CACHE") != nullptr;
    bool study_bulk_burst = false;
    u32 study_bulk_borrowed = 0;
    u32 study_bulk_peak_borrowed = 0;
    u32 study_bulk_peak_cached = 0;
    bool study_body_pool_reuse = ::getenv("RUT_STUDY_BODY_POOL_REUSE") != nullptr;
    u64 study_body_bulk_clear_bytes = 0;
    static constexpr u32 kSliceSize = 16384;      // 16KB per slice
    static constexpr u32 kMaxCachedSlices = 256;  // At most 4 MiB idle retention per pool.
    // A buffered response keeps its header/prefix slice separately and stores
    // the remaining bounded body in whole SlicePool nodes. Keep this reserve
    // with the pool sizing contract so every backend accounts for it equally.
    static constexpr u64 kMaxBufferedResponseBody = 1ull << 20u;
    static constexpr size_t kResponseBodyOverhead = sizeof(void*) + 3 * sizeof(u32);
    static constexpr u32 kResponseBodyPayload =
        (range_int<kSliceSize, __int128_t{kSliceSize} + 1>{} -
         range_int<kResponseBodyOverhead, __int128_t{kResponseBodyOverhead} + 1>{})
            .to<u32>();
    static constexpr u32 kMaxBufferedResponseSlices =
        (range_constant<kMaxBufferedResponseBody>() +
         range_int<__int128_t{kResponseBodyPayload} - 1, kResponseBodyPayload>{})
            .divided_by<kResponseBodyPayload>()
            .to<u32>();
    static constexpr u32 kOrdinarySlicesPerConnection = 6;
    static constexpr u32 kSlicesPerConnection =
        (range_int<kOrdinarySlicesPerConnection, __int128_t{kOrdinarySlicesPerConnection} + 1>{} +
         range_int<kMaxBufferedResponseSlices, __int128_t{kMaxBufferedResponseSlices} + 1>{})
            .to<u32>();

    // Bulk relay buffers: large buffers a connection borrows only while it
    // relays a large proxied body, so the body moves in 256 KiB steps.
    // Reserved per connection (like the ordinary/response-chain slices
    // above) rather than as one pool-wide fixed set, bounded by a hard cap.
    // Separate VA region, faulted in on first use; free() routes a bulk
    // pointer here by address, so release sites need not know which kind
    // they hold. Exhaustion is not an error: callers keep slices.
    static constexpr u32 kBulkSliceSize = 256 * 1024;
    // Large WebSocket sessions can own four message/output buffers and two codecs.
    static constexpr u32 kBulkPerConnection = 6;
    static constexpr u32 kMaxBulkSlices = 4096;  // hard cap: 1 GiB VA per pool
    // Returned bulk buffers kept resident for reuse: at most 16 MiB of idle
    // retention per pool, the size of the former fixed bulk set. Returns past
    // this are discarded (MADV_DONTNEED), so a burst that touched many bulk
    // buffers does not keep their pages resident afterwards.
    static constexpr u32 kMaxCachedBulk = 64;

    [[nodiscard]] static constexpr i64 capacity_for_connections(i64 connections) {
        range_int<0, UINT32_MAX + 1LL> count;
        if (!count.try_set(connections) ||
            count.value() > range_constant<UINT32_MAX / kSlicesPerConnection>().value())
            return 0;
        return count.scaled_by<kSlicesPerConnection>().value();
    }

    // Reserve bulk buffers per connection, capped at the pool's physical limit.
    [[nodiscard]] static constexpr i64 bulk_capacity_for_connections(i64 connections) {
        range_int<0, UINT32_MAX + 1LL> count;
        if (!count.try_set(connections)) return 0;
        return count.scaled_by<kBulkPerConnection>().min(range_constant<kMaxBulkSlices>()).value();
    }

    u8* base = nullptr;                      // mmap'd region: max_count * kSliceSize bytes
    using PackedSliceIndex = u32;            // RUT_32BIT: ABI packed free-list index.
    PackedSliceIndex* free_stack = nullptr;  // mmap'd: free slice indices
    u8* in_use_map = nullptr;                // mmap'd: 1 byte per slice (0=free, 1=in-use)
    u32 free_top = 0;
    // Cached indices occupy the top cached_count entries of free_stack.
    // Untouched/discarded indices remain below them, so reuse prefers hot pages.
    u32 cached_count = 0;
    u32 cache_limit = 0;
    u32 count = 0;       // currently committed slices
    u32 max_count = 0;   // maximum slices (VA reserved at init)
    u64 base_size = 0;   // size of mmap'd base region
    u64 stack_size = 0;  // size of mmap'd free_stack region
    u64 map_size = 0;    // size of mmap'd in_use_map

    // bulk_free/bulk_in_use are small (bulk_max_count-proportional) and
    // mmap'd eagerly at init, like free_stack/in_use_map above. bulk_base —
    // the actual buffer data, up to kMaxBulkSlices * kBulkSliceSize — is
    // mapped MAP_NORESERVE and only faulted in as buffers are actually
    // written to, so idle/unused bulk capacity costs no physical memory.
    // Mapped on the first alloc_bulk(): pools that never relay a large body
    // (and init's allocation sequence) are unaffected. A failed map is sticky.
    u8* bulk_base = nullptr;                // bulk_max_count * kBulkSliceSize bytes, or null
    PackedSliceIndex* bulk_free = nullptr;  // mmap'd: free bulk-buffer indices
    u64* bulk_in_use = nullptr;  // mmap'd bitmap: bit i set while bulk buffer i is borrowed
    u32 bulk_free_top = 0;
    // Like cached_count: the top bulk_cached_count entries of bulk_free are
    // resident buffers; ordinary loans scrub any deferred body bytes.
    // Discarded/untouched indices sit below them.
    u32 bulk_cached_count = 0;
    u32 bulk_max_count = 0;    // bulk buffers reserved for this pool (set at init)
    u64 bulk_base_size = 0;    // size of mmap'd bulk_base region
    u64 bulk_free_size = 0;    // size of mmap'd bulk_free region
    u64 bulk_in_use_size = 0;  // size of mmap'd bulk_in_use region
    bool bulk_map_failed = false;

    // Number of slices to commit per growth step.
    // 256 slices × 16KB = 4MB per step — small enough to avoid waste,
    // large enough to amortize mprotect syscall overhead.
    static constexpr u32 kGrowStep = 256;

    // Initialize pool with max capacity `n`. Reserves VA but only commits
    // `prealloc` slices upfront (0 = fully lazy). Free-stack and in-use
    // map (small: n * 4 + n bytes) are committed immediately.
    // cache_slices may lower/disable the cache; the hard bound is unchanged.
    // bulk_capacity reserves VA for that many bulk buffers (see
    // bulk_capacity_for_connections); 0 (the default) means this pool never
    // hands out a bulk buffer — alloc_bulk() always returns null.
    [[nodiscard]] core::Expected<void, Error> init(i64 requested_count,
                                                   i64 requested_prealloc = 0,
                                                   i64 requested_cache = kMaxCachedSlices,
                                                   i64 requested_bulk = 0) {
        range_int<0, UINT32_MAX + 1LL> count_arg, prealloc_arg, cache_arg, bulk_arg;
        if (!count_arg.try_set(requested_count) || !prealloc_arg.try_set(requested_prealloc) ||
            !cache_arg.try_set(requested_cache) || !bulk_arg.try_set(requested_bulk))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::SlicePool));
        const auto n = count_arg.to<decltype(count)>();
        auto prealloc = prealloc_arg.to<decltype(count)>();
        const auto cache_slices = cache_arg.to<decltype(count)>();
        const auto bulk_capacity = bulk_arg.to<decltype(count)>();
        cache_limit = cache_slices < kMaxCachedSlices ? cache_slices : kMaxCachedSlices;
        if (cache_limit > n) cache_limit = n;
        cached_count = 0;
        max_count = n;
        count = 0;
        free_top = 0;
        bulk_max_count = bulk_capacity > kMaxBulkSlices ? kMaxBulkSlices : bulk_capacity;
        study_bulk_burst = false;
        study_bulk_borrowed = study_bulk_peak_borrowed = study_bulk_peak_cached = 0;

        // Reserve VA for slice data — PROT_NONE, no physical pages
        base_size = range_int{n}.scaled_by<kSliceSize>().to_u64();
        void* data_mem = mmap(nullptr, base_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (data_mem == MAP_FAILED) {
            return core::make_unexpected(Error::from_errno(Error::Source::SlicePool));
        }
        base = static_cast<u8*>(data_mem);

        // Commit free stack (small: n * 4 bytes ≈ 128KB for 32K slices)
        stack_size = range_int{n}.scaled_by<sizeof(*free_stack)>().to_u64();
        void* stack_mem =
            mmap(nullptr, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stack_mem == MAP_FAILED) {
            munmap(base, base_size);
            base = nullptr;
            return core::make_unexpected(Error::from_errno(Error::Source::SlicePool));
        }
        free_stack = static_cast<u32*>(stack_mem);

        // Commit in-use tracking map (n bytes ≈ 32KB for 32K slices)
        map_size = range_int{n}.to_u64();
        void* map_mem =
            mmap(nullptr, map_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map_mem == MAP_FAILED) {
            auto err = Error::from_errno(Error::Source::SlicePool);
            munmap(free_stack, stack_size);
            free_stack = nullptr;
            munmap(base, base_size);
            base = nullptr;
            return core::make_unexpected(err);
        }
        in_use_map = static_cast<u8*>(map_mem);

        // Bulk index/bitmap bookkeeping is small (bulk_max_count-proportional)
        // and committed eagerly, like free_stack/in_use_map above. The bulk
        // data region itself (bulk_base) stays lazy — mapped on first use.
        if (bulk_max_count > 0) {
            bulk_free_size = range_int{bulk_max_count}.scaled_by<sizeof(*bulk_free)>().to_u64();
            void* bulk_free_mem = mmap(nullptr,
                                       bulk_free_size,
                                       PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS,
                                       -1,
                                       0);
            if (bulk_free_mem == MAP_FAILED) {
                auto err = Error::from_errno(Error::Source::SlicePool);
                munmap(in_use_map, map_size);
                in_use_map = nullptr;
                munmap(free_stack, stack_size);
                free_stack = nullptr;
                munmap(base, base_size);
                base = nullptr;
                return core::make_unexpected(err);
            }
            bulk_free = static_cast<u32*>(bulk_free_mem);

            const auto words = (range_int{bulk_max_count} + range_int<63, 64>{}).divided_by<64>();
            bulk_in_use_size = words.scaled_by<sizeof(*bulk_in_use)>().to_u64();
            void* bulk_in_use_mem = mmap(nullptr,
                                         bulk_in_use_size,
                                         PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS,
                                         -1,
                                         0);
            if (bulk_in_use_mem == MAP_FAILED) {
                auto err = Error::from_errno(Error::Source::SlicePool);
                munmap(bulk_free, bulk_free_size);
                bulk_free = nullptr;
                munmap(in_use_map, map_size);
                in_use_map = nullptr;
                munmap(free_stack, stack_size);
                free_stack = nullptr;
                munmap(base, base_size);
                base = nullptr;
                return core::make_unexpected(err);
            }
            bulk_in_use = static_cast<u64*>(bulk_in_use_mem);
            auto slots = published_.init(bulk_max_count);
            if (!slots) {
                destroy();
                return core::make_unexpected(slots.error());
            }
        }

        // Pre-commit requested slices (0 = fully lazy).
        if (prealloc > 0) {
            if (prealloc > n) prealloc = n;
            // Round up to kGrowStep for mprotect alignment.
            const auto steps =
                (range_int{prealloc} + range_int<__int128_t{kGrowStep} - 1, kGrowStep>{})
                    .divided_by<kGrowStep>();
            for (::safecpp::range_int<0> s; s < steps.value() && count < max_count; ++s) {
                if (!grow()) {
                    destroy();
                    return core::make_unexpected(Error::from_errno(Error::Source::SlicePool));
                }
            }
        }

        return {};
    }

    // Allocate one 16KB slice as a compile-time linear SliceLease.
    [[nodiscard]] SliceLease alloc_lease() {
        u8* ptr = alloc();
        constexpr i64 kCap = kSliceSize;
        constexpr i64 kZero = 0;
        return SliceLease{ptr, ptr != nullptr ? kCap : kZero};
    }

    // Borrow one 256KB bulk relay buffer as a compile-time linear SliceLease.
    [[nodiscard]] SliceLease alloc_bulk_lease() {
        u8* ptr = alloc_bulk();
        constexpr i64 kCap = kBulkSliceSize;
        constexpr i64 kZero = 0;
        return SliceLease{ptr, ptr != nullptr ? kCap : kZero};
    }

    // Borrow one 256KB bulk overwrite buffer as a compile-time linear SliceLease.
    [[nodiscard]] SliceLease alloc_bulk_overwrite_lease() {
        u8* ptr = alloc_bulk_for_overwrite();
        constexpr i64 kCap = kBulkSliceSize;
        constexpr i64 kZero = 0;
        return SliceLease{ptr, ptr != nullptr ? kCap : kZero};
    }

    // Allocate one 16KB slice. Grows committed region if empty.
    // Returns pointer to slice, or nullptr if at max capacity.
    u8* alloc() {
        if (free_top == 0 && !grow()) return nullptr;
        const auto committed = range_int{count};
        const auto position = range_int{free_top} - range_constant<1>();
        if (position < 0 || position >= committed.value())
            RUT_TRAP("SlicePool free count exceeds committed slices");
        const SliceIndex remaining = position.max(range_constant<0>());
        free_top = remaining.to<decltype(free_top)>();
        const auto entry = range_int{free_stack[remaining.index()]};
        if (entry >= committed.value()) RUT_TRAP("SlicePool invalid free index");
        const SliceIndex idx = entry.min(range_constant<UINT32_MAX - 1LL>());
        u8* ptr = base + idx.scaled_by<kSliceSize>().index();
        if (cached_count != 0)
            cached_count = decrement_count(range_int{cached_count}).to<decltype(cached_count)>();
        if (in_use_map) in_use_map[idx.index()] = 1;
        return ptr;
    }

    // Borrow one bulk relay buffer, or null when none is available (including
    // when this pool was init'd with bulk_capacity == 0).
    u8* alloc_bulk() { return alloc_bulk_impl(nullptr); }

    [[nodiscard]] u32 bulk_buffer_size() const { return kBulkSliceSize; }

    // Receive borrowers expose only bytes committed by recv. A normal bulk
    // borrower still clears all deferred bytes before exposing this storage.
    u8* alloc_bulk_for_overwrite() {
        BulkDirtyLength previous_dirty;
        return alloc_bulk_impl(&previous_dirty);
    }

    // All send/recv owners must retire before returning this buffer.
    void free_bulk_after_overwrite(u8* ptr) {
        if (is_bulk(ptr))
            free_bulk(ptr, kBulkSliceSize, true);
        else
            free(ptr);
    }

    [[nodiscard]] bool is_bulk(const u8* ptr) const {
        if (bulk_base == nullptr || ptr == nullptr) return false;
        uintptr_t offset;
        if (sub_overflow(
                reinterpret_cast<uintptr_t>(ptr), reinterpret_cast<uintptr_t>(bulk_base), &offset))
            return false;
        return offset < range_int{bulk_max_count}.scaled_by<kBulkSliceSize>().to_u64();
    }

    // Byte capacity of a buffer handed out by alloc() or alloc_bulk().
    [[nodiscard]] u32 capacity_of(const u8* ptr) const {
        return is_bulk(ptr) ? kBulkSliceSize : kSliceSize;
    }

    u32 bulk_available() const {
        if (bulk_base != nullptr) return bulk_free_top;
        return bulk_map_failed ? 0 : bulk_max_count;
    }

    // Free a slice back to the pool. ptr must have been returned by alloc()
    // or alloc_bulk(). Retain a bounded working set; discard excess pages after
    // traffic spikes. Only call once all asynchronous users have retired.
    void free(u8* ptr) {
        if (is_bulk(ptr)) {
            free_bulk(ptr, kBulkSliceSize);
            return;
        }
        if (!free_stack || free_top >= max_count) return;
        SliceIndex idx;
        if (!try_slice_index<kSliceSize>(base, count, ptr, &idx)) return;
        if (in_use_map && !in_use_map[idx.index()]) return;  // double-free detection
        if (in_use_map) in_use_map[idx.index()] = 0;
        if (cached_count < cache_limit) {
            // Preserve zero-filled reuse and clear the previous owner's bytes
            // even while the slice is idle, including bytes beyond buffer length.
            __builtin_memset(ptr, 0, kSliceSize);
            const auto next = increment_count(range_int{free_top}, range_int{count});
            const auto next_cached =
                increment_count(range_int{cached_count}, range_int{cache_limit});
            free_stack[(next - range_constant<1>()).index()] = idx.to<PackedSliceIndex>();
            free_top = next.to<decltype(free_top)>();
            cached_count = next_cached.to<decltype(cached_count)>();
            return;
        }
        // A discarded slice must not expose the previous owner's bytes either.
#ifdef __linux__
        // Private anonymous pages read back zero-filled after MADV_DONTNEED.
        if (madvise(ptr, kSliceSize, MADV_DONTNEED) != 0) __builtin_memset(ptr, 0, kSliceSize);
#else
        // Elsewhere (macOS) MADV_DONTNEED may keep the page contents.
        __builtin_memset(ptr, 0, kSliceSize);
#endif
        // Insert below the cached suffix in O(1). Pushing discarded slices on
        // top would strand the cache after a burst and keep faulting cold pages.
        SliceIndex boundary;
        if (!boundary.try_set((range_int{free_top} - range_int{cached_count}).value()))
            RUT_TRAP("SlicePool cached count exceeds free count");
        const auto next = increment_count(range_int{free_top}, range_int{count});
        if (cached_count != 0)
            free_stack[(next - range_constant<1>()).index()] = free_stack[boundary.index()];
        free_stack[boundary.index()] = idx.to<PackedSliceIndex>();
        free_top = next.to<decltype(free_top)>();
    }

    // True iff `ptr` is a slice of this pool that is currently BOUND (handed out
    // by alloc(), not yet free()d): slice-aligned, inside the ordinary slice area,
    // marked in use, not a bulk buffer. On true the whole kSliceSize range at `ptr`
    // is the caller's to release (see below). Always false off Linux, where
    // MADV_DONTNEED need not zero the pages. Pure check; touches nothing.
    [[nodiscard]] bool bound_slice_valid([[maybe_unused]] const u8* ptr) const {
#ifdef __linux__
        SliceIndex idx;
        return in_use_map && !is_bulk(ptr) && try_slice_index<kSliceSize>(base, count, ptr, &idx) &&
               in_use_map[idx.index()];
#else
        return false;
#endif
    }

    // Releasing a bound slice's physical pages (keeping it bound: pointer, capacity
    // and in_use_map entry untouched, next access re-faults zero pages) is the
    // caller's job once bound_slice_valid() holds, and only for a holder that knows
    // the bytes are dead and that no asynchronous reader/writer (an in-flight send
    // or recv targeting it) remains -- the pool can check neither. It never touches
    // free_stack/cached_count, so the free path's zero-fill invariant holds: a
    // released slice is all-zero exactly like a freshly returned one.
    // IoUringEventLoop batches such ranges with process_madvise.

    // free() for a caller that knows nothing past the first `written` bytes
    // was ever written since the buffer was handed out. A bulk buffer then
    // re-zeroes only that prefix (the rest is still zero), which keeps a
    // mostly-empty 256 KiB node from costing a full-buffer memset. Slices
    // keep free()'s behavior.
    void free_written(u8* ptr, i64 written) {
        if (is_bulk(ptr)) {
            free_bulk(ptr, written);
            return;
        }
        free(ptr);
    }

    // Number of available (free) slices.
    u32 available() const { return free_top; }

    // Number of in-use slices.
    [[nodiscard]] u32 in_use() const {
        return (range_int{count} - range_int{free_top}).max(range_int<0, 1>{}).to<u32>();
    }

    // Release all mmap'd memory.
    void destroy() {
        published_.destroy();
        if (bulk_base) {
            munmap(bulk_base, range_int{bulk_max_count}.scaled_by<kBulkSliceSize>().to_u64());
            bulk_base = nullptr;
        }
        if (bulk_free) {
            munmap(bulk_free, bulk_free_size);
            bulk_free = nullptr;
        }
        if (bulk_in_use) {
            munmap(bulk_in_use, bulk_in_use_size);
            bulk_in_use = nullptr;
        }
        bulk_free_top = 0;
        bulk_cached_count = 0;
        bulk_max_count = 0;
        bulk_map_failed = false;
        if (in_use_map) {
            munmap(in_use_map, map_size);
            in_use_map = nullptr;
        }
        if (free_stack) {
            munmap(free_stack, stack_size);
            free_stack = nullptr;
        }
        if (base) {
            munmap(base, base_size);
            base = nullptr;
        }
        free_top = 0;
        cached_count = 0;
        cache_limit = 0;
        count = 0;
        max_count = 0;
    }

    // Study-only bounded idle maintenance: only free cached slots are touched,
    // and an active bulk loan prevents shrink. Eight slots = 2 MiB per tick.
    void study_trim_bulk_idle_cache() {
        if (!study_adaptive_cache || study_bulk_borrowed != 0) return;
        for (range_int<0, 9> n; n != 8 && bulk_cached_count > study_bulk_cache_limit; ++n) {
            const auto capacity = range_int{bulk_max_count};
            BulkCount free;
            if (!free.try_set(bulk_free_top) || free > capacity.value())
                RUT_TRAP("SlicePool bulk free count exceeds capacity");
            const auto cached = range_int{bulk_cached_count}.max(range_constant<1>());
            BulkSlot position;
            if (!position.try_set((free - cached).value()))
                RUT_TRAP("SlicePool cached bulk count exceeds free count");
            BulkSlot idx;
            if (!idx.try_set(bulk_free[position.index()] & ~kDeferredBodyClear) ||
                idx >= capacity.value())
                RUT_TRAP("SlicePool free bulk slot exceeds capacity");
            u8* ptr = bulk_base + idx.scaled_by<kBulkSliceSize>().index();
#ifdef __linux__
            if (madvise(ptr, kBulkSliceSize, MADV_DONTNEED) != 0)
                clear_bulk_bytes(ptr, kBulkSliceSize);
#else
            clear_bulk_bytes(ptr, kBulkSliceSize);
#endif
            bulk_free[position.index()] = idx.to<PackedSliceIndex>();
            bulk_cached_count = (cached - range_constant<1>()).to<decltype(bulk_cached_count)>();
        }
        if (bulk_cached_count <= study_bulk_cache_limit) study_bulk_burst = false;
    }

    // A published slice has one pool-owned lease and may be referenced by both
    // ends of a proxy stream. Taking the lease invalidates every handle first.
    [[nodiscard]] BulkHandle alloc_published_bulk() {
        SliceLease lease = alloc_bulk_lease();
        if (!lease) return {};
        SliceIndex index;
        i64 generation = 0;
        if (!try_slice_index<kBulkSliceSize>(bulk_base, bulk_max_count, lease.data(), &index) ||
            !advance_pool_generation(&next_generation_, &generation)) {
            lease.release(*this);
            return {};
        }
        auto& entry = published_.data()[index.index()];
        entry.storage.store_into_empty(lease.transfer());
        entry.generation = generation;
        return {index.value(), generation};
    }

    [[nodiscard]] const SliceSlot* resolve_bulk(BulkHandle handle) const RUT_LIFETIMEBOUND {
        if (!handle || handle.index >= range_int{published_.size()}.value()) return nullptr;
        const auto& entry = published_.data()[handle.index];
        return entry.generation == handle.gen && entry.storage ? &entry.storage : nullptr;
    }

    [[nodiscard]] SliceLease take_bulk(BulkHandle handle) {
        if (!resolve_bulk(handle)) return SliceLease{nullptr, 0};
        return published_.data()[handle.index].storage.take();
    }

private:
    MappedArray<PublishedBulk> published_;
    i64 next_generation_ = 0;  // Preserve across destroy/init on the same pool.

    friend struct ResponseBodyChain;
    // A cached body slot may retain bytes outside its next logical prefix.
    // This tag is private to the chain; ordinary bulk loans scrub it first.
    static constexpr u64 kDeferredBodyClear = u64{1} << 31u;
    static_assert(kMaxBulkSlices < kDeferredBodyClear);

    using SliceCount = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using PositiveSliceCount = range_int<1, __int128_t{UINT32_MAX} + 1>;
    using SliceIndex = range_int<0, UINT32_MAX>;
    using BulkSlot = range_int<0, kMaxBulkSlices>;
    using BulkCount = range_int<1, __int128_t{kMaxBulkSlices} + 1>;

    [[nodiscard]] static PositiveSliceCount increment_count(SliceCount current,
                                                            SliceCount capacity) {
        PositiveSliceCount next;
        if (!next.try_set_at_most(current + range_constant<1>(), capacity))
            RUT_TRAP("SlicePool count exceeds capacity");
        return next;
    }

    [[nodiscard]] static SliceIndex decrement_count(SliceCount current) {
        if (current == 0) RUT_TRAP("SlicePool count underflow");
        return current.max(range_constant<1>()) - range_constant<1>();
    }

    template <i64 SliceBytes, typename Slot>
        requires(SliceBytes >= 2)
    [[nodiscard]] static bool try_slice_index(const u8* region,
                                              i64 slices,
                                              const u8* ptr,
                                              Slot* out) {
        if (region == nullptr || ptr == nullptr) return false;
        uintptr_t distance;
        if (sub_overflow(
                reinterpret_cast<uintptr_t>(ptr), reinterpret_cast<uintptr_t>(region), &distance) ||
            remainder_const<SliceBytes>(distance) != 0)
            return false;
        const auto index = bounded_quotient<SliceBytes>(distance);
        return index.value() < slices && out->try_set(index.value());
    }

    using BulkDirtyLength = range_int<0, range_constant<kBulkSliceSize>().value() + 1>;

    void clear_bulk_bytes(u8* ptr, i64 dirty) {
        BulkDirtyLength length;
        if (!length.try_set(dirty)) length = range_constant<kBulkSliceSize>();
        // This diagnostic counter stops counting once full.
        if (!try_add_to(&study_body_bulk_clear_bytes, length.to_u64()))
            study_body_bulk_clear_bytes = UINT64_MAX;
        __builtin_memset(ptr, 0, length.to_u64());
    }

    [[nodiscard]] u8* alloc_bulk_impl(BulkDirtyLength* previous_dirty) {
        if (bulk_max_count == 0) return nullptr;
        if (bulk_base == nullptr && !map_bulk()) return nullptr;
        if (bulk_free_top == 0) return nullptr;
        const auto capacity = range_int{bulk_max_count};
        BulkCount free;
        if (!free.try_set(bulk_free_top) || free > capacity.value())
            RUT_TRAP("SlicePool bulk free count exceeds capacity");
        const auto remaining = free - range_constant<1>();
        bulk_free_top = remaining.to<decltype(bulk_free_top)>();
        const auto entry = bulk_free[remaining.index()];
        BulkSlot idx;
        if (!idx.try_set(entry & ~kDeferredBodyClear) || idx >= capacity.value())
            RUT_TRAP("SlicePool free bulk slot exceeds capacity");
        if (bulk_cached_count != 0)
            bulk_cached_count =
                decrement_count(range_int{bulk_cached_count}).to<decltype(bulk_cached_count)>();
        bulk_in_use[idx.divided_by<64>().index()] |=
            bit_mask_at<u64>(bounded_remainder<64>(idx.to_u64()));
        study_bulk_borrowed = increment_count(range_int{study_bulk_borrowed}, capacity)
                                  .to<decltype(study_bulk_borrowed)>();
        if (study_bulk_borrowed > study_bulk_peak_borrowed)
            study_bulk_peak_borrowed = study_bulk_borrowed;
        if (study_adaptive_cache && study_bulk_borrowed >= 128) study_bulk_burst = true;
        u8* const ptr = bulk_base + idx.scaled_by<kBulkSliceSize>().index();
        if ((entry & kDeferredBodyClear) != 0) {
            BulkDirtyExtent dirty = 0;
            __builtin_memcpy(&dirty, ptr, sizeof(dirty));
            // A malformed cache marker falls back to a full scrub.
            if (dirty < sizeof(u32) || dirty > kBulkSliceSize) dirty = kBulkSliceSize;
            if (previous_dirty) {
                if (!previous_dirty->try_set(dirty))
                    *previous_dirty = range_constant<kBulkSliceSize>();
            } else
                clear_bulk_bytes(ptr, dirty);
        }
        return ptr;
    }

    [[nodiscard]] u8* alloc_response_body_bulk(BulkDirtyLength* previous_dirty) {
        *previous_dirty = {};
        if (!study_body_pool_reuse) return alloc_bulk();
        return alloc_bulk_impl(previous_dirty);
    }

    [[nodiscard]] SliceLease alloc_response_body_bulk_lease(BulkDirtyLength* previous_dirty) {
        u8* ptr = alloc_response_body_bulk(previous_dirty);
        constexpr i64 kCap = kBulkSliceSize;
        constexpr i64 kZero = 0;
        return SliceLease{ptr, ptr != nullptr ? kCap : kZero};
    }

    void free_response_body_written(RUT_CONSUME_PARAM SliceLease&& lease, i64 written) {
        auto* ptr = lease.detach_raw().data_ptr;
        if (!study_body_pool_reuse) {
            free_written(ptr, written);
            return;
        }
        if (is_bulk(ptr)) {
            free_bulk(ptr, written, true);
            return;
        }
        free_written(ptr, written);
    }

    bool map_bulk() {
        if (bulk_map_failed || base == nullptr || bulk_max_count == 0) return false;
        // MAP_NORESERVE: reserve VA for the full per-pool bulk capacity (up to
        // kMaxBulkSlices * kBulkSliceSize) without committing overcommit
        // charge for it. Physical pages are faulted in only as buffers are
        // actually written to, so resident memory tracks buffers in use, not
        // the reservation. bulk_free/bulk_in_use (the small index/bitmap
        // bookkeeping) were already committed eagerly in init().
        void* mem = mmap(nullptr,
                         range_int{bulk_max_count}.scaled_by<kBulkSliceSize>().to_u64(),
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                         -1,
                         0);
        if (mem == MAP_FAILED) {
            bulk_map_failed = true;
            return false;
        }
        bulk_base = static_cast<u8*>(mem);
        bulk_free_top = 0;
        bulk_cached_count = 0;
        auto remaining = range_int{bulk_max_count};
        while (remaining > 0) {
            const auto index = remaining.max(range_constant<1>()) - range_constant<1>();
            const auto next = increment_count(range_int{bulk_free_top}, range_int{bulk_max_count});
            range_int<0, kMaxBulkSlices> slot;
            if (!slot.try_set(bulk_free_top)) RUT_TRAP("SlicePool bulk stack index out of bounds");
            bulk_free[slot.index()] = index.to<PackedSliceIndex>();
            bulk_free_top = next.to<decltype(bulk_free_top)>();
            remaining = index;
        }
        return true;
    }

    // Deferred bulk scrub records this extent in the first four bytes.
    using BulkDirtyExtent = u32;  // RUT_32BIT: ABI packed deferred-scrub marker.
    void free_bulk(u8* ptr, i64 written, bool defer_body_clear = false) {
        range_int<0, __int128_t{kBulkSliceSize} + 1> bounded_dirty;
        if (!bounded_dirty.try_set(written)) bounded_dirty = range_constant<kBulkSliceSize>();
        BulkDirtyExtent dirty = bounded_dirty.to<BulkDirtyExtent>();
        BulkSlot idx;
        if (!try_slice_index<kBulkSliceSize>(bulk_base, bulk_max_count, ptr, &idx)) return;
        if (published_.data()[idx.index()].storage) RUT_TRAP("published bulk slice still owned");
        u64& word = bulk_in_use[idx.divided_by<64>().index()];
        const u64 bit = bit_mask_at<u64>(bounded_remainder<64>(idx.to_u64()));
        if ((word & bit) == 0) return;  // double-free detection
        const auto capacity = range_int{bulk_max_count};
        BulkSlot slot;
        if (!slot.try_set(bulk_free_top) || slot >= capacity.value())
            RUT_TRAP("SlicePool bulk free count exceeds capacity");
        const auto next = slot + range_constant<1>();
        word &= ~bit;
        study_bulk_borrowed =
            decrement_count(range_int{study_bulk_borrowed}).to<decltype(study_bulk_borrowed)>();
        // Like slices, a returned buffer must not expose its owner's bytes.
        const u32 cache_limit_now =
            study_bulk_burst && study_bulk_cache_limit < 128 ? 128 : study_bulk_cache_limit;
        if (bulk_cached_count < cache_limit_now) {
            // Hot: zero in place, since MADV_DONTNEED would make every reuse
            // fault its pages back in. Bytes past `dirty` are still zero from
            // the previous return (or the fresh mapping).
            if (defer_body_clear) {
                if (dirty < sizeof(u32)) dirty = sizeof(u32);
                // Every chain borrower starts with len=offset=0 and preserves
                // this high-water mark until a scrubbed loan or discard.
                __builtin_memcpy(ptr, &dirty, sizeof(dirty));
                bulk_free[slot.index()] = idx.to<PackedSliceIndex>() | kDeferredBodyClear;
            } else {
                clear_bulk_bytes(ptr, dirty);
                bulk_free[slot.index()] = idx.to<PackedSliceIndex>();
            }
            bulk_free_top = next.to<decltype(bulk_free_top)>();
            bulk_cached_count =
                increment_count(range_int{bulk_cached_count}, range_int{bulk_max_count})
                    .to<decltype(bulk_cached_count)>();
            if (bulk_cached_count > study_bulk_peak_cached)
                study_bulk_peak_cached = bulk_cached_count;
            return;
        }
#ifdef __linux__
        // Private anonymous pages read back zero-filled after MADV_DONTNEED.
        if (madvise(ptr, kBulkSliceSize, MADV_DONTNEED) != 0) clear_bulk_bytes(ptr, dirty);
#else
        clear_bulk_bytes(ptr, dirty);
#endif
        // Below the cached suffix, as free() does for slices, so reuse keeps
        // preferring the resident buffers.
        BulkSlot boundary;
        if (!boundary.try_set((slot - range_int{bulk_cached_count}).value()))
            RUT_TRAP("SlicePool cached bulk count exceeds free count");
        if (bulk_cached_count != 0) bulk_free[slot.index()] = bulk_free[boundary.index()];
        bulk_free[boundary.index()] = idx.to<PackedSliceIndex>();
        bulk_free_top = next.to<decltype(bulk_free_top)>();
    }

    // Commit the next batch of slices (mprotect PROT_NONE → PROT_READ|PROT_WRITE).
    // Base pointer is stable — no mremap, no pointer fixup needed.
    bool grow() {
        if (count >= max_count) return false;

        const auto allocated = range_int{count};
        const auto remaining = range_int{max_count} - allocated;
        using GrowStep = range_int<1, range_int{kGrowStep}.template to<i64>() + 1>;
        GrowStep step;
        u32 next_count;
        next_count = 0;
        if (!step.try_set(
                remaining.min(range_int<kGrowStep, __int128_t{kGrowStep} + 1>{}).value()) ||
            !(allocated + step).to(&next_count))
            return false;

        // mprotect the next chunk of the reserved VA region
        u8* chunk = base + range_int{count}.scaled_by<kSliceSize>().index();
        const u64 chunk_size = step.scaled_by<kSliceSize>().to_u64();
        if (mprotect(chunk, chunk_size, PROT_READ | PROT_WRITE) != 0) return false;

        // Add new slices to free stack
        for (auto i = range_int{count}; i < next_count;) {
            const auto next = increment_count(range_int{free_top}, range_int{next_count});
            const auto slot = next.max(range_constant<1>()) - range_constant<1>();
            free_stack[slot.index()] = i.to<PackedSliceIndex>();
            free_top = next.to<decltype(free_top)>();
            i = increment_count(i, range_int{next_count});
        }
        count = next_count;
        return true;
    }
};

template <typename T>
SliceLease SliceSlot::Link<T>::take(const SlicePool& pool) {
    auto* ptr = reinterpret_cast<u8*>(ptr_);
    ptr_ = nullptr;
    if (!ptr) return SliceLease::empty();
    return SliceLease{ptr, range_int{pool.capacity_of(ptr)}.value()};
}

inline void SliceLease::release(SlicePool& pool) {
    const Raw raw = detach_raw();
    pool.free(raw.data_ptr);
}

inline void SliceLease::release_written(SlicePool& pool, i64 written) {
    const Raw raw = detach_raw();
    pool.free_written(raw.data_ptr, written);
}

inline void SliceLease::release_after_overwrite(SlicePool& pool) {
    const Raw raw = detach_raw();
    pool.free_bulk_after_overwrite(raw.data_ptr);
}

inline void SliceSlot::store(SlicePool& pool, RUT_CONSUME_PARAM SliceLease&& lease) {
    release(pool);
    const auto raw = lease.detach_raw();
    data_ptr = raw.data_ptr;
    byte_cap = raw.byte_cap;
}

inline void SliceSlot::release(SlicePool& pool) {
    if (mapped()) {
        unmap();
        return;
    }
    if (data_ptr != nullptr) {
        pool.free(data_ptr);
        data_ptr = nullptr;
        byte_cap = 0;
    }
}

inline void SliceSlot::release_written(SlicePool& pool, i64 written) {
    if (mapped()) {
        unmap();
        return;
    }
    if (data_ptr != nullptr) {
        pool.free_written(data_ptr, written);
        data_ptr = nullptr;
        byte_cap = 0;
    }
}

}  // namespace rut
