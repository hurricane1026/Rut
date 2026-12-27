#pragma once

#include "core/placement_new.h"
#include "rut/common/linear_type.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"

#include <sys/mman.h>

namespace rut {

struct SlicePool;
struct SliceSlot;

// Linear stack handle owning one buffer borrowed from SlicePool (ordinary 16KB
// slice or 256KB bulk slice).
//
// Enforced at compile time by Clang's path-sensitive -Werror=consumed analysis:
//   1. Callers must test `if (!lease)` before accessing `data()` / `as<T>()`.
//   2. Every control-flow path must terminate ownership via `release*()`,
//      `store()`, or explicit ownership transfer (`release_ownership*()`).
//   3. Using, double-releasing, or leaking a lease on ANY branch fails to
//      compile.
class RUT_LEASE RUT_CONSUMABLE(unknown) SliceLease {
    struct Raw {
        u8* data_ptr;
        i64 byte_cap;
    };
    struct LiveTag {};

    u8* data_ptr = nullptr;
    i64 byte_cap = 0;

    SliceLease(u8* ptr, i64 cap) : data_ptr(ptr), byte_cap(ptr != nullptr && cap >= 0 ? cap : 0) {
        if (ptr != nullptr && cap < 0) RUT_TRAP("SliceLease created with negative capacity");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    SliceLease(LiveTag, u8* ptr, i64 cap)
        : data_ptr(ptr), byte_cap(ptr != nullptr && cap >= 0 ? cap : 0) {
        if (ptr != nullptr && cap < 0) RUT_TRAP("SliceLease created with negative capacity");
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] Raw detach_raw() {
        const Raw raw{data_ptr, byte_cap};
        data_ptr = nullptr;
        byte_cap = 0;
        return raw;
    }

    friend struct SlicePool;
    friend struct SliceSlot;

public:
    RUT_RETURN_TYPESTATE(consumed) SliceLease() = default;
    SliceLease(const SliceLease&) = delete;
    [[nodiscard]] SliceLease& operator=(const SliceLease&) = delete;
    // Delete the move constructor so ownership transfer always goes through
    // `transfer()` or a `RUT_CONSUME_PARAM SliceLease&&` sink; Clang's
    // -Wconsumed updates source typestate on call expressions, not move ctors.
    SliceLease(SliceLease&&) = delete;
    [[nodiscard]] SliceLease& operator=(SliceLease&&) = delete;

    [[nodiscard]] static SliceLease empty() { return SliceLease{nullptr, 0}; }

    // Move ownership into a new local SliceLease, consuming `*this`.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] SliceLease transfer() {
        const Raw raw = detach_raw();
        return SliceLease{LiveTag{}, raw.data_ptr, raw.byte_cap};
    }

    // Intentionally non-defaulted so Clang's -Wconsumed checks destructor
    // invocation against RUT_CALLABLE_WHEN(consumed) on every exit path.
    // Under -O2, the trap check folds away when every path consumes the lease.
    RUT_CALLABLE_WHEN(consumed)
    ~SliceLease() {
        if (data_ptr != nullptr) RUT_TRAP("SliceLease destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return data_ptr != nullptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] u8* data() const { return data_ptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 capacity() const { return byte_cap; }

    template <typename T>
    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] T* as() const {
        return reinterpret_cast<T*>(data_ptr);
    }

    // Return the slice to its owning SlicePool.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void release(SlicePool& pool);

    // Return the slice to its owning SlicePool when only `written` prefix bytes
    // were modified (avoids full 256KB zeroing on bulk slices).
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void release_written(SlicePool& pool, i64 written);

    // Return a bulk buffer borrowed via alloc_bulk_overwrite_lease().
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void release_after_overwrite(SlicePool& pool);

    // Transfer raw ownership into a legacy/TCB owner (such as an intrusive
    // connection field or in-flight descriptor) and immediately consume this
    // lease so the caller cannot touch or free it again on any subsequent path.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] u8* release_ownership() {
        const Raw raw = detach_raw();
        return raw.data_ptr;
    }

    // Wrap a raw pointer owned by a TCB/legacy boundary back into a linear
    // lease so the caller can drive it under -Werror=consumed.
    [[nodiscard]] static SliceLease adopt_raw(u8* ptr, i64 cap) {
        if (ptr == nullptr) return SliceLease{nullptr, 0};
        if (cap < 0) RUT_TRAP("SliceLease::adopt_raw with negative capacity");
        return SliceLease{ptr, cap};
    }
};

// Trivially constructible/destructible storage slot for SlabPool / mmap-backed
// objects (e.g. ConnectionBase, Http2Conn, in-flight I/O slots).
//
// Because Clang's -Wconsumed tracks local variables and parameters rather than
// struct members, long-lived structs store a SliceSlot and move ownership onto
// the stack via `take()` whenever manipulating or transferring the buffer.
struct RUT_SLOT SliceSlot {
    // Intrusive pool lists cannot afford a capacity word in each link.
    // The pool can recover the size from the address when a link is taken.
    template <typename T>
    class RUT_SLOT Link {
        T* ptr_ = nullptr;

    public:
        constexpr Link() = default;
        Link(const Link&) = delete;
        [[nodiscard]] Link& operator=(const Link&) = delete;
        constexpr Link(Link&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
        constexpr void operator=(Link&& other) noexcept {
            if (ptr_) RUT_TRAP("overwriting a live slice link");
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }

        [[nodiscard]] constexpr T* get() const { return ptr_; }
        [[nodiscard]] constexpr T* operator->() const { return ptr_; }
        [[nodiscard]] constexpr explicit operator bool() const { return ptr_ != nullptr; }
        [[nodiscard]] constexpr bool operator==(const T* ptr) const { return ptr_ == ptr; }
        [[nodiscard]] constexpr Link transfer() {
            Link result;
            result.ptr_ = ptr_;
            ptr_ = nullptr;
            return result;
        }

        // Contract checks construct lists of stack nodes during constant evaluation only.
        [[nodiscard]] static consteval Link for_contract(T* ptr) {
            Link link;
            link.ptr_ = ptr;
            return link;
        }

        void store_into_empty(RUT_CONSUME_PARAM SliceLease&& lease) {
            const auto raw = lease.detach_raw();
            if (ptr_ || !raw.data_ptr || raw.byte_cap < range_constant<sizeof(T)>().value())
                RUT_TRAP("invalid slice link");
            ptr_ = reinterpret_cast<T*>(raw.data_ptr);
        }

        [[nodiscard]] T* emplace_into_empty(RUT_CONSUME_PARAM SliceLease&& lease) {
            const auto raw = lease.detach_raw();
            if (ptr_ || !raw.data_ptr || raw.byte_cap < range_constant<sizeof(T)>().value())
                RUT_TRAP("invalid slice link");
            ptr_ = ::new (raw.data_ptr) T{};
            return ptr_;
        }
        [[nodiscard]] SliceLease take(const SlicePool& pool);
    };

    u8* data_ptr;
    i64 byte_cap;

    [[nodiscard]] static constexpr SliceSlot from_raw(u8* ptr, i64 cap) {
        if (cap < 0) RUT_TRAP("negative slice capacity");
        return ptr != nullptr ? SliceSlot{ptr, cap} : SliceSlot{};
    }

    [[nodiscard]] bool empty() const { return data_ptr == nullptr; }
    [[nodiscard]] explicit operator bool() const { return !empty(); }
    // Pool leases have nonnegative capacities. Encode a mapping's length
    // complemented so the release path survives copies into retirement records
    // without adding a tag word to every connection slot.
    [[nodiscard]] bool mapped() const { return byte_cap < 0; }
    [[nodiscard]] i64 capacity() const {
        if (!mapped()) return byte_cap;
        if (byte_cap == INT64_MIN) return INT64_MAX;
        return (range_constant<-1>() - range_int{byte_cap}).value();
    }
    [[nodiscard]] u8* data() const RUT_LIFETIMEBOUND { return data_ptr; }
    template <typename T>
    [[nodiscard]] T* as() const RUT_LIFETIMEBOUND {
        return reinterpret_cast<T*>(data_ptr);
    }

    // TLS ciphertext mappings are independent of the pool. Keep their exact
    // extent with the owner even when the I/O view is reset during retirement.
    [[nodiscard]] bool map_anonymous(i64 bytes) {
        if (!empty() || bytes <= 0) return false;
        const auto length = range_int{bytes}.max(range_constant<0>()).to_u64();
        void* region =
            mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (region == MAP_FAILED) return false;
        data_ptr = reinterpret_cast<u8*>(region);
        byte_cap = (range_constant<-1>() - range_int{bytes}).value();
        return true;
    }

    void unmap() {
        if (empty()) return;
        if (!mapped()) RUT_TRAP("unmap requires an anonymous mapping");
        const auto length = range_int{capacity()}.max(range_constant<0>()).to_u64();
        if (munmap(data_ptr, length) != 0) RUT_TRAP("failed to unmap slice");
        data_ptr = nullptr;
        byte_cap = 0;
    }

    // Move ownership out of the slot into a stack linear SliceLease.
    [[nodiscard]] SliceLease take() {
        if (mapped()) RUT_TRAP("cannot transfer a mapping as a pool lease");
        u8* const ptr = data_ptr;
        const i64 cap = byte_cap;
        data_ptr = nullptr;
        byte_cap = 0;
        return SliceLease{ptr, cap};
    }

    // Store a live lease into this slot, consuming the caller's lease.
    // If the slot already held a buffer, safely returns the prior buffer first.
    void store(SlicePool& pool, RUT_CONSUME_PARAM SliceLease&& lease);

    // Store a live lease into an empty slot without requiring a pool reference.
    // Traps if the slot is already occupied (prevents silent overwrite leaks).
    void store_into_empty(RUT_CONSUME_PARAM SliceLease&& lease) {
        const auto raw = lease.detach_raw();
        if (data_ptr != nullptr) RUT_TRAP("SliceSlot::store_into_empty on occupied slot");
        data_ptr = raw.data_ptr;
        byte_cap = raw.byte_cap;
    }

    // Release whatever buffer is currently stored in this slot.
    void release(SlicePool& pool);

    // Release whatever buffer is currently stored, scrubbing only `written` bytes.
    void release_written(SlicePool& pool, i64 written);
};

static_assert(__is_trivially_constructible(SliceSlot),
              "SliceSlot must remain trivially constructible for SlabPool/mmap storage");
static_assert(kTriviallyDestructible<SliceSlot>,
              "SliceSlot must remain trivially destructible for SlabPool/mmap storage");

}  // namespace rut
