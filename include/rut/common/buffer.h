#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"

#include <inttypes.h>

namespace rut {

template <typename Size>
using BufferLength =
    range_int<0, __is_same(Size, i64) ? kI64ExclusiveEnd : __int128_t{UINT32_MAX} + 1>;

template <typename Size>
struct BasicBuffer;

// View — read-only, move-only. Created by Buffer::release().
// On destruction, restores Buffer's write permission and resets Buffer's len to 0
// (data is considered consumed; Buffer starts fresh for the next write cycle).
template <typename Size>
struct BasicView {
    BasicView() noexcept : ptr_(nullptr), len_{}, owner_(nullptr) {}

    // No copy
    BasicView(const BasicView&) = delete;
    void operator=(const BasicView&) = delete;

    // Move: source invalidated
    BasicView(BasicView&& o) noexcept : ptr_(o.ptr_), len_(o.len_), owner_(o.owner_) {
        o.ptr_ = nullptr;
        o.len_ = {};
        o.owner_ = nullptr;
    }

    void operator=(BasicView&& o) noexcept {
        if (this != &o) {
            restore_owner();
            ptr_ = o.ptr_;
            len_ = o.len_;
            owner_ = o.owner_;
            o.ptr_ = nullptr;
            o.len_ = {};
            o.owner_ = nullptr;
        }
    }

    ~BasicView() { restore_owner(); }

    // Read: copy data out of the view.
    [[nodiscard]] Size read(u8* dst, i64 max) const noexcept {
        BufferLength<Size> count;
        if (!ptr_ || !len_.try_positive_min(max, &count)) return 0;
        __builtin_memmove(dst, ptr_, count.to_u64());
        return count.template to<Size>();
    }

    [[nodiscard]] const u8* data() const noexcept { return ptr_; }
    [[nodiscard]] Size len() const noexcept { return len_.template to<Size>(); }
    bool valid() const noexcept { return ptr_ != nullptr; }

    // Trivially copyable non-owning view over [ptr, ptr + len), for fixed-size
    // runtime state tables (such as backend SendState) that must remain
    // trivially copyable and aggregate-initializable without an owner_ pointer.
    struct Borrowed {
        const u8* ptr = nullptr;
        BufferLength<Size> length{};

        [[nodiscard]] static constexpr Borrowed from(const u8* data, i64 len) noexcept {
            BufferLength<Size> checked_len;
            if (data == nullptr || !checked_len.try_set(len)) return Borrowed{};
            return Borrowed{data, checked_len};
        }

        [[nodiscard]] constexpr const u8* data() const noexcept { return ptr; }
        [[nodiscard]] constexpr Size len() const noexcept { return length.template to<Size>(); }
        [[nodiscard]] constexpr bool valid() const noexcept { return ptr != nullptr; }
        [[nodiscard]] constexpr bool operator==(const Borrowed& other) const noexcept {
            return ptr == other.ptr && length.value() == other.length.value();
        }
        [[nodiscard]] constexpr Borrowed advance(i64 n) const noexcept {
            BufferLength<Size> step;
            if (ptr == nullptr || n < 0 || !step.try_set(n)) return *this;
            const auto remaining = (length - step).max(range_int<0, 1>{});
            return Borrowed{ptr + step.index(), remaining};
        }
    };

    // Construct a non-owning borrowed view over [ptr, ptr + len). No owning
    // BasicBuffer is locked or restored on destruction; caller guarantees the
    // backing storage outlives this view.
    [[nodiscard]] static BasicView borrowed(const u8* ptr, i64 len) noexcept {
        BufferLength<Size> checked_len;
        if (ptr == nullptr || !checked_len.try_set(len)) return BasicView();
        return BasicView(ptr, checked_len, nullptr);
    }

private:
    const u8* ptr_;
    BufferLength<Size> len_;
    BasicBuffer<Size>* owner_;

    friend struct BasicBuffer<Size>;
    BasicView(const u8* ptr, BufferLength<Size> len, BasicBuffer<Size>* owner) noexcept
        : ptr_(ptr), len_(len), owner_(owner) {}

    inline void restore_owner() noexcept;
};

// Buffer — read + write, move-only (exclusive owner).
// Cannot be moved while released (View alive) — traps.
template <typename Size>
struct BasicBuffer {
    static_assert(__is_same(Size, u32) || __is_same(Size, i64));

private:
    using Length = BufferLength<Size>;
    static constexpr i64 kLastByte = __is_same(Size, i64) ? INT64_MAX - 1 : UINT32_MAX - 1LL;

public:
    BasicBuffer() noexcept = default;
    BasicBuffer(u8* ptr, i64 cap) noexcept { bind(ptr, cap); }

    // Destructor: traps if BasicView<Size> still alive (the view would dangle)
    ~BasicBuffer() {
        if (released_) RUT_TRAP("Buffer destruction while a view is alive");
    }

    // No copy
    BasicBuffer(const BasicBuffer&) = delete;
    void operator=(const BasicBuffer&) = delete;

    // Move: traps if released (BasicView<Size> holds pointer to us — moving would dangle)
    BasicBuffer(BasicBuffer&& o) noexcept
        : ptr_(o.ptr_), cap_(o.cap_), len_(o.len_), released_(o.released_) {
        if (released_) RUT_TRAP("Buffer move construction while a view is alive");
        o.ptr_ = nullptr;
        o.len_ = {};
        o.cap_ = {};
        o.released_ = false;
    }

    void operator=(BasicBuffer&& o) noexcept { take_from(o); }

    [[nodiscard]] BasicBuffer take() noexcept {
        if (released_) RUT_TRAP("Buffer move construction while a view is alive");
        BasicBuffer result;
        result.take_from(*this);
        return result;
    }

    // Transfer the same ownership state as move assignment from a named buffer.
    void take_from(BasicBuffer& o) noexcept {
        if (o.released_) RUT_TRAP("Buffer move assignment from a buffer with a live view");
        if (released_) RUT_TRAP("Buffer move assignment to a buffer with a live view");
        if (this != &o) {
            ptr_ = o.ptr_;
            len_ = o.len_;
            cap_ = o.cap_;
            released_ = o.released_;
            o.ptr_ = nullptr;
            o.len_ = {};
            o.cap_ = {};
            o.released_ = false;
        }
    }

    // Write up to n bytes into this buffer, returning the number copied.
    [[nodiscard]] Size write(const void* src, i64 n) noexcept {
        Length written;
        append_up_to_capacity(src, n, &written);
        return written.template to<Size>();
    }

    // Append up to n bytes that fit. Call write() when the caller needs its length.
    void append_up_to_capacity(const u8* src, i64 n) noexcept {
        append_up_to_capacity(src, n, nullptr);
    }

    [[nodiscard]] Size read(u8* dst, i64 max) const noexcept {
        BufferLength<Size> count;
        const Length current{len_};
        if (!ptr_ || !current.try_positive_min(max, &count)) return 0;
        __builtin_memmove(dst, ptr_, count.to_u64());
        return count.template to<Size>();
    }

    // Release: create BasicView<Size>, lock writes. BasicView<Size> destructor auto-unlocks.
    // Traps if already released (double release = two Views = bug).
    // Returns empty BasicView<Size> if buffer is invalid (ptr_==nullptr).
    [[nodiscard]] BasicView<Size> release() noexcept {
        if (released_) RUT_TRAP("Buffer::release called twice");
        if (!ptr_) return BasicView<Size>();  // invalid buffer → empty BasicView<Size>, no lock
        released_ = true;
        return BasicView<Size>(ptr_, Length{len_}, this);
    }

    void reset() noexcept {
        if (released_) RUT_TRAP("Buffer::reset: buffer has a live view");
        len_ = {};
    }

    // --- I/O boundary: direct access for kernel syscalls ---
    // These bypass the copy-based read()/write() interface.
    // Use only at system boundaries (recv/send), not in application logic.

    // Writable region for direct I/O (e.g. recv() target).
    // Returns pointer past current data; write_avail() bytes available.
    [[nodiscard]] u8* write_ptr() noexcept {
        if (released_) RUT_TRAP("Buffer::write_ptr: buffer has a live view");
        return ptr_ ? ptr_ + Length{len_}.index() : nullptr;
    }

    [[nodiscard]] Size write_avail() const noexcept {
        if (released_) RUT_TRAP("Buffer::write_avail: buffer has a live view");
        return ptr_ ? available().template to<Size>() : 0;
    }

    // Commit bytes already written into the reserved storage.
    void commit(i64 n) noexcept {
        if (released_) commit_failed("buffer has a live view", n);
        if (!ptr_) commit_failed("buffer has no storage", n);
        const auto kAvailable = available();
        Length written;
        if (n < 0 || n > kAvailable || !written.try_set(n))
            commit_failed("write exceeds capacity", n);
        advance(kAvailable, written);
    }

    // Set the absolute length after an in-place edit.
    void set_len(i64 n) noexcept {
        if (released_) RUT_TRAP("Buffer::set_len: buffer has a live view");
        if (!ptr_) RUT_TRAP("Buffer::set_len: buffer has no storage");
        Length next;
        if (n < 0 || n > Length{cap_} || !next.try_set(n))
            RUT_TRAP("Buffer::set_len: invalid length (%" PRId64 ", capacity=%" PRId64 ")",
                     n,
                     Length{cap_}.value());
        len_ = next;
    }

    // Drop the first n already-consumed bytes, shifting the remainder to the front.
    void consume(i64 n) noexcept {
        if (released_) RUT_TRAP("Buffer::consume: buffer has a live view");
        Length consumed;
        const Length current{len_};
        if (!current.try_positive_min(n, &consumed)) return;
        const auto kRemaining = (current - consumed).max(range_int<0, 1>{});
        if (kRemaining.value()) {
            range_int<0, __int128_t{kLastByte} + 1> start;
            if (!start.try_set(consumed.value()))
                RUT_TRAP("Buffer::consume: positive suffix starts at endpoint");
            __builtin_memmove(ptr_, ptr_ + start.index(), kRemaining.to_u64());
        }
        len_ = kRemaining;
    }

    // In-place edits must use the active buffer, including temporary request views.
    [[nodiscard]] u8* mutable_data() noexcept {
        if (released_) RUT_TRAP("Buffer::mutable_data: buffer has a live view");
        return ptr_;
    }

    // Read-only data pointer for kernel send() / zero-copy forwarding.
    // Traps if released — use BasicView<Size>::data() for the released case.
    const u8* data() const noexcept {
        if (released_) RUT_TRAP("Buffer::data: buffer has a live view");
        return ptr_;
    }

    // Forceful reinit — only for connection reset (all Views must be dead).
    // Caller guarantees no live Views reference this BasicBuffer.
    void bind(u8* ptr, i64 cap) noexcept {
        Length checked_cap;
        if (!checked_cap.try_set(cap))
            RUT_TRAP("Buffer::bind: invalid capacity (%" PRId64 ")", cap);
        ptr_ = ptr;
        cap_ = checked_cap;
        len_ = {};
        released_ = false;
    }

    [[nodiscard]] Size len() const noexcept { return Length{len_}.template to<Size>(); }
    [[nodiscard]] i64 capacity() const noexcept { return Length{cap_}.value(); }

    [[nodiscard]] u32 capacity_u32() const noexcept
        requires(__is_same(Size, u32))
    {
        return Length{cap_}.template to<u32>();
    }
    bool valid() const noexcept { return ptr_ != nullptr; }
    bool is_released() const noexcept { return released_; }

private:
    [[nodiscard]] Length available() const noexcept {
        return (Length{cap_} - Length{len_}).max(range_int<0, 1>{});
    }

    void advance(Length available, Length written) noexcept {
        // Subtract the unwritten tail from capacity so no sum of two unbounded
        // i64 quantities is ever formed. The caller bounds written by available.
        len_ = (Length{cap_} - (available - written).max(range_int<0, 1>{})).max(range_int<0, 1>{});
    }

    void append_up_to_capacity(const void* src, i64 n, Length* copied) noexcept {
        if (released_) RUT_TRAP("Buffer::append_up_to_capacity: buffer has a live view");
        if (!ptr_) return;
        const auto kAvailable = available();
        Length written;
        if (!kAvailable.try_positive_min(n, &written)) return;
        range_int<0, __int128_t{kLastByte} + 1> start;
        if (!start.try_set(len_.value()))
            RUT_TRAP("Buffer::append_up_to_capacity: positive write starts at endpoint");
        __builtin_memmove(ptr_ + start.index(), src, written.to_u64());
        advance(kAvailable, written);
        if (copied) *copied = written;
    }

    [[noreturn, gnu::cold, gnu::noinline]] void commit_failed(const char* reason,
                                                              i64 n) const noexcept {
        RUT_TRAP("Buffer::commit: %s (length=%" PRId64 ", capacity=%" PRId64 ", bytes=%" PRId64 ")",
                 reason,
                 Length{len_}.value(),
                 Length{cap_}.value(),
                 n);
    }

    friend struct BasicView<Size>;
    u8* ptr_ = nullptr;
    Length cap_{};
    Length len_{};
    bool released_ = false;
};

template <typename Size>
inline void BasicView<Size>::restore_owner() noexcept {
    if (owner_) {
        owner_->released_ = false;
        owner_->len_ = {};
        owner_ = nullptr;
    }
}

// General buffers use signed pointer-sized offsets. Slice buffers are bounded
// at binding, so their I/O-facing lengths can use u32 without narrowing.
using Buffer = BasicBuffer<i64>;
using View = BasicView<i64>;
using SliceBuffer = BasicBuffer<u32>;

static_assert(__is_trivially_copyable(View::Borrowed),
              "View::Borrowed must remain trivially copyable");
static_assert(kTriviallyDestructible<View::Borrowed>,
              "View::Borrowed must remain trivially destructible");

}  // namespace rut
