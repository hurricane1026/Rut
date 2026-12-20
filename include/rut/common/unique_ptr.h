#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/integer_types.h"
#include "rut/common/linear_type.h"
#include "rut/common/trap.h"

namespace rut {

template <typename T, void (*Dispose)(T*) noexcept = nullptr, bool EnableBorrow = false>
class RUT_BORROW_OWNER UniquePtr;

template <typename T, void (*Dispose)(T*) noexcept = nullptr>
using BorrowablePtr = UniquePtr<T, Dispose, true>;

namespace detail {
template <typename T, bool EnableBorrow>
struct UniqueState {
    T* ptr = nullptr;
};

template <typename T>
struct UniqueState<T, true> {
    T* ptr = nullptr;
    mutable i64 readers = 0;
};
}  // namespace detail

// A scoped, read-only view. Only its owner can create one. The owner and
// all views must stay on the same shard. Keep derived references within
// the view's lifetime; the counter tracks guards, not raw aliases.
template <typename T>
class RUT_BORROW_GUARD Borrow {
    template <typename U, void (*Dispose)(U*) noexcept, bool EnableBorrow>
    friend class UniquePtr;

    const detail::UniqueState<T, true>& state_;

    template <void (*Dispose)(T*) noexcept>
    explicit Borrow(const BorrowablePtr<T, Dispose>& owner) noexcept RUT_BORROW_BEGIN(owner)
        : state_(owner.state_) {
        if (!state_.ptr) [[unlikely]]
            RUT_TRAP("Borrow from empty UniquePtr");
        if (!try_add_to(&state_.readers, 1)) [[unlikely]]
            RUT_TRAP("UniquePtr borrow count exhausted");
    }

public:
    Borrow(const Borrow&) = delete;
    [[nodiscard]] Borrow& operator=(const Borrow&) = delete;
    Borrow(Borrow&&) = delete;
    [[nodiscard]] Borrow& operator=(Borrow&&) = delete;
    ~Borrow() RUT_BORROW_END {
        if (state_.readers <= 0 || !try_add_to(&state_.readers, -1)) [[unlikely]]
            RUT_TRAP("UniquePtr borrow count underflow");
    }

    [[nodiscard]] const T* operator->() const& noexcept RUT_LIFETIMEBOUND { return state_.ptr; }
    [[nodiscard]] const T& operator*() const& noexcept RUT_LIFETIMEBOUND { return *state_.ptr; }
    [[nodiscard]] const T* operator->() const&& = delete;
    [[nodiscard]] const T& operator*() const&& = delete;
};

// Single-object owner. No allocation, control block, raw release or implicit
// pointer conversion. Empty owners can be moved, reset and destroyed.
// Only BorrowablePtr carries a reader count and offers scoped reads.
template <typename T, void (*Dispose)(T*) noexcept, bool EnableBorrow>
class UniquePtr {
    friend class Borrow<T>;
    friend class UniquePtr<T, Dispose, false>;
    detail::UniqueState<T, EnableBorrow> state_{};

    explicit UniquePtr(T* ptr) noexcept : state_{ptr} {}

    void require_unborrowed() const noexcept {
        if constexpr (EnableBorrow) {
            if (state_.readers != 0) [[unlikely]]
                RUT_TRAP("UniquePtr has outstanding borrows");
        }
    }

    [[nodiscard]] T* detach() noexcept {
        require_unborrowed();
        T* ptr = state_.ptr;
        state_.ptr = nullptr;
        return ptr;
    }

public:
    UniquePtr() noexcept = default;
    UniquePtr(const UniquePtr&) = delete;
    UniquePtr(UniquePtr&& other) noexcept RUT_UNBORROWED(other) : state_{other.detach()} {}
    // A named source passes through the checked move constructor. A prvalue
    // constructs the parameter directly and cannot have existing readers.
    void operator=(UniquePtr other) noexcept RUT_UNBORROWED(this) {
        require_unborrowed();
        T* previous = state_.ptr;
        state_.ptr = other.state_.ptr;
        other.state_.ptr = previous;
    }
    ~UniquePtr() RUT_UNBORROWED(this) { reset(); }

    // Transfer sole ownership of a placement-constructed object. Only its
    // destructor runs. The backing arena must outlive the owner and borrows.
    template <typename U>
        requires(Dispose == nullptr && __is_same(T, U))
    [[nodiscard]] static UniquePtr adopt_in_place(U* ptr) noexcept {
        return UniquePtr(ptr);
    }

    // Dispose must perform all cleanup, including any required destruction.
    template <typename U>
        requires(Dispose != nullptr && __is_same(T, U))
    [[nodiscard]] static UniquePtr adopt(U* ptr) noexcept {
        return UniquePtr(ptr);
    }

    [[nodiscard]] explicit operator bool() const noexcept { return state_.ptr != nullptr; }

    // Transfer the same object and disposer into an owner with a stable
    // reader count. No conversion back while views might exist.
    [[nodiscard]] BorrowablePtr<T, Dispose> into_borrowable() & noexcept
        requires(!EnableBorrow)
    {
        return BorrowablePtr<T, Dispose>(detach());
    }

    [[nodiscard]] RUT_BORROW_BEGIN(this) Borrow<T> borrow() const& noexcept RUT_LIFETIMEBOUND
        requires(EnableBorrow)
    {
        return Borrow<T>(*this);
    }
    [[nodiscard]] Borrow<T> borrow() const&& = delete;

    [[nodiscard]] bool operator==(decltype(nullptr)) const noexcept { return !state_.ptr; }

    // Synchronous interoperability with pointer-taking APIs. No ownership
    // transfer. Use borrow() for scoped read access.
    [[nodiscard]] T* get() const& noexcept RUT_LIFETIMEBOUND RUT_UNBORROWED(this) {
        require_unborrowed();
        return state_.ptr;
    }
    [[nodiscard]] T* get() const&& = delete;

    [[nodiscard]] T* operator->() const& noexcept RUT_LIFETIMEBOUND RUT_UNBORROWED(this) {
        require_unborrowed();
        if (!state_.ptr) [[unlikely]]
            RUT_TRAP("Access to empty UniquePtr");
        return state_.ptr;
    }

    [[nodiscard]] T* operator->() const&& = delete;
    [[nodiscard]] T& operator*() const&& = delete;
    [[nodiscard]] T& operator*() const& noexcept RUT_LIFETIMEBOUND RUT_UNBORROWED(this) {
        return *operator->();
    }

    [[nodiscard]] UniquePtr take() & noexcept RUT_UNBORROWED(this) { return UniquePtr(detach()); }

    void reset() noexcept RUT_UNBORROWED(this) {
        T* ptr = detach();
        if (!ptr) return;
        if constexpr (Dispose != nullptr)
            Dispose(ptr);
        else
            ptr->~T();
    }
};

}  // namespace rut
