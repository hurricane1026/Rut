#pragma once

#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/mapped_array.h"

namespace rut {

// Fixed-capacity vector backed by a lazy mmap allocation (MappedArray::init_lazy).
// Constructing an empty LazyMappedVec performs zero syscalls and runs zero element
// constructors. Elements are constructed on demand up to `len`, keeping untouched
// anonymous pages non-resident and avoiding O(Cap) default-construction cost.
template <typename T, u64 Cap>
struct LazyMappedVec {
    static_assert(Cap <= UINT32_MAX, "LazyMappedVec capacity must fit MappedArray::init_lazy");

    MappedArray<T> storage{};
    T* data = nullptr;
    i64 len = 0;

    LazyMappedVec() = default;

    LazyMappedVec(const LazyMappedVec& other) {
        if (other.len == 0) return;
        if (!ensure_constructed(other.len)) RUT_TRAP("LazyMappedVec copy allocation failed");
        range_int<0, __int128_t{Cap} + 1> count;
        if (!count.try_set(other.len)) RUT_TRAP("LazyMappedVec copy length exceeds capacity");
        for (range_int<0, __int128_t{Cap} + 1> i; i < count.value(); ++i)
            data[i.index()] = other.data[i.index()];
        len = other.len;
    }

    void operator=(const LazyMappedVec& other) {
        if (this == &other) return;
        len = 0;
        if (other.len == 0) return;
        if (!ensure_constructed(other.len)) RUT_TRAP("LazyMappedVec copy allocation failed");
        range_int<0, __int128_t{Cap} + 1> count;
        if (!count.try_set(other.len)) RUT_TRAP("LazyMappedVec copy length exceeds capacity");
        for (range_int<0, __int128_t{Cap} + 1> i; i < count.value(); ++i)
            data[i.index()] = other.data[i.index()];
        len = other.len;
    }

    [[nodiscard]] bool ensure_constructed(i64 target_count) {
        range_int<0, __int128_t{Cap} + 1> bounded;
        if (!bounded.try_set(target_count)) return false;
        if (bounded.value() == 0) return true;
        if (!data) {
            if (!storage.init_lazy(range_constant<Cap>().template to<decltype(storage.size())>()))
                return false;
            data = storage.data();
        }
        storage.construct_to(bounded.template to<decltype(storage.size())>());
        return true;
    }

    // Prepare slot `len` for in-place initialization prior to advancing `len`.
    [[nodiscard]] T* prepare_next() {
        range_int<0, Cap> slot;
        if (!slot.try_set(len)) return nullptr;
        if (!ensure_constructed((slot + range_constant<1>()).value())) return nullptr;
        return &data[slot.index()];
    }

    [[nodiscard]] bool push(const T& val) {
        if constexpr (Cap == 0) {
            return false;
        } else {
            range_int<0, Cap> slot;
            if (!slot.try_set(len)) return false;
            if (!ensure_constructed((slot + range_constant<1>()).value())) return false;
            data[slot.index()] = val;
            if constexpr (!__is_trivially_assignable(T&, const T&)) {
                if (!slot.try_set(len)) return false;
            }
            len = (slot + range_constant<1>()).value();
            return true;
        }
    }

    [[nodiscard]] i64 last_index() const {
        range_int<1, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid LazyMappedVec length for last element");
        return (count - range_constant<1>()).value();
    }

    [[nodiscard]] T& back() {
        range_int<1, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid LazyMappedVec length for last element");
        return data[(count - range_constant<1>()).index()];
    }

    [[nodiscard]] const T& back() const {
        range_int<1, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid LazyMappedVec length for last element");
        return data[(count - range_constant<1>()).index()];
    }

    [[nodiscard]] T& operator[](i64 i) { return data[i]; }
    [[nodiscard]] const T& operator[](i64 i) const { return data[i]; }

    [[nodiscard]] T* begin() { return data; }
    [[nodiscard]] T* end() {
        range_int<0, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid LazyMappedVec length");
        return data ? data + count.index() : nullptr;
    }

    [[nodiscard]] const T* begin() const { return data; }
    [[nodiscard]] const T* end() const {
        range_int<0, __int128_t{Cap} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid LazyMappedVec length");
        return data ? data + count.index() : nullptr;
    }

    [[nodiscard]] bool full() const { return len >= range_constant<Cap>().value(); }
    [[nodiscard]] bool empty() const { return len == 0; }
};

}  // namespace rut
