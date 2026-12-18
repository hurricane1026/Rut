#pragma once

#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"

#include <sys/mman.h>

namespace rut {

// Stable-address, mmap-backed storage for fixed-capacity runtime tables.
// Constructing a default instance allocates nothing. init() is idempotent only
// for the same size; changing size requires destroy() first.
template <typename T>
class MappedArray {
public:
    MappedArray() = default;
    MappedArray(const MappedArray&) = delete;
    MappedArray& operator=(const MappedArray&) = delete;
    MappedArray(MappedArray&&) = delete;
    MappedArray& operator=(MappedArray&&) = delete;

    ~MappedArray() { destroy(); }

    core::Expected<void, Error> init(u32 count) {
        auto mapped = init_lazy(count);
        if (!mapped) return mapped;
        construct_to(count);
        return {};
    }

    // Maps the region but constructs nothing: untouched anonymous pages stay
    // non-resident. The caller owns an initialised-prefix watermark and calls
    // construct_to(n) before first use of element n-1; destroy() runs
    // destructors only for the constructed prefix.
    [[nodiscard]] core::Expected<void, Error> init_lazy(u32 count) {
        const auto elements = range_int{count};
        if (elements.value() == 0 || elements.to_u64() > SIZE_MAX / sizeof(T))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if (ptr_) {
            if (count == count_) return {};
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }

        const size_t bytes = elements.to_u64() * sizeof(T);
        void* region =
            mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (region == MAP_FAILED)
            return core::make_unexpected(Error::from_errno(Error::Source::Mmap));

        ptr_ = static_cast<T*>(region);
        count_ = count;
        return {};
    }

    // Maps the region with MAP_POPULATE (when supported) without running
    // element constructors — used for kernel-registered I/O buffer rings.
    [[nodiscard]] core::Expected<void, Error> init_populated(i64 count) {
        range_int<1, __int128_t{UINT32_MAX} + 1> elements;
        if (!elements.try_set(count) || elements.to_u64() > SIZE_MAX / sizeof(T))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        const auto kCount = elements.template to<decltype(count_)>();
        if (ptr_) {
            if (kCount == count_) return {};
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }

        const size_t bytes = elements.to_u64() * sizeof(T);
#ifdef MAP_POPULATE
        void* region = mmap(nullptr,
                            bytes,
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
                            -1,
                            0);
#else
        void* region =
            mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
        if (region == MAP_FAILED)
            return core::make_unexpected(Error::from_errno(Error::Source::Mmap));

        ptr_ = reinterpret_cast<T*>(region);
        count_ = kCount;
        return {};
    }

    // Value-initialize elements [constructed, n) so default member initializers
    // and object lifetimes are honored; zero-filled mmap memory alone is
    // insufficient. Constructs in index order, so the prefix is contiguous.
    void construct_to(u32 n) {
        if (n > count_) n = count_;
        if (constructed_ >= n) return;
        const auto limit = range_int{n};
        for (auto i = range_int{constructed_}; i.value() < limit.value(); ++i)
            new (&ptr_[i.index()]) T{};
        constructed_ = n;
    }
    u32 constructed() const { return constructed_; }

    void destroy() {
        if (!ptr_) return;
        for (auto i = range_int{constructed_}; i.value() > 0;) {
            --i;
            ptr_[i.index()].~T();
        }
        constructed_ = 0;
        // init_lazy checked the byte count before creating this mapping.
        size_t bytes = 0;
        if (!mul_overflow(range_int{count_}.to_u64(), sizeof(T), &bytes)) munmap(ptr_, bytes);
        ptr_ = nullptr;
        count_ = 0;
    }

    T* data() { return ptr_; }
    const T* data() const { return ptr_; }
    u32 size() const { return count_; }
    bool initialized() const { return ptr_ != nullptr; }
    T& operator[](u32 i) { return ptr_[i]; }
    const T& operator[](u32 i) const { return ptr_[i]; }
    operator T*() { return ptr_; }
    operator const T*() const { return ptr_; }
    T* begin() { return ptr_; }
    [[nodiscard]] T* end() { return ptr_ ? ptr_ + range_int{count_}.index() : nullptr; }
    const T* begin() const { return ptr_; }
    [[nodiscard]] const T* end() const { return ptr_ ? ptr_ + range_int{count_}.index() : nullptr; }

private:
    T* ptr_ = nullptr;
    u32 count_ = 0;
    u32 constructed_ = 0;
};

}  // namespace rut
