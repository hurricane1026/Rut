#pragma once

#include "core/placement_new.h"
#include "rut/common/unique_ptr.h"

#include <pthread.h>
#include <sys/mman.h>

namespace rut {

// Large, independently owned compiler/configuration objects. Keep page mappings
// off the request path. A mapping holds exactly one object at a stable address.
namespace detail {
// One spare mapping per size class from 4 KiB to 4 MiB and one 20 MiB
// slot for MIR. The thread retains less than 28 MiB of object storage.
// The pthread destructor releases the mappings on thread exit.
// ASan builds always unmap, so the cache cannot hide accesses after reset.
inline constexpr i64 kLargeMappingIndex = 11;
inline constexpr size_t kMinimumMapping = 4096;
#if defined(__clang__)
inline constexpr bool kCacheMappings = !__has_feature(address_sanitizer);
#elif defined(__SANITIZE_ADDRESS__)
inline constexpr bool kCacheMappings = false;
#else
inline constexpr bool kCacheMappings = true;
#endif
inline constexpr size_t kMaxCachedMapping = size_t{20} * 1024 * 1024;

[[nodiscard]] constexpr size_t mapping_capacity(i64 index) noexcept {
    return index == kLargeMappingIndex ? kMaxCachedMapping : kMinimumMapping << index;
}

inline pthread_key_t mapping_key{};
inline pthread_once_t mapping_once = PTHREAD_ONCE_INIT;
inline bool mapping_key_ready = false;

struct MappingCache {
    void* slots[kLargeMappingIndex + 1]{};
};

inline thread_local MappingCache* local_mappings = nullptr;

inline void destroy_mappings(void* storage) noexcept {
    auto* cache = reinterpret_cast<MappingCache*>(storage);
    local_mappings = nullptr;
    i64 index = 0;
    for (void* slot : cache->slots) {
        if (slot) munmap(slot, mapping_capacity(index));
        ++index;
    }
    cache->~MappingCache();
    munmap(storage, sizeof(MappingCache));
}

inline void create_mapping_key() noexcept {
    mapping_key_ready = pthread_key_create(&mapping_key, destroy_mappings) == 0;
}

[[nodiscard]] inline MappingCache* initialize_mappings() noexcept {
    if (pthread_once(&mapping_once, create_mapping_key) != 0 || !mapping_key_ready) return nullptr;
    void* storage = mmap(
        nullptr, sizeof(MappingCache), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (storage == MAP_FAILED) return nullptr;
    auto* cache = ::new (storage) MappingCache{};
    if (pthread_setspecific(mapping_key, cache) != 0) {
        destroy_mappings(cache);
        return nullptr;
    }
    local_mappings = cache;
    return cache;
}

template <typename T>
struct ObjectMapping {
    static constexpr bool cached = kCacheMappings && sizeof(T) <= kMaxCachedMapping;
    static constexpr i64 index = [] {
        i64 result = 0;
        if constexpr (cached) {
            while (mapping_capacity(result) < sizeof(T)) ++result;
        }
        return result;
    }();
    static constexpr size_t bytes = cached ? mapping_capacity(index) : sizeof(T);

    [[nodiscard]] static void* acquire() noexcept {
        if constexpr (cached) {
            if (local_mappings) {
                void*& slot = local_mappings->slots[index];
                if (void* ptr = slot) {
                    slot = nullptr;
                    return ptr;
                }
            }
        }
        return mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    static void recycle(void* ptr) noexcept {
        if constexpr (cached) {
            auto* cache = local_mappings ? local_mappings : initialize_mappings();
            if (cache && !cache->slots[index]) {
                cache->slots[index] = ptr;
                return;
            }
        }
        munmap(ptr, bytes);
    }
};

template <typename T>
void destroy_mapped(T* object) noexcept {
    object->~T();
    ObjectMapping<T>::recycle(object);
}
}  // namespace detail

template <typename T>
using MappedUnique = UniquePtr<T, detail::destroy_mapped<T>>;

template <typename T, typename Factory>
[[nodiscard]] MappedUnique<T> make_mapped(Factory construct) {
    static_assert(alignof(T) <= 4096);
    static_assert(__is_same(decltype(construct()), T));
    void* memory = detail::ObjectMapping<T>::acquire();
    if (memory == MAP_FAILED) return {};
    return MappedUnique<T>::adopt(::new (memory) T(construct()));
}

template <typename T>
[[nodiscard]] MappedUnique<T> make_mapped() {
    return make_mapped<T>([] { return T(); });
}

}  // namespace rut
