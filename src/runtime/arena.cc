#include "rut/runtime/arena.h"

#include "rut/runtime/slice_pool.h"

namespace rut {

static_assert(__is_same(decltype(SlicePool::max_count), u32));
static_assert(__int128_t{UINT32_MAX} * SlicePool::kSliceSize +
                  __int128_t{SlicePool::kMaxBulkSlices} * SlicePool::kBulkSliceSize <=
              kArenaMaxBytes);

u8* SlicePoolBackend::acquire(i64 needed, i64* out_size) {
    if (!pool || needed < 0) return nullptr;
    if (needed > SlicePool::kSliceSize) {
        if (!allow_bulk || needed > SlicePool::kBulkSliceSize) return nullptr;
        u8* bulk = pool->alloc_bulk();
        if (!bulk) return nullptr;
        *out_size = SlicePool::kBulkSliceSize;
        return bulk;
    }
    u8* slice = pool->alloc();
    if (!slice) return nullptr;
    *out_size = SlicePool::kSliceSize;
    return slice;
}

void SlicePoolBackend::release(u8* ptr, i64 size) {
    if (pool && size >= 0) pool->free(ptr);
}

}  // namespace rut
