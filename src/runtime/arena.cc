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
        return nullptr;
    }
    u8* slice = pool->alloc();
    if (!slice) return nullptr;
    *out_size = SlicePool::kSliceSize;
    return slice;
}

u8* SlicePoolBackend::acquire_bulk(i64 needed, i64* out_size) {
    if (!pool || needed < 0 || needed > SlicePool::kBulkSliceSize) return nullptr;
    if (needed <= SlicePool::kSliceSize) return acquire(needed, out_size);
    u8* bulk = pool->alloc_bulk();
    if (!bulk) return nullptr;
    *out_size = SlicePool::kBulkSliceSize;
    return bulk;
}

void SlicePoolBackend::release(u8* ptr, i64 size) {
    if (pool && size >= 0) pool->free(ptr);
}

}  // namespace rut
