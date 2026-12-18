#include "rut/runtime/arena.h"

#include "rut/common/range_int.h"
#include "rut/runtime/slice_pool.h"

namespace rut {

static_assert(__is_same(decltype(SlicePool::max_count), u32));
static_assert(__int128_t{UINT32_MAX} * SlicePool::kSliceSize +
                  __int128_t{SlicePool::kMaxBulkSlices} * SlicePool::kBulkSliceSize <=
              kArenaMaxBytes);

u8* SlicePoolBackend::acquire(i64 needed, i64* out_size) {
    if (!pool || needed < 0) return nullptr;
    if (needed > range_constant<SlicePool::kSliceSize>().value()) {
        return nullptr;
    }
    SliceLease slice = pool->alloc_lease();
    if (!slice) return nullptr;
    *out_size = slice.capacity();
    return slice.release_ownership();
}

u8* SlicePoolBackend::acquire_bulk(i64 needed, i64* out_size) {
    if (!pool || needed < 0 || needed > range_constant<SlicePool::kBulkSliceSize>().value())
        return nullptr;
    if (needed <= range_constant<SlicePool::kSliceSize>().value()) return acquire(needed, out_size);
    SliceLease bulk = pool->alloc_bulk_lease();
    if (!bulk) return nullptr;
    *out_size = bulk.capacity();
    return bulk.release_ownership();
}

void SlicePoolBackend::release(u8* ptr, i64 size) {
    if (pool && ptr && size >= 0) {
        SliceLease lease = SliceLease::adopt_raw(ptr, size);
        if (lease) lease.release(*pool);
    }
}

}  // namespace rut
