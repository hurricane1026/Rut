#include "rut/runtime/arena.h"

#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/slice_pool.h"

namespace rut {

void clear_sensitive_arena_bytes(void* data, u32 size) {
    if (size) rut_crypto_clear_v1(data, size);
}

static_assert(__is_same(decltype(SlicePool::max_count), u32));
static_assert(__int128_t{UINT32_MAX} * SlicePool::kSliceSize +
                  __int128_t{SlicePool::kMaxBulkSlices} * SlicePool::kBulkSliceSize <=
              kArenaMaxBytes);

SliceLease SlicePoolBackend::acquire(i64 needed, bool bulk) {
    if (!pool || needed < 0 || needed > range_constant<SlicePool::kBulkSliceSize>().value())
        return SliceLease::empty();
    if (needed <= range_constant<SlicePool::kSliceSize>().value()) return pool->alloc_lease();
    if (!bulk) return SliceLease::empty();
    return pool->alloc_bulk_lease();
}

}  // namespace rut
