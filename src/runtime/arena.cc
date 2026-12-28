#include "rut/runtime/arena.h"

#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/slice_pool.h"

namespace rut {

void clear_sensitive_arena_bytes(void* data, i64 size) {
    range_int<0, __int128_t{UINT32_MAX} + 1> admitted_size;
    if (!admitted_size.try_set(size)) RUT_TRAP("sensitive arena clear size exceeds crypto ABI");
    if (admitted_size.value()) {
        rut_crypto_clear_v1(data, admitted_size.to<rut_crypto_size_v1>());
    }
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
