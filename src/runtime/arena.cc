#include "rut/runtime/arena.h"

#include "rut/runtime/slice_pool.h"

namespace rut {

u8* SlicePoolBackend::acquire(i64 needed, i64* out_size) {
    if (!pool || needed < 0) return nullptr;
    if (needed > SlicePool::kSliceSize) return nullptr;  // won't fit in one slice
    u8* slice = pool->alloc();
    if (!slice) return nullptr;
    *out_size = SlicePool::kSliceSize;
    return slice;
}

void SlicePoolBackend::release(u8* ptr, i64 size) {
    if (pool && size >= 0) pool->free(ptr);
}

}  // namespace rut
