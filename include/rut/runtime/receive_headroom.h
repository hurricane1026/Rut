#pragma once

#include "rut/common/range_int.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/slice_pool.h"

namespace rut {
// Call only after parser views and direct kernel borrowers have retired.
// Selected-buffer receives write elsewhere, so their outstanding CQEs do not
// borrow this application slice. Allocation failure leaves its ownership intact.
template <typename Pool>
[[nodiscard]] bool reserve_request_receive_headroom(Pool& pool, Connection& conn, i64 minimum) {
    if (minimum < 0) return false;
    if (range_int{conn.recv_buf.write_avail()}.value() >= minimum) return true;
    // A send may borrow an interior address even after its callback has
    // detached. Refuse relocation before allocating or touching either slice.
    if (conn.request_slice_sends.pending() ||
        (conn.tls_send_src.valid() && conn.request_slice_contains(conn.tls_send_src.data())))
        return false;
    const i64 used = conn.recv_buf.len();
    constexpr i64 kCapacity = SlicePool::kBulkSliceSize;
    if (minimum > kCapacity || used > kCapacity - minimum) return false;
    SliceLease storage = pool.alloc_bulk_lease();
    if (!storage) return false;
    if (used)
        __builtin_memcpy(storage.data(),
                         conn.recv_buf.data(),
                         range_int{used}.max(range_constant<0>()).to_u64());
    conn.recv_slice.release(pool);
    conn.bind_request_receive_buffer(storage.transfer());
    conn.recv_buf.commit(used);
    return true;
}
}  // namespace rut
