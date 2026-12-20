# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# ownership enforcement on SliceLease and EpochLease.
#
# Required variables passed via -D:
#   CXX_COMPILER  — path to clang++
#   INCLUDE_DIR   — path to repository include/

if(NOT CXX_COMPILER)
    message(FATAL_ERROR "CXX_COMPILER must be provided")
endif()
if(NOT INCLUDE_DIR)
    message(FATAL_ERROR "INCLUDE_DIR must be provided")
endif()

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/linear_lease_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/common/unique_ptr.h"
#include "rut/runtime/epoch_pin.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/slab_pool.h"
#include "rut/runtime/slice_pool.h"

namespace rut {
struct RouteConfig {
    i64 version;
};
}  // namespace rut

using namespace rut;

void valid_paths(SlicePool& pool, SliceSlot& slot, ShardEpoch& epoch, const RouteConfig* cfg, bool c) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    if (c) {
        (void)lease.data();
        lease.release(pool);
    } else {
        slot.store(pool, lease.transfer());
    }

    EpochLease pin = EpochLease::pin(&epoch, cfg);
    if (!pin) return;
    if (c) {
        (void)pin.config();
        pin.release();
    } else {
        PinnedConfigSlot pslot{};
        pslot.store(pin.transfer());
        pslot.release();
    }
}

#if defined(BAD_SLICE_UAF_BRANCH)
void bad_case(SlicePool& pool, bool c) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    if (c) lease.release(pool);
    (void)lease.data();
    lease.release(pool);
}
#elif defined(BAD_SLICE_DOUBLE_FREE_BRANCH)
void bad_case(SlicePool& pool, bool c) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    if (c) lease.release(pool);
    lease.release(pool);
}
#elif defined(BAD_SLICE_USE_UNCHECKED)
void bad_case(SlicePool& pool) {
    SliceLease lease = pool.alloc_lease();
    (void)lease.data();
    lease.release(pool);
}
#elif defined(BAD_SLICE_USE_AFTER_STORE)
void bad_case(SlicePool& pool, SliceSlot& slot) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    slot.store(pool, lease.transfer());
    (void)lease.data();
}
#elif defined(BAD_SLICE_USE_AFTER_TRANSFER)
void bad_case(SlicePool& pool) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    SliceLease moved = lease.transfer();
    (void)lease.data();
    moved.release(pool);
}
#elif defined(BAD_SLICE_LEAK_BRANCH)
void bad_case(SlicePool& pool, bool c) {
    SliceLease lease = pool.alloc_lease();
    if (!lease) return;
    if (c) return;
    lease.release(pool);
}
#elif defined(BAD_EPOCH_USE_AFTER_RELEASE)
void bad_case(ShardEpoch& epoch, const RouteConfig* cfg) {
    EpochLease pin = EpochLease::pin(&epoch, cfg);
    if (!pin) return;
    pin.release();
    (void)pin.config();
}
#elif defined(BAD_EPOCH_LEAK_BRANCH)
void bad_case(ShardEpoch& epoch, const RouteConfig* cfg, bool c) {
    EpochLease pin = EpochLease::pin(&epoch, cfg);
    if (!pin) return;
    if (c) return;
    pin.release();
}
#elif defined(BAD_EPOCH_USE_UNCHECKED)
void bad_case(ShardEpoch& epoch, const RouteConfig* cfg) {
    EpochLease pin = EpochLease::pin(&epoch, cfg);
    (void)pin.config();
    pin.release();
}
#elif defined(BAD_SLAB_LEASE_UAF_BRANCH)
struct SampleObj {
    i64 x;
};
void bad_case(SlabPool<SampleObj, 4>& pool, bool c) {
    auto lease = pool.alloc_lease();
    if (!lease) return;
    if (c) lease.release(pool);
    (void)lease->x;
    lease.release(pool);
}
#elif defined(BAD_SLAB_LEASE_LEAK_BRANCH)
struct SampleObj {
    i64 x;
};
void bad_case(SlabPool<SampleObj, 4>& pool, bool c) {
    auto lease = pool.alloc_lease();
    if (!lease) return;
    if (c) return;
    lease.release(pool);
}
#elif defined(BAD_RETURN_LOCAL_BORROW)
Borrow<i64> bad_case(i64* value) {
    auto owner = BorrowablePtr<i64>::adopt_in_place(value);
    return owner.borrow();
}
#elif defined(BAD_HANDLE_CROSS_TYPE)
void accept_h2(H2Handle);
void bad_case(ConnHandle conn) {
    accept_h2(conn);
}
#endif
]=])

set(common_flags
    -std=c++23
    -fno-exceptions
    -fno-rtti
    -Wconsumed
    -Werror=consumed
    -I${INCLUDE_DIR}
    -I${INCLUDE_DIR}/../libs/safecpp/include
    -fsyntax-only
)

# 1. Baseline positive proof must compile cleanly.
execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags} "${src_file}"
    RESULT_VARIABLE pos_rc
    ERROR_VARIABLE pos_err
)
if(NOT pos_rc EQUAL 0)
    message(FATAL_ERROR "Positive linear lease proof failed to compile:\n${pos_err}")
endif()

# 2. Every negative case must be rejected specifically by -Wconsumed.
set(bad_cases
    BAD_SLICE_UAF_BRANCH
    BAD_SLICE_DOUBLE_FREE_BRANCH
    BAD_SLICE_USE_UNCHECKED
    BAD_SLICE_USE_AFTER_STORE
    BAD_SLICE_USE_AFTER_TRANSFER
    BAD_SLICE_LEAK_BRANCH
    BAD_EPOCH_USE_AFTER_RELEASE
    BAD_EPOCH_LEAK_BRANCH
    BAD_EPOCH_USE_UNCHECKED
    BAD_SLAB_LEASE_UAF_BRANCH
    BAD_SLAB_LEASE_LEAK_BRANCH
)

foreach(case_name IN LISTS bad_cases)
    execute_process(
        COMMAND "${CXX_COMPILER}" ${common_flags} "-D${case_name}" "${src_file}"
        RESULT_VARIABLE neg_rc
        ERROR_VARIABLE neg_err
    )
    if(neg_rc EQUAL 0)
        message(FATAL_ERROR "Negative case ${case_name} unexpectedly compiled!")
    endif()
    string(FIND "${neg_err}" "-Wconsumed" found_consumed)
    if(found_consumed EQUAL -1)
        message(FATAL_ERROR "Negative case ${case_name} failed for an unexpected reason (not -Wconsumed):\n${neg_err}")
    endif()
endforeach()

# 3. Distinct PoolHandle<Tag> types must fail to convert across pools.
execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags} "-DBAD_HANDLE_CROSS_TYPE" "${src_file}"
    RESULT_VARIABLE type_rc
    ERROR_VARIABLE type_err
)
if(type_rc EQUAL 0)
    message(FATAL_ERROR "Negative case BAD_HANDLE_CROSS_TYPE unexpectedly compiled!")
endif()

# 4. A borrow must not be returned from a local owner.
execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags} -Werror=return-stack-address
            -DBAD_RETURN_LOCAL_BORROW "${src_file}"
    RESULT_VARIABLE borrow_rc
    ERROR_VARIABLE borrow_err
)
if(borrow_rc EQUAL 0 OR NOT borrow_err MATCHES "-Wreturn-stack-address")
    message(FATAL_ERROR "Expected a local borrow lifetime diagnostic:\n${borrow_err}")
endif()

file(REMOVE_RECURSE "${test_dir}")
