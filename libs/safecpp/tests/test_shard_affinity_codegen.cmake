set(source_const "${CMAKE_CURRENT_BINARY_DIR}/shard_affinity_const_codegen.cc")
file(WRITE "${source_const}" [=[
#include "safecpp/shard_affinity.h"

extern "C" safecpp::u64 same_shard_access(safecpp::u64 v) noexcept {
    constexpr auto s1 = safecpp::shard_id::constant<1>();
    safecpp::shard_local<safecpp::u64> local(s1, v);
    return local.access_or_trap(s1) + 1;
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti
            -I "${INCLUDE_DIR}" -S -emit-llvm "${source_const}" -o -
    OUTPUT_VARIABLE ir_const
    COMMAND_ERROR_IS_FATAL ANY
)
if(ir_const MATCHES "log_and_trap|llvm\\.trap|@abort")
    message(FATAL_ERROR "Constant same-shard access failed to fold away trap check at -O2")
endif()
foreach(sym IN ITEMS "@malloc" "@free" "@_Znw" "@_Zdl" "@__cxa_")
    if(ir_const MATCHES "${sym}")
        message(FATAL_ERROR "Unexpected runtime/stdlib call ${sym} in shard_affinity IR")
    endif()
endforeach()

set(source_mismatch "${CMAKE_CURRENT_BINARY_DIR}/shard_affinity_mismatch_codegen.cc")
file(WRITE "${source_mismatch}" [=[
#include "safecpp/shard_affinity.h"

extern "C" safecpp::u64 wrong_shard_access(safecpp::u64 v) noexcept {
    constexpr auto s1 = safecpp::shard_id::constant<1>();
    constexpr auto s2 = safecpp::shard_id::constant<2>();
    safecpp::shard_local<safecpp::u64> local(s1, v);
    return local.access_or_trap(s2);
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti
            -I "${INCLUDE_DIR}" -S -emit-llvm "${source_mismatch}" -o -
    OUTPUT_VARIABLE ir_mismatch
    COMMAND_ERROR_IS_FATAL ANY
)
if(NOT ir_mismatch MATCHES "log_and_trap|llvm\\.trap")
    message(FATAL_ERROR "Mismatched-shard access unexpectedly dropped trap call at -O2")
endif()
