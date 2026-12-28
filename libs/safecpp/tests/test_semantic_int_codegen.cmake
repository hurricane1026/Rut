set(source "${CMAKE_CURRENT_BINARY_DIR}/semantic_int_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/semantic_int.h"
#include <stdint.h>

extern "C" bool add_semantic(int64_t a, int64_t b, int64_t* out) {
    safecpp::byte_count x, y, sum;
    if (!safecpp::byte_count::try_from(a, &x) || !safecpp::byte_count::try_from(b, &y))
        return false;
    if (!safecpp::byte_count::try_add(x, y, &sum)) return false;
    *out = sum.raw();
    return true;
}

extern "C" bool add_raw(int64_t a, int64_t b, int64_t* out) {
    if (a < 0 || b < 0) return false;
    int64_t sum = 0;
    if (__builtin_add_overflow(a, b, &sum)) return false;
    *out = sum;
    return true;
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti -I "${INCLUDE_DIR}"
            -S "${source}" -o -
    OUTPUT_VARIABLE asm_output
    COMMAND_ERROR_IS_FATAL ANY
)

string(REGEX MATCH "add_semantic:.*\n\\.Lfunc_end0:" sem_block "${asm_output}")
if(sem_block STREQUAL "")
    message(FATAL_ERROR "Failed to extract add_semantic assembly block")
endif()
if(sem_block MATCHES "\t(call|bl)[ \t]")
    message(FATAL_ERROR "add_semantic emitted a non-inlined function call:\n${sem_block}")
endif()
if(sem_block MATCHES "subq.*%rsp|sub.*sp, sp")
    message(FATAL_ERROR "add_semantic allocated a stack frame:\n${sem_block}")
endif()
