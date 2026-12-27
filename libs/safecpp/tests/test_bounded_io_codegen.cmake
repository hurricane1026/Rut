# Compare the same translation unit with and without the cursor wrapper.
set(source "${CMAKE_CURRENT_BINARY_DIR}/bounded_io_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/bounded_io.h"
using namespace safecpp;

bool exact(u8 (&dst)[4], const u8 (&src)[4]) {
#ifdef PLAIN
    __builtin_memmove(dst, src, 4);
    return true;
#else
    bounded_writer out(dst);
    return out.try_write(src);
#endif
}

bool prefix(u8 (&dst)[16], const u8 (&src)[32], i64 n) {
#ifdef PLAIN
    if (n < 0 || n > 16) return false;
    if (n) __builtin_memmove(dst, src, static_cast<size_t>(n));
    return true;
#else
    bounded_reader in(src);
    return in.try_read(dst, n);
#endif
}
]=])

foreach(mode IN ITEMS PLAIN CURSOR)
    execute_process(
        COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti -nostdinc++
                "-D${mode}" -I "${INCLUDE_DIR}" -S "${source}" -o -
        OUTPUT_VARIABLE asm_${mode}
        COMMAND_ERROR_IS_FATAL ANY
    )
endforeach()
if(NOT asm_PLAIN STREQUAL asm_CURSOR OR asm_CURSOR STREQUAL "")
    message(FATAL_ERROR "Bounded I/O differs from the checked memmove baseline at -O2")
endif()
