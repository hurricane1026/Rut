set(source "${CMAKE_CURRENT_BINARY_DIR}/complete_reset_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/complete_reset.h"
#ifdef PLAIN
#undef SAFECPP_REUSABLE
#undef SAFECPP_RESET_FIELD
#undef SAFECPP_PRESERVE
#undef SAFECPP_GENERATION
#undef SAFECPP_RETIRE_FIELD
#undef SAFECPP_RESET_CALLBACK
#undef SAFECPP_ACQUIRE
#undef SAFECPP_PUBLISH
#undef SAFECPP_RESETS
#undef SAFECPP_RETIRES
#undef SAFECPP_ADVANCES
#define SAFECPP_REUSABLE
#define SAFECPP_RESET_FIELD
#define SAFECPP_PRESERVE
#define SAFECPP_GENERATION
#define SAFECPP_RETIRE_FIELD
#define SAFECPP_RESET_CALLBACK(ctx)
#define SAFECPP_ACQUIRE
#define SAFECPP_PUBLISH
#define SAFECPP_RESETS(field)
#define SAFECPP_RETIRES(field)
#define SAFECPP_ADVANCES(field)
#endif
using Callback = void (*)(void*);
struct SAFECPP_REUSABLE Entry {
    SAFECPP_PRESERVE const int id;
    SAFECPP_GENERATION unsigned generation;
    SAFECPP_RESET_FIELD int size;
    SAFECPP_RESET_CALLBACK(context) Callback callback;
    SAFECPP_RESET_FIELD void* context;
    SAFECPP_RETIRE_FIELD int fd;

    SAFECPP_RETIRES(fd) void close_old();
    SAFECPP_PUBLISH void publish() const;

    SAFECPP_ACQUIRE bool acquire(bool ok, int n) {
        if (!ok) return false;
        close_old();
        fd = -1;
        ++generation;
        size = n;
        callback = nullptr;
        context = nullptr;
        publish();
        return true;
    }
};
bool run(Entry& e, bool ok, int n) { return e.acquire(ok, n); }
]=])

foreach(opt IN ITEMS -O0 -O2 -O3)
    foreach(mode IN ITEMS PLAIN NORMAL)
        execute_process(
            COMMAND "${COMPILER}" -std=c++23 "${opt}" "-D${mode}" -I "${INCLUDE_DIR}"
                    -S "${source}" -o -
            OUTPUT_VARIABLE asm_${mode}
            COMMAND_ERROR_IS_FATAL ANY
        )
    endforeach()
    if(NOT asm_PLAIN STREQUAL asm_NORMAL OR asm_NORMAL STREQUAL "")
        message(FATAL_ERROR "Complete reset annotations changed assembly at ${opt}")
    endif()
endforeach()
