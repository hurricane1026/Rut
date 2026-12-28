set(source "${CMAKE_CURRENT_BINARY_DIR}/validated_view_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/validated_view.h"

struct PathTag {};
struct AuthTag {};

extern "C" bool check_authorized(safecpp::authorized_view<PathTag, AuthTag> view,
                                 safecpp::input_version current_v,
                                 safecpp::policy_epoch current_e,
                                 const safecpp::u8** out_ptr,
                                 size_t* out_len) {
    return view.try_bytes(current_v, current_e, out_ptr, out_len);
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti -I "${INCLUDE_DIR}"
            -S "${source}" -o -
    OUTPUT_VARIABLE asm_output
    COMMAND_ERROR_IS_FATAL ANY
)

string(REGEX MATCH "check_authorized:.*\n\\.Lfunc_end0:" block "${asm_output}")
if(block STREQUAL "")
    message(FATAL_ERROR "Failed to extract check_authorized assembly block")
endif()
if(block MATCHES "\t(call|bl)[ \t]")
    message(FATAL_ERROR "validated_view::try_bytes emitted a non-inlined call:\n${block}")
endif()
if(block MATCHES "subq.*%rsp|sub.*sp, sp")
    message(FATAL_ERROR "validated_view::try_bytes allocated a stack frame:\n${block}")
endif()
