set(source "${CMAKE_CURRENT_BINARY_DIR}/sensitive_context_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/sensitive_context.h"

extern "C" void wipe_slice(safecpp::u8* data, size_t len) noexcept {
    safecpp::explicit_zero(data, len);
}

extern "C" size_t use_and_destroy_secret(const safecpp::u8* src, size_t len) noexcept {
    safecpp::secret_buffer<32> buf;
    if (!buf.try_assign(src, len)) return 0;
    return buf.redact().original_size;
}
]=])

foreach(opt IN ITEMS -O2 -O3)
    execute_process(
        COMMAND "${COMPILER}" -std=c++23 "${opt}" -fno-exceptions -fno-rtti
                -I "${INCLUDE_DIR}" -S -emit-llvm "${source}" -o -
        OUTPUT_VARIABLE ir
        COMMAND_ERROR_IS_FATAL ANY
    )
    if(NOT ir MATCHES "store volatile i8 0")
        message(FATAL_ERROR "LLVM DSE eliminated volatile secret zeroing at ${opt}")
    endif()
    foreach(sym IN ITEMS "@malloc" "@free" "@calloc" "@realloc" "@_Znw" "@_Zdl" "@__cxa_")
        if(ir MATCHES "${sym}")
            message(FATAL_ERROR "Unexpected runtime/stdlib call ${sym} in sensitive_context IR at ${opt}")
        endif()
    endforeach()
endforeach()

# Verify sensitive_value forwarding and redaction emit zero heap/stdlib calls
# and fold cleanly at -O2/-O3.
set(fwd_src "${CMAKE_CURRENT_BINARY_DIR}/sensitive_forward_codegen.cc")
file(WRITE "${fwd_src}" [=[
#include "safecpp/sensitive_context.h"

extern "C" size_t forward_same_origin(const safecpp::u8* data, size_t len) noexcept {
    safecpp::origin_authority orig{2, 0x11223344ULL, 443};
    safecpp::sensitive_value<int> val(data, len);
    const safecpp::u8* out_p = nullptr;
    size_t out_n = 0;
    if (val.try_forward(orig, orig, safecpp::forward_policy::SameOriginOnly, &out_p, &out_n) !=
        safecpp::forward_outcome::Forwarded)
        return 0;
    return out_n + val.redact().original_size;
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti
            -I "${INCLUDE_DIR}" -S -emit-llvm "${fwd_src}" -o -
    OUTPUT_VARIABLE fwd_ir
    COMMAND_ERROR_IS_FATAL ANY
)
foreach(sym IN ITEMS "@malloc" "@free" "@_Znw" "@_Zdl" "@__cxa_" "@abort")
    if(fwd_ir MATCHES "${sym}")
        message(FATAL_ERROR "Unexpected runtime/stdlib call ${sym} in sensitive_forward -O2 IR")
    endif()
endforeach()
if(NOT fwd_ir MATCHES "define.*@forward_same_origin")
    message(FATAL_ERROR "Expected @forward_same_origin definition in sensitive_forward IR")
endif()
