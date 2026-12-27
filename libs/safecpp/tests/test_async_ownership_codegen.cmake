set(source "${CMAKE_CURRENT_BINARY_DIR}/async_ownership_codegen.cc")
file(WRITE "${source}" [=[
#include "safecpp/async_ownership.h"

extern "C" safecpp::u64 full_lifecycle(safecpp::u64 slot_id, safecpp::i32 rc) noexcept {
    safecpp::async_slot slot(slot_id);
    auto ticket = slot.try_begin_submit();
    if (!ticket.is_valid()) return 0;
    if (!slot.on_submit_ok(static_cast<safecpp::submission_ticket&&>(ticket))) return 0;
    safecpp::completion_evidence ev(slot_id, slot.generation(), rc);
    if (!slot.on_terminal_completion(ev)) return 0;
    auto proof = slot.try_prove_quiescent();
    if (!proof.is_valid()) return 0;
    if (!slot.try_recycle(static_cast<safecpp::quiescent_proof&&>(proof))) return 0;
    return slot.generation();
}
]=])

execute_process(
    COMMAND "${COMPILER}" -std=c++23 -O2 -fno-exceptions -fno-rtti -Wconsumed -Werror=consumed
            -I "${INCLUDE_DIR}" -S -emit-llvm "${source}" -o -
    OUTPUT_VARIABLE ir
    COMMAND_ERROR_IS_FATAL ANY
)
foreach(sym IN ITEMS "@malloc" "@free" "@_Znw" "@_Zdl" "@__cxa_" "@abort")
    if(ir MATCHES "${sym}")
        message(FATAL_ERROR "Unexpected runtime/stdlib call ${sym} in async_ownership -O2 IR")
    endif()
endforeach()
if(NOT ir MATCHES "define.*@full_lifecycle")
    message(FATAL_ERROR "Expected @full_lifecycle definition in async_ownership IR")
endif()
