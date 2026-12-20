# Verify that Clang -Wconsumed -Werror=consumed rejects linear typestate violations
# using safecpp/linear_type.h.

if(NOT DEFINED COMPILER OR NOT DEFINED INCLUDE_DIR)
    message(FATAL_ERROR "COMPILER and INCLUDE_DIR must be defined")
endif()

set(_TMP_DIR "${CMAKE_BINARY_DIR}/safecpp_linear_compile_fail_tmp")
file(MAKE_DIRECTORY "${_TMP_DIR}")

function(expect_compile_fail NAME SOURCE_CODE EXPECTED_DIAG)
    set(_SRC "${_TMP_DIR}/${NAME}.cc")
    file(WRITE "${_SRC}" "${SOURCE_CODE}")
    execute_process(
        COMMAND "${COMPILER}" -std=c++23 -fsyntax-only -fno-exceptions -fno-rtti
                -Wconsumed -Werror=consumed -I "${INCLUDE_DIR}" "${_SRC}"
        RESULT_VARIABLE _RC
        OUTPUT_VARIABLE _OUT
        ERROR_VARIABLE _ERR
    )
    if(_RC EQUAL 0)
        message(FATAL_ERROR "${NAME}: expected compile failure but compilation succeeded")
    endif()
    string(FIND "${_ERR}" "${EXPECTED_DIAG}" _POS)
    if(_POS EQUAL -1)
        message(FATAL_ERROR "${NAME}: expected '${EXPECTED_DIAG}' in stderr, got:\n${_ERR}")
    endif()
endfunction()

set(_COMMON_DECL "
#include \"safecpp/linear_type.h\"
class SAFECPP_CONSUMABLE(unknown) Handle {
public:
    SAFECPP_RETURN_TYPESTATE(unconsumed) Handle() = default;
    SAFECPP_CALLABLE_WHEN(consumed) ~Handle() {}
    SAFECPP_CALLABLE_WHEN(unconsumed) int read() const { return 1; }
    SAFECPP_CALLABLE_WHEN(unconsumed) SAFECPP_SET_TYPESTATE(consumed) void release() {}
};
")

expect_compile_fail(use_after_release "${_COMMON_DECL}
int bad() {
    Handle h;
    h.release();
    return h.read();
}
" "invalid invocation of method 'read'")

expect_compile_fail(leak_unconsumed "${_COMMON_DECL}
void bad() {
    Handle h;
}
" "invalid invocation of method '~Handle'")

expect_compile_fail(double_release "${_COMMON_DECL}
void bad() {
    Handle h;
    h.release();
    h.release();
}
" "invalid invocation of method 'release'")

message(STATUS "safecpp linear typestate compile-fail tests passed")
