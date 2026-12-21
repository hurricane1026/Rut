# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on HTTP/1.1 KeepAlivePermit and ConnectionBase reuse transitions.
#
# Required variables passed via -D:
#   CXX_COMPILER        — path to clang++
#   INCLUDE_DIR         — path to repository include/
#   SAFECPP_INCLUDE_DIR — path to libs/safecpp/include/
#   CRYPTO_INCLUDE_DIR  — path to pinned crypto include/

if(NOT CXX_COMPILER)
    message(FATAL_ERROR "CXX_COMPILER must be provided")
endif()
if(NOT INCLUDE_DIR)
    message(FATAL_ERROR "INCLUDE_DIR must be provided")
endif()
if(NOT SAFECPP_INCLUDE_DIR)
    message(FATAL_ERROR "SAFECPP_INCLUDE_DIR must be provided")
endif()
if(NOT CRYPTO_INCLUDE_DIR)
    message(FATAL_ERROR "CRYPTO_INCLUDE_DIR must be provided")
endif()

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/http_lifecycle_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/connection_base.h"
#include "rut/runtime/keep_alive_permit.h"

using namespace rut;

static void dummy_recv(void*, ConnectionBase&, IoEvent) {}

void valid_paths(ConnectionBase& conn, bool loop_draining, bool abort_reuse) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, loop_draining);
    if (!permit) return;
    if (abort_reuse) {
        permit.dismiss();
        return;
    }
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
}

#if defined(BAD_FORGE_PERMIT)
void bad_case(ConnectionBase& conn) {
    KeepAlivePermit forged{0, true};
    conn.transition_to_reading_next_http1_header(forged.transfer(), &dummy_recv);
}
#elif defined(BAD_FORGE_FROM_INPUT)
void bad_case(ConnectionBase& conn) {
    Http1KeepAliveBoundaryInput fake{};
    fake.is_http11 = true;
    fake.keep_alive = true;
    auto permit = KeepAliveLedger::try_prove_from_input(0, fake);
    if (!permit) return;
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
}
#elif defined(BAD_COPY_PERMIT)
void bad_case(ConnectionBase& conn) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_PERMIT)
void bad_case(ConnectionBase& conn) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
}
#elif defined(BAD_LEAK_PERMIT_BRANCH)
void bad_case(ConnectionBase& conn, bool branch) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    if (!permit) return;
    if (branch) return;
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
}
#elif defined(BAD_DOUBLE_CONSUME_PERMIT)
void bad_case(ConnectionBase& conn, bool branch) {
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    if (!permit) return;
    if (branch) conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
    conn.transition_to_reading_next_http1_header(permit.transfer(), &dummy_recv);
}
#elif defined(BAD_DEFAULT_PERMIT_INTO_SINK)
void bad_case(ConnectionBase& conn) {
    KeepAlivePermit empty{};
    conn.transition_to_reading_next_http1_header(empty.transfer(), &dummy_recv);
}
#elif defined(BAD_MISSING_PERMIT)
void bad_case(ConnectionBase& conn) {
    conn.transition_to_reading_next_http1_header(&dummy_recv);
}
#elif defined(BAD_LEGACY_TRANSITION)
void bad_case(ConnectionBase& conn) {
    conn.transition_to_reading_header(&dummy_recv);
}
#endif
]=])

set(common_flags
    -std=c++23
    -fno-exceptions
    -fno-rtti
    -Wconsumed
    -Werror=consumed
    "-I${INCLUDE_DIR}"
    "-I${SAFECPP_INCLUDE_DIR}"
    "-I${CRYPTO_INCLUDE_DIR}"
    -fsyntax-only
    "${src_file}"
)

execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags}
    RESULT_VARIABLE baseline_rc
    OUTPUT_VARIABLE baseline_out
    ERROR_VARIABLE baseline_err
)
if(NOT baseline_rc EQUAL 0)
    message(FATAL_ERROR
        "Valid KeepAlivePermit baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
endif()

set(negative_cases
    BAD_FORGE_PERMIT
    BAD_FORGE_FROM_INPUT
    BAD_COPY_PERMIT
    BAD_UNCHECKED_PERMIT
    BAD_LEAK_PERMIT_BRANCH
    BAD_DOUBLE_CONSUME_PERMIT
    BAD_DEFAULT_PERMIT_INTO_SINK
    BAD_MISSING_PERMIT
    BAD_LEGACY_TRANSITION
)

foreach(case_macro IN LISTS negative_cases)
    execute_process(
        COMMAND "${CXX_COMPILER}" ${common_flags} "-D${case_macro}"
        RESULT_VARIABLE case_rc
        OUTPUT_VARIABLE case_out
        ERROR_VARIABLE case_err
    )
    if(case_rc EQUAL 0)
        message(FATAL_ERROR
            "Expected compile failure for ${case_macro}, but compilation succeeded!")
    endif()
    if(case_macro STREQUAL "BAD_FORGE_PERMIT")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private constructor diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_FORGE_FROM_INPUT")
        if(NOT case_err MATCHES "'try_prove_from_input' is a private member")
            message(FATAL_ERROR "Expected private factory diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_COPY_PERMIT")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Expected deleted copy constructor diagnostic: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_(UNCHECKED|LEAK|DOUBLE_CONSUME|DEFAULT)_PERMIT")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected -Wconsumed diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_MISSING_PERMIT")
        if(NOT case_err MATCHES "too few arguments to function call")
            message(FATAL_ERROR "Expected missing permit diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_LEGACY_TRANSITION")
        if(NOT case_err MATCHES "no member named 'transition_to_reading_header'")
            message(FATAL_ERROR "Expected removed legacy transition diagnostic: ${case_err}")
        endif()
    endif()
endforeach()

file(REMOVE_RECURSE "${test_dir}")
