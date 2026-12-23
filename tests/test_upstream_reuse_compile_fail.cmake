# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on UpstreamReusePermit and return_idle_upstream() (issue #1511).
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

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/upstream_reuse_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/connection_base.h"
#include "rut/runtime/upstream_reuse_permit.h"

using namespace rut;

struct MockPoolLoop {
    [[nodiscard]] bool return_idle_upstream(ConnectionBase& conn,
                                            u16,
                                            u8,
                                            RUT_CONSUME_PARAM UpstreamReusePermit&& permit) {
        const i64 id = permit.consume();
        return id == range_int{conn.id}.value();
    }
};

bool valid_paths(MockPoolLoop& loop,
                 ConnectionBase& conn,
                 const RouteConfig* cfg,
                 bool loop_draining,
                 bool abort_reuse) {
    auto permit = UpstreamReuseLedger::try_prove_upstream_reuse(conn, true, cfg, loop_draining);
    if (!permit) return false;
    if (abort_reuse) {
        permit.dismiss();
        return false;
    }
    return loop.return_idle_upstream(conn, 0, 0, permit.transfer());
}

#if defined(BAD_FORGE_UPSTREAM_PERMIT)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn) {
    UpstreamReusePermit forged{0, true};
    return loop.return_idle_upstream(conn, 0, 0, forged.transfer());
}
#elif defined(BAD_FORGE_FROM_INPUT)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn) {
    UpstreamReuseBoundaryInput fake{};
    fake.has_live_fd = true;
    fake.upstream_keep_alive = true;
    fake.config_matches = true;
    auto permit = UpstreamReuseLedger::try_prove_from_input(0, fake);
    if (!permit) return false;
    return loop.return_idle_upstream(conn, 0, 0, permit.transfer());
}
#elif defined(BAD_COPY_UPSTREAM_PERMIT)
void bad_case(ConnectionBase& conn, const RouteConfig* cfg) {
    auto permit = UpstreamReuseLedger::try_prove_upstream_reuse(conn, true, cfg, false);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_UPSTREAM_PERMIT)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn, const RouteConfig* cfg) {
    auto permit = UpstreamReuseLedger::try_prove_upstream_reuse(conn, true, cfg, false);
    return loop.return_idle_upstream(conn, 0, 0, permit.transfer());
}
#elif defined(BAD_LEAK_UPSTREAM_PERMIT_BRANCH)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn, const RouteConfig* cfg, bool branch) {
    auto permit = UpstreamReuseLedger::try_prove_upstream_reuse(conn, true, cfg, false);
    if (!permit) return false;
    if (branch) return false;
    return loop.return_idle_upstream(conn, 0, 0, permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_UPSTREAM_PERMIT)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn, const RouteConfig* cfg, bool branch) {
    auto permit = UpstreamReuseLedger::try_prove_upstream_reuse(conn, true, cfg, false);
    if (!permit) return false;
    if (branch) (void)loop.return_idle_upstream(conn, 0, 0, permit.transfer());
    return loop.return_idle_upstream(conn, 0, 0, permit.transfer());
}
#elif defined(BAD_DEFAULT_UPSTREAM_PERMIT_INTO_SINK)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn) {
    UpstreamReusePermit empty{};
    return loop.return_idle_upstream(conn, 0, 0, empty.transfer());
}
#elif defined(BAD_MISSING_UPSTREAM_PERMIT)
bool bad_case(MockPoolLoop& loop, ConnectionBase& conn) {
    return loop.return_idle_upstream(conn, 0, 0);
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
        "Valid UpstreamReusePermit baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
endif()

set(negative_cases
    BAD_FORGE_UPSTREAM_PERMIT
    BAD_FORGE_FROM_INPUT
    BAD_COPY_UPSTREAM_PERMIT
    BAD_UNCHECKED_UPSTREAM_PERMIT
    BAD_LEAK_UPSTREAM_PERMIT_BRANCH
    BAD_DOUBLE_CONSUME_UPSTREAM_PERMIT
    BAD_DEFAULT_UPSTREAM_PERMIT_INTO_SINK
    BAD_MISSING_UPSTREAM_PERMIT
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
    if(case_macro STREQUAL "BAD_FORGE_UPSTREAM_PERMIT")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private constructor diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_FORGE_FROM_INPUT")
        if(NOT case_err MATCHES "'try_prove_from_input' is a private member")
            message(FATAL_ERROR "Expected private factory diagnostic: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_COPY_UPSTREAM_PERMIT")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Expected deleted copy constructor diagnostic: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_(UNCHECKED|LEAK|DOUBLE_CONSUME|DEFAULT)_UPSTREAM_PERMIT")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected -Wconsumed diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro STREQUAL "BAD_MISSING_UPSTREAM_PERMIT")
        if(NOT case_err MATCHES "too few arguments to function call")
            message(FATAL_ERROR "Expected missing permit diagnostic: ${case_err}")
        endif()
    endif()
endforeach()

file(REMOVE_RECURSE "${test_dir}")
