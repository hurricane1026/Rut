# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on OutboundH1HeaderPermit and OutboundH2HeaderPermit (issue #1517).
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

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/http_outbound_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/http_outbound_permit.h"

using namespace rut;

struct TestHeaderKV {
    const char* key_data;
    i64 key_len;
    const char* value_data;
    i64 value_len;
};

i64 valid_h1_paths(const TestHeaderKV* hdrs,
                   i64 n,
                   const u8* buf,
                   i64 header_end,
                   const hpack::Header* h2_hs,
                   i64 h2_n,
                   bool abort_early) {
    auto p1 = OutboundH1HeaderLedger::try_admit_local_response(200, hdrs, n);
    if (!p1) return 0;
    if (abort_early) {
        p1.dismiss();
        return -1;
    }
    const i64 c1 = admit_outbound_h1_headers(p1.transfer());

    auto p2 = OutboundH1HeaderLedger::try_admit_h2_downgrade_request(h2_hs, h2_n);
    if (!p2) return c1;
    const i64 c2 = admit_outbound_h1_headers(p2.transfer());

    auto p3 = OutboundH1HeaderLedger::try_admit_proxy_header_block(buf, header_end, false);
    if (!p3) return c2;
    return admit_outbound_h1_headers(p3.transfer());
}

i64 valid_h2_paths(u16 status, const hpack::Header* hdrs, i64 nhdrs, bool abort_early) {
    auto p1 = OutboundH2HeaderLedger::try_admit_response(status, hdrs, nhdrs, 0, false);
    if (!p1) return 0;
    if (abort_early) {
        p1.dismiss();
        return -1;
    }
    const i64 c1 = admit_outbound_h2_headers(p1.transfer());

    auto p2 = OutboundH2HeaderLedger::try_admit_headers(hdrs, nhdrs);
    if (!p2) return c1;
    return admit_outbound_h2_headers(p2.transfer());
}

#if defined(BAD_FORGE_H1_PERMIT)
i64 bad_case() {
    OutboundH1HeaderPermit forged{16, true};
    return admit_outbound_h1_headers(forged.transfer());
}
#elif defined(BAD_COPY_H1_PERMIT)
void bad_case(const u8* buf, i64 header_end) {
    auto permit = OutboundH1HeaderLedger::try_admit_proxy_header_block(buf, header_end, false);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_H1_PERMIT)
i64 bad_case(const u8* buf, i64 header_end) {
    auto permit = OutboundH1HeaderLedger::try_admit_proxy_header_block(buf, header_end, false);
    return admit_outbound_h1_headers(permit.transfer());
}
#elif defined(BAD_LEAK_H1_PERMIT_BRANCH)
i64 bad_case(const u8* buf, i64 header_end, bool branch) {
    auto permit = OutboundH1HeaderLedger::try_admit_proxy_header_block(buf, header_end, false);
    if (!permit) return 0;
    if (branch) return 0;
    return admit_outbound_h1_headers(permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_H1_PERMIT)
i64 bad_case(const u8* buf, i64 header_end, bool branch) {
    auto permit = OutboundH1HeaderLedger::try_admit_proxy_header_block(buf, header_end, false);
    if (!permit) return 0;
    if (branch) {
        [[maybe_unused]] const i64 first = admit_outbound_h1_headers(permit.transfer());
    }
    return admit_outbound_h1_headers(permit.transfer());
}
#elif defined(BAD_DEFAULT_H1_PERMIT_INTO_SINK)
i64 bad_case() {
    OutboundH1HeaderPermit empty{};
    return admit_outbound_h1_headers(empty.transfer());
}
#elif defined(BAD_FORGE_H2_PERMIT)
i64 bad_case() {
    OutboundH2HeaderPermit forged{2, true};
    return admit_outbound_h2_headers(forged.transfer());
}
#elif defined(BAD_COPY_H2_PERMIT)
void bad_case(const hpack::Header* hdrs, i64 nhdrs) {
    auto permit = OutboundH2HeaderLedger::try_admit_headers(hdrs, nhdrs);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_H2_PERMIT)
i64 bad_case(const hpack::Header* hdrs, i64 nhdrs) {
    auto permit = OutboundH2HeaderLedger::try_admit_headers(hdrs, nhdrs);
    return admit_outbound_h2_headers(permit.transfer());
}
#elif defined(BAD_LEAK_H2_PERMIT_BRANCH)
i64 bad_case(const hpack::Header* hdrs, i64 nhdrs, bool branch) {
    auto permit = OutboundH2HeaderLedger::try_admit_headers(hdrs, nhdrs);
    if (!permit) return 0;
    if (branch) return 0;
    return admit_outbound_h2_headers(permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_H2_PERMIT)
i64 bad_case(const hpack::Header* hdrs, i64 nhdrs, bool branch) {
    auto permit = OutboundH2HeaderLedger::try_admit_headers(hdrs, nhdrs);
    if (!permit) return 0;
    if (branch) {
        [[maybe_unused]] const i64 first = admit_outbound_h2_headers(permit.transfer());
    }
    return admit_outbound_h2_headers(permit.transfer());
}
#elif defined(BAD_DEFAULT_H2_PERMIT_INTO_SINK)
i64 bad_case() {
    OutboundH2HeaderPermit empty{};
    return admit_outbound_h2_headers(empty.transfer());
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
        "Valid OutboundH1/H2HeaderPermit baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
endif()

set(negative_cases
    BAD_FORGE_H1_PERMIT
    BAD_COPY_H1_PERMIT
    BAD_UNCHECKED_H1_PERMIT
    BAD_LEAK_H1_PERMIT_BRANCH
    BAD_DOUBLE_CONSUME_H1_PERMIT
    BAD_DEFAULT_H1_PERMIT_INTO_SINK
    BAD_FORGE_H2_PERMIT
    BAD_COPY_H2_PERMIT
    BAD_UNCHECKED_H2_PERMIT
    BAD_LEAK_H2_PERMIT_BRANCH
    BAD_DOUBLE_CONSUME_H2_PERMIT
    BAD_DEFAULT_H2_PERMIT_INTO_SINK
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
    if(case_macro MATCHES "^BAD_FORGE_H[12]_PERMIT$")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private constructor diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_COPY_H[12]_PERMIT$")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Expected deleted copy constructor diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_(UNCHECKED|LEAK|DOUBLE_CONSUME|DEFAULT)_H[12]_PERMIT")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected -Wconsumed diagnostic for ${case_macro}: ${case_err}")
        endif()
    endif()
endforeach()

file(REMOVE_RECURSE "${test_dir}")
