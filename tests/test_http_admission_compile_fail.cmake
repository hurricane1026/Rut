# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on Http1AdmissionPermit and Http2AdmissionPermit (issue #1507).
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

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/http_admission_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/http_admission_permit.h"

using namespace rut;

i64 valid_h1_paths(const u8* buf, i64 len, HttpParser* parser, ParsedRequest* req, bool abort_early) {
    auto permit = Http1AdmissionLedger::try_admit(buf, len, parser, req);
    if (!permit) return 0;
    if (abort_early) {
        permit.dismiss();
        return -1;
    }
    return admit_http1_request_for_dispatch(permit.transfer());
}

void valid_h2_paths(const hpack::Header* headers, i64 nheaders, ParsedRequest* req, bool abort_early) {
    auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, req);
    if (!permit) return;
    if (abort_early) {
        permit.dismiss();
        return;
    }
    admit_http2_request_for_dispatch(permit.transfer());
}

i64 valid_resp_paths(const u8* buf, i64 len, HttpResponseParser* parser, ParsedResponse* resp, bool abort_early) {
    auto permit = HttpResponseAdmissionLedger::try_admit(buf, len, parser, resp);
    if (!permit) return 0;
    if (abort_early) {
        permit.dismiss();
        return -1;
    }
    return admit_http1_response_for_dispatch(permit.transfer());
}

#if defined(BAD_FORGE_H1_PERMIT)
i64 bad_case() {
    Http1AdmissionPermit forged{16, true};
    return admit_http1_request_for_dispatch(forged.transfer());
}
#elif defined(BAD_COPY_H1_PERMIT)
void bad_case(const u8* buf, i64 len, HttpParser* parser, ParsedRequest* req) {
    auto permit = Http1AdmissionLedger::try_admit(buf, len, parser, req);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_H1_PERMIT)
i64 bad_case(const u8* buf, i64 len, HttpParser* parser, ParsedRequest* req) {
    auto permit = Http1AdmissionLedger::try_admit(buf, len, parser, req);
    return admit_http1_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_LEAK_H1_PERMIT_BRANCH)
i64 bad_case(const u8* buf, i64 len, HttpParser* parser, ParsedRequest* req, bool branch) {
    auto permit = Http1AdmissionLedger::try_admit(buf, len, parser, req);
    if (!permit) return 0;
    if (branch) return 0;
    return admit_http1_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_H1_PERMIT)
i64 bad_case(const u8* buf, i64 len, HttpParser* parser, ParsedRequest* req, bool branch) {
    auto permit = Http1AdmissionLedger::try_admit(buf, len, parser, req);
    if (!permit) return 0;
    if (branch) {
        [[maybe_unused]] const i64 first = admit_http1_request_for_dispatch(permit.transfer());
    }
    return admit_http1_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_DEFAULT_H1_PERMIT_INTO_SINK)
i64 bad_case() {
    Http1AdmissionPermit empty{};
    return admit_http1_request_for_dispatch(empty.transfer());
}
#elif defined(BAD_FORGE_H2_PERMIT)
void bad_case() {
    Http2AdmissionPermit forged{true};
    admit_http2_request_for_dispatch(forged.transfer());
}
#elif defined(BAD_COPY_H2_PERMIT)
void bad_case(const hpack::Header* headers, i64 nheaders, ParsedRequest* req) {
    auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, req);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_H2_PERMIT)
void bad_case(const hpack::Header* headers, i64 nheaders, ParsedRequest* req) {
    auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, req);
    admit_http2_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_LEAK_H2_PERMIT_BRANCH)
void bad_case(const hpack::Header* headers, i64 nheaders, ParsedRequest* req, bool branch) {
    auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, req);
    if (!permit) return;
    if (branch) return;
    admit_http2_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_H2_PERMIT)
void bad_case(const hpack::Header* headers, i64 nheaders, ParsedRequest* req, bool branch) {
    auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, req);
    if (!permit) return;
    if (branch) admit_http2_request_for_dispatch(permit.transfer());
    admit_http2_request_for_dispatch(permit.transfer());
}
#elif defined(BAD_DEFAULT_H2_PERMIT_INTO_SINK)
void bad_case() {
    Http2AdmissionPermit empty{};
    admit_http2_request_for_dispatch(empty.transfer());
}
#elif defined(BAD_FORGE_RESP_PERMIT)
i64 bad_case() {
    HttpResponseAdmissionPermit forged{16, true};
    return admit_http1_response_for_dispatch(forged.transfer());
}
#elif defined(BAD_COPY_RESP_PERMIT)
void bad_case(const u8* buf, i64 len, HttpResponseParser* parser, ParsedResponse* resp) {
    auto permit = HttpResponseAdmissionLedger::try_admit(buf, len, parser, resp);
    if (!permit) return;
    auto copy = permit;
    permit.dismiss();
    copy.dismiss();
}
#elif defined(BAD_UNCHECKED_RESP_PERMIT)
i64 bad_case(const u8* buf, i64 len, HttpResponseParser* parser, ParsedResponse* resp) {
    auto permit = HttpResponseAdmissionLedger::try_admit(buf, len, parser, resp);
    return admit_http1_response_for_dispatch(permit.transfer());
}
#elif defined(BAD_LEAK_RESP_PERMIT_BRANCH)
i64 bad_case(const u8* buf, i64 len, HttpResponseParser* parser, ParsedResponse* resp, bool branch) {
    auto permit = HttpResponseAdmissionLedger::try_admit(buf, len, parser, resp);
    if (!permit) return 0;
    if (branch) return 0;
    return admit_http1_response_for_dispatch(permit.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_RESP_PERMIT)
i64 bad_case(const u8* buf, i64 len, HttpResponseParser* parser, ParsedResponse* resp, bool branch) {
    auto permit = HttpResponseAdmissionLedger::try_admit(buf, len, parser, resp);
    if (!permit) return 0;
    if (branch) (void)admit_http1_response_for_dispatch(permit.transfer());
    return admit_http1_response_for_dispatch(permit.transfer());
}
#elif defined(BAD_DEFAULT_RESP_PERMIT_INTO_SINK)
i64 bad_case() {
    HttpResponseAdmissionPermit empty{};
    return admit_http1_response_for_dispatch(empty.transfer());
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
        "Valid Http1/Http2AdmissionPermit baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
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
    BAD_FORGE_RESP_PERMIT
    BAD_COPY_RESP_PERMIT
    BAD_UNCHECKED_RESP_PERMIT
    BAD_LEAK_RESP_PERMIT_BRANCH
    BAD_DOUBLE_CONSUME_RESP_PERMIT
    BAD_DEFAULT_RESP_PERMIT_INTO_SINK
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
    if(case_macro MATCHES "^BAD_FORGE_(H[12]|RESP)_PERMIT$")
        if(NOT case_err MATCHES "private constructor")
            message(FATAL_ERROR "Expected private constructor diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_COPY_(H[12]|RESP)_PERMIT$")
        if(NOT case_err MATCHES "deleted constructor")
            message(FATAL_ERROR "Expected deleted copy constructor diagnostic for ${case_macro}: ${case_err}")
        endif()
    elseif(case_macro MATCHES "^BAD_(UNCHECKED|LEAK|DOUBLE_CONSUME|DEFAULT)_(H[12]|RESP)_PERMIT")
        if(NOT case_err MATCHES "-Wconsumed")
            message(FATAL_ERROR "Expected -Wconsumed diagnostic for ${case_macro}: ${case_err}")
        endif()
    endif()
endforeach()

file(REMOVE_RECURSE "${test_dir}")
