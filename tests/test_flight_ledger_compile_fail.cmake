# Compile-time negative proof for Clang -Wconsumed -Werror=consumed linear
# enforcement on QuiescentProof and FlightLedger.
#
# Required variables passed via -D:
#   CXX_COMPILER  — path to clang++
#   INCLUDE_DIR   — path to repository include/

if(NOT CXX_COMPILER)
    message(FATAL_ERROR "CXX_COMPILER must be provided")
endif()
if(NOT INCLUDE_DIR)
    message(FATAL_ERROR "INCLUDE_DIR must be provided")
endif()

set(test_dir "${CMAKE_CURRENT_BINARY_DIR}/flight_ledger_compile_fail_test")
file(REMOVE_RECURSE "${test_dir}")
file(MAKE_DIRECTORY "${test_dir}")
set(src_file "${test_dir}/cases.cc")

file(WRITE "${src_file}" [=[
#include "rut/runtime/flight_ledger.h"

using namespace rut;

static i64 sink(RUT_CONSUME_PARAM QuiescentProof&& proof) {
    return proof.consume();
}

void valid_paths(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedger::try_prove_quiescent(0, input);
    if (!proof) return;
    if (branch) {
        (void)sink(proof.transfer());
    } else {
        proof.dismiss();
    }
}

#if defined(BAD_FORGE_QUIESCENT_PROOF)
void bad_case() {
    QuiescentProof forged{0, true};
    (void)sink(forged.transfer());
}
#elif defined(BAD_LEAK_QUIESCENT_PROOF_BRANCH)
void bad_case(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedger::try_prove_quiescent(0, input);
    if (!proof) return;
    if (branch) return;
    (void)sink(proof.transfer());
}
#elif defined(BAD_USE_UNCHECKED_QUIESCENT_PROOF)
void bad_case(const FlightQuiescenceInput& input) {
    QuiescentProof proof = FlightLedger::try_prove_quiescent(0, input);
    (void)sink(proof.transfer());
}
#elif defined(BAD_DOUBLE_CONSUME_QUIESCENT_PROOF)
void bad_case(const FlightQuiescenceInput& input, bool branch) {
    QuiescentProof proof = FlightLedger::try_prove_quiescent(0, input);
    if (!proof) return;
    if (branch) (void)sink(proof.transfer());
    (void)sink(proof.transfer());
}
#elif defined(BAD_DEFAULT_PROOF_INTO_SINK)
void bad_case() {
    QuiescentProof empty{};
    (void)sink(empty.transfer());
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
    "-I${INCLUDE_DIR}/../libs/safecpp/include"
    -fsyntax-only
    "${src_file}"
)

# Baseline valid paths must compile cleanly.
execute_process(
    COMMAND "${CXX_COMPILER}" ${common_flags}
    RESULT_VARIABLE baseline_rc
    OUTPUT_VARIABLE baseline_out
    ERROR_VARIABLE baseline_err
)
if(NOT baseline_rc EQUAL 0)
    message(FATAL_ERROR
        "Valid QuiescentProof baseline failed to compile (rc=${baseline_rc}):\n${baseline_err}")
endif()

set(negative_cases
    BAD_FORGE_QUIESCENT_PROOF
    BAD_LEAK_QUIESCENT_PROOF_BRANCH
    BAD_USE_UNCHECKED_QUIESCENT_PROOF
    BAD_DOUBLE_CONSUME_QUIESCENT_PROOF
    BAD_DEFAULT_PROOF_INTO_SINK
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
endforeach()

file(REMOVE_RECURSE "${test_dir}")
