# Coverage-guided libFuzzer harnesses for Rut's HTTP/1.1, Chunked, HPACK, and HTTP/2 parsers.
# Build with:
#   CC=clang-23 CXX=clang++-23 cmake -B build-fuzz -G Ninja \
#     -DRUT_BUILD_FUZZERS=ON -DRUT_ENABLE_JIT=OFF -DCMAKE_BUILD_TYPE=RelWithDebInfo
#   cmake --build build-fuzz --target fuzz_http_request fuzz_http_response \
#     fuzz_chunked_parser fuzz_hpack_decode fuzz_http2_conn

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "RUT_BUILD_FUZZERS requires Clang with libFuzzer support")
endif()

set(RUT_FUZZ_TARGETS
    fuzz_http_request
    fuzz_http_response
    fuzz_chunked_parser
    fuzz_hpack_decode
    fuzz_http2_conn
)

# Build a dedicated instrumented parser library so fuzz coverage and sanitizers
# cover the parser/runtime translation units without modifying normal rut_runtime.
add_library(rut_parser_fuzz_runtime STATIC
    ${RUT_PARSER_FUZZ_SOURCES}
    ${RUT_INTEGER_PARSER_SOURCE}
)
target_include_directories(rut_parser_fuzz_runtime PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)
target_include_directories(rut_parser_fuzz_runtime PRIVATE
    ${PROJECT_SOURCE_DIR}/src
    ${PROJECT_SOURCE_DIR}/src/runtime/simd
)
target_compile_definitions(rut_parser_fuzz_runtime PRIVATE
    "RUT_INTEGER_ARCH_${RUT_INTEGER_ARCH_UPPER}=1"
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(rut_parser_fuzz_runtime PUBLIC
        "$<$<COMPILE_LANGUAGE:CXX>:_GLIBCXX_NO_ASSERTIONS>")
endif()
if(SIMD_FLAGS)
    set_source_files_properties(${RUT_PARSER_SIMD_SOURCE}
        PROPERTIES COMPILE_OPTIONS "${SIMD_FLAGS}"
    )
endif()
if(RUT_INTEGER_FLAGS)
    set_source_files_properties(${RUT_INTEGER_PARSER_SOURCE}
        PROPERTIES COMPILE_OPTIONS "${RUT_INTEGER_FLAGS}"
    )
endif()
target_compile_options(rut_parser_fuzz_runtime PRIVATE
    -fsanitize=fuzzer-no-link,address,undefined
    -fno-omit-frame-pointer
    -Werror=unused-result
)

foreach(_target IN LISTS RUT_FUZZ_TARGETS)
    add_executable(${_target} ${_target}.cc)
    target_link_libraries(${_target} PRIVATE rut_parser_fuzz_runtime)
    target_include_directories(${_target} PRIVATE ${PROJECT_SOURCE_DIR}/include)
    target_compile_options(${_target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(${_target} PRIVATE -fsanitize=fuzzer,address,undefined)
endforeach()
