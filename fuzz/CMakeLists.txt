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

foreach(_target IN LISTS RUT_FUZZ_TARGETS)
    add_executable(${_target} ${_target}.cc)
    target_link_libraries(${_target} PRIVATE rut_runtime)
    target_include_directories(${_target} PRIVATE ${PROJECT_SOURCE_DIR}/include)
    target_compile_options(${_target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(${_target} PRIVATE -fsanitize=fuzzer,address,undefined)
endforeach()
