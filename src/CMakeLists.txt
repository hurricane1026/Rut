# SIMD architecture selection
set(SIMD_ARCH "auto" CACHE STRING "SIMD architecture: auto, scalar, sse2, avx2, avx512, neon, sve")
set_property(CACHE SIMD_ARCH PROPERTY STRINGS auto scalar sse2 avx2 avx512 neon sve)

# Pinned static TLS/crypto and HTTP/WebSocket compression libraries.
include(${PROJECT_SOURCE_DIR}/cmake/RutOpenSSL.cmake)
include(${PROJECT_SOURCE_DIR}/cmake/RutWebSocketZlib.cmake)
include(${PROJECT_SOURCE_DIR}/cmake/RutBrotli.cmake)

if(SIMD_ARCH STREQUAL "auto")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
        set(SIMD_ARCH "neon")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
        # SSE2 is the x86_64 ISA baseline — every x86_64 CPU has it,
        # so a binary built with auto stays portable across mixed
        # fleets and cross-compile scenarios. Production server
        # deployments should set -DSIMD_ARCH=avx2 explicitly: AVX2
        # wins SSE2 by 2-4x on scan_uri (see DISPATCH_PERF.md), and
        # every server-class CPU since Haswell (2013) supports it.
        # AVX-512 is opt-in only — see DISPATCH_PERF.md for the
        # frequency-throttling caveats that make it a poor default.
        set(SIMD_ARCH "sse2")
    else()
        set(SIMD_ARCH "scalar")
    endif()
endif()

message(STATUS "SIMD backend: ${SIMD_ARCH}")

if(SIMD_ARCH STREQUAL "avx512")
    set(SIMD_SOURCE runtime/simd/avx512.cc)
    set(SIMD_FLAGS "-mavx512f;-mavx512bw")
elseif(SIMD_ARCH STREQUAL "avx2")
    set(SIMD_SOURCE runtime/simd/avx2.cc)
    set(SIMD_FLAGS "-mavx2")
elseif(SIMD_ARCH STREQUAL "sse2")
    set(SIMD_SOURCE runtime/simd/sse2.cc)
    set(SIMD_FLAGS "-msse2")
elseif(SIMD_ARCH STREQUAL "neon")
    set(SIMD_SOURCE runtime/simd/neon.cc)
    set(SIMD_FLAGS "")
elseif(SIMD_ARCH STREQUAL "sve")
    set(SIMD_SOURCE runtime/simd/sve.cc)
    set(SIMD_FLAGS "-march=armv8-a+sve")
elseif(SIMD_ARCH STREQUAL "scalar")
    set(SIMD_SOURCE runtime/simd/scalar.cc)
    set(SIMD_FLAGS "")
else()
    message(FATAL_ERROR "Unknown SIMD_ARCH '${SIMD_ARCH}'. Valid options: auto, scalar, sse2, avx2, avx512, neon, sve")
endif()

# Propagate the resolved SIMD configuration to the parent scope so
# sibling subdirectories (bench/, tests/) can compile against the same
# backend — bench_scan_uri specifically needs SIMD_FLAGS so the
# __AVX2__/__AVX512F__ predefines match the rut_runtime build.
set(SIMD_ARCH "${SIMD_ARCH}" PARENT_SCOPE)
set(SIMD_FLAGS "${SIMD_FLAGS}" PARENT_SCOPE)

find_package(Threads REQUIRED)

# zstd — pinned safecpp-hardened rutlang-ai/zstd fork (fast + doubleFast only).
include(${PROJECT_SOURCE_DIR}/cmake/RutZstd.cmake)
include(${PROJECT_SOURCE_DIR}/cmake/RutSimdjson.cmake)

# Each platform owns its native backend; Linux's implementations stay intact.
if(APPLE)
    set(RUT_IO_SOURCES runtime/kqueue_backend.cc)
else()
    set(RUT_IO_SOURCES runtime/io_uring_backend.cc runtime/epoll_backend.cc)
endif()

# Runtime library
# Keep the crypto ABI in a separately linkable static library.  Its callers
# own all buffers; OpenSSL is the pinned static dependency above.
add_library(rut_crypto_digest STATIC
    runtime/crypto_hash.c
    runtime/crypto_util.c
)
target_include_directories(rut_crypto_digest PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rut_crypto_digest PUBLIC crypto)

add_library(rut_crypto_rsa_core STATIC
    runtime/crypto_rsa_math.c
)
target_include_directories(rut_crypto_rsa_core PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rut_crypto_rsa_core PUBLIC rut_crypto_digest)

add_library(rut_crypto STATIC
    placement_new.cc
    runtime/public_key.cc
    runtime/crypto_rsa_c.cc
    runtime/crypto_ec_math.c
    runtime/ec_public_key.cc
)
target_include_directories(rut_crypto PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rut_crypto PUBLIC rut_crypto_rsa_core)

# Integer parsing is selected independently of HTTP scanning so CI can compare
# candidates before changing the measured portable default. ISA flags stay local.
set(RUT_INTEGER_ARCH "portable" CACHE STRING "Integer parser: portable, sse2, avx2, avx512, neon")
set_property(CACHE RUT_INTEGER_ARCH PROPERTY STRINGS portable sse2 avx2 avx512 neon)
add_library(rut_integer_parser STATIC runtime/parse_integer.cc)
target_include_directories(rut_integer_parser PUBLIC ${PROJECT_SOURCE_DIR}/include)
set(RUT_INTEGER_FLAGS "")
if(RUT_INTEGER_ARCH MATCHES "^(sse2|avx2|avx512)$")
    if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        message(FATAL_ERROR "RUT_INTEGER_ARCH=${RUT_INTEGER_ARCH} requires x86_64")
    endif()
    if(RUT_INTEGER_ARCH STREQUAL "sse2")
        set(RUT_INTEGER_FLAGS "-msse2")
    elseif(RUT_INTEGER_ARCH STREQUAL "avx2")
        set(RUT_INTEGER_FLAGS "-mavx2")
    else()
        set(RUT_INTEGER_FLAGS "-mavx512f;-mavx512bw")
    endif()
    target_compile_options(rut_integer_parser PRIVATE ${RUT_INTEGER_FLAGS})
elseif(RUT_INTEGER_ARCH STREQUAL "neon")
    if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        message(FATAL_ERROR "RUT_INTEGER_ARCH=neon requires aarch64")
    endif()
elseif(NOT RUT_INTEGER_ARCH STREQUAL "portable")
    message(FATAL_ERROR "Unknown RUT_INTEGER_ARCH '${RUT_INTEGER_ARCH}'")
endif()
string(TOUPPER "${RUT_INTEGER_ARCH}" RUT_INTEGER_ARCH_UPPER)
target_compile_definitions(rut_integer_parser PRIVATE "RUT_INTEGER_ARCH_${RUT_INTEGER_ARCH_UPPER}=1")
set(RUT_INTEGER_ARCH_UPPER "${RUT_INTEGER_ARCH_UPPER}" PARENT_SCOPE)
set(RUT_INTEGER_FLAGS "${RUT_INTEGER_FLAGS}" PARENT_SCOPE)
message(STATUS "Integer parser: ${RUT_INTEGER_ARCH}")

set(RUT_PARSER_RUNTIME_SOURCES
    runtime/http_parser.cc
    runtime/http2_frame.cc
    runtime/http2_conn.cc
    runtime/hpack.cc
    runtime/chunked_parser.cc
    ${SIMD_SOURCE}
)
set(RUT_PARSER_FUZZ_SOURCES "")
foreach(_rut_parser_src IN LISTS RUT_PARSER_RUNTIME_SOURCES)
    list(APPEND RUT_PARSER_FUZZ_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/${_rut_parser_src}")
endforeach()
set(RUT_PARSER_FUZZ_SOURCES "${RUT_PARSER_FUZZ_SOURCES}" PARENT_SCOPE)
set(RUT_PARSER_SIMD_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/${SIMD_SOURCE}" PARENT_SCOPE)
set(RUT_INTEGER_PARSER_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/runtime/parse_integer.cc" PARENT_SCOPE)

add_library(rut_runtime STATIC
    runtime/hash.cc
    runtime/password.cc
    runtime/password_worker.cc
    runtime/rsa_sign_worker.cc
    runtime/password_gateway.cc
    runtime/auth.cc
    runtime/consumer_registry.cc
    runtime/webhook.cc
    runtime/signed_request.cc
    runtime/memory_http_cache_store.cc
    runtime/http_tokens.cc
    runtime/http_compress.cc
    runtime/http_cache.cc
    runtime/rs256_policy.cc
    runtime/remote_jwks.cc
    runtime/es256_policy.cc
    runtime/jwt_hs256.cc
    runtime/jwt_rs256_issue.cc
    runtime/jwt_sign_gateway.cc
    runtime/jwt_sign_config.cc
    runtime/https_fetch.cc
    runtime/forward_auth.cc
    runtime/dns.cc
    runtime/net_client.cc
    runtime/http_call.cc
    runtime/oauth_introspection.cc
    runtime/jwe_dir.cc
    runtime/jwe_startup.cc
    runtime/jwe_binding.cc
    runtime/jwt_rs256.cc
    runtime/jwt_es256.cc
    runtime/jwt_claims.cc
    runtime/arena.cc
    runtime/response_read_timer.cc
    runtime/idle_trim_window.cc
    runtime/io_generation.cc
    runtime/jit_dispatch.cc
    runtime/callbacks.cc
    runtime/hotload_controller.cc
    runtime/hotload_uds.cc
    runtime/shard.cc
    ${RUT_IO_SOURCES}
    runtime/yield_heap.cc
    runtime/timer_wheel.cc
    runtime/timer_list_contract.cc
    runtime/io_event.cc
    runtime/socket.cc
    runtime/send_progress.cc
    runtime/tls.cc
    runtime/tls_engine.cc
    runtime/spiffe.cc
    runtime/response_read_timer_transport.cc
    ${RUT_PARSER_RUNTIME_SOURCES}
    runtime/buffered_send_vector.cc
    runtime/direct_body_recv_phase.cc
    runtime/response_body_chain.cc
    runtime/flight_ledger.cc
    runtime/ws_frame.cc
    runtime/ws_extensions.cc
    runtime/ws_deflate.cc
    runtime/ws_handshake.cc
    runtime/ws_h2.cc
    runtime/ws_terminate.cc
    runtime/access_log.cc
    runtime/access_log_live.cc
    runtime/access_log_live_producer.cc
    runtime/access_log_live_writer.cc
    runtime/access_log_startup.cc
    runtime/trace_context.cc
    runtime/otlp_span.cc
    runtime/traffic_capture.cc
    runtime/route_art.cc
    runtime/route_select.cc
    runtime/route_table.cc
    runtime/route_trie.cc
    runtime/endpoint_table.cc
    runtime/dynamic_endpoint_updater.cc
    runtime/outlier_detection.cc
    runtime/peak_ewma.cc
    runtime/transparent_proxy.cc
)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set_source_files_properties(
        runtime/hpack.cc
        runtime/idle_trim_window.cc
        PROPERTIES COMPILE_OPTIONS "-fconstexpr-steps=4194304"
    )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(rut_runtime PRIVATE
        runtime/l4_proxy.cc
        runtime/l4_udp_proxy.cc
        runtime/tls_preread.cc
    )
endif()

target_include_directories(rut_runtime PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT RUT_SANITIZE)
    # Recent libstdc++ headers enable assertions at -O0, even for inline
    # atomics. Keep runtime headers and their callers free of that ABI import.
    target_compile_definitions(rut_runtime PUBLIC
        "$<$<COMPILE_LANGUAGE:CXX>:_GLIBCXX_NO_ASSERTIONS>")
endif()

# Make ignoring a [[nodiscard]] result a hard error in the runtime — the automated
# guard for the fail-closed invariant on the io_uring async-pause helpers
# (pause_upstream_recv / _for_send / pause_recv / ws_pause_upstream_recv): they
# return false when a cancel SQE can't queue under SQ pressure, and every caller
# must fail closed. callbacks.cc explicitly instantiates the pause callers
# (on_response_body_recvd<IoUringEventLoop> etc.), so a future commit that ignores a
# result fails to compile here. Scoped to this target (not global): glibc marks
# write()/read() warn_unused_result at -O2, and GCC does NOT honor a (void) cast on
# those, so a blanket flag would break the test/bench harness and third_party — the
# runtime itself is warn_unused_result-clean.
target_compile_options(rut_runtime PRIVATE -Werror=unused-result)
target_link_libraries(rut_runtime PUBLIC
    rut_integer_parser
    rut_crypto
    zstd_compress
    ssl
    crypto
    Threads::Threads
)
target_link_libraries(rut_runtime PRIVATE rut_ws_zlib rut_brotli_enc)

# Shared project harness contracts. This layer intentionally has no compiler,
# JIT, or runtime dependency beyond common/handler ABI value types.
# Mode-specific adapters link those libraries in one direction below/elsewhere.
add_library(rut_harness_core STATIC
    harness/core.cc
    harness/deterministic_environment.cc
    harness/scripted_environment.cc
)
target_include_directories(rut_harness_core PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

# Standalone nginx compatibility frontend. It owns only nginx syntax and the
# minimal semantic model; it deliberately does not depend on the Rut grammar or
# runtime/lowering libraries.
add_library(rut_nginx STATIC
    nginx/parser.cc
    nginx/converter.cc
)
target_include_directories(rut_nginx PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

# Standalone bounded nginx-to-RUT conversion command. This deliberately links
# only the nginx frontend so it cannot execute generated programs or open any
# configured runtime resources.
add_executable(rut-nginx-convert nginx/main.cc placement_new.cc)
target_link_libraries(rut-nginx-convert rut_nginx)

# SIMD source needs to find simd.h and char_tables.h via "simd.h" include
target_include_directories(rut_runtime PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/runtime/simd
)

# Apply ISA-specific flags only to the SIMD translation unit
if(SIMD_FLAGS)
    set_source_files_properties(${SIMD_SOURCE}
        PROPERTIES COMPILE_OPTIONS "${SIMD_FLAGS}"
    )
endif()

# Native protocol checks are shared by the compiler and RIR config tests.
# Keep their link surface independent of the frontend's Vectorscan/LLVM flags.
add_library(rut_verifier STATIC
    compiler/concurrency_verifier.cc
    compiler/wait_verifier.cc
    compiler/handler_verifier.cc
    compiler/verifier.cc
)
target_include_directories(rut_verifier PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rut_verifier PRIVATE rut_runtime)

# Compiler library
add_library(rut_compiler STATIC
    compiler/lexer.cc
    compiler/parser.cc
    compiler/analyze.cc
    compiler/mir_build.cc
    compiler/lower_rir.cc
    compiler/rir_printer.cc
)
# Frontend configuration proofs call bounded runtime validators (including
# Consumer snapshots). Model that dependency so runtime-first consumers also
# link correctly when JIT helpers do not otherwise pull validator objects in.
target_link_libraries(rut_compiler PUBLIC rut_verifier rut_runtime)

target_include_directories(rut_compiler PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

# Capture syntax is validated even by the LLVM-free frontend.
include(${PROJECT_SOURCE_DIR}/cmake/RutRE2.cmake)
if(TARGET re2)
    set_target_properties(re2 PROPERTIES
        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "$<TARGET_PROPERTY:re2,INTERFACE_INCLUDE_DIRECTORIES>")
endif()
add_library(rut_regex_capture STATIC runtime/regex_capture.cc)
target_include_directories(rut_regex_capture PUBLIC ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(rut_regex_capture PUBLIC rut_runtime PRIVATE re2::re2)
target_compile_definitions(rut_regex_capture PRIVATE _GLIBCXX_NO_ASSERTIONS)
if(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(rut_regex_capture PRIVATE -include cstdlib)
endif()
target_link_libraries(rut_compiler PUBLIC rut_regex_capture)


if(RUT_ENABLE_JIT)
    # Vectorscan/Hyperscan regex backend. Build only the static library and disable
    # extra targets; Rut links it into rut_jit for regex compilation and scanning.
    # Vectorscan's CMake mutates global flags, so isolate it between save/restore.
    set(_RUT_SAVE_CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
    set(_RUT_SAVE_CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
    set(_RUT_SAVE_CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
    set(_RUT_SAVE_CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
    set(_RUT_SAVE_CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")
    set(_RUT_SAVE_CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
    set(_RUT_SAVE_CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
    set(_RUT_SAVE_CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
    set(_RUT_SAVE_CMAKE_C_FLAGS_MINSIZEREL "${CMAKE_C_FLAGS_MINSIZEREL}")
    set(_RUT_SAVE_CMAKE_CXX_FLAGS_MINSIZEREL "${CMAKE_CXX_FLAGS_MINSIZEREL}")
    set(_RUT_SAVE_CMAKE_CXX_STANDARD "${CMAKE_CXX_STANDARD}")
    set(_RUT_SAVE_CMAKE_CXX_EXTENSIONS "${CMAKE_CXX_EXTENSIONS}")
    set(_RUT_SAVE_CCACHE_DISABLE "$ENV{CCACHE_DISABLE}")
    get_property(_RUT_SAVE_RULE_LAUNCH_COMPILE GLOBAL PROPERTY RULE_LAUNCH_COMPILE)
    get_property(_RUT_SAVE_RULE_LAUNCH_LINK GLOBAL PROPERTY RULE_LAUNCH_LINK)
    foreach(_RUT_VS_CACHE_VAR
            BUILD_STATIC_LIBS
            BUILD_SHARED_LIBS
            BUILD_UNIT
            BUILD_TOOLS
            BUILD_EXAMPLES
            BUILD_BENCHMARKS
            FAT_RUNTIME
            DUMP_SUPPORT)
        if(DEFINED CACHE{${_RUT_VS_CACHE_VAR}})
            set("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_DEFINED" TRUE)
            get_property("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_VALUE"
                CACHE "${_RUT_VS_CACHE_VAR}" PROPERTY VALUE)
            get_property("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_TYPE"
                CACHE "${_RUT_VS_CACHE_VAR}" PROPERTY TYPE)
            get_property("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_HELP"
                CACHE "${_RUT_VS_CACHE_VAR}" PROPERTY HELPSTRING)
        else()
            set("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_DEFINED" FALSE)
        endif()
    endforeach()
    set(ENV{CCACHE_DISABLE} "1")
    set(CMAKE_C_FLAGS "")
    set(CMAKE_CXX_FLAGS "")
    set(CMAKE_C_FLAGS_DEBUG "")
    set(CMAKE_CXX_FLAGS_DEBUG "")
    set(CMAKE_C_FLAGS_RELEASE "")
    set(CMAKE_CXX_FLAGS_RELEASE "")
    set(CMAKE_C_FLAGS_RELWITHDEBINFO "")
    set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "")
    set(CMAKE_C_FLAGS_MINSIZEREL "")
    set(CMAKE_CXX_FLAGS_MINSIZEREL "")
    set(CMAKE_CXX_STANDARD 17)
    set(CMAKE_CXX_EXTENSIONS ON)
    set(BUILD_STATIC_LIBS ON CACHE BOOL "Build vectorscan static libraries" FORCE)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build vectorscan shared libraries" FORCE)
    set(BUILD_UNIT OFF CACHE BOOL "Build vectorscan unit tests" FORCE)
    set(BUILD_TOOLS OFF CACHE BOOL "Build vectorscan tools" FORCE)
    set(BUILD_EXAMPLES OFF CACHE BOOL "Build vectorscan examples" FORCE)
    set(BUILD_BENCHMARKS OFF CACHE BOOL "Build vectorscan benchmarks" FORCE)
    set(FAT_RUNTIME OFF CACHE BOOL "Build vectorscan fat runtime" FORCE)
    set(DUMP_SUPPORT OFF CACHE BOOL "Build vectorscan dump support" FORCE)
    set(VECTORSCAN_USE_SAFECPP ON CACHE BOOL "Harden vectorscan hs_runtime with safecpp" FORCE)
    set(VECTORSCAN_SAFECPP_DIR "${PROJECT_SOURCE_DIR}/libs/safecpp" CACHE PATH "In-tree safecpp path" FORCE)
    add_subdirectory(${PROJECT_SOURCE_DIR}/third_party/vectorscan
        ${CMAKE_CURRENT_BINARY_DIR}/third_party/vectorscan
        EXCLUDE_FROM_ALL
    )
    set(CMAKE_C_FLAGS "${_RUT_SAVE_CMAKE_C_FLAGS}")
    set(CMAKE_CXX_FLAGS "${_RUT_SAVE_CMAKE_CXX_FLAGS}")
    set(CMAKE_C_FLAGS_DEBUG "${_RUT_SAVE_CMAKE_C_FLAGS_DEBUG}")
    set(CMAKE_CXX_FLAGS_DEBUG "${_RUT_SAVE_CMAKE_CXX_FLAGS_DEBUG}")
    set(CMAKE_C_FLAGS_RELEASE "${_RUT_SAVE_CMAKE_C_FLAGS_RELEASE}")
    set(CMAKE_CXX_FLAGS_RELEASE "${_RUT_SAVE_CMAKE_CXX_FLAGS_RELEASE}")
    set(CMAKE_C_FLAGS_RELWITHDEBINFO "${_RUT_SAVE_CMAKE_C_FLAGS_RELWITHDEBINFO}")
    set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "${_RUT_SAVE_CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
    set(CMAKE_C_FLAGS_MINSIZEREL "${_RUT_SAVE_CMAKE_C_FLAGS_MINSIZEREL}")
    set(CMAKE_CXX_FLAGS_MINSIZEREL "${_RUT_SAVE_CMAKE_CXX_FLAGS_MINSIZEREL}")
    set(CMAKE_CXX_STANDARD "${_RUT_SAVE_CMAKE_CXX_STANDARD}")
    set(CMAKE_CXX_EXTENSIONS "${_RUT_SAVE_CMAKE_CXX_EXTENSIONS}")
    foreach(_RUT_VS_CACHE_VAR
            BUILD_STATIC_LIBS
            BUILD_SHARED_LIBS
            BUILD_UNIT
            BUILD_TOOLS
            BUILD_EXAMPLES
            BUILD_BENCHMARKS
            FAT_RUNTIME
            DUMP_SUPPORT)
        if(_RUT_SAVE_${_RUT_VS_CACHE_VAR}_DEFINED)
            set("${_RUT_VS_CACHE_VAR}" "${_RUT_SAVE_${_RUT_VS_CACHE_VAR}_VALUE}"
                CACHE "${_RUT_SAVE_${_RUT_VS_CACHE_VAR}_TYPE}"
                "${_RUT_SAVE_${_RUT_VS_CACHE_VAR}_HELP}" FORCE)
        else()
            unset("${_RUT_VS_CACHE_VAR}" CACHE)
        endif()
        unset("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_DEFINED")
        unset("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_VALUE")
        unset("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_TYPE")
        unset("_RUT_SAVE_${_RUT_VS_CACHE_VAR}_HELP")
    endforeach()
    unset(_RUT_VS_CACHE_VAR)
    set(ENV{CCACHE_DISABLE} "${_RUT_SAVE_CCACHE_DISABLE}")
    set_property(GLOBAL PROPERTY RULE_LAUNCH_COMPILE "${_RUT_SAVE_RULE_LAUNCH_COMPILE}")
    set_property(GLOBAL PROPERTY RULE_LAUNCH_LINK "${_RUT_SAVE_RULE_LAUNCH_LINK}")
    unset(_RUT_SAVE_CMAKE_C_FLAGS)
    unset(_RUT_SAVE_CMAKE_CXX_FLAGS)
    unset(_RUT_SAVE_CMAKE_C_FLAGS_DEBUG)
    unset(_RUT_SAVE_CMAKE_CXX_FLAGS_DEBUG)
    unset(_RUT_SAVE_CMAKE_C_FLAGS_RELEASE)
    unset(_RUT_SAVE_CMAKE_CXX_FLAGS_RELEASE)
    unset(_RUT_SAVE_CMAKE_C_FLAGS_RELWITHDEBINFO)
    unset(_RUT_SAVE_CMAKE_CXX_FLAGS_RELWITHDEBINFO)
    unset(_RUT_SAVE_CMAKE_C_FLAGS_MINSIZEREL)
    unset(_RUT_SAVE_CMAKE_CXX_FLAGS_MINSIZEREL)
    unset(_RUT_SAVE_CMAKE_CXX_STANDARD)
    unset(_RUT_SAVE_CMAKE_CXX_EXTENSIONS)
    unset(_RUT_SAVE_CCACHE_DISABLE)
    unset(_RUT_SAVE_RULE_LAUNCH_COMPILE)
    unset(_RUT_SAVE_RULE_LAUNCH_LINK)

    # A source/configuration fingerprint prevents mixing compiler and server builds.
    file(GLOB_RECURSE _RUT_NATIVE_ABI_FILES CONFIGURE_DEPENDS
        "${PROJECT_SOURCE_DIR}/src/*.cc" "${PROJECT_SOURCE_DIR}/include/rut/*.h")
    list(APPEND _RUT_NATIVE_ABI_FILES "${PROJECT_SOURCE_DIR}/cmake/RutRE2.cmake"
        "${PROJECT_SOURCE_DIR}/CMakeLists.txt"
        "${PROJECT_SOURCE_DIR}/src/CMakeLists.txt"
        "${PROJECT_SOURCE_DIR}/cmake/RutWebSocketZlib.cmake")
    list(SORT _RUT_NATIVE_ABI_FILES)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_RUT_NATIVE_ABI_FILES})
    set(_RUT_NATIVE_ABI_INPUT "${CMAKE_SYSTEM_PROCESSOR};${CMAKE_CXX_COMPILER_ID};${CMAKE_CXX_COMPILER_VERSION};${CMAKE_BUILD_TYPE};${CMAKE_CXX_FLAGS};${LLVM_PACKAGE_VERSION};${RUT_ENABLE_WEBSOCKET};${RUT_ENABLE_EBPF}")
    foreach(_RUT_NATIVE_ABI_FILE IN LISTS _RUT_NATIVE_ABI_FILES)
        file(SHA256 "${_RUT_NATIVE_ABI_FILE}" _RUT_NATIVE_ABI_HASH)
        string(APPEND _RUT_NATIVE_ABI_INPUT "${_RUT_NATIVE_ABI_HASH};")
    endforeach()
    string(SHA256 RUT_NATIVE_BUILD_ID "${_RUT_NATIVE_ABI_INPUT}")
    configure_file("${PROJECT_SOURCE_DIR}/include/rut/native_build_id.h.in"
        "${PROJECT_BINARY_DIR}/generated/rut/native_build_id.h" @ONLY)

    # Native handler helpers are shared by the compiler and LLVM-free server.
    add_library(rut_native_helpers STATIC jit/runtime_helpers.cc jit/native_helper_symbols.cc)
    target_include_directories(rut_native_helpers PUBLIC ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/src
        ${PROJECT_BINARY_DIR}/src/third_party/vectorscan
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/include)
    target_link_libraries(rut_native_helpers PUBLIC rut_runtime hs_runtime rut_regex_capture)

    # JIT library — LLVM ORC JIT integration via C API.
    # Only this library links LLVM. rut_runtime stays LLVM-free so shard
    # threads never transitively depend on LLVM headers or libraries.
    add_library(rut_jit STATIC
        jit/jit_engine.cc
        jit/regex_compile.cc
        jit/native_artifact.cc
        jit/codegen.cc
        jit/art_jit_codegen.cc
    )

    target_include_directories(rut_jit PUBLIC
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/src
        ${PROJECT_BINARY_DIR}/src/third_party/vectorscan
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/include
        ${LLVM_INCLUDE_DIRS}
    )

    # Prefer the monolithic shared LLVM dylib when the packaged config exposes it.
    # This avoids depending on broken per-component static archives in environments
    # where LLVM is installed in shared mode.
    if(LLVM_LINK_LLVM_DYLIB AND TARGET LLVM)
        set(LLVM_LIBS LLVM)
    else()
        # `passes` provides the new pass-manager C API (LLVMRunPasses /
        # LLVMCreatePassBuilderOptions) used by the JIT optimization pipeline;
        # `target` provides TargetMachine creation. Required for static LLVM
        # installs where these aren't pulled in transitively.
        llvm_map_components_to_libnames(LLVM_LIBS
            core bitreader bitwriter linker orcjit orcshared orctargetprocess native support passes target)
    endif()
    target_link_libraries(rut_jit ${LLVM_LIBS} rut_verifier)

    # JIT .cc files may need LLVM definitions that conflict with -fno-rtti.
    # The LLVM C API is pure C so no RTTI issues, but LLVM's cmake may add
    # -fno-rtti to definitions. Add LLVM definitions selectively.
    get_filename_component(RUT_NATIVE_LINKER_DIR "${CMAKE_LINKER}" DIRECTORY)
    target_compile_definitions(rut_jit PRIVATE ${RUT_LLVM_DEFINITIONS}
        RUT_NATIVE_LINKER="${CMAKE_C_COMPILER}"
        RUT_NATIVE_LINKER_DIR="${RUT_NATIVE_LINKER_DIR}/")
    target_include_directories(rut_jit PRIVATE ${PROJECT_BINARY_DIR}/generated)

    # Native helpers use the runtime; regex compilation remains compiler-only.
    target_link_libraries(rut_jit rut_native_helpers hs)
    target_include_directories(rut_compiler PRIVATE
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/src
        ${PROJECT_BINARY_DIR}/src/third_party/vectorscan
        ${PROJECT_SOURCE_DIR}/third_party/vectorscan/include
    )
    target_compile_definitions(rut_compiler PUBLIC RUT_VALIDATE_REGEX_WITH_VECTORSCAN=1)
    target_link_libraries(rut_compiler PUBLIC hs)

    # Compiler process and offline harness share source validation and lowering.
    add_library(rut_loader STATIC
        serve_loader.cc
    )
    target_include_directories(rut_loader PUBLIC
        ${PROJECT_BINARY_DIR}/generated
        ${PROJECT_SOURCE_DIR}/include
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(rut_loader PUBLIC RUT_ENABLE_JIT=1)
    target_compile_definitions(rut_loader PRIVATE ${RUT_LLVM_DEFINITIONS})
    target_link_libraries(rut_loader
        rut_runtime
        rut_compiler
        rut_jit
    )

    target_link_libraries(rut_compiler PUBLIC rut_ebpf_settings)
    if(RUT_ENABLE_EBPF)
        target_sources(rut_compiler PRIVATE compiler/ebpf_plan.cc)
    endif()
    add_executable(rut-compile compile_main.cc)
    target_link_libraries(rut-compile rut_loader)
    add_library(rut_native_loader STATIC native_program.cc ebpf_plan_export.cc)
    target_include_directories(rut_native_loader PUBLIC ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_BINARY_DIR}/generated)
    target_link_libraries(rut_native_loader PUBLIC rut_native_helpers rut_ebpf_settings ${CMAKE_DL_LIBS})

    add_library(rut_harness_runtime STATIC
        harness/connection_execution.cc
        harness/handler_execution.cc
        harness/scenario_driver.cc
        harness/source_target.cc
        harness/state.cc
    )
    target_include_directories(rut_harness_runtime PUBLIC
        ${PROJECT_SOURCE_DIR}/include
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(rut_harness_runtime PRIVATE ${RUT_LLVM_DEFINITIONS})
    target_link_libraries(rut_harness_runtime
        rut_harness_core
        rut_loader
    )

    # Offline simulate library — JIT-backed capture validation with no event loop.
    add_library(rut_simulate STATIC
        sim/simulate_engine.cc
    )
    target_include_directories(rut_simulate PUBLIC
        ${PROJECT_SOURCE_DIR}/include
        ${LLVM_INCLUDE_DIRS}
    )
    target_compile_definitions(rut_simulate PRIVATE ${RUT_LLVM_DEFINITIONS})
    target_link_libraries(rut_simulate
        rut_runtime
        rut_compiler
        rut_jit
        rut_harness_runtime
    )

    add_executable(rut-simulate sim/main.cc)
    target_link_libraries(rut-simulate
        rut_simulate
    )
endif()

# Main executable. Keep this outside RUT_ENABLE_JIT so disabling LLVM/Vectorscan
# only omits the JIT-specific libraries and tools, not the primary server binary.
add_executable(rut main.cc)
target_link_libraries(rut
    rut_runtime
)
add_executable(rut-password password_main.cc)
target_link_libraries(rut-password PRIVATE rut_runtime)
add_executable(rut-consumers consumers_main.cc)
target_link_libraries(rut-consumers PRIVATE rut_runtime)
if(RUT_STATIC_RUNTIME)
    target_link_options(rut PRIVATE -static)
    target_link_options(rut-password PRIVATE -static)
    target_link_options(rut-consumers PRIVATE -static)
endif()

# Keep first-party code and standalone tools independent of the C++ runtime.
# LLVM tools and test executables keep their normal C++ link environment.
# Sanitizer runtimes are development instrumentation with their own ABI needs.
if(NOT RUT_SANITIZE)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_options(rut PRIVATE -nostdlib++)
        target_link_options(rut-password PRIVATE -nostdlib++)
        target_link_options(rut-consumers PRIVATE -nostdlib++)
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        # GCC has no -nostdlib++ option. Its C driver supplies the C/compiler
        # runtime at the end of the link without injecting libstdc++. Prevent
        # CMake from reintroducing it for the C++ archives linked by rut.
        set_target_properties(rut PROPERTIES LINKER_LANGUAGE C)
        set_target_properties(rut-password PROPERTIES LINKER_LANGUAGE C)
        set_target_properties(rut-consumers PROPERTIES LINKER_LANGUAGE C)
        list(REMOVE_ITEM CMAKE_CXX_IMPLICIT_LINK_LIBRARIES stdc++ supc++)
    else()
        message(FATAL_ERROR "The runtime's no-C++-library link requires Clang or GCC")
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(rut PRIVATE -Wl,--as-needed)
        target_link_options(rut-password PRIVATE -Wl,--as-needed)
        target_link_options(rut-consumers PRIVATE -Wl,--as-needed)
    endif()
endif()

# Source loading executes the sibling compiler and loads its native artifact.
# Only rut-compile (and offline compiler tools/tests) link LLVM.
# Without compiler support, rut still builds and serves default routes.
if(RUT_ENABLE_JIT)
    target_link_libraries(rut rut_native_loader)
    # The unsanitized server has no C++ runtime, so provide RE2's allocation/
    # guard ABI shim here. Sanitizer builds and compiler tools use their normal
    # C++ runtime implementation.
    if(NOT RUT_SANITIZE)
        target_sources(rut PRIVATE $<TARGET_OBJECTS:rut_re2_runtime>)
    endif()
    set_target_properties(rut PROPERTIES ENABLE_EXPORTS ON)
    if(APPLE)
        # Darwin's ENABLE_EXPORTS does not retain/export symbols pulled from
        # static archives consistently. Native handlers are resolved by the
        # sibling artifact through the serving executable.
        target_link_options(rut PRIVATE -Wl,-export_dynamic)
    endif()
    add_dependencies(rut rut-compile)
    target_compile_definitions(rut PRIVATE RUT_ENABLE_JIT=1)
endif()

# Enforce zero implicit integer narrowing/sign conversions across all first-party
# production targets. Only include/rut/common/range_int.h's proved primitives may
# narrow or change signedness after compile-time/runtime range checks.
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(_RUT_IMPLICIT_INT_CONVERSION_FLAGS
        -Wconversion
        -Wsign-conversion
        -Wno-float-conversion
        -Wno-implicit-int-float-conversion
        -Werror=shorten-64-to-32
        -Werror=implicit-int-conversion
        -Werror=sign-conversion
        -Werror=constant-conversion
        -Werror=bitfield-constant-conversion
    )
    set(_RUT_PROD_TARGETS
        rut_crypto_digest
        rut_crypto_rsa_core
        rut_crypto
        rut_integer_parser
        rut_runtime
        rut_harness_core
        rut_nginx
        rut-nginx-convert
        rut_verifier
        rut_compiler
        rut_regex_capture
        rut_native_helpers
        rut_jit
        rut_loader
        rut-compile
        rut_native_loader
        rut_harness_runtime
        rut_simulate
        rut-simulate
        rut
        rut-password
        rut-consumers
    )
    foreach(_rut_target IN LISTS _RUT_PROD_TARGETS)
        if(TARGET ${_rut_target})
            target_compile_options(${_rut_target} PRIVATE ${_RUT_IMPLICIT_INT_CONVERSION_FLAGS})
        endif()
    endforeach()
endif()
