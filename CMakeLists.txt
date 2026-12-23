cmake_minimum_required(VERSION 3.20)

include(CheckCXXCompilerFlag)
include(CheckIPOSupported)

project(rut
    VERSION 0.1.0
    DESCRIPTION "A strongly-typed DSL and high-performance HTTP gateway runtime"
    LANGUAGES CXX C
)

enable_testing()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Core compiler flags per DESIGN.md: no exceptions, no RTTI, no C++ stdlib
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-exceptions -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -ffunction-sections -fdata-sections -Wall -Wextra -Wpedantic -Wswitch-enum")
# Clang 23 warns on __COUNTER__ under -Wpedantic as a C2y extension; core/expected.h
# uses __COUNTER__ in TRY/TRY_VOID for unique macro temporaries.
check_cxx_compiler_flag(-Wno-c2y-extensions RUT_HAS_NO_C2Y_EXTENSIONS)
if(RUT_HAS_NO_C2Y_EXTENSIONS)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-c2y-extensions")
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wconsumed -Werror=consumed")
    # Keep compiled C++ targets and the borrow contract tests on the same flags.
    set(RUT_BORROW_FLAGS -Werror=thread-safety -Werror=return-stack-address)
    add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:${RUT_BORROW_FLAGS}>")
endif()
set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
option(RUT_ENABLE_IPO "Enable interprocedural optimization/LTO for Release builds" OFF)
option(RUT_ENABLE_JIT "Build LLVM/Vectorscan JIT targets" ON)
option(RUT_STATIC_RUNTIME "Statically link the Linux runtime (currently requires JIT disabled)" OFF)
if(RUT_STATIC_RUNTIME)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "RUT_STATIC_RUNTIME currently requires Linux")
    endif()
    if(RUT_ENABLE_JIT)
        message(FATAL_ERROR "RUT_STATIC_RUNTIME requires RUT_ENABLE_JIT=OFF: the native program loader currently requires dlopen")
    endif()
    include(CheckCSourceCompiles)
    check_c_source_compiles("#include <features.h>\n#ifdef __GLIBC__\n#error glibc\n#endif\nint main(void) { return 0; }" RUT_STATIC_NON_GLIBC)
    if(NOT RUT_STATIC_NON_GLIBC)
        message(FATAL_ERROR "RUT_STATIC_RUNTIME requires a non-glibc static toolchain, such as musl")
    endif()
endif()
option(RUT_ENABLE_EBPF "Build experimental compiler eBPF body plans (no live offload)" OFF)
if(RUT_ENABLE_EBPF AND (NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT RUT_ENABLE_JIT))
    message(FATAL_ERROR "RUT_ENABLE_EBPF requires Linux and RUT_ENABLE_JIT=ON")
endif()
add_library(rut_ebpf_settings INTERFACE)
target_compile_definitions(rut_ebpf_settings INTERFACE
    RUT_ENABLE_EBPF=$<BOOL:${RUT_ENABLE_EBPF}>)

option(RUT_BUILD_EBPF_PROBE "Build the Linux-only experimental sockmap capability probe" OFF)
if(RUT_BUILD_EBPF_PROBE AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "RUT_BUILD_EBPF_PROBE requires Linux")
endif()
# WebSocket/Upgrade passthrough tunnel. ON by default; turn OFF for a minimal
# build (e.g. a k8s mesh sidecar that never proxies WebSocket) to compile out the
# 101 tunnel path entirely.
option(RUT_ENABLE_WEBSOCKET "Build WebSocket/Upgrade passthrough support" ON)
if(NOT RUT_ENABLE_WEBSOCKET)
    add_compile_definitions(RUT_ENABLE_WEBSOCKET=0)
endif()

# AddressSanitizer (+ UBSan) build. OFF by default; the CI "Sanitizer" job turns it
# ON to catch use-after-free / overflow / lifetime bugs across the runtime — in
# particular the io_uring async-cancel / recv re-arm lifecycle, which is otherwise
# only reasoned about. Pair with RUT_ENABLE_JIT=OFF (the JIT'd code isn't
# instrumented). Keeps frame pointers for readable reports.
option(RUT_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
if(RUT_SANITIZE)
    if(RUT_STATIC_RUNTIME)
        message(FATAL_ERROR "RUT_STATIC_RUNTIME cannot be combined with RUT_SANITIZE")
    endif()
    set(_RUT_SAN "-fsanitize=address,undefined -fno-omit-frame-pointer")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${_RUT_SAN}")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${_RUT_SAN}")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} ${_RUT_SAN}")
endif()
if(RUT_ENABLE_IPO)
    # Use CMake's native IPO support only when explicitly requested.
    # In the default developer/test build, keep archives and test linking simple and stable.
    check_ipo_supported(RESULT RUE_IPO_SUPPORTED OUTPUT RUE_IPO_OUTPUT LANGUAGES C CXX)
    if(RUE_IPO_SUPPORTED)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
    else()
        message(WARNING "IPO requested but not supported: ${RUE_IPO_OUTPUT}")
    endif()
endif()
set(CMAKE_CXX_FLAGS_DEBUG "-O0 -g -DDEBUG")

if(APPLE)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-dead_strip")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections")
else()
    message(FATAL_ERROR "Rut supports Linux and macOS")
endif()

# LLVM — required for JIT compilation (ORC JIT via C API).
# Only the rut_jit library links LLVM; rut_runtime stays LLVM-free.
# Minimum LLVM 18: stable C API, ORC components (orcshared/orctargetprocess) split finalized.
if(RUT_ENABLE_JIT)
    find_package(LLVM REQUIRED CONFIG)
    # LLVM packages may export one shell-style definition string or a CMake
    # list. Split each item before passing it to target_compile_definitions;
    # otherwise multiple -D flags can become one macro's replacement text.
    set(RUT_LLVM_DEFINITIONS)
    foreach(_RUT_LLVM_DEFINITION IN LISTS LLVM_DEFINITIONS)
        separate_arguments(_RUT_LLVM_DEFINITION_ARGS NATIVE_COMMAND "${_RUT_LLVM_DEFINITION}")
        list(APPEND RUT_LLVM_DEFINITIONS ${_RUT_LLVM_DEFINITION_ARGS})
    endforeach()
    if(LLVM_PACKAGE_VERSION VERSION_LESS "18")
        message(FATAL_ERROR "LLVM >= 18 required, found ${LLVM_PACKAGE_VERSION}")
    endif()
    message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION}")
    message(STATUS "Using LLVMConfig.cmake in: ${LLVM_DIR}")
else()
    message(STATUS "JIT targets disabled; skipping LLVM and Vectorscan")
endif()

# Standalone safety primitives & verification toolkit
add_subdirectory(libs/safecpp)

# Project include paths
include_directories(include libs/safecpp/include)

add_subdirectory(src)
add_subdirectory(helpers/envoy)
option(RUT_ENABLE_GEOIP "Build the standalone GeoIP database tool" OFF)
if(RUT_ENABLE_GEOIP)
    add_subdirectory(helpers/geoip)
endif()
include(cmake/RutNghttp2Ref.cmake)  # reference lib for h2 diff tests/bench
add_subdirectory(tests)
add_subdirectory(bench)

option(RUT_BUILD_FUZZERS "Build libFuzzer parser targets (Clang only)" OFF)
if(RUT_BUILD_FUZZERS)
    add_subdirectory(tests/fuzz)
endif()
