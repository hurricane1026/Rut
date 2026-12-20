# RFC 7692 requires raw DEFLATE; the existing compress-only zstd cannot supply it.
# Build the pinned rutlang-ai/zlib-ng (safecpp branch) static codec in ZLIB_COMPAT
# mode with z_ symbol prefixing (avoiding symbol clashes with LLVM's host libz)
# and freestanding C++23 safecpp hardening.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

set(_rut_zng_save_build_testing "${BUILD_TESTING}")
set(_rut_zng_save_build_shared "${BUILD_SHARED_LIBS}")

set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(ZLIB_COMPAT ON CACHE BOOL "" FORCE)
set(ZLIB_SAFECPP ON CACHE BOOL "" FORCE)
set(ZLIB_SAFECPP_DIR "${PROJECT_SOURCE_DIR}/libs/safecpp" CACHE PATH "" FORCE)
set(ZLIB_SYMBOL_PREFIX "z_" CACHE STRING "" FORCE)
set(ZLIB_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(ZLIBNG_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(WITH_GTEST OFF CACHE BOOL "" FORCE)
set(WITH_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(SKIP_INSTALL_ALL ON CACHE BOOL "" FORCE)

FetchContent_Declare(rut_ws_zlib_source
    URL https://codeload.github.com/rutlang-ai/zlib-ng/tar.gz/8bab86e0981e019133fcd518b4192e75b5e46f80
    URL_HASH SHA256=95191671ebd1e0982394b914ec66131e181b9731eac4c7523cd35da39ec93b61
)
FetchContent_MakeAvailable(rut_ws_zlib_source)

# Keep deflate_state's embedded hash table compact (16 KB vs default 128 KB) so
# a full bidirectional WebSocket permessage-deflate codec (inflate + deflate at
# 15-bit windows) fits within one SlicePool::kBulkSliceSize (256 KB) slice.
target_compile_definitions(zlib-ng PRIVATE HASH_SIZE=8192u)

set(BUILD_TESTING "${_rut_zng_save_build_testing}" CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS "${_rut_zng_save_build_shared}" CACHE BOOL "" FORCE)
unset(_rut_zng_save_build_testing)
unset(_rut_zng_save_build_shared)

add_library(rut_ws_zlib ALIAS zlib-ng)
