# Pinned rutlang-ai/libmaxminddb (safecpp-hardened fork of libmaxminddb 1.14.1)
# static library. Compiles as freestanding C++23 with checked safecpp arithmetic
# and zero libstdc++ / C++ ABI runtime dependencies.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

function(rut_add_maxminddb)
    set(BUILD_SHARED_LIBS OFF)
    set(BUILD_TESTING OFF)
    set(BUILD_FUZZING OFF)
    set(MAXMINDDB_BUILD_BINARIES OFF)
    set(MAXMINDDB_INSTALL OFF)
    set(MAXMINDDB_USE_SAFECPP ON CACHE BOOL "" FORCE)
    set(MAXMINDDB_SAFECPP_DIR "${PROJECT_SOURCE_DIR}/libs/safecpp" CACHE PATH "" FORCE)
    FetchContent_Declare(rut_maxminddb
        URL https://github.com/rutlang-ai/libmaxminddb/archive/33654b031adbe609935ccb682cb861dcb56c54f4.tar.gz
        URL_HASH SHA256=9f6ab6a00b64c3cb564d1b26c6fae053cade4dd0870f9fee0a0e53cccac50bf5)
    FetchContent_MakeAvailable(rut_maxminddb)
endfunction()

rut_add_maxminddb()
