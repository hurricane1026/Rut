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
        URL https://github.com/rutlang-ai/libmaxminddb/archive/f56231e7d7c70820d017a5deb68d6a38e994f6d6.tar.gz
        URL_HASH SHA256=211c0c929deaf497e52215080701bbb7c42515ac37a1650eb48237133d5678c7)
    FetchContent_MakeAvailable(rut_maxminddb)
endfunction()

rut_add_maxminddb()
