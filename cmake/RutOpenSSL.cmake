# Pinned rutlang-ai/aws-lc (safecpp-hardened fork of aws/aws-lc v5.18.0) static
# TLS/crypto libraries. Compiled as freestanding C++23 (-fno-exceptions -fno-rtti
# -fno-threadsafe-statics) with zero libstdc++ / C++ ABI runtime dependencies
# and no Perl/Go build requirement.
include(ExternalProject)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
find_package(Threads REQUIRED)

set(RUT_AWSLC_SOURCE_DIR "" CACHE PATH "Optional local rutlang-ai/aws-lc checkout")
set(_rut_awslc_prefix "${CMAKE_CURRENT_BINARY_DIR}/third_party/awslc")
set(_rut_awslc_install "${_rut_awslc_prefix}/install")
# Imported include directories must exist at CMake generation time.
file(MAKE_DIRECTORY "${_rut_awslc_install}/include")

set(_rut_awslc_c_flags "-ffunction-sections -fdata-sections")
set(_rut_awslc_cxx_flags "-fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections")
if(RUT_SANITIZE)
    string(APPEND _rut_awslc_c_flags " -fsanitize=address,undefined -fno-omit-frame-pointer")
    string(APPEND _rut_awslc_cxx_flags " -fsanitize=address,undefined -fno-omit-frame-pointer")
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        string(APPEND _rut_awslc_c_flags " -fno-sanitize=function")
        string(APPEND _rut_awslc_cxx_flags " -fno-sanitize=function")
    endif()
endif()

set(_rut_awslc_build_type "${CMAKE_BUILD_TYPE}")
if(NOT _rut_awslc_build_type)
    set(_rut_awslc_build_type "Release")
endif()

set(_rut_awslc_source_args)
if(RUT_AWSLC_SOURCE_DIR)
    list(APPEND _rut_awslc_source_args SOURCE_DIR "${RUT_AWSLC_SOURCE_DIR}")
else()
    list(APPEND _rut_awslc_source_args
        URL https://github.com/rutlang-ai/aws-lc/archive/2cfbbc442160ea7e392a598de312b50e93692493.tar.gz
        URL_HASH SHA256=85f3964263f1b7f94ab939ecf9102b8af0da23ede99ba32515fa08d6522d0eed
    )
endif()

set(_rut_awslc_cmake_args
    "-DCMAKE_BUILD_TYPE=${_rut_awslc_build_type}"
    "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}"
    "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
    "-DCMAKE_C_FLAGS=${_rut_awslc_c_flags}"
    "-DCMAKE_CXX_FLAGS=${_rut_awslc_cxx_flags}"
    "-DCMAKE_INSTALL_PREFIX=${_rut_awslc_install}"
    "-DCMAKE_INSTALL_LIBDIR=lib"
    "-DBUILD_SHARED_LIBS=OFF"
    "-DBUILD_TESTING=OFF"
    "-DBUILD_TOOL=OFF"
    "-DDISABLE_GO=ON"
    "-DDISABLE_PERL=ON"
    "-DAWSLC_SAFECPP=ON"
    "-DAWSLC_SAFECPP_DIR=${PROJECT_SOURCE_DIR}/libs/safecpp"
)
if(CMAKE_C_COMPILER_LAUNCHER)
    list(APPEND _rut_awslc_cmake_args "-DCMAKE_C_COMPILER_LAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}")
endif()
if(CMAKE_CXX_COMPILER_LAUNCHER)
    list(APPEND _rut_awslc_cmake_args "-DCMAKE_CXX_COMPILER_LAUNCHER=${CMAKE_CXX_COMPILER_LAUNCHER}")
endif()
if(CMAKE_OSX_SYSROOT)
    list(APPEND _rut_awslc_cmake_args "-DCMAKE_OSX_SYSROOT=${CMAKE_OSX_SYSROOT}")
endif()
if(CMAKE_OSX_ARCHITECTURES)
    string(REPLACE ";" "|" _rut_awslc_osx_archs "${CMAKE_OSX_ARCHITECTURES}")
    list(APPEND _rut_awslc_cmake_args "-DCMAKE_OSX_ARCHITECTURES=${_rut_awslc_osx_archs}")
endif()

include("${CMAKE_CURRENT_LIST_DIR}/RutOpenSSLCompiler.cmake")
rut_awslc_cross_cmake_args(_rut_awslc_cross_args)
list(APPEND _rut_awslc_cmake_args ${_rut_awslc_cross_args})

ExternalProject_Add(rut_openssl
    PREFIX "${_rut_awslc_prefix}"
    ${_rut_awslc_source_args}
    CMAKE_GENERATOR "${CMAKE_GENERATOR}"
    LIST_SEPARATOR |
    CMAKE_ARGS ${_rut_awslc_cmake_args}
    BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target ssl crypto --parallel
    INSTALL_COMMAND ${CMAKE_COMMAND} --install <BINARY_DIR>
    BUILD_BYPRODUCTS
        "${_rut_awslc_install}/lib/libssl.a"
        "${_rut_awslc_install}/lib/libcrypto.a"
    LOG_DOWNLOAD ON
    LOG_CONFIGURE ON
    LOG_BUILD ON
    LOG_INSTALL ON
)

add_library(crypto STATIC IMPORTED GLOBAL)
set_target_properties(crypto PROPERTIES
    IMPORTED_LOCATION "${_rut_awslc_install}/lib/libcrypto.a"
    INTERFACE_INCLUDE_DIRECTORIES "${_rut_awslc_install}/include"
    INTERFACE_LINK_LIBRARIES Threads::Threads
)
add_dependencies(crypto rut_openssl)
add_library(ssl STATIC IMPORTED GLOBAL)
set_target_properties(ssl PROPERTIES
    IMPORTED_LOCATION "${_rut_awslc_install}/lib/libssl.a"
    INTERFACE_INCLUDE_DIRECTORIES "${_rut_awslc_install}/include"
    INTERFACE_LINK_LIBRARIES crypto
)
add_dependencies(ssl rut_openssl)
