# Pinned rutlang-ai/simdjson (safecpp-hardened fork of simdjson v5.0.5) static
# library. Compiles as freestanding C++23 with Rut's custom allocator hooks
# (SIMDJSON_RUT_ALLOCATOR=1), checked safecpp arithmetic (SIMDJSON_USE_SAFECPP=1),
# no exceptions, no RTTI, and zero libstdc++ / C++ ABI runtime dependencies.
include(FetchContent)
if(POLICY CMP0169)
    cmake_policy(SET CMP0169 OLD)
endif()
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

FetchContent_Declare(rut_simdjson_source
    URL https://github.com/rutlang-ai/simdjson/archive/ab588829e4fef4c87dd2ee88c9a5dfd679161ea7.tar.gz
    URL_HASH SHA256=7482a519c492002acee41a4bdba1e382eedf5e0b5efac28f9b45257bbb6f726f
)
FetchContent_GetProperties(rut_simdjson_source)
if(NOT rut_simdjson_source_POPULATED)
    FetchContent_Populate(rut_simdjson_source)
endif()

add_library(rut_simdjson STATIC "${rut_simdjson_source_SOURCE_DIR}/src/simdjson.cpp")
target_compile_features(rut_simdjson PUBLIC cxx_std_23)
target_include_directories(rut_simdjson SYSTEM PUBLIC "${rut_simdjson_source_SOURCE_DIR}/include")
target_include_directories(rut_simdjson SYSTEM PRIVATE
    "${rut_simdjson_source_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/libs/safecpp/include"
)
target_compile_definitions(rut_simdjson PUBLIC
    SIMDJSON_EXCEPTIONS=0
    SIMDJSON_RUT_ALLOCATOR=1
    SIMDJSON_USE_SAFECPP=1
)
target_compile_options(rut_simdjson PRIVATE
    -fno-exceptions -fno-rtti -fno-threadsafe-statics
    -fno-unwind-tables -fno-asynchronous-unwind-tables
    -ffunction-sections -fdata-sections
    -Wno-switch-enum -Wno-pedantic
)
set_target_properties(rut_simdjson PROPERTIES LINKER_LANGUAGE C)
