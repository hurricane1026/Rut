# Pinned rutlang-ai/zstd (safecpp fork of facebook/zstd v1.5.7) static library.
# Compiles the zstd compress-only runtime library (and a test-only decompress
# library) as freestanding C++23 against Rut's in-tree libs/safecpp with zero
# C++ stdlib runtime dependencies, no exceptions, no RTTI, and no host discovery.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

FetchContent_Declare(rut_zstd_source
    URL https://github.com/rutlang-ai/zstd/archive/f3089f8ea54ebc5876c9b82c14e3497656bde0dc.tar.gz
    URL_HASH SHA256=df4c52e63855148bcdfced78eb3f0fd056137ec0f3f79b5e36a9fa74e717995f
    SOURCE_SUBDIR rut_source_only
)
FetchContent_MakeAvailable(rut_zstd_source)

set(_rut_zstd_lib_dir "${rut_zstd_source_SOURCE_DIR}/lib")
set(_rut_zstd_safecpp_include "${CMAKE_SOURCE_DIR}/libs/safecpp/include")

set(_rut_zstd_compress_sources
    ${_rut_zstd_lib_dir}/compress/zstd_compress.c
    ${_rut_zstd_lib_dir}/compress/zstd_compress_literals.c
    ${_rut_zstd_lib_dir}/compress/zstd_compress_sequences.c
    ${_rut_zstd_lib_dir}/compress/zstd_compress_superblock.c
    ${_rut_zstd_lib_dir}/compress/zstd_fast.c
    ${_rut_zstd_lib_dir}/compress/zstd_double_fast.c
    ${_rut_zstd_lib_dir}/compress/zstd_lazy.c
    ${_rut_zstd_lib_dir}/compress/zstd_opt.c
    ${_rut_zstd_lib_dir}/compress/zstd_ldm.c
    ${_rut_zstd_lib_dir}/compress/zstd_preSplit.c
    ${_rut_zstd_lib_dir}/compress/fse_compress.c
    ${_rut_zstd_lib_dir}/compress/huf_compress.c
    ${_rut_zstd_lib_dir}/compress/hist.c
    ${_rut_zstd_lib_dir}/common/zstd_common.c
    ${_rut_zstd_lib_dir}/common/entropy_common.c
    ${_rut_zstd_lib_dir}/common/error_private.c
    ${_rut_zstd_lib_dir}/common/debug.c
    ${_rut_zstd_lib_dir}/common/xxhash.c
    ${_rut_zstd_lib_dir}/common/fse_decompress.c
)

set(_rut_zstd_decompress_sources
    ${_rut_zstd_lib_dir}/decompress/zstd_decompress.c
    ${_rut_zstd_lib_dir}/decompress/zstd_decompress_block.c
    ${_rut_zstd_lib_dir}/decompress/zstd_ddict.c
    ${_rut_zstd_lib_dir}/decompress/huf_decompress.c
)

set_source_files_properties(${_rut_zstd_compress_sources} ${_rut_zstd_decompress_sources} PROPERTIES
    LANGUAGE CXX
    COMPILE_OPTIONS "-std=c++23;-fno-exceptions;-fno-rtti;-fno-unwind-tables;-fno-asynchronous-unwind-tables;-Wno-deprecated"
)

# Stripped strategies (fast + doubleFast only) to keep binary small (~120KB).
add_library(zstd_compress STATIC ${_rut_zstd_compress_sources})
target_include_directories(zstd_compress SYSTEM PUBLIC "${_rut_zstd_lib_dir}" "${_rut_zstd_lib_dir}/common")
target_include_directories(zstd_compress SYSTEM PRIVATE "${_rut_zstd_safecpp_include}")
# Disable zstd's manual ASan workspace poisoning: our SlicePool custom allocator
# zeroes bulk slices on release, which would otherwise trigger use-after-poison
# when ASan instruments zstd_compress.
target_compile_definitions(zstd_compress PRIVATE
    ZSTD_USE_SAFECPP=1
    XXH_NAMESPACE=ZSTD_
    ZSTD_LEGACY_SUPPORT=0
    ZSTD_ASAN_DONT_POISON_WORKSPACE=1
)
target_compile_options(zstd_compress PRIVATE
    -O2 -DNDEBUG
    -DZSTD_EXCLUDE_GREEDY_BLOCK_COMPRESSOR
    -DZSTD_EXCLUDE_LAZY_BLOCK_COMPRESSOR
    -DZSTD_EXCLUDE_LAZY2_BLOCK_COMPRESSOR
    -DZSTD_EXCLUDE_BTLAZY2_BLOCK_COMPRESSOR
    -DZSTD_EXCLUDE_BTOPT_BLOCK_COMPRESSOR
    -DZSTD_EXCLUDE_BTULTRA_BLOCK_COMPRESSOR
    -ffunction-sections -fdata-sections
)
set_target_properties(zstd_compress PROPERTIES LINKER_LANGUAGE C)

# Test-only decompressor for round-trip verification (avoids host libzstd dependency).
add_library(rut_zstd_dec_test STATIC EXCLUDE_FROM_ALL ${_rut_zstd_decompress_sources})
target_include_directories(rut_zstd_dec_test SYSTEM PUBLIC "${_rut_zstd_lib_dir}" "${_rut_zstd_lib_dir}/common")
target_include_directories(rut_zstd_dec_test SYSTEM PRIVATE "${_rut_zstd_safecpp_include}")
target_compile_definitions(rut_zstd_dec_test PRIVATE
    ZSTD_USE_SAFECPP=1
    XXH_NAMESPACE=ZSTD_
    ZSTD_LEGACY_SUPPORT=0
    ZSTD_DISABLE_ASM=1
    ZSTD_ASAN_DONT_POISON_WORKSPACE=1
)
target_compile_options(rut_zstd_dec_test PRIVATE -O2 -DNDEBUG -ffunction-sections -fdata-sections)
target_link_libraries(rut_zstd_dec_test PUBLIC zstd_compress)
set_target_properties(rut_zstd_dec_test PROPERTIES LINKER_LANGUAGE C)
