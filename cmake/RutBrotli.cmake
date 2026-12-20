# Pinned rutlang-ai/brotli (safecpp fork of google/brotli v1.2.1) static encoder
# for HTTP Content-Encoding: br. Compiles the 12 core codec sources as
# freestanding C++23 against Rut's in-tree libs/safecpp with zero C++ stdlib
# runtime dependencies, no exceptions, no RTTI, and no host discovery.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

FetchContent_Declare(rut_brotli_source
    URL https://github.com/rutlang-ai/brotli/archive/110c0aa79b196217756205869a785da973833d8b.tar.gz
    URL_HASH SHA256=a1db4e874a21a8c1fbca11e4d5938b672863752a84ec15ab09b0b8f1f39ceb53
    SOURCE_SUBDIR rut_source_only
)
FetchContent_MakeAvailable(rut_brotli_source)

set(_rut_brotli_c_dir "${rut_brotli_source_SOURCE_DIR}/c")
set(_rut_brotli_safecpp_include "${CMAKE_SOURCE_DIR}/libs/safecpp/include")

set(_rut_brotli_safecpp_sources
    ${_rut_brotli_c_dir}/common/platform.c
    ${_rut_brotli_c_dir}/common/transform.c
    ${_rut_brotli_c_dir}/enc/memory.c
    ${_rut_brotli_c_dir}/enc/encode.c
    ${_rut_brotli_c_dir}/enc/compress_fragment.c
    ${_rut_brotli_c_dir}/enc/compress_fragment_two_pass.c
    ${_rut_brotli_c_dir}/enc/brotli_bit_stream.c
    ${_rut_brotli_c_dir}/enc/entropy_encode.c
    ${_rut_brotli_c_dir}/dec/bit_reader.c
    ${_rut_brotli_c_dir}/dec/huffman.c
    ${_rut_brotli_c_dir}/dec/state.c
    ${_rut_brotli_c_dir}/dec/decode.c
)
set_source_files_properties(${_rut_brotli_safecpp_sources} PROPERTIES
    LANGUAGE CXX
    COMPILE_OPTIONS "-std=c++23;-fno-exceptions;-fno-rtti;-fno-unwind-tables;-fno-asynchronous-unwind-tables;-Wno-deprecated"
)

add_library(rut_brotli_common STATIC
    ${_rut_brotli_c_dir}/common/constants.c
    ${_rut_brotli_c_dir}/common/context.c
    ${_rut_brotli_c_dir}/common/dictionary.c
    ${_rut_brotli_c_dir}/common/platform.c
    ${_rut_brotli_c_dir}/common/shared_dictionary.c
    ${_rut_brotli_c_dir}/common/transform.c
)
target_include_directories(rut_brotli_common SYSTEM PUBLIC "${_rut_brotli_c_dir}/include")
target_include_directories(rut_brotli_common SYSTEM PRIVATE "${_rut_brotli_safecpp_include}")
target_compile_definitions(rut_brotli_common PRIVATE BROTLI_USE_SAFECPP=1)
target_compile_options(rut_brotli_common PRIVATE -O2 -DNDEBUG -ffunction-sections -fdata-sections)
set_target_properties(rut_brotli_common PROPERTIES LINKER_LANGUAGE C)

add_library(rut_brotli_enc STATIC
    ${_rut_brotli_c_dir}/enc/backward_references.c
    ${_rut_brotli_c_dir}/enc/backward_references_hq.c
    ${_rut_brotli_c_dir}/enc/bit_cost.c
    ${_rut_brotli_c_dir}/enc/block_splitter.c
    ${_rut_brotli_c_dir}/enc/brotli_bit_stream.c
    ${_rut_brotli_c_dir}/enc/cluster.c
    ${_rut_brotli_c_dir}/enc/command.c
    ${_rut_brotli_c_dir}/enc/compound_dictionary.c
    ${_rut_brotli_c_dir}/enc/compress_fragment.c
    ${_rut_brotli_c_dir}/enc/compress_fragment_two_pass.c
    ${_rut_brotli_c_dir}/enc/dictionary_hash.c
    ${_rut_brotli_c_dir}/enc/encode.c
    ${_rut_brotli_c_dir}/enc/encoder_dict.c
    ${_rut_brotli_c_dir}/enc/entropy_encode.c
    ${_rut_brotli_c_dir}/enc/fast_log.c
    ${_rut_brotli_c_dir}/enc/histogram.c
    ${_rut_brotli_c_dir}/enc/literal_cost.c
    ${_rut_brotli_c_dir}/enc/memory.c
    ${_rut_brotli_c_dir}/enc/metablock.c
    ${_rut_brotli_c_dir}/enc/static_dict.c
    ${_rut_brotli_c_dir}/enc/static_dict_lut.c
    ${_rut_brotli_c_dir}/enc/static_init.c
    ${_rut_brotli_c_dir}/enc/utf8_util.c
)
target_include_directories(rut_brotli_enc SYSTEM PUBLIC "${_rut_brotli_c_dir}/include")
target_include_directories(rut_brotli_enc SYSTEM PRIVATE "${_rut_brotli_safecpp_include}")
target_compile_definitions(rut_brotli_enc PRIVATE BROTLI_USE_SAFECPP=1)
target_compile_options(rut_brotli_enc PRIVATE -O2 -DNDEBUG -DBROTLI_ENCODER_CLEANUP_ON_OOM -ffunction-sections -fdata-sections)
target_link_libraries(rut_brotli_enc PUBLIC rut_brotli_common m)
set_target_properties(rut_brotli_enc PROPERTIES LINKER_LANGUAGE C)

# Test-only decoder for round-trip verification of HTTP Content-Encoding: br.
add_library(rut_brotli_dec_test STATIC EXCLUDE_FROM_ALL
    ${_rut_brotli_c_dir}/dec/bit_reader.c
    ${_rut_brotli_c_dir}/dec/decode.c
    ${_rut_brotli_c_dir}/dec/huffman.c
    ${_rut_brotli_c_dir}/dec/prefix.c
    ${_rut_brotli_c_dir}/dec/state.c
    ${_rut_brotli_c_dir}/dec/static_init.c
)
target_include_directories(rut_brotli_dec_test SYSTEM PUBLIC "${_rut_brotli_c_dir}/include")
target_include_directories(rut_brotli_dec_test SYSTEM PRIVATE "${_rut_brotli_safecpp_include}")
target_compile_definitions(rut_brotli_dec_test PRIVATE BROTLI_USE_SAFECPP=1)
target_compile_options(rut_brotli_dec_test PRIVATE -O2 -DNDEBUG -ffunction-sections -fdata-sections)
target_link_libraries(rut_brotli_dec_test PUBLIC rut_brotli_common)
set_target_properties(rut_brotli_dec_test PROPERTIES LINKER_LANGUAGE C)
