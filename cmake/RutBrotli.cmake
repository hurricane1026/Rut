# Pinned upstream google/brotli v1.2.1 static encoder for HTTP Content-Encoding: br.
# Builds only the pure-C encoder (plus an optional test-only decoder target) with
# zero C++ stdlib dependencies and no host discovery.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

FetchContent_Declare(rut_brotli_source
    URL https://github.com/google/brotli/archive/refs/tags/v1.2.1.tar.gz
    URL_HASH SHA256=98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f
    SOURCE_SUBDIR rut_source_only
)
FetchContent_MakeAvailable(rut_brotli_source)

set(_rut_brotli_c_dir "${rut_brotli_source_SOURCE_DIR}/c")

add_library(rut_brotli_common STATIC
    ${_rut_brotli_c_dir}/common/constants.c
    ${_rut_brotli_c_dir}/common/context.c
    ${_rut_brotli_c_dir}/common/dictionary.c
    ${_rut_brotli_c_dir}/common/platform.c
    ${_rut_brotli_c_dir}/common/shared_dictionary.c
    ${_rut_brotli_c_dir}/common/transform.c
)
target_include_directories(rut_brotli_common SYSTEM PUBLIC "${_rut_brotli_c_dir}/include")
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
target_compile_options(rut_brotli_dec_test PRIVATE -O2 -DNDEBUG -ffunction-sections -fdata-sections)
target_link_libraries(rut_brotli_dec_test PUBLIC rut_brotli_common)
set_target_properties(rut_brotli_dec_test PROPERTIES LINKER_LANGUAGE C)
