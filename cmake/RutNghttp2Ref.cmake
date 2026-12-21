# Pinned upstream nghttp2 v1.62.1 core library, fetched on demand as a
# REFERENCE for differential HTTP/2 / HPACK tests and benchmark baselines only.
# NOT linked into the rut runtime.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

FetchContent_Declare(rut_nghttp2_ref_source
    URL https://github.com/nghttp2/nghttp2/releases/download/v1.62.1/nghttp2-1.62.1.tar.gz
    URL_HASH SHA256=d0b0b9d00500ee4aa3bfcac00145d3b1ef372fd301c35bff96cf019c739db1b4
    SOURCE_SUBDIR rut_source_only
)
FetchContent_MakeAvailable(rut_nghttp2_ref_source)

set(_rut_nghttp2_lib_dir "${rut_nghttp2_ref_source_SOURCE_DIR}/lib")
file(GLOB _rut_nghttp2_ref_src CONFIGURE_DEPENDS "${_rut_nghttp2_lib_dir}/*.c")

add_library(nghttp2_ref STATIC EXCLUDE_FROM_ALL ${_rut_nghttp2_ref_src})
target_include_directories(nghttp2_ref SYSTEM PUBLIC
    "${_rut_nghttp2_lib_dir}/includes"
    "${_rut_nghttp2_lib_dir}"
)
target_compile_definitions(nghttp2_ref PUBLIC NGHTTP2_STATICLIB)
set_target_properties(nghttp2_ref PROPERTIES LINKER_LANGUAGE C)
# Third-party reference source: do not apply the project's warning set.
# Force-include arpa/inet.h for htonl/htons/ntohl/ntohs — nghttp2 normally
# pulls these via a generated config.h, which we deliberately omit.
target_compile_options(nghttp2_ref PRIVATE -O2 -w -include arpa/inet.h)
