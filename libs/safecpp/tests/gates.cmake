# Exercise the public plugin names. The driver tests also exercise the
# historical rut-* aliases in temporary repositories.
set(fixture_dir "${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures")
set(compat_dir "${CMAKE_CURRENT_SOURCE_DIR}/tests/compat/include")
function(safecpp_fixture file gate)
    set(plugin "safecpp-${gate}")
    set(args)
    set(suffix "")
    foreach(option IN LISTS ARGN)
        if(option STREQUAL "unsigned-char")
            list(APPEND args -funsigned-char)
            set(suffix "_unsigned_char")
        else()
            list(APPEND args -Xclang "-plugin-arg-${plugin}" -Xclang "${option}")
        endif()
    endforeach()
    if(file STREQUAL "integer_arithmetic_c")
        set(lang -x c -std=c11)
        set(ext c)
    else()
        set(lang -std=c++23)
        set(ext cc)
    endif()
    add_test(NAME "test_fixture_${file}${suffix}"
        COMMAND "${CMAKE_CXX_COMPILER}" ${lang} -fsyntax-only -ferror-limit=0
            -isystem "${compat_dir}" -isystem "${CMAKE_CURRENT_SOURCE_DIR}/include"
            -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
            -Xclang -add-plugin -Xclang "${plugin}" ${args}
            -Xclang -verify "${fixture_dir}/${file}_cases.${ext}")
endfunction()

add_test(NAME test_fixture_native_size_range
    COMMAND "${CMAKE_CXX_COMPILER}" --target=arm64-apple-darwin -ffreestanding
        -std=c++23 -fsyntax-only -I "${compat_dir}" -I "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${fixture_dir}/native_size_range_cases.cc")
safecpp_fixture(u64_to_i64 u64-to-i64)
safecpp_fixture(u64_to_i64 u64-to-i64 unsigned-char)
safecpp_fixture(str_bound str-bound)
safecpp_fixture(numeric_accumulator numeric-accumulator)
safecpp_fixture(numeric_accumulator numeric-accumulator unsigned-char)
safecpp_fixture(signed_buffer_arithmetic signed-buffer-arithmetic)
safecpp_fixture(signed_buffer_arithmetic signed-buffer-arithmetic unsigned-char)
safecpp_fixture(strict_signed_buffer signed-buffer-arithmetic
    rut::strict_target_extent rut::strict_redirect_extent)
safecpp_fixture(overflow_result overflow-result)
safecpp_fixture(address_addition address-addition)
safecpp_fixture(integer_arithmetic integer-arithmetic)
safecpp_fixture(integer_arithmetic_c integer-arithmetic)
safecpp_fixture(u32_parameter u32-parameters "${CMAKE_CURRENT_SOURCE_DIR}")
safecpp_fixture(nodiscard nodiscard)
safecpp_fixture(mixed_sign_compare mixed-sign-compare)
safecpp_fixture(uaf_pointer_gate uaf-pointer-gate)
safecpp_fixture(uaf_pointer_gate uaf-pointer-gate unsigned-char)
safecpp_fixture(uaf_allocator_gate uaf-allocator-gate)
safecpp_fixture(uaf_heap_gate uaf-heap-gate)
safecpp_fixture(uaf_cfg_gate uaf-cfg-gate)
safecpp_fixture(explicit_cast_style explicit-cast-style)
