cmake_minimum_required(VERSION 3.20)

project(safecpp
    VERSION 0.1.0
    DESCRIPTION "Freestanding C++23 safety primitives, Clang AST/UAF policy gates, and TLA+ verification tooling"
    LANGUAGES CXX C
)

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    set(CMAKE_CXX_STANDARD 23)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
endif()

option(SAFECPP_BUILD_TESTS "Build and register safecpp standalone unit and tooling tests" ${PROJECT_IS_TOP_LEVEL})
option(SAFECPP_BUILD_CLANG_PLUGIN "Build the safecpp Clang AST & UAF safety plugin (.so)" OFF)

# Freestanding header-only safety primitives (C++14+ core, C++20+ range/bounded-io/semantic types;
# zero C++ stdlib, no exceptions, no RTTI)
add_library(safecpp_headers INTERFACE)
add_library(safecpp::headers ALIAS safecpp_headers)
target_include_directories(safecpp_headers INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(safecpp_headers INTERFACE cxx_std_14)

if(SAFECPP_BUILD_CLANG_PLUGIN)
    find_package(LLVM REQUIRED CONFIG)
    find_package(Clang REQUIRED CONFIG)
    add_library(safecpp_clang_plugin MODULE clang/safecpp_plugin.cc)
    set(_safecpp_clang "${LLVM_TOOLS_BINARY_DIR}/clang++")
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(_safecpp_clang "${CMAKE_CXX_COMPILER}")
    endif()
    set(_safecpp_bin "$<TARGET_FILE_DIR:safecpp_clang_plugin>")
    foreach(tool IN ITEMS safecpp safecpp-cfg)
        file(GENERATE OUTPUT "${_safecpp_bin}/${tool}"
            CONTENT "#!/bin/sh\nexport SAFECPP_CLANG=\"${_safecpp_clang}\"\nexport SAFECPP_PLUGIN=\"$<TARGET_FILE:safecpp_clang_plugin>\"\nexec \"${CMAKE_CURRENT_SOURCE_DIR}/scripts/${tool}\" \"$@\"\n"
            FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
        )
    endforeach()
    set_target_properties(safecpp_clang_plugin PROPERTIES
        PREFIX ""
        OUTPUT_NAME "safecpp_plugin"
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
    )
    target_include_directories(safecpp_clang_plugin PRIVATE
        ${LLVM_INCLUDE_DIRS}
        ${CLANG_INCLUDE_DIRS}
    )
    separate_arguments(_SAFECPP_LLVM_DEFS NATIVE_COMMAND "${LLVM_DEFINITIONS}")
    target_compile_definitions(safecpp_clang_plugin PRIVATE ${_SAFECPP_LLVM_DEFS})
    target_compile_options(safecpp_clang_plugin PRIVATE -fno-exceptions -fno-rtti)
    if(APPLE)
        target_link_options(safecpp_clang_plugin PRIVATE -Wl,-undefined,dynamic_lookup)
    else()
        target_link_libraries(safecpp_clang_plugin PRIVATE clang-cpp LLVM)
    endif()
endif()

if(SAFECPP_BUILD_TESTS)
    add_executable(test_safecpp_range_int tests/test_range_int.cc)
    target_link_libraries(test_safecpp_range_int PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_range_int PRIVATE -fno-exceptions -fno-rtti)
    add_test(NAME test_safecpp_range_int COMMAND test_safecpp_range_int)

    add_executable(test_safecpp_headers tests/test_safecpp_headers.cc)
    target_link_libraries(test_safecpp_headers PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_headers PRIVATE
        -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic
        $<$<CXX_COMPILER_ID:Clang>:-Wconsumed;-Werror=consumed>
    )
    add_test(NAME test_safecpp_headers COMMAND test_safecpp_headers)

    add_executable(test_safecpp_bounded_io tests/test_bounded_io.cc)
    target_link_libraries(test_safecpp_bounded_io PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_bounded_io PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_bounded_io COMMAND test_safecpp_bounded_io)

    add_executable(test_safecpp_object_lifetime tests/test_object_lifetime.cc)
    target_link_libraries(test_safecpp_object_lifetime PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_object_lifetime PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_object_lifetime COMMAND test_safecpp_object_lifetime)

    add_executable(test_safecpp_semantic_int tests/test_semantic_int.cc)
    target_link_libraries(test_safecpp_semantic_int PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_semantic_int PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_semantic_int COMMAND test_safecpp_semantic_int)

    add_executable(test_safecpp_async_ownership tests/test_async_ownership.cc)
    target_link_libraries(test_safecpp_async_ownership PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_async_ownership PRIVATE
        -fno-exceptions -fno-rtti -Wall -Wextra
        $<$<CXX_COMPILER_ID:Clang>:-Wconsumed;-Werror=consumed>
    )
    add_test(NAME test_safecpp_async_ownership COMMAND test_safecpp_async_ownership)

    add_executable(test_safecpp_shard_affinity tests/test_shard_affinity.cc)
    target_link_libraries(test_safecpp_shard_affinity PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_shard_affinity PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_shard_affinity COMMAND test_safecpp_shard_affinity)

    add_executable(test_safecpp_validated_view tests/test_validated_view.cc)
    target_link_libraries(test_safecpp_validated_view PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_validated_view PRIVATE
        -fno-exceptions -fno-rtti -Wall -Wextra
        $<$<CXX_COMPILER_ID:Clang>:-Wconsumed;-Werror=consumed>
    )
    add_test(NAME test_safecpp_validated_view COMMAND test_safecpp_validated_view)

    add_executable(test_safecpp_sensitive_context tests/test_sensitive_context.cc)
    target_link_libraries(test_safecpp_sensitive_context PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_sensitive_context PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_sensitive_context COMMAND test_safecpp_sensitive_context)

    add_executable(test_safecpp_arithmetic_headers tests/test_arithmetic_headers.cc)
    target_link_libraries(test_safecpp_arithmetic_headers PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_arithmetic_headers PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_arithmetic_headers COMMAND test_safecpp_arithmetic_headers)

    add_executable(test_safecpp_cstring_view tests/test_cstring_view.cc)
    target_link_libraries(test_safecpp_cstring_view PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_cstring_view PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra)
    add_test(NAME test_safecpp_cstring_view COMMAND test_safecpp_cstring_view)

    add_executable(test_safecpp_trap_death_bin tests/test_trap_death.cc)
    target_link_libraries(test_safecpp_trap_death_bin PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_trap_death_bin PRIVATE -O2 -fno-exceptions -fno-rtti -Wall -Wextra)

    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        add_test(NAME test_safecpp_bounded_io_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_bounded_io_codegen.cmake
        )
        add_test(NAME test_safecpp_bounded_io_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Werror=unused-result -Werror=return-stack-address
                -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_bounded_io_compile_fail.cc
        )
        add_test(NAME test_safecpp_object_lifetime_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_object_lifetime_compile_fail.cc
        )
        add_test(NAME test_safecpp_semantic_int_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_semantic_int_compile_fail.cc
        )
        add_test(NAME test_safecpp_semantic_int_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_semantic_int_codegen.cmake
        )
        add_test(NAME test_safecpp_async_ownership_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Wconsumed -Werror=consumed -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_async_ownership_compile_fail.cc
        )
        add_test(NAME test_safecpp_shard_affinity_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_shard_affinity_compile_fail.cc
        )
        add_test(NAME test_safecpp_validated_view_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Wconsumed -Werror=consumed -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_validated_view_compile_fail.cc
        )
        add_test(NAME test_safecpp_validated_view_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_validated_view_codegen.cmake
        )
        add_test(NAME test_safecpp_sensitive_context_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sensitive_context_compile_fail.cc
        )
        add_test(NAME test_safecpp_arithmetic_headers_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Werror=unused-result -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_arithmetic_headers_compile_fail.cc
        )
        add_test(NAME test_safecpp_cstring_view_compile_fail
            COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only
                -Werror=unused-result -Xclang -verify -Xclang -verify-ignore-unexpected=note
                -I${CMAKE_CURRENT_SOURCE_DIR}/include
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cstring_view_compile_fail.cc
        )
        add_test(NAME test_safecpp_sensitive_context_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sensitive_context_codegen.cmake
        )
        add_test(NAME test_safecpp_object_lifetime_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_object_lifetime_codegen.cmake
        )
        add_test(NAME test_safecpp_shard_affinity_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_shard_affinity_codegen.cmake
        )
        add_test(NAME test_safecpp_async_ownership_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_async_ownership_codegen.cmake
        )
        if(SAFECPP_BUILD_CLANG_PLUGIN)
            include(tests/gates.cmake)
            add_test(NAME test_safecpp_definite_init
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -Wno-uninitialized -Wno-unused-value
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-init-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/definite_init_cases.cc
            )
            add_test(NAME test_safecpp_complete_reset
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -DSAFECPP_ANALYZE_RESET -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-reset-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/complete_reset_cases.cc
            )
            add_test(NAME test_safecpp_object_lifetime_gate
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -Wno-nontrivial-memcall -Wno-dynamic-class-memaccess -Wno-fortify-source
                    -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-lifetime-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/object_lifetime_cases.cc
            )
            add_test(NAME test_safecpp_shard_affinity_gate
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-shard-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/shard_affinity_cases.cc
            )
            add_test(NAME test_safecpp_sensitive_data_gate
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-sensitive-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/sensitive_data_cases.cc
            )
            add_test(NAME test_safecpp_cstring_safety_gate
                COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0
                    -Wno-array-bounds -Wno-format-security -Wno-sizeof-pointer-memaccess
                    -Wno-fortify-source -Wno-strncat-size -Wno-memset-transposed-args
                    -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                    -Xclang -add-plugin -Xclang safecpp-uaf-cstring-gate
                    -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/cstring_safety_cases.cc
            )
            foreach(suite IN ITEMS contract resource view init_contract span loop interval input callback storage_invalidation reentrant)
                add_test(NAME test_safecpp_uaf_${suite}s
                    COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -ferror-limit=0 -Werror=thread-safety
                        -DSAFECPP_ANALYZE_INIT -I${CMAKE_CURRENT_SOURCE_DIR}/include
                        -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                        -Xclang -add-plugin -Xclang safecpp-uaf-cfg-gate
                        -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/uaf_${suite}_cases.cc
                )
            endforeach()
        endif()
        add_test(NAME test_safecpp_initialized_memory_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_initialized_memory_codegen.cmake
        )
        add_test(NAME test_safecpp_complete_reset_codegen
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_complete_reset_codegen.cmake
        )
        add_test(NAME test_safecpp_linear_compile_fail
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_safecpp_linear_compile_fail.cmake
        )
    endif()

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        if(SAFECPP_BUILD_CLANG_PLUGIN)
            add_test(NAME test_gate_pairs COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_gate_pairs.py"
                "${_safecpp_clang}" $<TARGET_FILE:safecpp_clang_plugin>)
            foreach(gate IN ITEMS functional_cast integer_step mixed_sign_compare numeric_storage
                                  str_bound uaf_allocator uaf_cfg uaf_heap uaf_pointer)
                add_test(NAME test_driver_${gate} COMMAND ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_${gate}_gate.py"
                    $<TARGET_FILE:safecpp_clang_plugin> --clang "${_safecpp_clang}")
            endforeach()
            add_test(NAME test_safecpp_interval_joins COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_initialized_intervals.py
                "${_safecpp_clang}" $<TARGET_FILE:safecpp_clang_plugin> "${CMAKE_CURRENT_SOURCE_DIR}/include")
            add_test(NAME test_safecpp_initialized_examples COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_initialized_examples.py
                "${_safecpp_bin}/safecpp" check)
            add_test(NAME test_safecpp_init_headers
                COMMAND "${_safecpp_bin}/safecpp" check --checks init
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_safecpp_headers.cc
            )
            add_test(NAME test_safecpp_init_branches COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_definite_init.py
                "${_safecpp_clang}" $<TARGET_FILE:safecpp_clang_plugin>)
            add_test(NAME test_safecpp_reset_branches COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_complete_reset.py
                "${_safecpp_clang}" $<TARGET_FILE:safecpp_clang_plugin>
                "${CMAKE_CURRENT_SOURCE_DIR}/include")
            add_test(NAME test_safecpp_check_cli COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_check_cli.py
                "${_safecpp_bin}/safecpp" check)
            add_test(NAME test_safecpp_llvm_upgrade_matrix COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_llvm_upgrade_matrix.py
                "${_safecpp_bin}/safecpp" check)
            add_test(NAME test_safecpp_crash_and_cxx23 COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_crash_and_cxx23.py
                "${_safecpp_bin}/safecpp" check)
            add_test(NAME test_safecpp_headers_macros_pch COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_headers_macros_pch.py
                "${_safecpp_clang}" "${_safecpp_bin}/safecpp" check)
            add_test(NAME test_safecpp_cfg_cli COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cfg_cli.py
                "${_safecpp_bin}/safecpp-cfg")
        endif()
        add_test(NAME test_safecpp_freestanding_headers COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_freestanding_check.py
            "${CMAKE_CXX_COMPILER}" "${CMAKE_CURRENT_SOURCE_DIR}/include"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_freestanding_headers.cc")
        if(SAFECPP_BUILD_CLANG_PLUGIN)
            add_test(NAME test_safecpp_cpp_standards COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cpp_standards.py
                "${CMAKE_CXX_COMPILER}" "${CMAKE_CURRENT_SOURCE_DIR}/include"
                "${_safecpp_bin}/safecpp" check)
        else()
            add_test(NAME test_safecpp_cpp_standards COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cpp_standards.py
                "${CMAKE_CXX_COMPILER}" "${CMAKE_CURRENT_SOURCE_DIR}/include")
        endif()
        add_test(NAME test_safecpp_trap_death COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trap_death.py
            $<TARGET_FILE:test_safecpp_trap_death_bin>)
        add_test(NAME test_safecpp_auxiliary_scripts COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_auxiliary_scripts.py)
        add_test(NAME test_safecpp_tlc_runner
            COMMAND ${Python3_EXECUTABLE} -m unittest discover
                -s ${CMAKE_CURRENT_SOURCE_DIR}/tests
                -p "test_tlc_runner.py"
        )
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/proofs/tla")
            add_test(NAME test_safecpp_async_ownership_tla
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_async_ownership_tla.py
                    --trace-binary $<TARGET_FILE:test_safecpp_async_ownership>
            )
        endif()
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/proofs/lean/AsyncOwnership.lean")
            add_test(NAME test_safecpp_async_ownership_lean
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_async_ownership_lean.py
                    --trace-binary $<TARGET_FILE:test_safecpp_async_ownership>
            )
        endif()
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
                add_test(NAME test_safecpp_range_int_loop COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/bench_range_int_loop.py
                    --compiler ${CMAKE_CXX_COMPILER} --objcopy ${CMAKE_OBJCOPY})
            endif()
            add_test(NAME test_safecpp_range_int_codegen
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_range_int_codegen.py
                    --compiler ${CMAKE_CXX_COMPILER}
            )
        endif()
    endif()
endif()
