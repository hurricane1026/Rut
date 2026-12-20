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

# Freestanding header-only C++23 safety primitives (zero C++ stdlib, no exceptions, no RTTI)
add_library(safecpp_headers INTERFACE)
add_library(safecpp::headers ALIAS safecpp_headers)
target_include_directories(safecpp_headers INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(safecpp_headers INTERFACE cxx_std_23)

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
    add_executable(test_safecpp_headers tests/test_safecpp_headers.cc)
    target_link_libraries(test_safecpp_headers PRIVATE safecpp::headers)
    target_compile_options(test_safecpp_headers PRIVATE
        -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic
        $<$<CXX_COMPILER_ID:Clang>:-Wconsumed;-Werror=consumed;-Werror=thread-safety;-Werror=return-stack-address>
    )
    add_test(NAME test_safecpp_headers COMMAND test_safecpp_headers)

    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(SAFECPP_BUILD_CLANG_PLUGIN)
            foreach(suite IN ITEMS contract resource)
                add_test(NAME test_safecpp_uaf_${suite}s
                    COMMAND ${CMAKE_CXX_COMPILER} -std=c++23 -fsyntax-only -Werror=thread-safety
                        -I${CMAKE_CURRENT_SOURCE_DIR}/include
                        -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                        -Xclang -add-plugin -Xclang safecpp-uaf-cfg-gate
                        -Xclang -verify ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/uaf_${suite}_cases.cc
                )
            endforeach()
        endif()
        add_test(NAME test_safecpp_linear_compile_fail
            COMMAND ${CMAKE_COMMAND}
                -DCOMPILER=${CMAKE_CXX_COMPILER}
                -DINCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_safecpp_linear_compile_fail.cmake
        )
        if(CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 22)
            add_test(NAME test_safecpp_borrow_compile
                COMMAND ${CMAKE_CXX_COMPILER}
                    -std=c++23 -nostdinc++ -fno-exceptions -fno-rtti
                    -I${CMAKE_CURRENT_SOURCE_DIR}/include
                    -Werror=thread-safety -Werror=return-stack-address
                    -fsyntax-only -Xclang -verify
                    ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/borrow_cases.cc
            )
            if(SAFECPP_BUILD_CLANG_PLUGIN)
                add_test(NAME test_safecpp_borrow_escape
                    COMMAND ${CMAKE_CXX_COMPILER}
                        -std=c++23 -nostdinc++ -fno-exceptions -fno-rtti
                        -I${CMAKE_CURRENT_SOURCE_DIR}/include
                        -Werror=thread-safety -Werror=return-stack-address
                        -ferror-limit=0 -fsyntax-only -Xclang -verify=expected,escape
                        -Xclang -load -Xclang $<TARGET_FILE:safecpp_clang_plugin>
                        -Xclang -add-plugin -Xclang safecpp-uaf-cfg-gate
                        ${CMAKE_CURRENT_SOURCE_DIR}/clang/fixtures/borrow_cases.cc
                )
            endif()
        endif()
    endif()

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        if(SAFECPP_BUILD_CLANG_PLUGIN)
            add_test(NAME test_safecpp_check_cli COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_check_cli.py
                "${_safecpp_bin}/safecpp" check)
            set_tests_properties(test_safecpp_check_cli PROPERTIES
                ENVIRONMENT "SAFECPP_CLANG=${_safecpp_clang}")
            add_test(NAME test_safecpp_cfg_cli COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cfg_cli.py
                "${_safecpp_bin}/safecpp-cfg")
        endif()
        add_test(NAME test_safecpp_tlc_runner
            COMMAND ${Python3_EXECUTABLE} -m unittest discover
                -s ${CMAKE_CURRENT_SOURCE_DIR}/tests
                -p "test_tlc_runner.py"
        )
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            add_test(NAME test_safecpp_range_int_codegen
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_range_int_codegen.py
                    --compiler ${CMAKE_CXX_COMPILER}
            )
        endif()
    endif()
endif()
