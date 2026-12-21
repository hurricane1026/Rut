# OpenSSL's Configure/build invokes CC directly rather than through CMake, so
# reproduce the compiler arguments CMake normally supplies for cross builds.
# Configure stores CC and CFLAGS as command fragments in its generated
# Makefile; quote individual arguments for the recipe shell at that boundary.
function(rut_openssl_shell_quote out value)
    string(REPLACE "'" "'\\''" _quoted "${value}")
    set(${out} "'${_quoted}'" PARENT_SCOPE)
endfunction()

function(rut_openssl_compiler_environment out_cc out_cflags compiler compiler_arg1
         compiler_target sysroot base_cflags)
    rut_openssl_shell_quote(_cc "${compiler}")
    if(NOT "${compiler_arg1}" STREQUAL "")
        separate_arguments(_compiler_args NATIVE_COMMAND "${compiler_arg1}")
        foreach(_arg IN LISTS _compiler_args)
            rut_openssl_shell_quote(_quoted_arg "${_arg}")
            string(APPEND _cc " ${_quoted_arg}")
        endforeach()
    endif()

    set(_cflags "${base_cflags}")
    if(NOT "${compiler_target}" STREQUAL "")
        rut_openssl_shell_quote(_target_flag "--target=${compiler_target}")
        string(APPEND _cflags " ${_target_flag}")
    endif()
    if(NOT "${sysroot}" STREQUAL "")
        rut_openssl_shell_quote(_sysroot_flag "--sysroot=${sysroot}")
        string(APPEND _cflags " ${_sysroot_flag}")
    endif()
    set(${out_cc} "${_cc}" PARENT_SCOPE)
    set(${out_cflags} "${_cflags}" PARENT_SCOPE)
endfunction()

# Forward cross-compilation and toolchain settings to the external AWS-LC CMake
# project so target archives match the parent Rut build. List-valued variables
# use '|' as the separator matching ExternalProject_Add(LIST_SEPARATOR |).
function(rut_awslc_cross_cmake_args out_args)
    set(_args)
    if(CMAKE_TOOLCHAIN_FILE)
        list(APPEND _args "-DCMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
    endif()
    if(CMAKE_CROSSCOMPILING
       OR (CMAKE_SYSTEM_NAME AND CMAKE_HOST_SYSTEM_NAME
           AND NOT CMAKE_SYSTEM_NAME STREQUAL CMAKE_HOST_SYSTEM_NAME)
       OR (CMAKE_SYSTEM_PROCESSOR AND CMAKE_HOST_SYSTEM_PROCESSOR
           AND NOT CMAKE_SYSTEM_PROCESSOR STREQUAL CMAKE_HOST_SYSTEM_PROCESSOR))
        if(CMAKE_SYSTEM_NAME)
            list(APPEND _args "-DCMAKE_SYSTEM_NAME=${CMAKE_SYSTEM_NAME}")
        endif()
        if(CMAKE_SYSTEM_PROCESSOR)
            list(APPEND _args "-DCMAKE_SYSTEM_PROCESSOR=${CMAKE_SYSTEM_PROCESSOR}")
        endif()
    endif()
    if(CMAKE_SYSROOT)
        list(APPEND _args "-DCMAKE_SYSROOT=${CMAKE_SYSROOT}")
    endif()

    set(_c_target "${CMAKE_C_COMPILER_TARGET}")
    set(_cxx_target "${CMAKE_CXX_COMPILER_TARGET}")
    if(_c_target AND NOT _cxx_target)
        set(_cxx_target "${_c_target}")
    elseif(_cxx_target AND NOT _c_target)
        set(_c_target "${_cxx_target}")
    endif()
    if(_c_target)
        list(APPEND _args "-DCMAKE_C_COMPILER_TARGET=${_c_target}")
    endif()
    if(_cxx_target)
        list(APPEND _args "-DCMAKE_CXX_COMPILER_TARGET=${_cxx_target}")
    endif()

    set(_asm_target "${CMAKE_ASM_COMPILER_TARGET}")
    if(NOT _asm_target AND _c_target)
        set(_asm_target "${_c_target}")
    endif()
    if(_asm_target)
        list(APPEND _args "-DCMAKE_ASM_COMPILER_TARGET=${_asm_target}")
    endif()

    if(DEFINED CMAKE_C_COMPILER_ARG1)
        string(STRIP "${CMAKE_C_COMPILER_ARG1}" _c_arg1)
        if(_c_arg1)
            list(APPEND _args "-DCMAKE_C_COMPILER_ARG1=${_c_arg1}")
        endif()
    endif()
    if(DEFINED CMAKE_CXX_COMPILER_ARG1)
        string(STRIP "${CMAKE_CXX_COMPILER_ARG1}" _cxx_arg1)
        if(_cxx_arg1)
            list(APPEND _args "-DCMAKE_CXX_COMPILER_ARG1=${_cxx_arg1}")
        endif()
    endif()

    foreach(_tool IN ITEMS CMAKE_ASM_COMPILER CMAKE_AR CMAKE_RANLIB)
        if(${_tool})
            list(APPEND _args "-D${_tool}=${${_tool}}")
        endif()
    endforeach()

    if(CMAKE_FIND_ROOT_PATH)
        string(REPLACE ";" "|" _find_root_path "${CMAKE_FIND_ROOT_PATH}")
        list(APPEND _args "-DCMAKE_FIND_ROOT_PATH=${_find_root_path}")
    endif()
    foreach(_mode IN ITEMS
            CMAKE_FIND_ROOT_PATH_MODE_PROGRAM
            CMAKE_FIND_ROOT_PATH_MODE_LIBRARY
            CMAKE_FIND_ROOT_PATH_MODE_INCLUDE
            CMAKE_FIND_ROOT_PATH_MODE_PACKAGE)
        if(${_mode})
            list(APPEND _args "-D${_mode}=${${_mode}}")
        endif()
    endforeach()

    set(${out_args} "${_args}" PARENT_SCOPE)
endfunction()
