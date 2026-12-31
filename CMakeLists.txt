cmake_minimum_required(VERSION 3.24)
project(libsodium_cpp LANGUAGES C CXX)

include(FetchContent)
FetchContent_Declare(libsodium
    GIT_REPOSITORY https://github.com/jedisct1/libsodium.git
    GIT_TAG        1.0.23-RELEASE # .github/upstream-check.sh reads and bumps this line
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(libsodium) # upstream has no CMake: this just downloads the sources

# C++17 stand-ins for std::expected and std::span (header-only; the header picks std:: when it can).
# SOURCE_SUBDIR points nowhere on purpose: we only need their headers, not their CMake projects.
FetchContent_Declare(tl_expected
    GIT_REPOSITORY https://github.com/TartanLlama/expected.git
    GIT_TAG        v1.3.1
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_Declare(span_lite
    GIT_REPOSITORY https://github.com/martinmoene/span-lite.git
    GIT_TAG        v0.11.0
    GIT_SHALLOW    TRUE
    SOURCE_SUBDIR  none)
FetchContent_MakeAvailable(tl_expected span_lite)

include(GNUInstallDirs)

# Every .c file, as upstream's own build.zig does: the same 149 files are listed in its Makefile.am and its MSVC
# project. A file for another processor compiles to nothing, and the SSE and AVX ones choose their instructions with
# pragmas, so no file needs flags of its own. The .S files (x86-64 assembler for Linux and macOS) are left out.
set(sodium_src ${libsodium_SOURCE_DIR}/src/libsodium)
set(sodium_gen ${CMAKE_CURRENT_BINARY_DIR}/sodium-include)
# configure would make version.h, and it includes export.h from its own folder.
configure_file(${libsodium_SOURCE_DIR}/builds/msvc/version.h ${sodium_gen}/sodium/version.h COPYONLY)
configure_file(${sodium_src}/include/sodium/export.h ${sodium_gen}/sodium/export.h COPYONLY)
file(GLOB_RECURSE sodium_files ${sodium_src}/*.c)
add_library(sodium STATIC ${sodium_files})
target_include_directories(sodium
    PUBLIC
        $<BUILD_INTERFACE:${sodium_src}/include>
        $<BUILD_INTERFACE:${sodium_gen}>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/libsodium_cpp>
    PRIVATE ${sodium_src}/include/sodium ${sodium_gen}/sodium)
target_compile_definitions(sodium PUBLIC SODIUM_STATIC PRIVATE CONFIGURED=1 NATIVE_${CMAKE_C_BYTE_ORDER}=1)
# The rest is what configure finds out (values from build.zig). MSVC needs none of it: private/common.h knows.
if(MSVC)
    target_compile_definitions(sodium PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(sodium PRIVATE /UndefIntOverflow-) # signed overflow wraps, as with -fwrapv below
else()
    target_compile_options(sodium PRIVATE -fno-strict-aliasing -fwrapv)
    # Without TLS all threads would share the state of randombytes_internal, and its random numbers would repeat.
    target_compile_definitions(sodium PRIVATE HAVE_GCC_MEMORY_FENCES=1 HAVE_INLINE_ASM=1 HAVE_ATOMIC_OPS=1
        TLS=_Thread_local)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        target_compile_definitions(sodium PRIVATE HAVE_TI_MODE=1)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64") # used only when the CPU has them
            target_compile_definitions(sodium PRIVATE HAVE_CPUID=1 HAVE_XGETBV_ASM=1 HAVE_MMINTRIN_H=1
                HAVE_EMMINTRIN_H=1 HAVE_PMMINTRIN_H=1 HAVE_TMMINTRIN_H=1 HAVE_SMMINTRIN_H=1 HAVE_WMMINTRIN_H=1
                HAVE_SHAINTRIN_H=1)
            if(NOT MINGW OR NOT CMAKE_C_COMPILER_ID STREQUAL "GNU") # GCC bug 54412: AVX code can crash on Windows
                target_compile_definitions(sodium PRIVATE HAVE_AVXINTRIN_H=1 HAVE_AVX2INTRIN_H=1)
                # GCC 15 with ASan aligns a 64-byte array to 32 and then writes it with an instruction that needs 64:
                # a crash on every CPU with AVX-512 (the same kind as GCC bug 110027).
                if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU" OR NOT CMAKE_C_FLAGS MATCHES "-fsanitize=[a-z,]*address")
                    target_compile_definitions(sodium PRIVATE HAVE_AVX512FINTRIN_H=1)
                endif()
            endif()
        endif()
    endif()
endif()
if(UNIX)
    target_compile_definitions(sodium PRIVATE _GNU_SOURCE=1 HAVE_PTHREAD=1 HAVE_WEAK_SYMBOLS=1 HAVE_SYS_MMAN_H=1
        HAVE_SYS_PARAM_H=1 HAVE_MMAP=1 HAVE_MPROTECT=1 HAVE_MADVISE=1 HAVE_MLOCK=1 HAVE_POSIX_MEMALIGN=1
        HAVE_SYSCONF=1 HAVE_RAISE=1 HAVE_NANOSLEEP=1 HAVE_GETPID=1)
endif()

add_library(libsodium_cpp INTERFACE)
add_library(libsodium_cpp::libsodium_cpp ALIAS libsodium_cpp) # same name as after find_package
target_include_directories(libsodium_cpp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${tl_expected_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${span_lite_SOURCE_DIR}/include>
    # libsodium_cpp/ first: our sodium.h and stand-ins win over other copies in the same prefix
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/libsodium_cpp>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(libsodium_cpp INTERFACE sodium)
target_compile_features(libsodium_cpp INTERFACE cxx_std_17)

# cmake --install, then find_package(libsodium_cpp CONFIG) + libsodium_cpp::libsodium_cpp.
install(FILES include/sodium.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
# sodium.h, the library and the stand-ins in subdirectories, so they never overwrite another package's
# copy of the same files (a system libsodium installs sodium.h and libsodium.a too).
install(DIRECTORY ${sodium_src}/include/ ${sodium_gen}/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libsodium_cpp
    FILES_MATCHING PATTERN "*.h" PATTERN private EXCLUDE)
install(FILES ${tl_expected_SOURCE_DIR}/include/tl/expected.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libsodium_cpp/tl)
install(FILES ${span_lite_SOURCE_DIR}/include/nonstd/span.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libsodium_cpp/nonstd)
install(TARGETS libsodium_cpp sodium EXPORT libsodium_cpp-targets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/libsodium_cpp)
install(EXPORT libsodium_cpp-targets NAMESPACE libsodium_cpp:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/libsodium_cpp)
install(FILES cmake/libsodium_cpp-config.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/libsodium_cpp)

enable_testing()
add_executable(libsodium_test test/libsodium_test.cpp)
target_link_libraries(libsodium_test PRIVATE libsodium_cpp)
add_test(NAME libsodium_test COMMAND libsodium_test)
foreach(n RANGE 1 13) # one function each, as the first call of a program
    add_test(NAME first_call_${n} COMMAND libsodium_test ${n})
endforeach()
