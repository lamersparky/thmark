cmake_minimum_required(VERSION 3.16)
project(THMARK VERSION 1.3.0 LANGUAGES CXX)

add_executable(thmark thmark.cpp)
target_compile_features(thmark PRIVATE cxx_std_17)

if(MSVC)
    target_compile_options(thmark PRIVATE /W4 /permissive-)
else()
    target_compile_options(thmark PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    add_test(NAME thmark_help COMMAND thmark --help)
    add_test(NAME thmark_version COMMAND thmark --version)
    find_program(SH_EXECUTABLE sh)
    if(SH_EXECUTABLE)
        add_test(NAME thmark_smoke
            COMMAND ${SH_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke.sh $<TARGET_FILE:thmark>)
    endif()
endif()
