cmake_minimum_required(VERSION 3.20)

project(mc_vmp_devirt VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Тип сборки" FORCE)
endif()

function(mcvmp_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

enable_testing()

add_library(mcvmp STATIC
    src/pe_image.cpp
    src/x64_emu.cpp
    src/vmp_defs.cpp
    src/vmp_scan.cpp
    src/vmp_profile.cpp
    src/vmp_classify.cpp
    src/vmp_lift.cpp
    src/vmp_pseudo.cpp
    src/lzma1.cpp
    src/vmp_unpack.cpp
    src/vmp_probe.cpp
)
target_include_directories(mcvmp PUBLIC include)
mcvmp_enable_warnings(mcvmp)

add_executable(test_x64_emu tests/test_x64_emu.cpp)
target_link_libraries(test_x64_emu PRIVATE mcvmp)
mcvmp_enable_warnings(test_x64_emu)
add_test(NAME x64_emu COMMAND test_x64_emu)

add_library(mcvmp_fixture STATIC
    fixture/vmp_fixture.cpp
)
target_include_directories(mcvmp_fixture PUBLIC fixture)
target_link_libraries(mcvmp_fixture PUBLIC mcvmp)
mcvmp_enable_warnings(mcvmp_fixture)

add_executable(test_devirt tests/test_devirt.cpp)
target_link_libraries(test_devirt PRIVATE mcvmp_fixture)
mcvmp_enable_warnings(test_devirt)
add_test(NAME devirt COMMAND test_devirt)

add_executable(test_pe_scan tests/test_pe_scan.cpp)
target_link_libraries(test_pe_scan PRIVATE mcvmp_fixture)
mcvmp_enable_warnings(test_pe_scan)
add_test(NAME pe_scan COMMAND test_pe_scan "$<TARGET_FILE:test_pe_scan>")

add_executable(test_unpack tests/test_unpack.cpp)
target_link_libraries(test_unpack PRIVATE mcvmp)
mcvmp_enable_warnings(test_unpack)
add_test(NAME unpack COMMAND test_unpack)

add_executable(mcvmp_cli tools/mcvmp_cli.cpp)
set_target_properties(mcvmp_cli PROPERTIES OUTPUT_NAME "mcvmp")
target_link_libraries(mcvmp_cli PRIVATE mcvmp mcvmp_fixture)
mcvmp_enable_warnings(mcvmp_cli)
