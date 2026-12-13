cmake_minimum_required(VERSION 3.20)
project(wirestack CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

option(WIRESTACK_ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(WIRESTACK_ENABLE_FUZZING "Build Clang libFuzzer parser targets" OFF)

if(WIRESTACK_ENABLE_FUZZING AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "WIRESTACK_ENABLE_FUZZING requires Clang")
endif()

add_library(wirestack_core STATIC
    src/mac_address.cpp
    src/ipv4_address.cpp
    src/ethernet.cpp
    src/tap_device.cpp
    src/arp.cpp
    src/arp_cache.cpp
    src/checksum.cpp
    src/ipv4.cpp
    src/icmp.cpp
    src/udp.cpp
    src/udp_endpoint.cpp
    src/tcp.cpp
    src/tcp_connection.cpp
    src/http.cpp
    src/http_client.cpp
    src/runtime_options.cpp
    src/dns.cpp
)

target_include_directories(wirestack_core PUBLIC include)

target_compile_options(wirestack_core PUBLIC
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

if(WIRESTACK_ENABLE_SANITIZERS OR WIRESTACK_ENABLE_FUZZING)
    target_compile_options(wirestack_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(wirestack_core PUBLIC -fsanitize=address,undefined)
endif()

if(WIRESTACK_ENABLE_FUZZING)
    target_compile_options(wirestack_core PRIVATE -fsanitize=fuzzer-no-link)
endif()

add_executable(wirestack src/main.cpp)
target_link_libraries(wirestack PRIVATE wirestack_core)

add_executable(tap_send tools/tap_send.cpp)
target_link_libraries(tap_send PRIVATE wirestack_core)
set_target_properties(tap_send PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tools)

enable_testing()
add_subdirectory(tests)

if(WIRESTACK_ENABLE_FUZZING)
    add_subdirectory(fuzz)
endif()
