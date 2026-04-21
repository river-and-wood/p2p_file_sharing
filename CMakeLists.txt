cmake_minimum_required(VERSION 3.16)
project(p2p_file_sharing LANGUAGES CXX)
include(CTest)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(OpenSSL REQUIRED)

add_library(p2p_common src/common.cpp)
target_include_directories(p2p_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(p2p_common PUBLIC OpenSSL::Crypto OpenSSL::SSL)

add_executable(bootstrap_server src/tracker_server.cpp)
target_link_libraries(bootstrap_server PRIVATE p2p_common pthread)

add_executable(p2p_node src/p2p_node.cpp)
target_link_libraries(p2p_node PRIVATE p2p_common pthread)

add_executable(test_common tests/test_common.cpp)
target_link_libraries(test_common PRIVATE p2p_common)

add_test(NAME test_common COMMAND test_common)

install(TARGETS bootstrap_server p2p_node RUNTIME DESTINATION bin)
