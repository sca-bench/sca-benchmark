cmake_minimum_required(VERSION 3.15)
project(scab_cpp_conan CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(fmt REQUIRED)
find_package(PNG REQUIRED)
find_package(BZip2 REQUIRED)

add_executable(scab-cpp-conan main.cpp)
target_link_libraries(scab-cpp-conan PRIVATE fmt::fmt PNG::PNG BZip2::BZip2)
