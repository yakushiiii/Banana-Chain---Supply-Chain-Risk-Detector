cmake_minimum_required(VERSION 3.15)
project(cpp_cmake_app LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)

find_package(OpenSSL)
find_package(ZLIB)

add_executable(app main.cpp)
target_link_libraries(app PRIVATE OpenSSL::SSL  OpenSSL::Crypto ZLIB::ZLIB)