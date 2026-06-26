cmake_minimum_required(VERSION 3.10)
project(Firewall VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Enable warnings
if (MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_executable(firewall
    Source.cpp
    Functions.cpp
)

target_include_directories(firewall PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
