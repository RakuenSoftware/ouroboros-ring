cmake_minimum_required(VERSION 3.16)
project(ouroboros_find_package_example LANGUAGES C)

find_package(ouroboros-ring REQUIRED)

add_executable(example main.c)
target_compile_features(example PRIVATE c_std_11)
target_link_libraries(example PRIVATE
    ouroboros::ouroboros-codec
    ouroboros::ouroboros-connection
    ouroboros::ouroboros-platform
    ouroboros::ouroboros-audit
)
