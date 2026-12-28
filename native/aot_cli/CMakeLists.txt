cmake_minimum_required(VERSION 3.22.1)
project(eloq33_aot_cli C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

file(GLOB AOT_CW_SRCS "${CMAKE_CURRENT_SOURCE_DIR}/../aot_gen/cw3220mt_*.c")
file(GLOB AOT_ECI_SRCS "${CMAKE_CURRENT_SOURCE_DIR}/../aot_gen/eci32d_*.c")
file(GLOB AOT_DEU_SRCS "${CMAKE_CURRENT_SOURCE_DIR}/../aot_gen/deu_*.c")

add_executable(eloq33_aot_cli
    ../eloq33_cli.cpp
    ../eloq33_aot.cpp
    ${AOT_CW_SRCS}
    ${AOT_ECI_SRCS}
    ${AOT_DEU_SRCS}
)

target_include_directories(eloq33_aot_cli PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_CURRENT_SOURCE_DIR}/../aot_gen
)

target_compile_options(eloq33_aot_cli PRIVATE -O2 -Wno-unused-label -Wno-unused-variable -Wno-parentheses)

if(ANDROID)
    target_link_libraries(eloq33_aot_cli PRIVATE log m)
elseif(WIN32)
    target_link_libraries(eloq33_aot_cli PRIVATE m)
else()
    target_link_libraries(eloq33_aot_cli PRIVATE pthread m)
endif()
