cmake_minimum_required(VERSION 3.18)
project(eloq33_jni LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../..")
set(NATIVE_DIR "${ROOT_DIR}/native")
set(AOT_GEN_DIR "${NATIVE_DIR}/aot_gen")

file(GLOB AOT_GEN_SRCS "${AOT_GEN_DIR}/*.c")

add_library(eloq33_aot_code STATIC ${AOT_GEN_SRCS})
target_include_directories(eloq33_aot_code PRIVATE
    "${NATIVE_DIR}"
    "${AOT_GEN_DIR}"
)
target_compile_options(eloq33_aot_code PRIVATE
    -Os
    -g0
    -fomit-frame-pointer
    -fvisibility=hidden
    -ffunction-sections
    -Wno-unused-label
    -Wno-unused-variable
    -Wno-parentheses
)

add_library(eloq33_jni SHARED
    eloq33_jni.cpp
    "${NATIVE_DIR}/eloq33_aot.cpp"
)

target_compile_definitions(eloq33_jni PRIVATE ELOQ33_AOT_ALL_LANGS=1)
target_compile_options(eloq33_jni PRIVATE -O2 -g0)

target_include_directories(eloq33_jni PRIVATE
    "${NATIVE_DIR}"
    "${AOT_GEN_DIR}"
)

target_link_options(eloq33_jni PRIVATE -Wl,--gc-sections -Wl,-s -Wl,-z,max-page-size=16384)

target_link_libraries(eloq33_jni PRIVATE
    eloq33_aot_code
    log
    m
)
