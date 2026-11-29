cmake_minimum_required(VERSION 3.20)
project(BiometricUnlockProvider LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "BiometricUnlockProvider only targets 64-bit Windows.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(BiometricUnlockProvider SHARED
    Dll.cpp
    UnlockProvider.cpp
    UnlockCredential.cpp
    IpcClient.cpp
    BiometricUnlockProvider.def
)

set_target_properties(BiometricUnlockProvider PROPERTIES
    OUTPUT_NAME "BiometricUnlockProvider"
    PREFIX ""
)

target_compile_definitions(BiometricUnlockProvider PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_link_libraries(BiometricUnlockProvider PRIVATE
    ws2_32
    gdi32
    gdiplus
    shlwapi
    credui
    secur32
    crypt32
    ole32
    uuid
    advapi32
)
