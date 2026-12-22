cmake_minimum_required(VERSION 3.22)
project(vguardbypass CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# And64InlineHook is vendored by build.sh into And64InlineHook/ (one .cpp + .hpp).
# It compiles straight into the module, so the output is a single self-contained .so.
add_library(vguardbypass SHARED
    module.cpp
    And64InlineHook/And64InlineHook.cpp)

target_include_directories(vguardbypass PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/And64InlineHook)

# Export only the Zygisk entry points.
target_link_options(vguardbypass PRIVATE
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map"
    "-Wl,--gc-sections")
target_compile_options(vguardbypass PRIVATE
    -fvisibility=hidden -fvisibility-inlines-hidden -Oz -ffunction-sections -fdata-sections)

target_link_libraries(vguardbypass log)
