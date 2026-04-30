cmake_minimum_required(VERSION 3.22.1)
project("envprobe" C)

add_library(envprobe SHARED
    pmss_env_probe.c
    str_codec.c
)

target_include_directories(envprobe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

find_library(log-lib log)
target_link_libraries(envprobe ${log-lib})

# Prevent compiler from emitting implicit PLT calls to libc string functions.
# We provide our own ep_memset/ep_memcpy/ep_strlen etc. to avoid PLT hooking.
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-builtin-memset -fno-builtin-memcpy -fno-builtin-strlen -fno-builtin-strcmp -fno-builtin-strstr -fno-builtin-strtol")

# Strip symbols and hide internal functions in release
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O2 -fvisibility=hidden -s")

# Only export JNI entry points
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/envprobe.map")
