cmake_minimum_required(VERSION 3.22.1)
project("pmss_core" C)

# libpmss_core.so - PMSS core native module.
#
# F1 landed: kill-switch signature verification is now performed by
# mbedTLS (statically linked) inside this .so so a Java-layer Frida
# hook on `javax.crypto.Signature.verify` no longer bypasses the check.
#
# Future agents will still add:
#   - F7: hook-resistant detectors (inline-asm syscalls, PLT-free helpers),
#         mirroring the pattern used by deviceshield/pmss_env_probe.c.
#   - F8: native kill path that terminates the process via raw syscalls
#         (exit_group) so it cannot be stubbed by Java-layer hooks.

# ---------------------------------------------------------------------------
# mbedTLS — vendored 3.6.2 LTS, minimal config (ECDSA-P256 + SHA-256 + PK).
# License: Apache-2.0 (see third_party/mbedtls/LICENSE).
# Custom config: third_party/mbedtls/include/mbedtls_custom_config.h
# ---------------------------------------------------------------------------

set(MBEDTLS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls)

file(GLOB MBEDTLS_SRC ${MBEDTLS_DIR}/library/*.c)

add_library(mbedtls_static STATIC ${MBEDTLS_SRC})

target_include_directories(mbedtls_static PUBLIC
    ${MBEDTLS_DIR}/include
)

# Point mbedTLS at our trimmed config; silence warnings from mbedTLS
# internals so the rest of the PMSS build stays -Werror clean.
target_compile_definitions(mbedtls_static PUBLIC
    MBEDTLS_CONFIG_FILE="mbedtls_custom_config.h"
)
target_compile_options(mbedtls_static PRIVATE
    -Wno-unused-parameter
    -Wno-unused-function
    -Wno-unused-variable
    -Wno-unused-but-set-variable
    -Wno-implicit-function-declaration
    -Wno-missing-field-initializers
)

set_target_properties(mbedtls_static PROPERTIES
    C_STANDARD 11
    C_VISIBILITY_PRESET hidden
    POSITION_INDEPENDENT_CODE ON
)

# ---------------------------------------------------------------------------
# libpmss_core.so — PMSS native surface exposed to Kotlin via PMSSNative.
# ---------------------------------------------------------------------------

# F7 — hook-resistant detectors + per-process session HMAC key.
# RANDOMIZE_JNI_SYMBOLS is an opt-in knob reserved for a future round;
# it will drive generated JNI symbol-name hashing so static analyses
# can't trivially locate the entry points. Default OFF — turning it on
# today breaks crash symbolication and debug builds.
option(RANDOMIZE_JNI_SYMBOLS "F7: randomise JNI symbol names (deferred)" OFF)

add_library(pmss_core SHARED
    pmss_core.c
    pmss_ks_verify.c
    pmss_session_key.c
    pmss_native_detect.c
    pmss_kill.c
    pmss_block_watchdog.c
)

target_include_directories(pmss_core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${MBEDTLS_DIR}/include
)

# C11 is the project standard for PMSS native code.
set_target_properties(pmss_core PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
)

find_library(log-lib log)
target_link_libraries(pmss_core PRIVATE mbedtls_static ${log-lib})

# Release hardening: strip symbols, hide internal functions. Only JNI
# entry points (JNIEXPORT) and extern symbols should be exported once
# F7 lands; until then we rely on default visibility for `ping`.
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O2 -fvisibility=hidden -s")
