/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * libpmss_core.so - infrastructure baseline.
 *
 * This source file intentionally contains only a JNI smoke test and a
 * build-tag accessor. Anti-tamper, kill-switch signature verification,
 * root detectors, and the native kill path are scheduled for follow-up
 * agents — see the TODO blocks below.
 */

#include <jni.h>

/*
 * TODO(F1): Kill-switch signature verification.
 *
 *   Move the Ed25519 / HMAC-SHA256 verification of kill-switch payloads
 *   into this module so a Java-layer hook on `KillSwitchVerifier.verify`
 *   cannot short-circuit the check. Suggested entry point:
 *
 *     JNIEXPORT jboolean JNICALL
 *     Java_lk_paymedia_pmss_core_native_PMSSNative_verifyKillSwitchSig(
 *         JNIEnv* env, jobject thiz,
 *         jbyteArray payload, jbyteArray signature, jbyteArray pubKey);
 *
 *   Key material must live in native read-only data (ideally XOR-masked,
 *   mirroring the HMAC_KEY_ENC/MASK scheme in deviceshield/pmss_env_probe.c).
 */

/*
 * TODO(F7): Hook-resistant detectors.
 *
 *   Implement native equivalents of the Kotlin root / Frida / Xposed /
 *   emulator detectors. Mandatory constraints (see pmss_env_probe.c):
 *     - Inline-asm syscalls (svc #0 on arm64, svc 0 on arm) — never libc.
 *     - PLT-free helpers (ep_strlen, ep_strcmp, ep_memset, etc.).
 *     - Thread-local buffers for /proc/self/maps to avoid stack overflow.
 *     - XOR-obfuscated signature strings via a str_codec sibling.
 *     - Optional: RegisterNatives with randomised symbol names at load
 *       time so static analysis cannot trivially locate the entry points.
 */

/*
 * TODO(F8): Native kill path.
 *
 *   Provide a terminate primitive that issues `exit_group` directly from
 *   inline asm, bypassing any Java-layer Runtime.exit / System.exit hook.
 *   Suggested entry point:
 *
 *     JNIEXPORT void JNICALL
 *     Java_lk_paymedia_pmss_core_native_PMSSNative_nativeKill(
 *         JNIEnv* env, jobject thiz, jint exitCode);
 *
 *   Must also raise SIGKILL on the current PID as a belt-and-braces
 *   fallback if exit_group is intercepted at the seccomp layer.
 */

/*
 * Build tag — compile-time stamp used by future anti-tamper checks.
 * Returning a pointer into read-only .rodata; do not free.
 */
static const char PMSS_CORE_BUILD_TAG[] =
    "pmss_core " __DATE__ " " __TIME__;

const char* get_build_tag(void) {
    return PMSS_CORE_BUILD_TAG;
}

/*
 * JNI smoke test. Bound to `PMSSNative.ping()` in Kotlin. Returns the
 * magic constant 42 to prove:
 *   1. libpmss_core.so was loaded by System.loadLibrary.
 *   2. The JNI method table resolves this symbol by name.
 *   3. The bridge can move a primitive jint across the Kotlin/C boundary.
 *
 * If an attacker strips the .so from the APK, System.loadLibrary throws
 * UnsatisfiedLinkError inside `PMSS.init()` and the SDK refuses to start.
 */
JNIEXPORT jint JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_ping(JNIEnv* env, jobject thiz) {
    (void) env;
    (void) thiz;
    /* Touch the build tag so the linker cannot dead-strip it before F1/F7/F8
     * wire it into anti-tamper checks. */
    (void) get_build_tag();
    return 42;
}
