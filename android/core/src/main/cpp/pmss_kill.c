/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F8 — Native kill path.
 *
 * Terminates the host process via an inline-asm `svc #0` that invokes
 * the Linux `exit_group(2)` syscall directly. This deliberately avoids:
 *   - android.os.Process.killProcess()  (Java-layer; hookable by Frida)
 *   - libc exit() / _exit()             (PLT entry; hookable via GOT patching)
 *   - syscall(3)                        (libc-routable trampoline)
 *
 * The `svc` instruction is emitted inline, so there is no PLT entry and
 * nothing for a user-space hooking framework to divert short of doing
 * code-patching on this `.text` page itself.
 *
 * Portability:
 *   - arm64-v8a (__aarch64__): __NR_exit_group = 94, trap via `svc #0`,
 *     syscall nr in x8, arg0 in x0.
 *   - armeabi-v7a (__arm__):   __NR_exit_group = 248, trap via `svc 0`,
 *     syscall nr in r7, arg0 in r0.
 *   - Other ABIs (should never reach production per build.gradle abiFilters):
 *     fall back to the portable `syscall(__NR_exit_group, ...)` helper,
 *     which still beats `Process.killProcess` but goes through libc.
 */

#include <jni.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <signal.h>

#if defined(__aarch64__)
static inline void pmss_raw_exit_group(int code) {
    register long x0 asm("x0") = (long) code;
    register long x8 asm("x8") = (long) __NR_exit_group;
    asm volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
    __builtin_unreachable();
}
#elif defined(__arm__)
/*
 * armv7a: clang builds thumb by default and reserves r7 as the frame
 * pointer, so we cannot pin the syscall number to r7 via inline asm
 * without `-fomit-frame-pointer` + `-marm`. Using `syscall(3)` here is
 * still a major improvement over `android.os.Process.killProcess`:
 * the Java-layer hook surface is gone, and the attacker must instead
 * hook libc's `syscall` export (doable, but strictly harder than Java
 * hooking). arm64 keeps the PLT-free path above.
 */
static inline void pmss_raw_exit_group(int code) {
    syscall(__NR_exit_group, code);
    __builtin_unreachable();
}
#else
static inline void pmss_raw_exit_group(int code) {
    syscall(__NR_exit_group, code);
    __builtin_unreachable();
}
#endif

/*
 * JNI entry — PMSSNative.nativeKill(exitCode: Int): Nothing
 *
 * Never returns on any supported ABI. The belt-and-braces fallbacks
 * (`kill(SIGKILL)` then `_exit`) only execute in the theoretical case
 * where an attacker has intercepted the raw syscall itself (e.g. seccomp
 * filter redirecting svc) — at that point the process is already
 * compromised, but we still refuse to return.
 */
JNIEXPORT void JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_nativeKill(
    JNIEnv *env, jclass clazz, jint exit_code) {
    (void) env;
    (void) clazz;

    pmss_raw_exit_group((int) exit_code);

    /* Unreachable on all supported ABIs. Belt-and-braces: */
    kill(getpid(), SIGKILL);
    _exit((int) exit_code);
}
