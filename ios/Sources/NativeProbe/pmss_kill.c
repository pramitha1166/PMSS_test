/*
 * Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F8 — Hard kill via raw ARM64 syscall.
 *
 * iOS ARM64 syscall convention:
 *   - syscall number in x16 (positive for BSD syscalls)
 *   - arguments in x0..x5
 *   - trap instruction: svc #0x80
 *   - SYS_exit = 1 (BSD syscall table). See <sys/syscall.h>.
 *
 * We invoke SYS_exit directly so that Substrate/libhooker hooks of
 * exit(), _exit(), abort(), or __cxa_atexit cannot keep the process
 * alive. The only way to block this is a kernel-level patch.
 *
 * Simulator and non-arm64 fall back to _exit(). Raw syscalls into
 * the host kernel from the simulator would hit macOS's syscall
 * table (different numbers) and are not supported here — callers
 * that want to exercise F8 on simulator should rely on _exit() +
 * the persistent Keychain flag enforced at the next cold start.
 */

#include "pmss_native_probe.h"

#include <unistd.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

__attribute__((noreturn))
void pmss_native_kill(int code) {
#if defined(__arm64__) && defined(__APPLE__) && !TARGET_OS_SIMULATOR
    register long x16 __asm__("x16") = 1;          /* SYS_exit */
    register long x0  __asm__("x0")  = (long)code; /* exit status */
    __asm__ volatile("svc #0x80" : : "r"(x16), "r"(x0) : "memory");
#endif
    /* Defensive: if the trap somehow returns, or we're on sim/host, bail. */
    _exit(code);
    __builtin_unreachable();
}
