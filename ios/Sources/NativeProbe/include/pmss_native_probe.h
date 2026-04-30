/*
 * Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Native jailbreak detection using inline ARM64 assembly syscalls.
 * Bypasses Substrate/Substitute/libhooker hooks by issuing svc #0x80
 * directly, never going through hooked libc wrappers.
 */

#ifndef PMSS_NATIVE_PROBE_H
#define PMSS_NATIVE_PROBE_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

/* Signal bit definitions — each bit represents a detection signal */
#define PMSS_SIG_JB_FILE_CYDIA       (1ULL << 0)
#define PMSS_SIG_JB_FILE_SILEO       (1ULL << 1)
#define PMSS_SIG_JB_FILE_SUBSTRATE   (1ULL << 2)
#define PMSS_SIG_JB_FILE_SUBSTITUTE  (1ULL << 3)
#define PMSS_SIG_JB_FILE_LIBHOOKER   (1ULL << 4)
#define PMSS_SIG_JB_FILE_SSH         (1ULL << 5)
#define PMSS_SIG_JB_FILE_APT         (1ULL << 6)
#define PMSS_SIG_JB_SANDBOX_WRITE    (1ULL << 7)
#define PMSS_SIG_JB_FSTAB_MODIFIED   (1ULL << 8)
#define PMSS_SIG_JB_FORK_ALLOWED     (1ULL << 9)
#define PMSS_SIG_JB_DYLIB_INJECTED   (1ULL << 10)
#define PMSS_SIG_JB_SYMLINK          (1ULL << 11)
#define PMSS_SIG_JB_ENV_INJECTED     (1ULL << 12)
#define PMSS_SIG_TIMING_ANOMALY      (1ULL << 13)
#define PMSS_SIG_HOOK_SYMBOL         (1ULL << 14)
#define PMSS_SIG_MACHO_TAMPERED      (1ULL << 15)
#define PMSS_SIG_FRIDA_PORT          (1ULL << 16)
#define PMSS_SIG_PKG_MANAGER         (1ULL << 17)
#define PMSS_SIG_WRITABLE_ROOT       (1ULL << 18)
#define PMSS_SIG_FUNC_REDIRECTED     (1ULL << 19)

/*
 * Run all native jailbreak detection checks.
 *
 * Returns a uint64_t bitmask where each set bit indicates a
 * triggered detection signal (see PMSS_SIG_* definitions above).
 * Returns 0 on a clean, non-jailbroken device.
 *
 * On non-ARM64 platforms (e.g., simulator), returns 0.
 */
uint64_t pmss_ios_probe(void);

/* Count the number of set bits in a signal mask */
int pmss_ios_signal_count(uint64_t mask);

/* ── F7: HMAC-keyed cross-check API ────────────────────────────
 *
 * Each *_check function runs a native, C-level detector. It signs
 * the result buffer with HMAC-SHA256 using a per-process session
 * key that is seeded on first use from SecRandomCopyBytes (or
 * /dev/urandom as a fallback). Swift verifies the HMAC before
 * trusting the result; a mismatch indicates the binary or the
 * return value was tampered with.
 *
 * Output buffer layout (total = 1 + 2 + 32 = 35 bytes):
 *   [0]       uint8_t   detected (0 or 1)
 *   [1..2]    uint16_t  signal_count (little-endian)
 *   [3..34]   uint8_t   hmac_sha256[32] over (detected || count || nonce_8bytes_le)
 *
 * Returns number of bytes written on success, or -1 on error.
 */

#define PMSS_CHECK_BUF_SIZE 35

/* Fetch the per-process HMAC session key (32 bytes). Lazy-initialised
 * on first call; subsequent calls return the same bytes. */
int pmss_native_get_session_key(uint8_t out_key[32]);

ssize_t pmss_native_jailbreak_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap);
ssize_t pmss_native_frida_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap);
ssize_t pmss_native_sim_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap);

/* ── F8: Hard native kill via raw syscall ──────────────────────
 *
 * Terminates the process via svc #0x80 with iOS BSD syscall
 * number 1 (SYS_exit). Bypasses hooks on exit(), _exit(), abort(),
 * and libc termination entry points. On simulator builds and
 * non-arm64 hosts, falls back to _exit() — raw syscalls are not
 * usable outside device ARM64.
 */
__attribute__((noreturn))
void pmss_native_kill(int code);

#endif /* PMSS_NATIVE_PROBE_H */
