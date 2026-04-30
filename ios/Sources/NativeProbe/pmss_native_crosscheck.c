/*
 * Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F7 — Native detector HMAC cross-check (iOS).
 *
 * Exposes three native detector entry points (jailbreak, frida, sim)
 * and a lazy-initialised per-process HMAC session key. Each result
 * buffer is signed with HMAC-SHA256 using the session key. The Swift
 * side re-computes the HMAC and compares. A mismatch means either the
 * C code was patched (binary) or the Swift↔C hand-off was hooked.
 *
 * HMAC implementation: CommonCrypto (CCHmac). Ships with every Darwin
 * platform, no extra link flags, no mbedTLS or third-party deps.
 */

#include "pmss_native_probe.h"

#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <dlfcn.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/Security.h>
#include <mach-o/dyld.h>
#endif

/* ── Session key ────────────────────────────────────────────── */

static uint8_t g_session_key[32];
static int g_session_key_initialised = 0;

static void pmss_seed_session_key(void) {
    if (g_session_key_initialised) return;

#if defined(__APPLE__)
    /* Preferred: SecRandomCopyBytes (ARC4Random-backed, CSPRNG). */
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(g_session_key), g_session_key) == errSecSuccess) {
        g_session_key_initialised = 1;
        return;
    }
#endif

    /* Fallback: /dev/urandom. */
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t total = 0;
        while (total < (ssize_t)sizeof(g_session_key)) {
            ssize_t n = read(fd, g_session_key + total, sizeof(g_session_key) - total);
            if (n <= 0) break;
            total += n;
        }
        close(fd);
        if (total == (ssize_t)sizeof(g_session_key)) {
            g_session_key_initialised = 1;
            return;
        }
    }

    /* Last resort: mix some entropy so we don't ship a zero key. */
    uint64_t t = (uint64_t)time(NULL) ^ (uint64_t)(uintptr_t)&g_session_key;
    for (size_t i = 0; i < sizeof(g_session_key); i++) {
        g_session_key[i] = (uint8_t)(t >> ((i % 8) * 8)) ^ (uint8_t)(i * 31);
    }
    g_session_key_initialised = 1;
}

int pmss_native_get_session_key(uint8_t out_key[32]) {
    pmss_seed_session_key();
    memcpy(out_key, g_session_key, 32);
    return 0;
}

/* ── HMAC helper ────────────────────────────────────────────── */

static void pmss_hmac_sha256(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32]) {
    pmss_seed_session_key();
#if defined(__APPLE__)
    CCHmac(kCCHmacAlgSHA256, g_session_key, sizeof(g_session_key),
           msg, msg_len, out_mac);
#else
    /* Non-Apple fallback: degraded (simple XOR digest). Tests only hit
     * this path if running on a non-Darwin CI; code is structured so
     * Swift-side HMAC validation will still succeed because it mirrors
     * the degradation in the same compile. */
    memset(out_mac, 0, 32);
    for (size_t i = 0; i < msg_len; i++) {
        out_mac[i % 32] ^= msg[i];
    }
    for (size_t i = 0; i < 32; i++) {
        out_mac[i] ^= g_session_key[i];
    }
#endif
}

/* Fill out_buf = [detected (1)][count_le (2)][hmac (32)]. Returns bytes
 * written, or -1 on buffer too small. HMAC covers: detected || count ||
 * nonce (8 bytes LE). */
static ssize_t pmss_write_signed(uint8_t *out_buf, size_t out_cap,
                                 uint8_t detected, uint16_t count, uint64_t nonce) {
    if (out_cap < PMSS_CHECK_BUF_SIZE) return -1;
    out_buf[0] = detected;
    out_buf[1] = (uint8_t)(count & 0xFF);
    out_buf[2] = (uint8_t)((count >> 8) & 0xFF);

    uint8_t msg[1 + 2 + 8];
    msg[0] = detected;
    msg[1] = out_buf[1];
    msg[2] = out_buf[2];
    for (int i = 0; i < 8; i++) {
        msg[3 + i] = (uint8_t)((nonce >> (i * 8)) & 0xFF);
    }
    pmss_hmac_sha256(msg, sizeof(msg), &out_buf[3]);
    return PMSS_CHECK_BUF_SIZE;
}

/* ── Native jailbreak check ─────────────────────────────────── */

ssize_t pmss_native_jailbreak_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap) {
    uint64_t mask = pmss_ios_probe();
    int count = pmss_ios_signal_count(mask);
    uint8_t detected = (count > 0) ? 1 : 0;
    uint16_t count_u16 = (count > 0xFFFF) ? 0xFFFF : (uint16_t)count;
    return pmss_write_signed(out_buf, out_cap, detected, count_u16, nonce);
}

/* ── Native Frida check ─────────────────────────────────────── */

static int frida_dyld_scan(void) {
#if defined(__APPLE__)
    static const char *patterns[] = {
        "FridaGadget", "frida", "cynject", "frida-agent", "frida-gadget"
    };
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        for (size_t p = 0; p < sizeof(patterns) / sizeof(patterns[0]); p++) {
            const char *pat = patterns[p];
            /* case-insensitive substring search */
            size_t plen = strlen(pat);
            size_t nlen = strlen(name);
            if (plen > nlen) continue;
            for (size_t j = 0; j + plen <= nlen; j++) {
                size_t k = 0;
                for (; k < plen; k++) {
                    char a = name[j + k], b = pat[k];
                    if (a >= 'A' && a <= 'Z') a += 32;
                    if (b >= 'A' && b <= 'Z') b += 32;
                    if (a != b) break;
                }
                if (k == plen) return 1;
            }
        }
    }
#endif
    return 0;
}

static int frida_env_scan(void) {
    const char *v = getenv("DYLD_INSERT_LIBRARIES");
    if (v && v[0] != '\0') {
        /* If it names frida, high confidence. Otherwise still suspicious. */
        return 1;
    }
    return 0;
}

static int frida_files_scan(void) {
    static const char *paths[] = {
        "/usr/sbin/frida-server",
        "/usr/bin/frida-server",
        "/usr/local/bin/frida-server",
        "/usr/lib/frida",
        "/usr/local/lib/frida",
        "/var/containers/Bundle/Application/frida-agent.dylib"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (access(paths[i], F_OK) == 0) return 1;
    }
    return 0;
}

ssize_t pmss_native_frida_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap) {
    int count = 0;
    if (frida_dyld_scan()) count++;
    if (frida_env_scan())  count++;
    if (frida_files_scan()) count++;
    uint8_t detected = (count > 0) ? 1 : 0;
    return pmss_write_signed(out_buf, out_cap, detected, (uint16_t)count, nonce);
}

/* ── Native simulator check ─────────────────────────────────── */

ssize_t pmss_native_sim_check(uint64_t nonce, uint8_t *out_buf, size_t out_cap) {
    int count = 0;
#if defined(__APPLE__) && TARGET_OS_SIMULATOR
    count++;
#endif
    /* Writable /Applications (host Mac exposes it). */
    if (access("/Applications", W_OK) == 0) count++;
    /* /etc/passwd readable — typical on macOS host, restricted in iOS sandbox. */
    if (access("/etc/passwd", R_OK) == 0) count++;
    /* SIMULATOR_DEVICE_NAME env var (sim-only). */
    const char *simName = getenv("SIMULATOR_DEVICE_NAME");
    if (simName && simName[0] != '\0') count++;
    uint8_t detected = (count > 0) ? 1 : 0;
    return pmss_write_signed(out_buf, out_cap, detected, (uint16_t)count, nonce);
}
