/*
 * Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Native jailbreak detection using inline ARM64 assembly syscalls.
 * Issues svc #0x80 directly — bypasses:
 *   1. Substrate/Substitute/libhooker function hooks
 *   2. Shadow/A-Bypass/Liberty Lite detection bypass tweaks
 *   3. Choicy tweak injection disabling
 *
 * Only kernel-level patches can intercept these.
 */

#include "pmss_native_probe.h"
#include "pmss_ios_str_codec.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>

#if defined(__arm64__) && defined(__APPLE__)
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <TargetConditionals.h>
#endif

/* ── iOS ARM64 inline assembly syscall wrappers ────────────────── */
/*
 * iOS uses svc #0x80 (not svc #0 like Linux).
 * Syscall number in x16 (not x8).
 * On error, carry flag is set and x0 = errno.
 */

#if defined(__arm64__) && defined(__APPLE__) && !TARGET_OS_SIMULATOR

static long ios_raw_syscall1(long nr, long a0) {
    register long x16 __asm__("x16") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile(
        "svc #0x80"
        : "+r"(x0)
        : "r"(x16)
        : "memory", "cc"
    );
    return x0;
}

static long ios_raw_syscall2(long nr, long a0, long a1) {
    register long x16 __asm__("x16") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile(
        "svc #0x80"
        : "+r"(x0)
        : "r"(x16), "r"(x1)
        : "memory", "cc"
    );
    return x0;
}

static long ios_raw_syscall3(long nr, long a0, long a1, long a2) {
    register long x16 __asm__("x16") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile(
        "svc #0x80"
        : "+r"(x0)
        : "r"(x16), "r"(x1), "r"(x2)
        : "memory", "cc"
    );
    return x0;
}

/* BSD syscall numbers for iOS/macOS */
#define SYS_FORK     2
#define SYS_READ     3
#define SYS_OPEN     5
#define SYS_CLOSE    6
#define SYS_UNLINK   10
#define SYS_ACCESS   33
#define SYS_STAT64   338
#define SYS_LSTAT64  340

/* Convenience wrappers */
static int ios_ep_access(const char *path, int mode) {
    return (int)ios_raw_syscall2(SYS_ACCESS, (long)path, mode);
}

static int ios_ep_open(const char *path, int flags, int mode) {
    return (int)ios_raw_syscall3(SYS_OPEN, (long)path, flags, mode);
}

static long ios_ep_read(int fd, void *buf, long count) {
    return ios_raw_syscall3(SYS_READ, fd, (long)buf, count);
}

static int ios_ep_close(int fd) {
    return (int)ios_raw_syscall1(SYS_CLOSE, fd);
}

static int ios_ep_stat64(const char *path, struct stat *sb) {
    return (int)ios_raw_syscall2(SYS_STAT64, (long)path, (long)sb);
}

static int ios_ep_lstat64(const char *path, struct stat *sb) {
    return (int)ios_raw_syscall2(SYS_LSTAT64, (long)path, (long)sb);
}

static int ios_ep_unlink(const char *path) {
    return (int)ios_raw_syscall1(SYS_UNLINK, (long)path);
}

/* PLT-free string helpers */
static int ios_ep_strlen(const char *s) {
    int len = 0;
    while (s[len]) len++;
    return len;
}

static int ios_ep_strstr_ci(const char *hay, int hlen, const char *needle) {
    int nlen = ios_ep_strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    for (int i = 0; i <= hlen - nlen; i++) {
        int match = 1;
        for (int j = 0; j < nlen; j++) {
            char h = hay[i + j], n = needle[j];
            if (h >= 'A' && h <= 'Z') h += 32;
            if (n >= 'A' && n <= 'Z') n += 32;
            if (h != n) { match = 0; break; }
        }
        if (match) return 1;
    }
    return 0;
}

/* Read file via raw syscalls */
static int ios_raw_read_file(const char *path, char *buf, int buf_sz) {
    int fd = ios_ep_open(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    int total = 0;
    while (total < buf_sz - 1) {
        long n = ios_ep_read(fd, buf + total, buf_sz - 1 - total);
        if (n <= 0) break;
        total += (int)n;
    }
    buf[total] = '\0';
    ios_ep_close(fd);
    return total;
}

/* ── Check 1: Jailbreak file existence via raw access() ──────── */

static void check_jb_files(uint64_t *mask) {
    /* Cydia/Sileo/Zebra/Installer apps */
    int app_ids[] = { S_IOS_CYDIA_APP, S_IOS_SILEO_APP, S_IOS_ZEBRA_APP, S_IOS_INSTALLER_APP };
    for (int i = 0; i < 4; i++) {
        if (ios_ep_access(ios_sc_get(app_ids[i]), F_OK) == 0) {
            *mask |= PMSS_SIG_JB_FILE_CYDIA << i;  /* bits 0-1 for Cydia/Sileo */
        }
    }

    /* Substrate/Substitute/libhooker */
    if (ios_ep_access(ios_sc_get(S_IOS_SUBSTRATE), F_OK) == 0 ||
        ios_ep_access(ios_sc_get(S_IOS_TWEAKINJECT), F_OK) == 0)
        *mask |= PMSS_SIG_JB_FILE_SUBSTRATE;

    if (ios_ep_access(ios_sc_get(S_IOS_SUBSTITUTE), F_OK) == 0)
        *mask |= PMSS_SIG_JB_FILE_SUBSTITUTE;

    if (ios_ep_access(ios_sc_get(S_IOS_LIBHOOKER), F_OK) == 0)
        *mask |= PMSS_SIG_JB_FILE_LIBHOOKER;

    /* SSH / shell binaries */
    int ssh_ids[] = { S_IOS_SSHD, S_IOS_BASH, S_IOS_SSH };
    for (int i = 0; i < 3; i++) {
        if (ios_ep_access(ios_sc_get(ssh_ids[i]), F_OK) == 0) {
            *mask |= PMSS_SIG_JB_FILE_SSH;
            break;
        }
    }

    /* APT / dpkg / package management */
    int apt_ids[] = { S_IOS_APT_DIR, S_IOS_DPKG_DIR, S_IOS_CYDIA_VAR, S_IOS_VAR_STASH,
                      S_IOS_APT_SOURCES, S_IOS_SYSLOG, S_IOS_CYCRIPT, S_IOS_JBLIB,
                      S_IOS_BINPACK, S_IOS_UNDECIMUS, S_IOS_ROOTLESSJB_LIB, S_IOS_TWEAK_SUPPORT };
    for (int i = 0; i < 12; i++) {
        if (ios_ep_access(ios_sc_get(apt_ids[i]), F_OK) == 0) {
            *mask |= PMSS_SIG_JB_FILE_APT;
            break;
        }
    }

    /* Frida */
    int frida_ids[] = { S_IOS_FRIDA_SBIN, S_IOS_FRIDA_BIN, S_IOS_FRIDA_LOCAL };
    for (int i = 0; i < 3; i++) {
        if (ios_ep_access(ios_sc_get(frida_ids[i]), F_OK) == 0) {
            *mask |= PMSS_SIG_FRIDA_PORT;  /* reuse Frida bit */
            break;
        }
    }
}

/* ── Check 2: Sandbox escape via raw open() ──────────────────── */

static void check_sandbox_write(uint64_t *mask) {
    const char *path = ios_sc_get(S_IOS_SANDBOX_TEST);
    int fd = ios_ep_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        ios_ep_close(fd);
        ios_ep_unlink(path);
        *mask |= PMSS_SIG_JB_SANDBOX_WRITE;
    }
}

/* ── Check 3: fstab modification ─────────────────────────────── */

static void check_fstab(uint64_t *mask) {
    char buf[512];
    int n = ios_raw_read_file(ios_sc_get(S_IOS_FSTAB), buf, 512);
    if (n > 0) {
        const char *rw_pat = ios_sc_get(S_IOS_PAT_RW_COMMA);
        if (ios_ep_strstr_ci(buf, n, rw_pat)) {
            *mask |= PMSS_SIG_JB_FSTAB_MODIFIED;
        }
    }
}

/* ── Check 4: Fork test ──────────────────────────────────────── */

static void check_fork(uint64_t *mask) {
    long pid = ios_raw_syscall1(SYS_FORK, 0);
    if (pid >= 0) {
        if (pid == 0) {
            _exit(0);  /* child exits immediately */
        }
        /* parent: fork succeeded — sandbox broken */
        int status = 0;
        waitpid((pid_t)pid, &status, 0);
        *mask |= PMSS_SIG_JB_FORK_ALLOWED;
    }
}

/* ── Check 5: Dylib injection scan ───────────────────────────── */

static void check_dyld_images(uint64_t *mask) {
    uint32_t count = _dyld_image_count();
    int pat_ids[] = {
        S_IOS_PAT_SUBSTRATE, S_IOS_PAT_SUBSTITUTE, S_IOS_PAT_LIBHOOKER,
        S_IOS_PAT_TWEAKINJECT, S_IOS_PAT_CYNJECT, S_IOS_PAT_FRIDA,
        S_IOS_PAT_FRIDAGADGET, S_IOS_PAT_SHADOW, S_IOS_PAT_ABYPASS,
        S_IOS_PAT_LIBERTY, S_IOS_PAT_CHOICY, S_IOS_PAT_SSLKILL
    };

    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        int nlen = ios_ep_strlen(name);

        for (int p = 0; p < 12; p++) {
            if (ios_ep_strstr_ci(name, nlen, ios_sc_get(pat_ids[p]))) {
                *mask |= PMSS_SIG_JB_DYLIB_INJECTED;
                return;
            }
        }
    }
}

/* ── Check 6: Suspicious symlinks ────────────────────────────── */

static void check_symlinks(uint64_t *mask) {
    int sym_ids[] = { S_IOS_SYM_RINGTONES, S_IOS_SYM_WALLPAPER,
                      S_IOS_SYM_INCLUDE, S_IOS_SYM_LIBEXEC };
    struct stat sb;
    for (int i = 0; i < 4; i++) {
        if (ios_ep_lstat64(ios_sc_get(sym_ids[i]), &sb) == 0) {
            if (S_ISLNK(sb.st_mode)) {
                *mask |= PMSS_SIG_JB_SYMLINK;
                return;
            }
        }
    }
}

/* ── Check 7: Environment variable injection ─────────────────── */

static void check_env_vars(uint64_t *mask) {
    const char *dyld = getenv(ios_sc_get(S_IOS_ENV_DYLD_INSERT));
    if (dyld && dyld[0] != '\0') {
        *mask |= PMSS_SIG_JB_ENV_INJECTED;
        return;
    }
    const char *safe = getenv(ios_sc_get(S_IOS_ENV_MSSAFEMODE));
    if (safe && safe[0] != '\0') {
        *mask |= PMSS_SIG_JB_ENV_INJECTED;
    }
}

/* ── Check 8: Timing-based hook detection ────────────────────── */

static void check_timing(uint64_t *mask) {
    /* mach_absolute_time reads a hardware register — cannot be hooked */
    uint64_t times[5];

    /* Calibration: time 5 raw access() calls on non-existent path */
    const char *probe = ios_sc_get(S_IOS_SANDBOX_TEST);  /* reuse — doesn't exist */
    for (int i = 0; i < 5; i++) {
        uint64_t t1 = mach_absolute_time();
        ios_ep_access(probe, F_OK);
        uint64_t t2 = mach_absolute_time();
        times[i] = t2 - t1;
    }

    /* Simple median: sort and take middle */
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 5; j++) {
            if (times[i] > times[j]) {
                uint64_t t = times[i]; times[i] = times[j]; times[j] = t;
            }
        }
    }
    uint64_t cal_median = times[2];

    /* If calibration is impossibly fast (< 10 ticks), clock may be hooked */
    if (cal_median < 10) {
        *mask |= PMSS_SIG_TIMING_ANOMALY;
        return;
    }

    /* Test: time 5 access() calls on a jailbreak path that might be hooked */
    const char *test_path = ios_sc_get(S_IOS_BASH);
    for (int i = 0; i < 5; i++) {
        uint64_t t1 = mach_absolute_time();
        ios_ep_access(test_path, F_OK);
        uint64_t t2 = mach_absolute_time();
        times[i] = t2 - t1;
    }
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 5; j++) {
            if (times[i] > times[j]) {
                uint64_t t = times[i]; times[i] = times[j]; times[j] = t;
            }
        }
    }
    uint64_t test_median = times[2];

    /* If jailbreak path check is >10x slower, hooks are filtering */
    if (test_median > cal_median * 10) {
        *mask |= PMSS_SIG_TIMING_ANOMALY;
    }
}

/* ── Check 9: Hooking framework symbol resolution ────────────── */

static void check_hook_symbols(uint64_t *mask) {
    int sym_ids[] = {
        S_IOS_SYM_MSHOOKFN, S_IOS_SYM_MSHOOKMSG,
        S_IOS_SYM_SUBHOOKFN, S_IOS_SYM_LHHOOKFN,
        S_IOS_SYM_FRIDAMAIN, S_IOS_SYM_GUMSCRIPT
    };
    for (int i = 0; i < 6; i++) {
        if (dlsym(RTLD_DEFAULT, ios_sc_get(sym_ids[i])) != NULL) {
            *mask |= PMSS_SIG_HOOK_SYMBOL;
            return;
        }
    }
}

/* ── Check 10: Mach-O integrity ──────────────────────────────── */

static void check_macho_integrity(uint64_t *mask) {
    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr || hdr->magic != MH_MAGIC_64) return;

    const uint8_t *ptr = (const uint8_t *)hdr + sizeof(struct mach_header_64);
    int found_codesig = 0;

    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmd == LC_CODE_SIGNATURE) {
            found_codesig = 1;
            const struct linkedit_data_command *sig = (const struct linkedit_data_command *)lc;
            if (sig->datasize == 0) {
                *mask |= PMSS_SIG_MACHO_TAMPERED;
            }
            break;
        }
        ptr += lc->cmdsize;
    }

    if (!found_codesig) {
        *mask |= PMSS_SIG_MACHO_TAMPERED;
    }
}

/* ── Check 11: Frida port scan ───────────────────────────────── */

static void check_frida_port(uint64_t *mask) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 }; /* 200ms */
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(27042);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        *mask |= PMSS_SIG_FRIDA_PORT;
    }
    close(sock);
}

/* ── Check 12: Package manager stat ──────────────────────────── */

static void check_pkg_managers(uint64_t *mask) {
    struct stat sb;
    int ids[] = { S_IOS_DPKG_STATUS, S_IOS_DPKG_DIR, S_IOS_APT_SOURCES };
    for (int i = 0; i < 3; i++) {
        if (ios_ep_stat64(ios_sc_get(ids[i]), &sb) == 0 && sb.st_size > 0) {
            *mask |= PMSS_SIG_PKG_MANAGER;
            return;
        }
    }
}

/* ── Check 13: Writable root filesystem ──────────────────────── */

static void check_writable_root(uint64_t *mask) {
    if (ios_ep_access("/", W_OK) == 0) {
        *mask |= PMSS_SIG_WRITABLE_ROOT;
    }
}

/* ── Check 14: Function pointer redirection detection ────────── */

static void check_func_redirect(uint64_t *mask) {
    void *stat_ptr = dlsym(RTLD_DEFAULT, ios_sc_get(S_IOS_SYM_STAT));
    if (!stat_ptr) return;

    Dl_info info;
    if (dladdr(stat_ptr, &info) != 0 && info.dli_fname) {
        const char *kernel_lib = ios_sc_get(S_IOS_LIBSYS_KERNEL);
        int fname_len = ios_ep_strlen(info.dli_fname);
        if (!ios_ep_strstr_ci(info.dli_fname, fname_len, kernel_lib)) {
            *mask |= PMSS_SIG_FUNC_REDIRECTED;
        }
    }
}

/* ── Main probe entry point ──────────────────────────────────── */

uint64_t pmss_ios_probe(void) {
    uint64_t mask = 0;

    check_jb_files(&mask);
    check_sandbox_write(&mask);
    check_fstab(&mask);
    check_fork(&mask);
    check_dyld_images(&mask);
    check_symlinks(&mask);
    check_env_vars(&mask);
    check_timing(&mask);
    check_hook_symbols(&mask);
    check_macho_integrity(&mask);
    check_frida_port(&mask);
    check_pkg_managers(&mask);
    check_writable_root(&mask);
    check_func_redirect(&mask);

    return mask;
}

#else /* Non-ARM64 or simulator — stub */

uint64_t pmss_ios_probe(void) {
    return 0;
}

#endif /* __arm64__ && __APPLE__ && !TARGET_OS_SIMULATOR */

int pmss_ios_signal_count(uint64_t mask) {
    int count = 0;
    while (mask) { count += (int)(mask & 1); mask >>= 1; }
    return count;
}
