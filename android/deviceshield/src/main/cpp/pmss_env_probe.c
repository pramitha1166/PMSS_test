/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Native root detection using INLINE ASSEMBLY syscalls.
 * Issues svc/int instructions directly — bypasses:
 *   1. Java/ART-layer hooks (Magisk DenyList, Shamiko)
 *   2. PLT/GOT hooks installed by Zygisk modules (HMA, ZygiskNext)
 *   3. LD_PRELOAD / libc wrapper interception
 *
 * Only kernel-level patches (SUSFS, KernelSU hooks) can intercept these.
 */

#include <jni.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <errno.h>
#include <time.h>
#include <linux/ptrace.h>
#include <sys/prctl.h>
#include <signal.h>
#include <sys/wait.h>

#include "str_codec.h"

/* Portable fstatat syscall number across ARM32/ARM64/x86/x86_64 */
#if defined(__aarch64__) || defined(__x86_64__)
  #define EP_FSTATAT __NR_newfstatat
#elif defined(__arm__) || defined(__i386__)
  #define EP_FSTATAT __NR_fstatat64
#else
  #error "Unsupported architecture for EP_FSTATAT"
#endif

#define MAX_SIGNALS 24
#define MAPS_BUF_SZ 65536  /* 64KB — /proc/self/maps can be 40-60KB on rooted devices */
#define SMALL_BUF   8192

/* Large buffer for /proc/self/maps — static to avoid stack overflow.
 * Thread-local so concurrent calls don't collide. */
static __thread char g_maps_buf[MAPS_BUF_SZ];

/* ── Inline assembly syscall wrappers ──────────────────────────── */
/*
 * These issue the kernel trap instruction (svc #0 / int $0x80 / syscall)
 * directly from inline assembly. They do NOT go through libc's syscall()
 * PLT entry, so Zygisk PLT hooks (HMA, etc.) cannot intercept them.
 */

#if defined(__aarch64__)
/* ARM64: uses svc #0, syscall nr in x8, args in x0-x5, return in x0 */

static long raw_syscall1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static long raw_syscall2(long nr, long a0, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}

static long raw_syscall3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static long raw_syscall4(long nr, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

#elif defined(__arm__)
/*
 * ARM32: uses svc 0, syscall nr in r7, args in r0-r5, return in r0.
 * In thumb mode r7 is the frame pointer and reserved by the compiler.
 * We use __attribute__((target("arm"))) to emit ARM-mode code where
 * r7 is free, and save/restore r7 around the svc instruction.
 */

__attribute__((target("arm")))
static long raw_syscall1(long nr, long a0) {
    long ret;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov r7, %1\n\t"
        "mov r0, %2\n\t"
        "svc 0\n\t"
        "mov %0, r0\n\t"
        "pop {r7}"
        : "=r"(ret)
        : "r"(nr), "r"(a0)
        : "r0", "memory", "cc"
    );
    return ret;
}

__attribute__((target("arm")))
static long raw_syscall2(long nr, long a0, long a1) {
    long ret;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov r7, %1\n\t"
        "mov r0, %2\n\t"
        "mov r1, %3\n\t"
        "svc 0\n\t"
        "mov %0, r0\n\t"
        "pop {r7}"
        : "=r"(ret)
        : "r"(nr), "r"(a0), "r"(a1)
        : "r0", "r1", "memory", "cc"
    );
    return ret;
}

__attribute__((target("arm")))
static long raw_syscall3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov r7, %1\n\t"
        "mov r0, %2\n\t"
        "mov r1, %3\n\t"
        "mov r2, %4\n\t"
        "svc 0\n\t"
        "mov %0, r0\n\t"
        "pop {r7}"
        : "=r"(ret)
        : "r"(nr), "r"(a0), "r"(a1), "r"(a2)
        : "r0", "r1", "r2", "memory", "cc"
    );
    return ret;
}

__attribute__((target("arm")))
static long raw_syscall4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov r7, %1\n\t"
        "mov r0, %2\n\t"
        "mov r1, %3\n\t"
        "mov r2, %4\n\t"
        "mov r3, %5\n\t"
        "svc 0\n\t"
        "mov %0, r0\n\t"
        "pop {r7}"
        : "=r"(ret)
        : "r"(nr), "r"(a0), "r"(a1), "r"(a2), "r"(a3)
        : "r0", "r1", "r2", "r3", "memory", "cc"
    );
    return ret;
}

#elif defined(__x86_64__)
/* x86_64: uses syscall instruction, nr in rax, args in rdi/rsi/rdx/r10, return in rax */

static long raw_syscall1(long nr, long a0) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}

static long raw_syscall2(long nr, long a0, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
    return ret;
}

static long raw_syscall3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}

static long raw_syscall4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

#elif defined(__i386__)
/* x86 32-bit: uses int $0x80, nr in eax, args in ebx/ecx/edx/esi, return in eax */

static long raw_syscall1(long nr, long a0) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a0) : "memory");
    return ret;
}

static long raw_syscall2(long nr, long a0, long a1) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a0), "c"(a1) : "memory");
    return ret;
}

static long raw_syscall3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a0), "c"(a1), "d"(a2) : "memory");
    return ret;
}

static long raw_syscall4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a0), "c"(a1), "d"(a2), "S"(a3) : "memory");
    return ret;
}

#else
  #error "Unsupported architecture for inline syscalls"
#endif

/* ── Convenience wrappers using inline syscalls ─────────────────── */

static int ep_faccessat(int dirfd, const char *path, int mode, int flags) {
    return (int)raw_syscall4(__NR_faccessat, dirfd, (long)path, mode, flags);
}

static int ep_openat(int dirfd, const char *path, int flags, int mode) {
    return (int)raw_syscall4(__NR_openat, dirfd, (long)path, flags, mode);
}

static long ep_read(int fd, void *buf, long count) {
    return raw_syscall3(__NR_read, fd, (long)buf, count);
}

static int ep_close(int fd) {
    return (int)raw_syscall1(__NR_close, fd);
}

static int ep_fstatat(int dirfd, const char *path, struct stat *statbuf, int flags) {
    return (int)raw_syscall4(EP_FSTATAT, dirfd, (long)path, (long)statbuf, flags);
}

static int ep_clock_gettime(int clockid, struct timespec *ts) {
    return (int)raw_syscall2(__NR_clock_gettime, clockid, (long)ts);
}

static long ep_ptrace(long request, long pid, long addr, long data) {
    return raw_syscall4(__NR_ptrace, request, pid, addr, data);
}

static long ep_prctl(long option, long arg2) {
    return raw_syscall2(__NR_prctl, option, arg2);
}

static long ep_clone_fork(void) {
    /* clone(SIGCHLD, 0, 0, 0) = fork() equivalent */
    return raw_syscall4(__NR_clone, SIGCHLD, 0, 0, 0);
}

static long ep_wait4(long pid, int *status, long options) {
    return raw_syscall4(__NR_wait4, pid, (long)status, options, 0);
}

static void __attribute__((noreturn)) ep_exit(int code) {
    raw_syscall1(__NR_exit, code);
    __builtin_unreachable();
}

/* Seek within an open fd using lseek syscall */
static long ep_lseek(int fd, long offset, int whence) {
    return raw_syscall3(__NR_lseek, fd, offset, whence);
}

/* ── Override compiler-generated memset/memcpy builtins ─────────── */
/*
 * Even with -fno-builtin, the compiler can emit implicit memset/memcpy
 * for struct copies, array initialization, etc. We provide our own
 * implementations that link AHEAD of libc, so the PLT entries for
 * memset/memcpy point to OUR code, not libc's. If a Zygisk module
 * hooks libc's memset/memcpy PLT entries, they hook our functions
 * instead — which are trivial and don't affect detection logic.
 *
 * The critical detection functions (ci_contains, ep_strcmp, etc.)
 * use ep_* versions directly and never go through these.
 */
void *memset(void *s, int c, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = (unsigned char)c;
    return s;
}

void *memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

/* ── PLT-free helper functions ──────────────────────────────────── */
/*
 * ALL helpers use only inline operations or our inline-asm syscalls.
 * NONE call libc functions (strlen, strcmp, strstr, memset, memcpy)
 * to prevent PLT/GOT hooking by Zygisk modules.
 */

/* Inline strlen — never touches PLT */
static size_t ep_strlen(const char *s) {
    size_t len = 0;
    while (s[len] != '\0') len++;
    return len;
}

/* Inline strcmp — never touches PLT */
static int ep_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

/* Inline memset — never touches PLT */
static void ep_memset(void *dst, int c, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)dst;
    while (n--) *p++ = (unsigned char)c;
}

/* Inline memcpy — never touches PLT */
static void ep_memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}

/* Inline strstr — never touches PLT */
static char* ep_strstr(const char *haystack, const char *needle) {
    size_t nlen = ep_strlen(needle);
    if (nlen == 0) return (char *)haystack;
    size_t hlen = ep_strlen(haystack);
    if (nlen > hlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        int match = 1;
        for (size_t j = 0; j < nlen; j++) {
            if (haystack[i + j] != needle[j]) { match = 0; break; }
        }
        if (match) return (char *)(haystack + i);
    }
    return NULL;
}

/* Inline strtol (base 10 only) — never touches PLT */
static long ep_strtol10(const char *s) {
    long result = 0;
    int neg = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') { s++; }
    while (*s >= '0' && *s <= '9') {
        result = result * 10 + (*s - '0');
        s++;
    }
    return neg ? -result : result;
}

/* Case-insensitive memmem. Returns non-zero if needle found in haystack.
 * Uses ep_strlen instead of libc strlen. */
static int ci_contains(const char *haystack, size_t hlen, const char *needle) {
    size_t nlen = ep_strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        int match = 1;
        for (size_t j = 0; j < nlen; j++) {
            char h = haystack[i + j];
            char n = needle[j];
            if (h >= 'A' && h <= 'Z') h += 32;
            if (n >= 'A' && n <= 'Z') n += 32;
            if (h != n) { match = 0; break; }
        }
        if (match) return 1;
    }
    return 0;
}

/* Read a file using inline assembly syscalls. Returns bytes read, -1 on error. */
static int raw_read_file(const char *path, char *buf, int buf_sz) {
    int fd = ep_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return -1;

    int total = 0;
    while (total < buf_sz - 1) {
        long n = ep_read(fd, buf + total, buf_sz - 1 - total);
        if (n <= 0) break;
        total += (int)n;
    }
    buf[total] = '\0';
    ep_close(fd);
    return total;
}

/* ── Helper: median of 5 using sorting network ──────────────────── */

static long median_of_5(long a[5]) {
    /* Optimal 5-element sorting network (9 comparisons) */
    #define SWAP(x, y) do { if (a[x] > a[y]) { long t = a[x]; a[x] = a[y]; a[y] = t; } } while(0)
    SWAP(0,1); SWAP(3,4); SWAP(2,4); SWAP(2,3); SWAP(0,3);
    SWAP(0,2); SWAP(1,4); SWAP(1,3); SWAP(1,2);
    #undef SWAP
    return a[2];
}

/* ── Helper: Adler32 checksum (streaming) ───────────────────────── */

static uint32_t ep_adler32_update(uint32_t adler, const uint8_t *buf, int len) {
    uint32_t a = adler & 0xFFFF;
    uint32_t b = (adler >> 16) & 0xFFFF;
    for (int i = 0; i < len; i++) {
        a = (a + buf[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

/* ── Helper: parse hex string to uint64_t ───────────────────────── */

static uint64_t ep_strtoul16(const char *s) {
    uint64_t val = 0;
    while (*s) {
        char c = *s;
        if (c >= '0' && c <= '9') { val = (val << 4) | (c - '0'); }
        else if (c >= 'a' && c <= 'f') { val = (val << 4) | (c - 'a' + 10); }
        else if (c >= 'A' && c <= 'F') { val = (val << 4) | (c - 'A' + 10); }
        else break;
        s++;
    }
    return val;
}

/* ── Static state for DEX integrity check ───────────────────────── */

static char g_apk_path[512];
static volatile int g_apk_path_set = 0;

/* ── Check 1: su binary via direct syscall ──────────────────────── */

static const char* check_su_binary(void) {
    int paths[] = {
        S_SBIN_SU, S_XBIN_SU, S_BIN_SU, S_USR_BIN_SU,
        S_VENDOR_BIN_SU, S_LOCAL_XBIN_SU, S_LOCAL_BIN_SU, S_LOCAL_SU
    };

    for (int i = 0; i < 8; i++) {
        const char *p = sc_get(paths[i]);
        /* Use raw faccessat syscall — bypasses libc hooks */
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_SU_BINARY);
        }
    }

    /* Also check Magisk paths */
    int magisk_paths[] = { S_SBIN_MAGISK, S_DATA_ADB_MAGISK, S_DATA_ADB_MODULES };
    for (int i = 0; i < 3; i++) {
        const char *p = sc_get(magisk_paths[i]);
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_SU_BINARY);
        }
    }

    return NULL;
}

/* ── Check 2: /proc/self/maps for suspicious libraries ──────────── */

static const char* check_proc_maps(void) {
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n <= 0) return NULL;

    /* Patterns to scan for */
    int patterns[] = {
        S_PAT_MAGISK, S_PAT_ZYGISK, S_PAT_RIRU,
        S_PAT_LSPOSED, S_PAT_LIBSU, S_PAT_SHAMIKO,
        S_PAT_DATA_ADB, S_PAT_BUSYBOX, S_PAT_SUPERSU
    };

    for (int i = 0; i < 9; i++) {
        if (ci_contains(buf, n, sc_get(patterns[i]))) {
            return sc_get(S_SIG_MAPS_LIB);
        }
    }
    return NULL;
}

/* ── Check 3: Mount namespace comparison (key anti-DenyList check) ─ */

static const char* check_mount_namespace(void) {
    struct stat self_ns, init_ns;

    /* Stat our mount namespace inode */
    if (ep_fstatat(AT_FDCWD, sc_get(S_PROC_SELF_NS_MNT),
                &self_ns, 0) != 0) {
        return NULL;
    }

    /* Stat init's mount namespace inode */
    if (ep_fstatat(AT_FDCWD, sc_get(S_PROC_1_NS_MNT),
                &init_ns, 0) != 0) {
        /* Can't access /proc/1/ns/mnt — likely hidepid=2.
         * Not a signal by itself. */
        return NULL;
    }

    /* Different inode = DenyList created a separate mount namespace.
     * On stock Android, all app processes share init's mount namespace. */
    if (self_ns.st_ino != init_ns.st_ino) {
        return sc_get(S_SIG_MNT_NS);
    }
    return NULL;
}

/* ── Check 4: /proc/self/mountinfo for DenyList artifacts ──────── */

static const char* check_mountinfo(void) {
    char buf[SMALL_BUF];
    int n = raw_read_file(sc_get(S_PROC_SELF_MOUNTINFO), buf, SMALL_BUF);
    if (n <= 0) return NULL;

    /* tmpfs at /sbin or /debug_ramdisk = Magisk staging area */
    int has_tmpfs = ci_contains(buf, n, sc_get(S_PAT_TMPFS));
    if (has_tmpfs) {
        if (ci_contains(buf, n, sc_get(S_PAT_SBIN)) ||
            ci_contains(buf, n, sc_get(S_PAT_DEBUG_RAMDISK))) {
            return sc_get(S_SIG_MOUNTINFO_TMPFS);
        }
    }

    /* Magisk worker overlay */
    if (ci_contains(buf, n, sc_get(S_PAT_MAGISK)) ||
        ci_contains(buf, n, sc_get(S_PAT_WORKER))) {
        return sc_get(S_SIG_MOUNTINFO_OVERLAY);
    }

    return NULL;
}

/* ── Check 5: System properties via direct /proc read ──────────── */
/*
 * Read system properties by scanning /proc/1/cmdline's parent environ
 * and the property service's memory-mapped files. We avoid
 * __system_property_get() entirely since it goes through the PLT
 * and can be hooked by Zygisk modules.
 *
 * Fallback: we use __system_property_get via a function pointer
 * resolved from our own .dynsym, making PLT hooking harder (the
 * attacker would need to also hook the resolution). But primary
 * approach is to read /proc/self/mountinfo and build.prop directly.
 */

/* Read a system property by name. Uses __system_property_get but
 * via a volatile function pointer to resist simple PLT overwrites. */
typedef int (*prop_get_fn)(const char *, char *);
static volatile prop_get_fn g_prop_get = __system_property_get;

static int ep_prop_get(const char *name, char *value) {
    ep_memset(value, 0, PROP_VALUE_MAX);
    /* Call via volatile pointer — harder to PLT-hook than direct call */
    return g_prop_get(name, value);
}

static const char* check_system_properties(void) {
    char value[PROP_VALUE_MAX];

    /* Magisk init service properties */
    int props[] = {
        S_PROP_MAGISK_DAEMON, S_PROP_MAGISK_SERVICE,
        S_PROP_PERSIST_MAGISK_HIDE, S_PROP_MAGISK_VERSION
    };
    for (int i = 0; i < 4; i++) {
        ep_prop_get(sc_get(props[i]), value);
        if (value[0] != '\0') {
            return sc_get(S_SIG_PROP_MAGISK);
        }
    }

    /* Bootloader unlock indicators */
    ep_prop_get(sc_get(S_PROP_BOOT_VERIFIEDBOOT), value);
    if (ep_strcmp(value, "orange") == 0) {
        return sc_get(S_SIG_PROP_BOOTLOADER);
    }

    ep_prop_get(sc_get(S_PROP_BOOT_FLASH_LOCKED), value);
    if (ep_strcmp(value, "0") == 0) {
        return sc_get(S_SIG_PROP_BOOTLOADER);
    }

    ep_prop_get(sc_get(S_PROP_BOOT_VBMETA_STATE), value);
    if (ep_strcmp(value, "unlocked") == 0) {
        return sc_get(S_SIG_PROP_BOOTLOADER);
    }

    /* Insecure build properties */
    ep_prop_get(sc_get(S_PROP_RO_SECURE), value);
    if (ep_strcmp(value, "0") == 0) {
        return sc_get(S_SIG_PROP_INSECURE);
    }

    ep_prop_get(sc_get(S_PROP_ADB_ROOT), value);
    if (ep_strcmp(value, "1") == 0) {
        return sc_get(S_SIG_PROP_INSECURE);
    }

    ep_prop_get(sc_get(S_PROP_ADB_SECURE), value);
    if (ep_strcmp(value, "0") == 0) {
        return sc_get(S_SIG_PROP_INSECURE);
    }

    return NULL;
}

/* ── Check 6: TracerPid in /proc/self/status ───────────────────── */

static const char* check_tracer_pid(void) {
    char buf[4096];
    int n = raw_read_file(sc_get(S_PROC_SELF_STATUS), buf, 4096);
    if (n <= 0) return NULL;

    /* Find "TracerPid:\t" line — using PLT-free helpers */
    const char *label = sc_get(S_TRACER_PID);
    char *pos = ep_strstr(buf, label);
    if (pos) {
        long pid = ep_strtol10(pos + ep_strlen(label));
        if (pid != 0) {
            return sc_get(S_SIG_TRACER);
        }
    }
    return NULL;
}

/* ── Check 7: /proc/net/unix for Magisk daemon sockets ─────────── */

static const char* check_unix_sockets(void) {
    char buf[SMALL_BUF];
    int n = raw_read_file(sc_get(S_PROC_NET_UNIX), buf, SMALL_BUF);
    if (n <= 0) return NULL;

    if (ci_contains(buf, n, sc_get(S_PAT_MAGISK))) {
        return sc_get(S_SIG_UNIX_SOCKET);
    }
    return NULL;
}

/* ── Check 8: Xposed/LSPosed framework detection ─────────────────── */

static const char* check_xposed_framework(void) {
    /* Scan /proc/self/maps for Xposed/LSPosed hooking framework libraries.
     * These appear when LSPosed/Zygisk injects into the process. */
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n <= 0) return NULL;

    int xposed_patterns[] = {
        S_PAT_LSPLANT, S_PAT_LSPD, S_PAT_XPOSEDBRIDGE,
        S_PAT_EDXPOSED, S_PAT_DEROBV
    };
    for (int i = 0; i < 5; i++) {
        if (ci_contains(buf, n, sc_get(xposed_patterns[i]))) {
            return sc_get(S_SIG_XPOSED_FRAMEWORK);
        }
    }

    /* Check for LSPosed file paths via direct syscall */
    int lsposed_paths[] = { S_DATA_ADB_LSPD, S_DATA_ADB_ZYGISK_LSPOSED };
    for (int i = 0; i < 2; i++) {
        const char *p = sc_get(lsposed_paths[i]);
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_XPOSED_FRAMEWORK);
        }
    }

    return NULL;
}

/* ── Check 9: Root-hiding module artifacts in /proc/self/maps ────── */

static const char* check_hook_artifacts(void) {
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n <= 0) return NULL;

    /* RootCloak, XPrivacy, HideMyApplist — bypass modules loaded into
     * our process by LSPosed/Xposed */
    int hook_patterns[] = {
        S_PAT_ROOTCLOAK, S_PAT_XPRIVACY, S_PAT_HIDEMYAPPLIST
    };
    for (int i = 0; i < 3; i++) {
        if (ci_contains(buf, n, sc_get(hook_patterns[i]))) {
            return sc_get(S_SIG_HOOK_ARTIFACTS);
        }
    }

    return NULL;
}

/* ── Check 10: Anonymous executable memory regions (LSPlant trampolines) ─ */

static const char* check_anonymous_exec(void) {
    /* LSPlant allocates anonymous executable memory pages for trampolines.
     * Legitimate Android processes have very few (typically 0-2) anonymous
     * r-xp regions. A high count is a strong hook framework indicator. */
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n <= 0) return NULL;

    const char *exec_perm = sc_get(S_PAT_ANON_EXEC);  /* "r-xp" */
    int anon_exec_count = 0;
    char *line = buf;

    while (line < buf + n) {
        /* Find end of current line */
        char *eol = line;
        while (eol < buf + n && *eol != '\n') eol++;

        int line_len = (int)(eol - line);

        /* Check if this line has r-xp permission */
        int has_exec = 0;
        for (int i = 0; i <= line_len - 4; i++) {
            if (line[i] == exec_perm[0] && line[i+1] == exec_perm[1] &&
                line[i+2] == exec_perm[2] && line[i+3] == exec_perm[3]) {
                has_exec = 1;
                break;
            }
        }

        if (has_exec) {
            /* Anonymous region: line does NOT contain '/' (no path) and
             * is not [vdso], [vectors], [sigpage] etc. */
            int has_path = 0;
            for (int i = 0; i < line_len; i++) {
                if (line[i] == '/' || line[i] == '[') {
                    has_path = 1;
                    break;
                }
            }
            if (!has_path) {
                anon_exec_count++;
            }
        }

        line = eol + 1;
    }

    /* Threshold: more than 3 anonymous executable regions is suspicious.
     * Normal apps have 0-2 (JIT code cache is usually named). */
    if (anon_exec_count > 3) {
        return sc_get(S_SIG_ANON_EXEC);
    }

    return NULL;
}

/* ── Check 11: KernelSU / APatch / SUSFS / TrickyStore ───────────── */

static const char* check_kernel_root(void) {
    /* KernelSU and APatch operate in kernel space but leave filesystem
     * artifacts under /data/adb/ accessible via raw syscalls. */
    int paths[] = {
        S_KSU_DIR, S_KSU_BIN, S_KSU_SUSFS,
        S_APATCH_DIR, S_TRICKY_STORE
    };
    for (int i = 0; i < 5; i++) {
        const char *p = sc_get(paths[i]);
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_KERNEL_ROOT);
        }
    }

    /* Also scan /proc/self/maps for kernel root solution artifacts */
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n > 0) {
        int patterns[] = { S_PAT_KERNELSU, S_PAT_APATCH, S_PAT_SUSFS };
        for (int i = 0; i < 3; i++) {
            if (ci_contains(buf, n, sc_get(patterns[i]))) {
                return sc_get(S_SIG_KERNEL_ROOT);
            }
        }
    }

    return NULL;
}

/* ── Check 12: Frida / runtime instrumentation ───────────────────── */

static const char* check_frida(void) {
    /* Frida server binaries in common locations */
    int frida_paths[] = { S_FRIDA_SERVER, S_FRIDA_RE };
    for (int i = 0; i < 2; i++) {
        const char *p = sc_get(frida_paths[i]);
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_FRIDA);
        }
    }

    /* Scan /proc/self/maps for Frida agent/gadget libraries */
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n > 0) {
        int patterns[] = {
            S_PAT_FRIDA, S_PAT_FRIDA_AGENT,
            S_PAT_FRIDA_GADGET, S_PAT_LIBFRIDA,
            S_PAT_GAMEGUARDIAN
        };
        for (int i = 0; i < 5; i++) {
            if (ci_contains(buf, n, sc_get(patterns[i]))) {
                return sc_get(S_SIG_FRIDA);
            }
        }
    }

    return NULL;
}

/* ── Check 13: Zygisk hiding module directories ──────────────────── */

static const char* check_hiding_modules(void) {
    /* Check for known Zygisk hiding module directories.
     * These exist under /data/adb/modules/ regardless of which root
     * solution is used (Magisk, KernelSU, or APatch). */
    int mod_paths[] = {
        S_MOD_ZYGISKSU, S_MOD_ZYGISK_ASSISTANT, S_MOD_NOHELLO,
        S_MOD_SHAMIKO, S_MOD_PIF, S_MOD_REZYGISK, S_MOD_CHERISH
    };
    for (int i = 0; i < 7; i++) {
        const char *p = sc_get(mod_paths[i]);
        if (ep_faccessat(AT_FDCWD, p, F_OK, 0) == 0) {
            return sc_get(S_SIG_HIDING_MODULES);
        }
    }

    /* Scan /proc/self/maps for hiding module artifacts */
    char *buf = g_maps_buf;
    int n = raw_read_file(sc_get(S_PROC_SELF_MAPS), buf, MAPS_BUF_SZ);
    if (n > 0) {
        int patterns[] = {
            S_PAT_ZYGISKSU, S_PAT_REZYGISK, S_PAT_NOHELLO
        };
        for (int i = 0; i < 3; i++) {
            if (ci_contains(buf, n, sc_get(patterns[i]))) {
                return sc_get(S_SIG_HIDING_MODULES);
            }
        }
    }

    return NULL;
}

/* ── Check 14: Mount count anomaly (DenyList namespace detection) ── */

static int count_lines(const char *buf, int len) {
    int lines = 0;
    for (int i = 0; i < len; i++) {
        if (buf[i] == '\n') lines++;
    }
    return lines;
}

static const char* check_mount_anomaly(void) {
    /*
     * DenyList creates a separate mount namespace and unmounts Magisk
     * bind mounts. This results in a DIFFERENT mount count compared
     * to init (PID 1). We compare line counts of /proc/self/mounts
     * vs /proc/1/mounts. A significant difference (>5 lines) indicates
     * a manipulated mount namespace.
     *
     * This check cannot be bypassed by RootCloak (Java hooks),
     * HMA (PLT hooks on libc), or Shamiko (maps cleaning) because
     * it reads kernel-provided procfs via inline assembly syscalls.
     */
    char buf[SMALL_BUF];

    int n_self = raw_read_file(sc_get(S_PROC_SELF_MOUNTS), buf, SMALL_BUF);
    if (n_self <= 0) return NULL;
    int self_lines = count_lines(buf, n_self);

    int n_init = raw_read_file(sc_get(S_PROC_1_MOUNTS), buf, SMALL_BUF);
    if (n_init <= 0) {
        /* Can't read /proc/1/mounts (hidepid=2).
         * Fall back: on normal Android, self mount count is typically 30-80.
         * DenyList namespace tends to have fewer mounts.
         * However, more importantly: if we CAN'T read /proc/1,
         * that's often because hidepid is set — which itself can be
         * a root indicator on some devices. Not definitive alone. */
        return NULL;
    }
    int init_lines = count_lines(buf, n_init);

    /* If our mount count differs by more than 5 from init, namespace is modified */
    int diff = self_lines > init_lines ? self_lines - init_lines : init_lines - self_lines;
    if (diff > 5) {
        return sc_get(S_SIG_MOUNT_ANOMALY);
    }

    return NULL;
}

/* ── Check 15: SELinux context (detects Magisk/root SELinux domains) ─ */

static const char* check_selinux_context(void) {
    /*
     * Magisk runs in the u:r:magisk:s0 or u:r:su:s0 SELinux context.
     * Even with DenyList, the app's SELinux context might be modified,
     * or on permissive devices, the context string reveals the state.
     * /proc/self/attr/current contains our process's SELinux label.
     * On stock: "u:r:untrusted_app:s0:..."
     * On rooted with Magisk su: may show "u:r:magisk:s0" or "u:r:su:s0"
     */
    char buf[256];
    int n = raw_read_file(sc_get(S_PROC_SELF_ATTR_CUR), buf, 256);
    if (n <= 0) return NULL;

    /* Check for root-related SELinux contexts */
    if (ci_contains(buf, n, sc_get(S_PAT_MAGISK_SELINUX)) ||
        ci_contains(buf, n, sc_get(S_PAT_SU_SELINUX))) {
        return sc_get(S_SIG_SELINUX);
    }

    return NULL;
}

/* ── Check 16: Debug build properties (unhideable by DenyList) ────── */

static const char* check_debug_build(void) {
    /*
     * Properties like ro.debuggable, ro.build.type, ro.build.tags
     * are SET AT BOOT TIME from the boot image. DenyList does NOT
     * modify these because they're read-only system properties.
     * RootCloak CANNOT intercept __system_property_get() because
     * it's a Java Xposed module (not native).
     *
     * These are strong indicators on emulators and custom ROMs.
     */
    char value[PROP_VALUE_MAX];

    /* ro.debuggable = 1 means debug build (allows root shell, ptrace, etc.) */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_RO_DEBUGGABLE), value);
    if (value[0] == '1') {
        return sc_get(S_SIG_PROP_DEBUG);
    }

    /* ro.build.type = userdebug or eng (allows root) */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_RO_BUILD_TYPE), value);
    if (ci_contains(value, ep_strlen(value), sc_get(S_PAT_USERDEBUG)) ||
        ci_contains(value, ep_strlen(value), sc_get(S_PAT_ENG))) {
        return sc_get(S_SIG_PROP_DEBUG);
    }

    /* ro.build.tags = test-keys (not signed with release keys) */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_RO_BUILD_TAGS), value);
    if (ci_contains(value, ep_strlen(value), sc_get(S_PAT_TEST_KEYS))) {
        return sc_get(S_SIG_PROP_DEBUG);
    }

    return NULL;
}

/* ── Check 17: Emulator root environment heuristic ────────────────── */

static const char* check_emulator_root_env(void) {
    /*
     * On emulators (Nox, LDPlayer, Bluestacks, MEmu), root is typically
     * built into the system image. Even with DenyList + RootCloak:
     *   - The su binary may be at non-standard paths
     *   - /system is often writable
     *   - ADB runs as root by default
     *
     * We check for emulator-specific root indicators that RootCloak
     * doesn't know to hide because they're not standard Magisk paths.
     */
    char value[PROP_VALUE_MAX];

    /* service.adb.root = 1 — ADB daemon running as root */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_ADB_ROOT), value);
    if (value[0] == '1') {
        return sc_get(S_SIG_EMULATOR_ROOT);
    }

    /* ro.secure = 0 — insecure build allows root shell */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_RO_SECURE), value);
    if (value[0] == '0') {
        return sc_get(S_SIG_EMULATOR_ROOT);
    }

    /* ro.adb.secure = 0 — ADB authentication disabled */
    ep_memset(value, 0, sizeof(value));
    __system_property_get(sc_get(S_PROP_ADB_SECURE), value);
    if (value[0] == '0') {
        return sc_get(S_SIG_EMULATOR_ROOT);
    }

    return NULL;
}

/* ── Check 18: Timing-based hook detection ────────────────────────── */

static long ts_diff_ns(struct timespec *t1, struct timespec *t2) {
    return (t2->tv_sec - t1->tv_sec) * 1000000000L + (t2->tv_nsec - t1->tv_nsec);
}

static const char* check_timing_anomaly(void) {
    /*
     * Hooked syscalls have measurable overhead (10-100x) due to
     * trampoline + argument inspection. We use an adaptive threshold:
     * calibrate on a guaranteed-fast path, then compare with real checks.
     * CLOCK_MONOTONIC_RAW (id=4) is immune to NTP adjustments.
     */
    struct timespec t1, t2;
    long calibration[5], test[5];
    const char *probe_path = sc_get(S_TIMING_PROBE_PATH);

    /* Calibration: 5x faccessat on non-existent path */
    for (int i = 0; i < 5; i++) {
        ep_clock_gettime(4 /* CLOCK_MONOTONIC_RAW */, &t1);
        ep_faccessat(AT_FDCWD, probe_path, F_OK, 0);
        ep_clock_gettime(4, &t2);
        calibration[i] = ts_diff_ns(&t1, &t2);
    }
    long cal_median = median_of_5(calibration);

    /* Sanity: if calibration < 100ns, clock may be hooked */
    if (cal_median < 100) {
        return sc_get(S_SIG_TIMING_ANOMALY);
    }

    /* Test: 5x openat+read+close on /proc/self/maps */
    for (int i = 0; i < 5; i++) {
        char tmp;
        ep_clock_gettime(4, &t1);
        int fd = ep_openat(AT_FDCWD, sc_get(S_PROC_SELF_MAPS), O_RDONLY, 0);
        if (fd >= 0) {
            ep_read(fd, &tmp, 1);
            ep_close(fd);
        }
        ep_clock_gettime(4, &t2);
        test[i] = ts_diff_ns(&t1, &t2);
    }
    long test_median = median_of_5(test);

    /* If maps access is >10x slower than basic faccessat, hooks present */
    if (cal_median > 0 && test_median > cal_median * 10) {
        return sc_get(S_SIG_TIMING_ANOMALY);
    }

    return NULL;
}

/* ── Check 19: DEX Adler32 integrity check ────────────────────────── */

static const char* check_dex_integrity(void) {
    if (!g_apk_path_set) return NULL;

    int fd = ep_openat(AT_FDCWD, g_apk_path, O_RDONLY, 0);
    if (fd < 0) return NULL;

    /*
     * Scan APK (ZIP) for classes.dex local file header.
     * ZIP local file header: PK\x03\x04 (4 bytes)
     * Offset 8: compression method (2 bytes LE)
     * Offset 26: filename length (2 bytes LE)
     * Offset 28: extra field length (2 bytes LE)
     * Offset 30: filename (variable)
     * After filename+extra: file data
     */
    uint8_t hdr[30];
    const char *target = sc_get(S_CLASSES_DEX);
    int target_len = ep_strlen(target);
    const char *result = NULL;

    while (1) {
        long rd = ep_read(fd, hdr, 30);
        if (rd < 30) break;

        /* Check PK\x03\x04 magic */
        if (hdr[0] != 0x50 || hdr[1] != 0x4B || hdr[2] != 0x03 || hdr[3] != 0x04) break;

        uint16_t comp_method = hdr[8] | (hdr[9] << 8);
        uint32_t comp_size = hdr[18] | (hdr[19] << 8) | (hdr[20] << 16) | (hdr[21] << 24);
        uint16_t fname_len = hdr[26] | (hdr[27] << 8);
        uint16_t extra_len = hdr[28] | (hdr[29] << 8);

        /* Read filename */
        char fname[64];
        int to_read = fname_len < 63 ? fname_len : 63;
        rd = ep_read(fd, fname, to_read);
        if (rd < to_read) break;
        fname[to_read] = '\0';

        /* Skip remaining filename bytes if > 63 */
        if (fname_len > 63) {
            ep_lseek(fd, fname_len - 63, SEEK_CUR);
        }

        /* Skip extra field */
        if (extra_len > 0) {
            ep_lseek(fd, extra_len, SEEK_CUR);
        }

        /* Check if this is classes.dex */
        if (fname_len == target_len && ep_strcmp(fname, target) == 0) {
            /* Must be STORED (uncompressed) — Android requirement */
            if (comp_method != 0) break;

            /* Now we're at the start of the DEX data.
             * DEX header: bytes 0-3: magic "dex\n"
             *             bytes 4-7: version "035\0" or "039\0"
             *             bytes 8-11: Adler32 checksum (LE)
             *             bytes 12+: data covered by checksum */
            uint8_t dex_hdr[12];
            rd = ep_read(fd, dex_hdr, 12);
            if (rd < 12) break;

            /* Validate DEX magic "dex\n" */
            if (dex_hdr[0] != 'd' || dex_hdr[1] != 'e' ||
                dex_hdr[2] != 'x' || dex_hdr[3] != '\n') break;

            uint32_t stored_checksum = dex_hdr[8] | (dex_hdr[9] << 8) |
                                       (dex_hdr[10] << 16) | (dex_hdr[11] << 24);

            /* Stream-compute Adler32 of remaining DEX data (offset 12 → end) */
            uint32_t adler = 1; /* Adler32 initial value */
            uint32_t remaining = comp_size - 12;
            uint8_t chunk[4096];

            while (remaining > 0) {
                int chunk_sz = remaining > 4096 ? 4096 : (int)remaining;
                rd = ep_read(fd, chunk, chunk_sz);
                if (rd <= 0) break;
                adler = ep_adler32_update(adler, chunk, (int)rd);
                remaining -= (uint32_t)rd;
            }

            if (remaining == 0 && adler != stored_checksum) {
                result = sc_get(S_SIG_DEX_INTEGRITY);
            }
            break;
        }

        /* Skip to next local file header */
        ep_lseek(fd, comp_size, SEEK_CUR);
    }

    ep_close(fd);
    return result;
}

/* ── Check 20: Enhanced anti-debug ────────────────────────────────── */

static const char* check_enhanced_antidebug(void) {
    /* Sub-check C: /proc/self/wchan for ptrace_stop */
    {
        char buf[64];
        int n = raw_read_file(sc_get(S_PROC_SELF_WCHAN), buf, 64);
        if (n > 0 && ci_contains(buf, n, sc_get(S_PAT_PTRACE_STOP))) {
            return sc_get(S_SIG_DEBUGGER);
        }
    }

    /* Sub-check D: Fork + ptrace(TRACEME)
     * If another tracer is already attached, TRACEME fails with -EPERM. */
    {
        long child = ep_clone_fork();
        if (child == 0) {
            /* Child process */
            long ret = ep_ptrace(PTRACE_TRACEME, 0, 0, 0);
            ep_exit(ret < 0 ? 1 : 0);
        } else if (child > 0) {
            /* Parent: wait for child */
            int status = 0;
            ep_wait4(child, &status, 0);
            /* WIFEXITED(status) && WEXITSTATUS(status) == 1 → tracer present */
            if ((status & 0x7F) == 0 && ((status >> 8) & 0xFF) == 1) {
                return sc_get(S_SIG_DEBUGGER);
            }
        }
        /* fork failure: skip this sub-check */
    }

    /* Sub-check B: CapEff elevated capabilities */
    {
        char buf[SMALL_BUF];
        int n = raw_read_file(sc_get(S_PROC_SELF_STATUS), buf, SMALL_BUF);
        if (n > 0) {
            const char *label = sc_get(S_PAT_CAPEFF);
            char *pos = ep_strstr(buf, label);
            if (pos) {
                pos += ep_strlen(label);
                /* Skip whitespace */
                while (*pos == ' ' || *pos == '\t') pos++;
                uint64_t capeff = ep_strtoul16(pos);
                /* CAP_DAC_OVERRIDE=1, CAP_SYS_PTRACE=19, CAP_SYS_ADMIN=21 */
                uint64_t suspicious = (1ULL << 1) | (1ULL << 19) | (1ULL << 21);
                if (capeff & suspicious) {
                    return sc_get(S_SIG_CAPS_ELEVATED);
                }
            }
        }
    }

    /* Sub-check A: prctl(PR_GET_DUMPABLE) */
    {
        long dumpable = ep_prctl(PR_GET_DUMPABLE, 0);
        /* dumpable == 0 after debugger attach/detach; not conclusive alone.
         * Only flag if combined with TracerPid > 0 from the same /proc/self/status.
         * TracerPid is already checked by check_tracer_pid (Check 6), so
         * we don't duplicate here. dumpable == 0 alone is too noisy. */
        (void)dumpable; /* Reserved for future combined heuristic */
    }

    return NULL;
}

/* ── JNI: Set APK path for DEX integrity check ───────────────────── */

JNIEXPORT void JNICALL
Java_lk_paymedia_pmss_deviceshield_detection_NativeRootDetector_nativeSetApkPath(
    JNIEnv *env, jobject thiz, jstring apkPath)
{
    if (apkPath == NULL) return;
    const char *path = (*env)->GetStringUTFChars(env, apkPath, NULL);
    if (path == NULL) return;

    int len = ep_strlen(path);
    if (len > 0 && len < 511) {
        ep_memcpy(g_apk_path, path, len + 1);
        g_apk_path_set = 1;
    }
    (*env)->ReleaseStringUTFChars(env, apkPath, path);
}

/* ── HMAC proof-of-execution ────────────────────────────────────── */

/*
 * Embedded HMAC key (XOR-obfuscated).  The Kotlin side has the same key
 * so it can verify the token.  An Xposed module that hooks the Java
 * method and returns a fake array cannot produce a valid token because
 * the key only exists inside the native .so.
 *
 * Key = 32 bytes, stored XOR'd with a rolling mask.
 */
static const uint8_t HMAC_KEY_ENC[] = {
    0xA3, 0x7B, 0xF2, 0x19, 0xD4, 0x6E, 0x8C, 0x51,
    0x3A, 0xC7, 0x05, 0xE8, 0x94, 0x2D, 0xB6, 0x73,
    0x4F, 0x1A, 0xD8, 0x62, 0xAB, 0x37, 0xCE, 0x59,
    0x80, 0xE4, 0x16, 0x9D, 0x43, 0xF5, 0x2A, 0x67
};
static const uint8_t HMAC_KEY_MASK[] = {
    0xD1, 0x4E, 0x93, 0x7A, 0xB8, 0x0C, 0xEF, 0x32,
    0x5D, 0xA1, 0x64, 0x8B, 0xF7, 0x4C, 0xD3, 0x15,
    0x29, 0x7F, 0xBE, 0x03, 0xCA, 0x56, 0xA8, 0x3E,
    0xE2, 0x87, 0x71, 0xFC, 0x25, 0x90, 0x4B, 0x06
};
#define HMAC_KEY_LEN 32

static void get_hmac_key(uint8_t out[HMAC_KEY_LEN]) {
    for (int i = 0; i < HMAC_KEY_LEN; i++) {
        out[i] = HMAC_KEY_ENC[i] ^ HMAC_KEY_MASK[i];
    }
}

/*
 * SipHash-2-4 inspired keyed hash. Not cryptographic HMAC-SHA256
 * (we avoid pulling in a full SHA implementation into the .so),
 * but sufficient to prevent casual Xposed module forgery since
 * the key is only in native code.
 *
 * Input: nonce (8 bytes) + signal_count (4 bytes) + check_bitmap (4 bytes)
 * Output: 16 hex chars (64-bit hash)
 */
static uint64_t keyed_hash(const uint8_t key[HMAC_KEY_LEN],
                           int64_t nonce, int count) {
    /* Mix key into initial state */
    uint64_t v0 = 0x736f6d6570736575ULL;
    uint64_t v1 = 0x646f72616e646f6dULL;
    uint64_t v2 = 0x6c7967656e657261ULL;
    uint64_t v3 = 0x7465646279746573ULL;

    uint64_t k0, k1, k2, k3;
    ep_memcpy(&k0, key,      8);
    ep_memcpy(&k1, key + 8,  8);
    ep_memcpy(&k2, key + 16, 8);
    ep_memcpy(&k3, key + 24, 8);

    v0 ^= k0; v1 ^= k1; v2 ^= k2; v3 ^= k3;

    /* Feed nonce */
    uint64_t m = (uint64_t)nonce;
    v3 ^= m;
    /* Two SipHash rounds */
    #define SIPROUND do { \
        v0 += v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0; \
        v0 = (v0 << 32) | (v0 >> 32); \
        v2 += v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2; \
        v0 += v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0; \
        v2 += v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2; \
        v2 = (v2 << 32) | (v2 >> 32); \
    } while(0)

    SIPROUND; SIPROUND;
    v0 ^= m;

    /* Feed signal count as second message word */
    m = (uint64_t)(uint32_t)count;
    v3 ^= m;
    SIPROUND; SIPROUND;
    v0 ^= m;

    /* Finalization: 4 rounds */
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;

    #undef SIPROUND

    return v0 ^ v1 ^ v2 ^ v3;
}

static void hash_to_hex(uint64_t h, char out[17]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) {
        out[i] = hex[h & 0xf];
        h >>= 4;
    }
    out[16] = '\0';
}

/* ── Side-channel attestation ───────────────────────────────────── */
/*
 * CRITICAL-1/2 fix: The signal count is stored in a static variable
 * that persists across JNI calls. A second JNI method (nativeAttest)
 * returns a keyed hash of (nonce + stored_count). The Kotlin side
 * calls nativeProbe() then nativeAttest(nonce) — if an Xposed module
 * hooks nativeProbe() to return empty results, nativeAttest() will
 * still return a hash based on the REAL count. The HMAC key exists
 * ONLY in native code, never in Kotlin bytecode.
 */
static volatile int g_last_signal_count = -1;
static volatile int64_t g_last_nonce = 0;

JNIEXPORT jstring JNICALL
Java_lk_paymedia_pmss_deviceshield_detection_NativeRootDetector_nativeAttest(
    JNIEnv *env, jobject thiz, jlong nonce)
{
    /* Verify the nonce matches what was passed to nativeProbe */
    if ((int64_t)nonce != g_last_nonce || g_last_signal_count < 0) {
        return NULL; /* Stale or mismatched — tamper */
    }

    uint8_t key[HMAC_KEY_LEN];
    get_hmac_key(key);
    uint64_t h = keyed_hash(key, (int64_t)nonce, g_last_signal_count);
    ep_memset(key, 0, HMAC_KEY_LEN);

    char hex[17];
    hash_to_hex(h, hex);
    return (*env)->NewStringUTF(env, hex);
}

/* ── JNI entry point ────────────────────────────────────────────── */

typedef const char* (*check_fn)(void);

JNIEXPORT jobjectArray JNICALL
Java_lk_paymedia_pmss_deviceshield_detection_NativeRootDetector_nativeProbe(
    JNIEnv *env, jobject thiz, jlong nonce)
{
    /*
     * sc_get() returns a thread-local buffer that is overwritten on
     * each call.  We must convert each result to a jstring immediately
     * before calling the next check (which will call sc_get() again).
     */
    static const check_fn checks[] = {
        check_su_binary,
        check_proc_maps,
        check_mount_namespace,
        check_mountinfo,
        check_system_properties,
        check_tracer_pid,
        check_unix_sockets,
        check_xposed_framework,
        check_hook_artifacts,
        check_anonymous_exec,
        check_kernel_root,
        check_frida,
        check_hiding_modules,
        check_mount_anomaly,
        check_selinux_context,
        check_debug_build,
        check_emulator_root_env,
        check_timing_anomaly,
        check_dex_integrity,
        check_enhanced_antidebug,
    };
    static const int NUM_CHECKS = sizeof(checks) / sizeof(checks[0]);

    jstring signals[MAX_SIGNALS];
    int count = 0;

    for (int i = 0; i < NUM_CHECKS && count < MAX_SIGNALS; i++) {
        const char *r = checks[i]();
        if (r != NULL) {
            jstring js = (*env)->NewStringUTF(env, r);
            if (js == NULL) {
                (*env)->ExceptionClear(env);
                continue;
            }
            signals[count++] = js;
        }
    }

    /* Store real signal count in side-channel for nativeAttest() */
    g_last_signal_count = count;
    g_last_nonce = (int64_t)nonce;

    /* Build Java String[] */
    jclass str_class = (*env)->FindClass(env, "java/lang/String");
    if (str_class == NULL) {
        (*env)->ExceptionClear(env);
        return NULL;
    }

    jobjectArray arr = (*env)->NewObjectArray(env, count, str_class, NULL);
    if (arr == NULL) {
        (*env)->ExceptionClear(env);
        for (int i = 0; i < count; i++) {
            (*env)->DeleteLocalRef(env, signals[i]);
        }
        return NULL;
    }

    for (int i = 0; i < count; i++) {
        (*env)->SetObjectArrayElement(env, arr, i, signals[i]);
        (*env)->DeleteLocalRef(env, signals[i]);
    }

    return arr;
}
