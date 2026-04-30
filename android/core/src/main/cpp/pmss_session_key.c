/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F7 — Per-process session HMAC key.
 *
 * On first use, loads 32 random bytes from /dev/urandom and caches them
 * in a file-scope static. The bytes are exposed once to Kotlin via
 * `PMSSNative.sessionKey()` and reused by the native detector JNI
 * entry points in pmss_native_detect.c to sign their result buffers.
 *
 * The key lives ONLY in the .so's .bss and is never logged. A Frida
 * attacker who attaches can still dump the memory, but the cost is
 * higher than a one-line method hook — which is the entire point of
 * the cross-check: a Java-layer hook that silences the Kotlin detector
 * cannot forge the HMAC without also going out-of-process to find the
 * key.
 *
 * TODO(hardening): replace the libc open()/read() here with raw svc
 * syscalls (SYS_openat / SYS_read) so an LD_PRELOAD-style libc hook
 * can't feed us a predictable key. Deferred to a later round — round 1
 * accepts that libc is hookable and relies on the cross-check plus the
 * JNI boundary to raise the bar.
 */

#include <jni.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <android/log.h>

#define PMSS_LOG_TAG "pmss_core.sk"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, PMSS_LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  PMSS_LOG_TAG, __VA_ARGS__)

#define PMSS_SESSION_KEY_LEN 32

/* File-scope static — visible to pmss_native_detect.c via the accessor
 * below. Hidden visibility: never exported from the .so.               */
static uint8_t g_session_key[PMSS_SESSION_KEY_LEN];
static int     g_session_key_ready = 0;
static pthread_mutex_t g_session_key_mtx = PTHREAD_MUTEX_INITIALIZER;

static int load_urandom(uint8_t *out, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, out + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) {
            close(fd);
            return -1;
        }
        off += (size_t) r;
    }
    close(fd);
    return 0;
}

/*
 * Ensure the key is loaded. Returns 0 on success, -1 on failure.
 * Thread-safe; double-checked under a mutex.
 */
int pmss_session_key_ensure(void) {
    if (__atomic_load_n(&g_session_key_ready, __ATOMIC_ACQUIRE)) return 0;

    pthread_mutex_lock(&g_session_key_mtx);
    if (!g_session_key_ready) {
        if (load_urandom(g_session_key, PMSS_SESSION_KEY_LEN) != 0) {
            LOGE("failed to load /dev/urandom for session key");
            pthread_mutex_unlock(&g_session_key_mtx);
            return -1;
        }
        __atomic_store_n(&g_session_key_ready, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_session_key_mtx);
    return 0;
}

/*
 * Accessor used by pmss_native_detect.c. Returns a pointer to the
 * 32-byte key. Caller MUST have called pmss_session_key_ensure().
 */
const uint8_t *pmss_session_key_bytes(void) {
    return g_session_key;
}

size_t pmss_session_key_len(void) {
    return PMSS_SESSION_KEY_LEN;
}

/*
 * JNI: external fun sessionKey(): ByteArray
 *
 * Intended to be called exactly once at SDK init from
 * NativeCrossCheck so the Kotlin side can mirror the key for HMAC
 * verification. Subsequent calls return the same bytes — we log a WARN
 * so telemetry can flag late reads that might indicate a tamper attempt.
 */
JNIEXPORT jbyteArray JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_sessionKey(
    JNIEnv *env, jclass clazz
) {
    (void) clazz;

    if (pmss_session_key_ensure() != 0) {
        return NULL;
    }

    static int exposure_counter = 0;
    if (++exposure_counter > 1) {
        LOGW("sessionKey() called %d times — expected 1", exposure_counter);
    }

    jbyteArray out = (*env)->NewByteArray(env, (jsize) PMSS_SESSION_KEY_LEN);
    if (out == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, out, 0, (jsize) PMSS_SESSION_KEY_LEN,
                               (const jbyte *) g_session_key);
    return out;
}
