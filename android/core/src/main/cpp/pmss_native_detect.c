/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F7 — Hook-resistant parallel detectors (root / Frida / emulator).
 *
 * Each JNI entry point runs a minimal set of filesystem / /proc / system
 * property checks in native code, then signs the result with an HMAC
 * keyed by the per-process session key from pmss_session_key.c. The
 * Kotlin side (NativeCrossCheck) re-computes the HMAC and compares the
 * native result against its own Java detector result. Disagreement is
 * treated as a Java-layer hook and surfaces as a CONFIG_TAMPERING event.
 *
 * Result buffer layout (all detectors):
 *   byte  0        : detected (0 or 1)
 *   bytes 1..2     : signal_count (uint16 little-endian)
 *   bytes 3..N     : reserved/zero-padded to 16 bytes for future fields
 *   bytes 16..47   : HMAC-SHA256( plaintext[0..15] || nonce[0..7], key )
 *
 * Total length: 48 bytes. Deterministic given the same inputs.
 *
 * TODO(hardening): symbol-name randomisation via RegisterNatives is
 * deferred for round 1. See the CMake `RANDOMIZE_JNI_SYMBOLS` knob
 * (default OFF) and the note in pmss_core.c's F7 TODO block.
 */

#include <jni.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/system_properties.h>
#include <android/log.h>

#include <mbedtls/md.h>

#define PMSS_LOG_TAG "pmss_core.dt"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, PMSS_LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  PMSS_LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, PMSS_LOG_TAG, __VA_ARGS__)

#define PMSS_RESULT_PREFIX_LEN  16   /* plaintext region covered by HMAC  */
#define PMSS_HMAC_LEN           32
#define PMSS_RESULT_BUF_LEN     (PMSS_RESULT_PREFIX_LEN + PMSS_HMAC_LEN)

/* Provided by pmss_session_key.c. */
extern int            pmss_session_key_ensure(void);
extern const uint8_t *pmss_session_key_bytes(void);
extern size_t         pmss_session_key_len(void);

/* ------------------------------------------------------------------ */
/*  HMAC helper                                                        */
/* ------------------------------------------------------------------ */

/*
 * Compute HMAC-SHA256 over (prefix || nonce) using the session key and
 * write the 32-byte digest to out_hmac. Returns 0 on success.
 *
 * Uses mbedTLS's high-level mbedtls_md_hmac() one-shot API.
 */
static int compute_result_hmac(
    const uint8_t *prefix, size_t prefix_len,
    uint64_t       nonce,
    uint8_t       *out_hmac
) {
    if (pmss_session_key_ensure() != 0) return -1;

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) return -1;

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int rc = mbedtls_md_setup(&ctx, info, 1 /* HMAC */);
    if (rc != 0) { mbedtls_md_free(&ctx); return -1; }

    rc = mbedtls_md_hmac_starts(&ctx, pmss_session_key_bytes(), pmss_session_key_len());
    if (rc == 0) rc = mbedtls_md_hmac_update(&ctx, prefix, prefix_len);

    /* Nonce serialised little-endian so the Kotlin side can match
     * byte-for-byte using Long.toLittleEndianBytes().              */
    uint8_t nonce_bytes[8];
    for (int i = 0; i < 8; ++i) {
        nonce_bytes[i] = (uint8_t)((nonce >> (i * 8)) & 0xFF);
    }
    if (rc == 0) rc = mbedtls_md_hmac_update(&ctx, nonce_bytes, sizeof(nonce_bytes));
    if (rc == 0) rc = mbedtls_md_hmac_finish(&ctx, out_hmac);

    mbedtls_md_free(&ctx);
    return (rc == 0) ? 0 : -1;
}

/*
 * Pack (detected, signal_count) into the fixed 16-byte prefix and
 * append the HMAC. Returns a freshly allocated jbyteArray on success,
 * NULL on failure (caller may let JNI propagate the pending exception,
 * but we intentionally return NULL here to let Kotlin treat it as a
 * tamper verdict rather than an exception).
 */
static jbyteArray build_result_buffer(
    JNIEnv  *env,
    uint8_t  detected,
    uint16_t signal_count,
    uint64_t nonce
) {
    uint8_t buf[PMSS_RESULT_BUF_LEN];
    memset(buf, 0, sizeof(buf));

    buf[0] = detected ? 1 : 0;
    buf[1] = (uint8_t)(signal_count & 0xFF);
    buf[2] = (uint8_t)((signal_count >> 8) & 0xFF);
    /* bytes 3..15 reserved (zero)                                    */

    if (compute_result_hmac(buf, PMSS_RESULT_PREFIX_LEN, nonce,
                            buf + PMSS_RESULT_PREFIX_LEN) != 0) {
        LOGE("compute_result_hmac failed");
        return NULL;
    }

    jbyteArray out = (*env)->NewByteArray(env, (jsize) PMSS_RESULT_BUF_LEN);
    if (out == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, out, 0, (jsize) PMSS_RESULT_BUF_LEN,
                               (const jbyte *) buf);
    return out;
}

/* ------------------------------------------------------------------ */
/*  Native detectors                                                   */
/* ------------------------------------------------------------------ */

static int path_exists(const char *path) {
    return access(path, F_OK) == 0 ? 1 : 0;
}

/* /proc/self/maps scan for any substring in `needles`. Fixed-size
 * line buffer; /proc maps lines are bounded in practice. */
static int maps_contains_any(const char *const *needles, size_t needle_count) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) return 0;

    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        for (size_t i = 0; i < needle_count; ++i) {
            if (strstr(line, needles[i]) != NULL) {
                found = 1;
                break;
            }
        }
        if (found) break;
    }
    fclose(fp);
    return found;
}

/* __system_property_get wrapper returning 1 if the property equals `want`. */
static int sysprop_equals(const char *key, const char *want) {
    char val[PROP_VALUE_MAX];
    int n = __system_property_get(key, val);
    if (n <= 0) return 0;
    return strcmp(val, want) == 0 ? 1 : 0;
}

/* Returns 1 if property exists AND its value contains `needle`. */
static int sysprop_contains(const char *key, const char *needle) {
    char val[PROP_VALUE_MAX];
    int n = __system_property_get(key, val);
    if (n <= 0) return 0;
    return strstr(val, needle) != NULL ? 1 : 0;
}

/* Returns 1 if property exists and is non-empty. */
static int sysprop_set(const char *key) {
    char val[PROP_VALUE_MAX];
    int n = __system_property_get(key, val);
    return (n > 0) ? 1 : 0;
}

/* ---------------- Root ---------------- */

static const char *ROOT_PATHS[] = {
    "/system/xbin/su",
    "/system/bin/su",
    "/sbin/su",
    "/system/app/Superuser.apk",
    "/system/etc/init.d/99SuperSUDaemon",
    "/system/xbin/daemonsu",
    "/sbin/.magisk",
    "/data/adb/magisk"
};

JNIEXPORT jbyteArray JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_nativeRootCheck(
    JNIEnv *env, jclass clazz, jlong jnonce
) {
    (void) clazz;
    uint16_t signals = 0;
    for (size_t i = 0; i < sizeof(ROOT_PATHS) / sizeof(ROOT_PATHS[0]); ++i) {
        if (path_exists(ROOT_PATHS[i])) signals++;
    }
    uint8_t detected = signals > 0 ? 1 : 0;
    return build_result_buffer(env, detected, signals, (uint64_t) jnonce);
}

/* ---------------- Frida ---------------- */

static const char *FRIDA_PATHS[] = {
    "/data/local/tmp/frida-server",
    "/data/local/tmp/re.frida.server",
};

static const char *FRIDA_MAP_NEEDLES[] = {
    "frida-agent",
    "libfrida-gadget",
    "gum-js-loop"
};

JNIEXPORT jbyteArray JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_nativeFridaCheck(
    JNIEnv *env, jclass clazz, jlong jnonce
) {
    (void) clazz;
    uint16_t signals = 0;
    for (size_t i = 0; i < sizeof(FRIDA_PATHS) / sizeof(FRIDA_PATHS[0]); ++i) {
        if (path_exists(FRIDA_PATHS[i])) signals++;
    }
    if (maps_contains_any(FRIDA_MAP_NEEDLES,
            sizeof(FRIDA_MAP_NEEDLES) / sizeof(FRIDA_MAP_NEEDLES[0]))) {
        signals++;
    }
    /* TCP port 27042 probe intentionally skipped — fragile across OS
     * versions and seccomp profiles. See F7 design notes. */

    uint8_t detected = signals > 0 ? 1 : 0;
    return build_result_buffer(env, detected, signals, (uint64_t) jnonce);
}

/* ---------------- Emulator ---------------- */

JNIEXPORT jbyteArray JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_nativeEmulatorCheck(
    JNIEnv *env, jclass clazz, jlong jnonce
) {
    (void) clazz;
    uint16_t signals = 0;

    if (sysprop_equals("ro.kernel.qemu", "1")) signals++;

    if (sysprop_contains("ro.hardware", "ranchu") ||
        sysprop_contains("ro.hardware", "goldfish")) {
        signals++;
    }

    /* x86_64 ABI on a device that claims ARM elsewhere is suspicious;
     * the Kotlin detector already does a richer arch-mismatch check, so
     * here we only fire on the clearest QEMU/Goldfish signal to avoid
     * false positives on legitimate x86 Chromebooks. */
    if (sysprop_contains("ro.product.cpu.abi", "x86_64") &&
        (sysprop_contains("ro.hardware", "ranchu") ||
         sysprop_contains("ro.hardware", "goldfish"))) {
        signals++;
    }

    if (sysprop_set("init.svc.qemud")) signals++;
    if (sysprop_equals("ro.bootloader", "unknown")) signals++;

    if (path_exists("/dev/qemu_pipe")) signals++;
    if (path_exists("/dev/socket/qemud")) signals++;

    uint8_t detected = signals > 0 ? 1 : 0;
    return build_result_buffer(env, detected, signals, (uint64_t) jnonce);
}
