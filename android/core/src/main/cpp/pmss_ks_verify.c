/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F1 — Kill-switch signature verification inside libpmss_core.so.
 *
 * This file is the Java-unhookable half of the kill-switch verifier.
 * The Kotlin class `KillSwitchVerifier` used to call the javax.security
 * `Signature.getInstance("SHA256withECDSA").verify(...)` path — that
 * surface is hookable from Frida with a one-line intercept on
 * `javax.crypto.Signature.verify`. This module delegates the actual
 * curve math to mbedTLS statically linked into `libpmss_core.so`, so
 * the verification runs behind a JNI boundary an attacker has to go
 * out-of-process to breach.
 *
 * The pubkey cross-check (Kotlin-side hash vs native-side hash) is
 * implemented here so a tampered Java constant cannot slip a rogue
 * pubkey past us without also tampering with the native binary.
 */

#include <jni.h>
#include <string.h>
#include <android/log.h>

#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/md.h>

#define PMSS_LOG_TAG "pmss_core.ks"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, PMSS_LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  PMSS_LOG_TAG, __VA_ARGS__)

/*
 * Expected SHA-256 of the embedded ECDSA-P256 public key (DER /
 * SubjectPublicKeyInfo form).
 *
 * DEMO VALUE: all-zeros placeholder. A real per-tenant build overwrites
 * this array via a CI step (e.g. `openssl dgst -sha256 -binary
 * tenant-pubkey.der | xxd -i` → patched into this array with a
 * sed/gradle task). Until that substitution happens the verifier
 * refuses to validate any payload and both Kotlin- and native-side
 * loggers emit ERROR. See the per-tenant substitution plan in the
 * F1 deliverable notes.
 */
static const unsigned char EXPECTED_PUBKEY_SHA256[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static int pubkey_hash_is_placeholder(void) {
    for (size_t i = 0; i < sizeof(EXPECTED_PUBKEY_SHA256); ++i) {
        if (EXPECTED_PUBKEY_SHA256[i] != 0x00) return 0;
    }
    return 1;
}

/* Constant-time byte compare. Returns 0 iff equal. */
static int ct_memcmp(const unsigned char *a, const unsigned char *b, size_t n) {
    unsigned char diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff;
}

/*
 * Verify an ECDSA-P256 signature over a SHA-256 hash of `payload`, using
 * the DER-encoded SubjectPublicKeyInfo in `pubkey_der`. Returns 1 on
 * success, 0 otherwise.
 */
static int verify_ecdsa_p256(
    const unsigned char *pubkey_der, size_t pubkey_len,
    const unsigned char *payload,    size_t payload_len,
    const unsigned char *signature,  size_t sig_len
) {
    if (pubkey_der == NULL || pubkey_len == 0 ||
        payload    == NULL || payload_len == 0 ||
        signature  == NULL || sig_len == 0) {
        return 0;
    }

    /* Step 1 — cross-check the pubkey SHA-256 against the baked-in
     * expected value. Blocks a Java-side attacker from swapping in
     * an attacker-controlled pubkey without also rewriting the .so. */
    unsigned char pk_hash[32];
    if (mbedtls_sha256(pubkey_der, pubkey_len, pk_hash, 0) != 0) {
        LOGE("pubkey sha256 failed");
        return 0;
    }

    if (pubkey_hash_is_placeholder()) {
        LOGE("EXPECTED_PUBKEY_SHA256 is placeholder (all zeros) — "
             "refusing to verify. Tenant build did not patch the "
             "native pubkey hash.");
        return 0;
    }

    if (ct_memcmp(pk_hash, EXPECTED_PUBKEY_SHA256, 32) != 0) {
        LOGE("pubkey hash mismatch — possible Java-layer tamper");
        return 0;
    }

    /* Step 2 — hash payload. */
    unsigned char msg_hash[32];
    if (mbedtls_sha256(payload, payload_len, msg_hash, 0) != 0) {
        LOGE("payload sha256 failed");
        return 0;
    }

    /* Step 3 — parse pubkey + verify. */
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);

    int rc = mbedtls_pk_parse_public_key(&pk, pubkey_der, pubkey_len);
    if (rc != 0) {
        LOGW("pk_parse_public_key failed: -0x%04x", (unsigned) -rc);
        mbedtls_pk_free(&pk);
        return 0;
    }

    rc = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256,
                           msg_hash, sizeof(msg_hash),
                           signature, sig_len);
    mbedtls_pk_free(&pk);

    if (rc != 0) {
        /* Do not leak rc distinguishers in release, but a warn log is
         * fine: an attacker who can read logcat already owns the box. */
        LOGW("pk_verify rejected signature: -0x%04x", (unsigned) -rc);
        return 0;
    }
    return 1;
}

/*
 * JNI entry point.
 *
 * Signature matches `external fun verifyKillSwitchSig(
 *     pubkey: ByteArray, payload: ByteArray, signature: ByteArray): Boolean`
 *
 * The Kotlin binding is declared `@JvmStatic`-equivalent via `object
 * PMSSNative`, so the JNI name uses `jclass clazz`.
 */
JNIEXPORT jboolean JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_verifyKillSwitchSig(
    JNIEnv *env, jclass clazz,
    jbyteArray jPubkey, jbyteArray jPayload, jbyteArray jSignature
) {
    (void) clazz;

    if (jPubkey == NULL || jPayload == NULL || jSignature == NULL) {
        return JNI_FALSE;
    }

    jsize pk_len  = (*env)->GetArrayLength(env, jPubkey);
    jsize pl_len  = (*env)->GetArrayLength(env, jPayload);
    jsize sig_len = (*env)->GetArrayLength(env, jSignature);
    if (pk_len <= 0 || pl_len <= 0 || sig_len <= 0) {
        return JNI_FALSE;
    }

    jbyte *pk_bytes  = (*env)->GetByteArrayElements(env, jPubkey,    NULL);
    jbyte *pl_bytes  = (*env)->GetByteArrayElements(env, jPayload,   NULL);
    jbyte *sig_bytes = (*env)->GetByteArrayElements(env, jSignature, NULL);

    jboolean result = JNI_FALSE;
    if (pk_bytes != NULL && pl_bytes != NULL && sig_bytes != NULL) {
        int ok = verify_ecdsa_p256(
            (const unsigned char *) pk_bytes,  (size_t) pk_len,
            (const unsigned char *) pl_bytes,  (size_t) pl_len,
            (const unsigned char *) sig_bytes, (size_t) sig_len
        );
        result = ok ? JNI_TRUE : JNI_FALSE;
    }

    if (pk_bytes  != NULL) (*env)->ReleaseByteArrayElements(env, jPubkey,    pk_bytes,  JNI_ABORT);
    if (pl_bytes  != NULL) (*env)->ReleaseByteArrayElements(env, jPayload,   pl_bytes,  JNI_ABORT);
    if (sig_bytes != NULL) (*env)->ReleaseByteArrayElements(env, jSignature, sig_bytes, JNI_ABORT);

    return result;
}

/*
 * Exposes the 32-byte EXPECTED_PUBKEY_SHA256 to Kotlin so the Kotlin
 * side can cross-check its own Base64-decoded pubkey hash against the
 * native baked-in value. If they disagree, the Kotlin guard logs ERROR
 * and refuses to call into the verifier — same defence from both sides
 * of the JNI wall.
 */
JNIEXPORT jbyteArray JNICALL
Java_lk_paymedia_pmss_core_native_PMSSNative_expectedPubkeySha256(
    JNIEnv *env, jclass clazz
) {
    (void) clazz;
    jbyteArray out = (*env)->NewByteArray(env, (jsize) sizeof(EXPECTED_PUBKEY_SHA256));
    if (out == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, out, 0,
        (jsize) sizeof(EXPECTED_PUBKEY_SHA256),
        (const jbyte *) EXPECTED_PUBKEY_SHA256);
    return out;
}
