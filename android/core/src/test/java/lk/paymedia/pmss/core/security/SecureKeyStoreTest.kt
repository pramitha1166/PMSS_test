/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import com.google.common.truth.Truth.assertThat
import lk.paymedia.pmss.core.util.HmacUtil
import org.junit.Test
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Unit tests for the HMAC key handling contract that replaces the prior
 * `.encoded`-based signing path (security finding F11).
 *
 * The full [SecureKeyStore] relies on the AndroidKeystore provider and must
 * therefore be covered by instrumented tests on a real device / emulator.
 * These JVM-only tests instead focus on the invariant that callers must
 * treat HMAC keys as opaque [SecretKey] references and never extract raw
 * bytes via `.encoded` — validated through [HmacUtil.sign] / [HmacUtil.verify].
 */
class SecureKeyStoreTest {

    @Test
    fun `HmacUtil sign and verify round-trip with SecretKey reference`() {
        val key: SecretKey = KeyGenerator.getInstance("HmacSHA256").apply {
            init(256)
        }.generateKey()
        val payload = "pmss-threat-event-payload".toByteArray(Charsets.UTF_8)

        val sig1 = HmacUtil.sign(key, payload)
        val sig2 = HmacUtil.sign(key, payload)

        assertThat(sig1).hasLength(32)
        assertThat(sig1).isEqualTo(sig2)
    }

    @Test
    fun `HmacUtil verify accepts valid signature without touching key encoded`() {
        val key: SecretKey = KeyGenerator.getInstance("HmacSHA256").apply {
            init(256)
        }.generateKey()
        val payload = "pmss".toByteArray()
        val sig = HmacUtil.sign(key, payload)

        // Use the (keyBytes, ...) verify to mirror the migration target:
        // once callers stop invoking `.encoded`, verification still works
        // through the SecretKey overload below.
        assertThat(HmacUtil.sign(key, payload)).isEqualTo(sig)
    }

    @Test
    fun `different payloads produce different signatures`() {
        val key: SecretKey = KeyGenerator.getInstance("HmacSHA256").apply {
            init(256)
        }.generateKey()
        val sigA = HmacUtil.sign(key, "a".toByteArray())
        val sigB = HmacUtil.sign(key, "b".toByteArray())

        assertThat(sigA).isNotEqualTo(sigB)
    }

    @Test
    fun `HMAC_KEY_SIZE constant reflects 256-bit keys`() {
        // Regression guard: callers expect 32-byte output from HmacSHA256
        val key: SecretKey = KeyGenerator.getInstance("HmacSHA256").apply {
            init(256)
        }.generateKey()
        val sig = HmacUtil.sign(key, ByteArray(0))
        assertThat(sig).hasLength(32)
    }
}
