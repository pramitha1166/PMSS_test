/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * F7 — instrumented tests for the native detectors in libpmss_core.so.
 *
 * Why instrumented: the JNI entry points live in a Bionic-linked .so
 * that cannot be loaded on the developer's host JVM. A Robolectric +
 * fake-PMSSNative harness is the only practical way to exercise the
 * Kotlin-side NativeCrossCheck on the host; see the commented scaffold
 * at the bottom of this file.
 *
 * These tests exercise the native half only — the parsing / HMAC /
 * tamper-event emission Kotlin layer is NOT covered here.
 */

@file:Suppress("PackageName")

package lk.paymedia.pmss.core.`native`

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class PMSSNativeDetectorsTest {

    private val bufferLen = 48
    private val prefixLen = 16

    @Test
    fun sessionKey_returns32NonZeroBytes() {
        val key = PMSSNative.sessionKey()
        assertNotNull(key)
        assertEquals(32, key.size)
        // Probability that /dev/urandom returns all-zeros is ~2^-256.
        assertTrue(key.any { it.toInt() != 0 })
    }

    @Test
    fun nativeRootCheck_buffer_hasValidHmac() {
        val nonce = 0x1234_5678_9ABC_DEF0L
        val buf = PMSSNative.nativeRootCheck(nonce)
        assertEquals(bufferLen, buf.size)

        val key = PMSSNative.sessionKey()
        val expected = computeHmac(key, buf.copyOfRange(0, prefixLen), nonce)
        val actual = buf.copyOfRange(prefixLen, bufferLen)
        assertTrue(expected.contentEquals(actual))
    }

    @Test
    fun nativeRootCheck_sameNonce_deterministic() {
        val nonce = 42L
        val a = PMSSNative.nativeRootCheck(nonce)
        val b = PMSSNative.nativeRootCheck(nonce)
        assertTrue(a.contentEquals(b))
    }

    @Test
    fun nativeRootCheck_differentNonce_differentHmac() {
        val a = PMSSNative.nativeRootCheck(1L)
        val b = PMSSNative.nativeRootCheck(2L)
        // Plaintext prefix should match (same signal set on the same
        // device) but HMACs diverge because the nonce fed into the MAC
        // differs.
        assertTrue(a.copyOfRange(0, prefixLen).contentEquals(b.copyOfRange(0, prefixLen)))
        assertNotEquals(
            a.copyOfRange(prefixLen, bufferLen).toList(),
            b.copyOfRange(prefixLen, bufferLen).toList()
        )
    }

    @Test
    fun nativeFridaCheck_buffer_hasValidHmac() {
        val buf = PMSSNative.nativeFridaCheck(0L)
        assertEquals(bufferLen, buf.size)
        val key = PMSSNative.sessionKey()
        val expected = computeHmac(key, buf.copyOfRange(0, prefixLen), 0L)
        assertTrue(expected.contentEquals(buf.copyOfRange(prefixLen, bufferLen)))
    }

    @Test
    fun nativeEmulatorCheck_buffer_hasValidHmac() {
        val buf = PMSSNative.nativeEmulatorCheck(0L)
        assertEquals(bufferLen, buf.size)
        val key = PMSSNative.sessionKey()
        val expected = computeHmac(key, buf.copyOfRange(0, prefixLen), 0L)
        assertTrue(expected.contentEquals(buf.copyOfRange(prefixLen, bufferLen)))
    }

    private fun computeHmac(key: ByteArray, prefix: ByteArray, nonce: Long): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        mac.update(prefix)
        val nb = ByteArray(8)
        for (i in 0 until 8) nb[i] = ((nonce ushr (i * 8)) and 0xFF).toByte()
        mac.update(nb)
        return mac.doFinal()
    }

    // ---------------------------------------------------------------
    // JVM unit test for NativeCrossCheck is impossible: PMSSNative's
    // class initialiser calls System.loadLibrary("pmss_core") which
    // throws on a stock JVM. The shape of a Robolectric-based test
    // would be:
    //
    //   @RunWith(RobolectricTestRunner::class)
    //   class NativeCrossCheckTest {
    //       @Test fun `hmac mismatch surfaces as tamper verdict`() {
    //           // 1. Replace PMSSNative with a fake via Powermock or
    //           //    Byte Buddy.
    //           // 2. Fake sessionKey() returning a known 32-byte key.
    //           // 3. Fake nativeRootCheck() returning a buffer whose
    //           //    HMAC bytes are flipped.
    //           // 4. Assert verdict.hmacValid == false, tamperSuspected.
    //       }
    //   }
    //
    // Until a proper Robolectric harness is added to :core, keep the
    // native surface covered by these instrumented tests only.
    // ---------------------------------------------------------------
}
