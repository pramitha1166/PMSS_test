/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkAll
import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSConfig
import org.junit.After
import org.junit.Before
import org.junit.Test
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * F15 — verifies the hardware-keystore enforcement posture at SDK init.
 *
 * The SDK MUST refuse to run in production when HMAC keys are not backed by
 * StrongBox / TEE. Development, staging, and emulator builds only warn so
 * developers are not blocked on devices that fall back to software-backed
 * Keystore (this is expected behaviour on the standard AVD).
 *
 * These tests exercise the private `verifyHmacKeysHardwareBacked()` path
 * directly through reflection. Full `PMSS.init()` cannot run under JVM unit
 * tests because it touches the AndroidKeystore provider, Context, and JNI.
 */
class KeystoreEnforcementTest {

    @Before
    fun setUp() {
        // Replace the PMSS singleton's emulator heuristic with a deterministic
        // stub. Individual tests override the return value when they need the
        // emulator-relaxation path.
        mockkObject(PMSS, recordPrivateCalls = true)
        every { PMSS["isLikelyEmulator"]() } returns false
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `production plus software-only key throws IllegalStateException`() {
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns false
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.PRODUCTION))

        val thrown = runCatching { invokeVerify() }.exceptionOrNull()
        val root = (thrown as? java.lang.reflect.InvocationTargetException)?.targetException ?: thrown

        assertThat(root).isInstanceOf(IllegalStateException::class.java)
        assertThat(root!!.message).contains("not hardware-backed")
    }

    @Test
    fun `dev plus software-only key succeeds with warn only`() {
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns false
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.DEV))

        // Must NOT throw.
        invokeVerify()
    }

    @Test
    fun `staging plus software-only key succeeds with warn only`() {
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns false
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.STAGING))

        invokeVerify()
    }

    @Test
    fun `production plus hardware-backed key succeeds`() {
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns true
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.PRODUCTION))

        invokeVerify()
    }

    @Test
    fun `dev plus hardware-backed key succeeds`() {
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns true
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.DEV))

        invokeVerify()
    }

    @Test
    fun `emulator plus software-only key in production does not throw`() {
        // Flip the heuristic so the enforcement path takes the emulator
        // relaxation, even when the environment is PRODUCTION.
        every { PMSS["isLikelyEmulator"]() } returns true
        val fakeKey = newSymmetricKey()
        val ks = mockk<SecureKeyStore> {
            every { getOrCreateHmacKey(any()) } returns fakeKey
            every { isKeyHardwareBacked(fakeKey) } returns false
        }

        injectSingletonState(ks, PMSSConfig(environment = PMSSConfig.Environment.PRODUCTION))

        // Emulator heuristic must relax the check even in production so dev
        // builds on the standard AVD are not bricked.
        invokeVerify()
    }

    // --- helpers -----------------------------------------------------------

    private fun newSymmetricKey(): SecretKey =
        KeyGenerator.getInstance("HmacSHA256").apply { init(256) }.generateKey()

    private fun invokeVerify() {
        val method = PMSS::class.java
            .getDeclaredMethod("verifyHmacKeysHardwareBacked")
            .apply { isAccessible = true }
        try {
            method.invoke(PMSS)
        } catch (ite: java.lang.reflect.InvocationTargetException) {
            // Re-throw the underlying exception so tests can inspect it.
            throw ite.targetException
        }
    }

    /** Pushes the mock [SecureKeyStore] + supplied [PMSSConfig] into the PMSS singleton. */
    private fun injectSingletonState(keyStore: SecureKeyStore, config: PMSSConfig) {
        setField("secureKeyStore", keyStore)
        setField("config", config)
    }

    private fun setField(name: String, value: Any) {
        val field = PMSS::class.java.getDeclaredField(name).apply { isAccessible = true }
        field.set(PMSS, value)
    }

}
