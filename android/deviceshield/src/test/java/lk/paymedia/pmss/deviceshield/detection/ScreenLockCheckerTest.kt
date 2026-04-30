/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.app.KeyguardManager
import android.content.Context
import androidx.biometric.BiometricManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [ScreenLockChecker].
 *
 * Verifies the scoring logic for different screen lock configurations
 * using mocked system services.
 */
class ScreenLockCheckerTest {

    private lateinit var context: Context
    private lateinit var keyguardManager: KeyguardManager
    private lateinit var biometricManager: BiometricManager
    private lateinit var checker: ScreenLockChecker

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        keyguardManager = mockk()
        biometricManager = mockk()
        checker = ScreenLockChecker()

        every {
            context.getSystemService(Context.KEYGUARD_SERVICE)
        } returns keyguardManager

        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns biometricManager
    }

    @After
    fun tearDown() {
        unmockkStatic(BiometricManager::class)
    }

    @Test
    fun `biometric and credential returns score 100`() {
        every { keyguardManager.isDeviceSecure } returns true
        every {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } returns BiometricManager.BIOMETRIC_SUCCESS

        val result = checker.check(context)

        assertThat(result.score).isEqualTo(100)
        assertThat(result.isDeviceSecure).isTrue()
        assertThat(result.isBiometricAvailable).isTrue()
        assertThat(result.lockType).isEqualTo("biometric_and_credential")
    }

    @Test
    fun `credential only returns score 70`() {
        every { keyguardManager.isDeviceSecure } returns true
        every {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } returns BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED

        val result = checker.check(context)

        assertThat(result.score).isEqualTo(70)
        assertThat(result.isDeviceSecure).isTrue()
        assertThat(result.isBiometricAvailable).isFalse()
        assertThat(result.lockType).isEqualTo("credential_only")
    }

    @Test
    fun `no screen lock returns score 0`() {
        every { keyguardManager.isDeviceSecure } returns false
        every {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } returns BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE

        val result = checker.check(context)

        assertThat(result.score).isEqualTo(0)
        assertThat(result.isDeviceSecure).isFalse()
        assertThat(result.isBiometricAvailable).isFalse()
        assertThat(result.lockType).isEqualTo("none")
    }

    @Test
    fun `biometric without credential still returns none score`() {
        // Edge case: biometric hardware present but no credential set
        every { keyguardManager.isDeviceSecure } returns false
        every {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } returns BiometricManager.BIOMETRIC_SUCCESS

        val result = checker.check(context)

        // Without a credential fallback, the device is still not considered secure
        assertThat(result.score).isEqualTo(0)
        assertThat(result.lockType).isEqualTo("none")
    }

    @Test
    fun `keyguard manager unavailable returns score 0`() {
        every {
            context.getSystemService(Context.KEYGUARD_SERVICE)
        } returns null

        every {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } returns BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE

        val result = checker.check(context)

        assertThat(result.score).isEqualTo(0)
        assertThat(result.isDeviceSecure).isFalse()
    }

    @Test
    fun `biometric manager exception handled gracefully`() {
        every { keyguardManager.isDeviceSecure } returns true
        every {
            biometricManager.canAuthenticate(any())
        } throws SecurityException("test exception")

        val result = checker.check(context)

        assertThat(result.score).isEqualTo(70)
        assertThat(result.isDeviceSecure).isTrue()
        assertThat(result.isBiometricAvailable).isFalse()
    }
}
