/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Build
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import lk.paymedia.pmss.appshield.detection.RepackagingDetectionResult
import lk.paymedia.pmss.appshield.detection.RepackagingDetector
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest

/**
 * Unit tests for [RepackagingDetector].
 *
 * Tests verify certificate hash computation, signature comparison,
 * package name validation, and installer source checking.
 */
class RepackagingDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        packageManager = mockk(relaxed = true)
        every { context.packageManager } returns packageManager
        every { context.packageName } returns "com.example.testapp"
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `RepackagingDetectionResult correctly reflects signature mismatch`() {
        val result = RepackagingDetectionResult(
            detected = true,
            signals = listOf("Signing certificate mismatch: expected=a1b2c3d4..., actual=e5f6g7h8..."),
            signatureMismatch = true,
            packageNameMismatch = false,
            installerMismatch = false,
            actualCertHash = "e5f6g7h8e5f6g7h8e5f6g7h8e5f6g7h8e5f6g7h8e5f6g7h8e5f6g7h8e5f6g7h8"
        )

        assertThat(result.detected).isTrue()
        assertThat(result.signatureMismatch).isTrue()
        assertThat(result.actualCertHash).isNotEmpty()
    }

    @Test
    fun `RepackagingDetectionResult correctly reflects package name mismatch`() {
        val result = RepackagingDetectionResult(
            detected = true,
            signals = listOf("Package name mismatch: expected=com.example.app, actual=com.fake.app"),
            signatureMismatch = false,
            packageNameMismatch = true,
            installerMismatch = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.packageNameMismatch).isTrue()
    }

    @Test
    fun `RepackagingDetectionResult correctly reflects installer mismatch`() {
        val result = RepackagingDetectionResult(
            detected = false,
            signals = listOf("App not installed from trusted store (installer=unknown)"),
            signatureMismatch = false,
            packageNameMismatch = false,
            installerMismatch = true
        )

        // Installer mismatch alone does not trigger detection
        assertThat(result.detected).isFalse()
        assertThat(result.installerMismatch).isTrue()
    }

    @Test
    fun `detect reports signature mismatch when cert hashes differ`() {
        // Create a mock signature
        val testCertBytes = "test-certificate-data".toByteArray()
        val signature = mockk<Signature>(relaxed = true)
        every { signature.toByteArray() } returns testCertBytes

        // Compute actual hash for the test certificate
        val digest = MessageDigest.getInstance("SHA-256")
        val actualHash = digest.digest(testCertBytes).joinToString("") { "%02x".format(it) }

        // Use a different pinned hash
        val pinnedHash = "0000000000000000000000000000000000000000000000000000000000000000"

        // Mock PackageManager to return our test signature (API < 28 path)
        val packageInfo = PackageInfo()
        @Suppress("DEPRECATION")
        packageInfo.signatures = arrayOf(signature)

        every {
            packageManager.getPackageInfo(
                "com.example.testapp",
                PackageManager.GET_SIGNING_CERTIFICATES
            )
        } throws PackageManager.NameNotFoundException()

        @Suppress("DEPRECATION")
        every {
            packageManager.getPackageInfo(
                "com.example.testapp",
                PackageManager.GET_SIGNATURES
            )
        } returns packageInfo

        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = pinnedHash,
            expectedPackageName = null
        )

        // The actual hash should differ from the pinned hash
        assertThat(result.signatureMismatch).isTrue()
        assertThat(result.detected).isTrue()
        assertThat(result.actualCertHash).isEqualTo(actualHash)
    }

    @Test
    fun `detect passes when cert hashes match`() {
        val testCertBytes = "test-certificate-data".toByteArray()
        val signature = mockk<Signature>(relaxed = true)
        every { signature.toByteArray() } returns testCertBytes

        val digest = MessageDigest.getInstance("SHA-256")
        val correctHash = digest.digest(testCertBytes).joinToString("") { "%02x".format(it) }

        val packageInfo = PackageInfo()
        @Suppress("DEPRECATION")
        packageInfo.signatures = arrayOf(signature)

        every {
            packageManager.getPackageInfo(
                "com.example.testapp",
                PackageManager.GET_SIGNING_CERTIFICATES
            )
        } throws PackageManager.NameNotFoundException()

        @Suppress("DEPRECATION")
        every {
            packageManager.getPackageInfo(
                "com.example.testapp",
                PackageManager.GET_SIGNATURES
            )
        } returns packageInfo

        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = correctHash,
            expectedPackageName = null
        )

        assertThat(result.signatureMismatch).isFalse()
    }

    @Test
    fun `detect skips signature check when pinnedCertHash is blank`() {
        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = "",
            expectedPackageName = null
        )

        assertThat(result.signatureMismatch).isFalse()
    }

    @Test
    fun `detect identifies package name mismatch`() {
        every { context.packageName } returns "com.example.testapp"

        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = "",
            expectedPackageName = "com.example.realapp"
        )

        assertThat(result.packageNameMismatch).isTrue()
        assertThat(result.detected).isTrue()
    }

    @Test
    fun `detect passes when package name matches`() {
        every { context.packageName } returns "com.example.testapp"

        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = "",
            expectedPackageName = "com.example.testapp"
        )

        assertThat(result.packageNameMismatch).isFalse()
    }

    @Test
    fun `detect skips package name check when expectedPackageName is null`() {
        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = "",
            expectedPackageName = null
        )

        assertThat(result.packageNameMismatch).isFalse()
    }

    @Test
    fun `RepackagingDetectionResult default values are correct`() {
        val result = RepackagingDetectionResult(detected = false)

        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.signatureMismatch).isFalse()
        assertThat(result.packageNameMismatch).isFalse()
        assertThat(result.installerMismatch).isFalse()
        assertThat(result.actualCertHash).isEmpty()
    }

    @Test
    fun `detect handles PackageManager exception gracefully`() {
        every {
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws RuntimeException("PackageManager died")

        val result = RepackagingDetector.detect(
            context = context,
            pinnedCertHash = "abcdef1234567890",
            expectedPackageName = null
        )

        // Should not throw, actual cert hash will be empty
        assertThat(result).isNotNull()
    }
}
