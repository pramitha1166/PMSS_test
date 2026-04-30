/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.pm.ServiceInfo
import android.view.accessibility.AccessibilityManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [AccessibilityDetector].
 *
 * Tests accessibility service enumeration, capability analysis,
 * threat level assessment, and whitelist handling.
 */
class AccessibilityDetectorTest {

    private lateinit var context: Context
    private lateinit var accessibilityManager: AccessibilityManager
    private lateinit var packageManager: PackageManager

    private val trustedPackages = setOf(
        "com.google.android.marvin.talkback",
        "com.samsung.accessibility"
    )

    @Before
    fun setUp() {
        packageManager = mockk(relaxed = true)
        accessibilityManager = mockk(relaxed = true)
        context = mockk(relaxed = true) {
            every { getSystemService(Context.ACCESSIBILITY_SERVICE) } returns accessibilityManager
            every { this@mockk.packageManager } returns this@AccessibilityDetectorTest.packageManager
        }
    }

    private fun createDetector(trusted: Set<String> = trustedPackages): AccessibilityDetector {
        return AccessibilityDetector(context, trusted)
    }

    private fun createServiceInfo(
        packageName: String,
        serviceName: String,
        capabilities: Int
    ): AccessibilityServiceInfo {
        val serviceInfo = ServiceInfo().apply {
            this.packageName = packageName
            this.name = serviceName
        }

        val resolveInfo = ResolveInfo().apply {
            this.serviceInfo = serviceInfo
        }

        return mockk<AccessibilityServiceInfo>(relaxed = true) {
            every { this@mockk.resolveInfo } returns resolveInfo
            every { this@mockk.capabilities } returns capabilities
        }
    }

    @Test
    fun `assessThreatLevel returns CRITICAL for full control capabilities`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = true,
            canPerformGestures = true,
            canRequestTouchExploration = false,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = true
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.CRITICAL)
    }

    @Test
    fun `assessThreatLevel returns HIGH for window content plus gestures`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = true,
            canPerformGestures = true,
            canRequestTouchExploration = false,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = false
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.HIGH)
    }

    @Test
    fun `assessThreatLevel returns MEDIUM for window content only`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = true,
            canPerformGestures = false,
            canRequestTouchExploration = false,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = false
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.MEDIUM)
    }

    @Test
    fun `assessThreatLevel returns MEDIUM for gestures only`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = false,
            canPerformGestures = true,
            canRequestTouchExploration = false,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = false
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.MEDIUM)
    }

    @Test
    fun `assessThreatLevel returns LOW for touch exploration only`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = false,
            canPerformGestures = false,
            canRequestTouchExploration = true,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = false
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.LOW)
    }

    @Test
    fun `assessThreatLevel returns NONE for no capabilities`() {
        val detector = createDetector()

        val capabilities = AccessibilityDetector.ServiceCapabilities(
            canRetrieveWindowContent = false,
            canPerformGestures = false,
            canRequestTouchExploration = false,
            canControlMagnification = false,
            canRequestFingerprint = false,
            canTakeScreenshot = false
        )

        val result = detector.assessThreatLevel(capabilities)

        assertThat(result).isEqualTo(AccessibilityDetector.ThreatLevel.NONE)
    }

    @Test
    fun `detect skips trusted packages`() {
        val detector = createDetector()

        val trustedService = createServiceInfo(
            packageName = "com.google.android.marvin.talkback",
            serviceName = "TalkBackService",
            capabilities = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT or
                AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES
        )

        every {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } returns listOf(trustedService)

        val result = detector.detect()

        assertThat(result.flaggedServices).isEmpty()
        assertThat(result.hasDangerousServices).isFalse()
    }

    @Test
    fun `detect skips system apps`() {
        val detector = createDetector()

        val systemService = createServiceInfo(
            packageName = "com.system.accessibility",
            serviceName = "SystemService",
            capabilities = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT
        )

        val systemAppInfo = ApplicationInfo().apply {
            flags = ApplicationInfo.FLAG_SYSTEM
        }

        every {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } returns listOf(systemService)

        every {
            packageManager.getApplicationInfo("com.system.accessibility", 0)
        } returns systemAppInfo

        val result = detector.detect()

        assertThat(result.flaggedServices).isEmpty()
    }

    @Test
    fun `detect flags non-system non-trusted service with dangerous capabilities`() {
        val detector = createDetector()

        val maliciousService = createServiceInfo(
            packageName = "com.malware.spy",
            serviceName = "SpyService",
            capabilities = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT or
                AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES
        )

        val thirdPartyAppInfo = ApplicationInfo().apply {
            flags = 0
        }

        every {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } returns listOf(maliciousService)

        every {
            packageManager.getApplicationInfo("com.malware.spy", 0)
        } returns thirdPartyAppInfo

        val result = detector.detect()

        assertThat(result.flaggedServices).hasSize(1)
        assertThat(result.flaggedServices[0].packageName).isEqualTo("com.malware.spy")
        assertThat(result.hasDangerousServices).isTrue()
    }

    @Test
    fun `detect returns empty result when no services are enabled`() {
        val detector = createDetector()

        every {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } returns emptyList()

        val result = detector.detect()

        assertThat(result.flaggedServices).isEmpty()
        assertThat(result.hasDangerousServices).isFalse()
        assertThat(result.totalEnabledServices).isEqualTo(0)
    }

    @Test
    fun `detect handles null accessibility manager gracefully`() {
        val contextNoAM = mockk<Context>(relaxed = true) {
            every { getSystemService(Context.ACCESSIBILITY_SERVICE) } returns null
            every { this@mockk.packageManager } returns this@AccessibilityDetectorTest.packageManager
        }
        val detector = AccessibilityDetector(contextNoAM, trustedPackages)

        val result = detector.detect()

        assertThat(result.flaggedServices).isEmpty()
        assertThat(result.hasDangerousServices).isFalse()
    }

    @Test
    fun `hasDangerousServices returns true when dangerous service is present`() {
        val detector = createDetector()

        val dangerousService = createServiceInfo(
            packageName = "com.malware.rat",
            serviceName = "RATService",
            capabilities = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT or
                AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES
        )

        val thirdPartyAppInfo = ApplicationInfo().apply {
            flags = 0
        }

        every {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } returns listOf(dangerousService)

        every {
            packageManager.getApplicationInfo("com.malware.rat", 0)
        } returns thirdPartyAppInfo

        val result = detector.hasDangerousServices()

        assertThat(result).isTrue()
    }

    @Test
    fun `isSystemAccessibilityService identifies system packages`() {
        val detector = createDetector()

        val systemAppInfo = ApplicationInfo().apply {
            flags = ApplicationInfo.FLAG_SYSTEM
        }

        every { packageManager.getApplicationInfo("com.system.svc", 0) } returns systemAppInfo

        val result = detector.isSystemAccessibilityService("com.system.svc")

        assertThat(result).isTrue()
    }

    @Test
    fun `isSystemAccessibilityService returns false for missing package`() {
        val detector = createDetector()

        every {
            packageManager.getApplicationInfo("com.nonexistent", 0)
        } throws PackageManager.NameNotFoundException("not found")

        val result = detector.isSystemAccessibilityService("com.nonexistent")

        assertThat(result).isFalse()
    }
}
