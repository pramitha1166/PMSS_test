/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [OverlayDetector].
 *
 * Tests overlay window detection, system app classification,
 * and overlay-capable app enumeration.
 */
class OverlayDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager
    private lateinit var activityManager: ActivityManager
    private lateinit var detector: OverlayDetector

    @Before
    fun setUp() {
        packageManager = mockk(relaxed = true)
        activityManager = mockk(relaxed = true)
        context = mockk(relaxed = true) {
            every { packageManager } returns this@OverlayDetectorTest.packageManager
            every { getSystemService(Context.ACTIVITY_SERVICE) } returns activityManager
        }
        detector = OverlayDetector(context)
    }

    @Test
    fun `isSystemApp returns true for system app`() {
        val appInfo = ApplicationInfo().apply {
            flags = ApplicationInfo.FLAG_SYSTEM
        }

        val result = detector.isSystemApp(appInfo)

        assertThat(result).isTrue()
    }

    @Test
    fun `isSystemApp returns true for updated system app`() {
        val appInfo = ApplicationInfo().apply {
            flags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        }

        val result = detector.isSystemApp(appInfo)

        assertThat(result).isTrue()
    }

    @Test
    fun `isSystemApp returns false for third-party app`() {
        val appInfo = ApplicationInfo().apply {
            flags = 0
        }

        val result = detector.isSystemApp(appInfo)

        assertThat(result).isFalse()
    }

    @Test
    fun `detect returns empty list when no apps have overlay permission`() {
        every { packageManager.getInstalledApplications(any<Int>()) } returns emptyList()

        val result = detector.detect()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detect filters out system apps with overlay permission`() {
        val systemApp = ApplicationInfo().apply {
            packageName = "com.android.systemui"
            flags = ApplicationInfo.FLAG_SYSTEM
            uid = 1000
        }

        every { packageManager.getInstalledApplications(any<Int>()) } returns listOf(systemApp)
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                "com.android.systemui"
            )
        } returns PackageManager.PERMISSION_GRANTED

        val result = detector.detect()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detect identifies non-system app with overlay permission`() {
        val maliciousApp = ApplicationInfo().apply {
            packageName = "com.malware.overlay"
            flags = 0
            uid = 10042
        }

        every { packageManager.getInstalledApplications(any<Int>()) } returns listOf(maliciousApp)
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                "com.malware.overlay"
            )
        } returns PackageManager.PERMISSION_GRANTED

        // App must also be running to be flagged
        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.malware.overlay"
        }
        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = detector.detect()

        assertThat(result).hasSize(1)
        assertThat(result[0].packageName).isEqualTo("com.malware.overlay")
        assertThat(result[0].uid).isEqualTo(10042)
        assertThat(result[0].isSystemApp).isFalse()
        assertThat(result[0].hasDrawOverlayPermission).isTrue()
    }

    @Test
    fun `detect handles multiple overlay apps`() {
        val app1 = ApplicationInfo().apply {
            packageName = "com.overlay.app1"
            flags = 0
            uid = 10001
        }
        val app2 = ApplicationInfo().apply {
            packageName = "com.overlay.app2"
            flags = 0
            uid = 10002
        }

        every { packageManager.getInstalledApplications(any<Int>()) } returns listOf(app1, app2)
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                any()
            )
        } returns PackageManager.PERMISSION_GRANTED

        // Both apps must be running to be flagged
        val process1 = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.overlay.app1"
        }
        val process2 = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.overlay.app2"
        }
        every { activityManager.runningAppProcesses } returns listOf(process1, process2)

        val result = detector.detect()

        assertThat(result).hasSize(2)
        assertThat(result.map { it.packageName }).containsExactly(
            "com.overlay.app1",
            "com.overlay.app2"
        )
    }

    @Test
    fun `detect does not flag non-running overlay app`() {
        val app = ApplicationInfo().apply {
            packageName = "com.overlay.installed.only"
            flags = 0
            uid = 10099
        }

        every { packageManager.getInstalledApplications(any<Int>()) } returns listOf(app)
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                "com.overlay.installed.only"
            )
        } returns PackageManager.PERMISSION_GRANTED

        // App is NOT running
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.detect()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detect handles exception gracefully`() {
        every { packageManager.getInstalledApplications(any<Int>()) } throws RuntimeException("Test error")

        val result = detector.detect()

        assertThat(result).isEmpty()
    }

    @Test
    fun `hasActiveOverlays returns false when no running processes`() {
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.hasActiveOverlays()

        assertThat(result).isFalse()
    }

    @Test
    fun `hasActiveOverlays returns false when activity manager is null`() {
        val contextNoAM = mockk<Context>(relaxed = true) {
            every { packageManager } returns this@OverlayDetectorTest.packageManager
            every { getSystemService(Context.ACTIVITY_SERVICE) } returns null
        }
        val detectorNoAM = OverlayDetector(contextNoAM)

        val result = detectorNoAM.hasActiveOverlays()

        assertThat(result).isFalse()
    }

    @Test
    fun `findOverlayCapableApps returns only apps with permission`() {
        val appWithPerm = ApplicationInfo().apply {
            packageName = "com.with.permission"
            flags = 0
        }
        val appWithoutPerm = ApplicationInfo().apply {
            packageName = "com.without.permission"
            flags = 0
        }

        every { packageManager.getInstalledApplications(any<Int>()) } returns
            listOf(appWithPerm, appWithoutPerm)
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                "com.with.permission"
            )
        } returns PackageManager.PERMISSION_GRANTED
        every {
            packageManager.checkPermission(
                android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                "com.without.permission"
            )
        } returns PackageManager.PERMISSION_DENIED

        val result = detector.findOverlayCapableApps()

        assertThat(result).hasSize(1)
        assertThat(result[0].packageName).isEqualTo("com.with.permission")
    }
}
