/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.unmockkAll
import lk.paymedia.pmss.appshield.detection.VirtualSpaceDetector
import lk.paymedia.pmss.appshield.detection.VirtualSpaceResult
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [VirtualSpaceDetector].
 *
 * Tests verify detection of virtual space apps, data directory
 * anomalies, UID mismatches, and process name checks.
 */
class VirtualSpaceDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager
    private lateinit var activityManager: ActivityManager
    private lateinit var applicationInfo: ApplicationInfo

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        packageManager = mockk(relaxed = true)
        activityManager = mockk(relaxed = true)
        applicationInfo = ApplicationInfo()

        every { context.packageManager } returns packageManager
        every { context.getSystemService(Context.ACTIVITY_SERVICE) } returns activityManager
        every { context.packageName } returns "com.example.testapp"
        every { context.applicationContext } returns context

        applicationInfo.dataDir = "/data/user/0/com.example.testapp"
        every { context.applicationInfo } returns applicationInfo

        val filesDir = mockk<java.io.File>(relaxed = true)
        every { filesDir.absolutePath } returns "/data/user/0/com.example.testapp/files"
        every { context.filesDir } returns filesDir

        // Default: no virtual space packages installed
        for (pkg in VIRTUAL_SPACE_PACKAGES) {
            every {
                packageManager.getPackageInfo(pkg, 0)
            } throws PackageManager.NameNotFoundException()
        }

        // Default: no running processes
        every { activityManager.runningAppProcesses } returns emptyList()
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    // ── VirtualSpaceResult data class tests ──────────────────────────

    @Test
    fun `VirtualSpaceResult with no detection has clean state`() {
        val result = VirtualSpaceResult(
            detected = false,
            signals = emptyList(),
            score = 100,
            virtualSpaceApp = null
        )
        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.score).isEqualTo(100)
        assertThat(result.virtualSpaceApp).isNull()
    }

    @Test
    fun `VirtualSpaceResult with detection has correct fields`() {
        val result = VirtualSpaceResult(
            detected = true,
            signals = listOf("Virtual space app installed: com.lbe.parallel.intl"),
            score = 40,
            virtualSpaceApp = "com.lbe.parallel.intl"
        )
        assertThat(result.detected).isTrue()
        assertThat(result.signals).hasSize(1)
        assertThat(result.score).isEqualTo(40)
        assertThat(result.virtualSpaceApp).isEqualTo("com.lbe.parallel.intl")
    }

    // ── Detection tests ──────────────────────────────────────────────

    @Test
    fun `detect returns clean result on normal device`() {
        // No virtual space packages, normal paths, no anomalies
        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isFalse()
        assertThat(result.score).isEqualTo(100)
        assertThat(result.signals).isEmpty()
        assertThat(result.virtualSpaceApp).isNull()
    }

    @Test
    fun `detect identifies Parallel Space installed`() {
        every {
            packageManager.getPackageInfo("com.lbe.parallel.intl", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("com.lbe.parallel.intl") }).isTrue()
        assertThat(result.virtualSpaceApp).isEqualTo("com.lbe.parallel.intl")
    }

    @Test
    fun `detect identifies Dual Space installed`() {
        every {
            packageManager.getPackageInfo("com.ludashi.dualspace", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("com.ludashi.dualspace") }).isTrue()
    }

    @Test
    fun `detect identifies VMOS installed`() {
        every {
            packageManager.getPackageInfo("com.vmos.pro", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("com.vmos.pro") }).isTrue()
    }

    @Test
    fun `detect identifies VirtualXposed installed`() {
        every {
            packageManager.getPackageInfo("io.va.exposed", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("io.va.exposed") }).isTrue()
    }

    @Test
    fun `detect identifies App Cloner installed`() {
        every {
            packageManager.getPackageInfo("com.applisto.appcloner", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("com.applisto.appcloner") }).isTrue()
    }

    @Test
    fun `detect flags data directory nested inside virtual space app`() {
        applicationInfo.dataDir = "/data/user/0/com.lbe.parallel.intl/virtual/data/user/0/com.example.testapp"

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any {
            it.contains("com.lbe.parallel") || it.contains("virtual")
        }).isTrue()
    }

    @Test
    fun `detect flags data directory with virtual path segment`() {
        applicationInfo.dataDir = "/data/user/0/some.host/virtual/data/user/0/com.example.testapp"

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("virtual") }).isTrue()
    }

    @Test
    fun `detect flags data directory with clone path segment`() {
        applicationInfo.dataDir = "/data/user/0/some.host/clone/data/user/0/com.example.testapp"

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("clone") }).isTrue()
    }

    @Test
    fun `detect flags files directory with virtual space host`() {
        val filesDir = mockk<java.io.File>(relaxed = true)
        every { filesDir.absolutePath } returns "/data/user/0/io.va.exposed/virtual/data/user/0/com.example.testapp/files"
        every { context.filesDir } returns filesDir

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any {
            it.contains("io.va.exposed") || it.contains("virtual")
        }).isTrue()
    }

    @Test
    fun `detect identifies process name mismatch`() {
        val myPid = android.os.Process.myPid()

        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            pid = myPid
            processName = "com.lbe.parallel.intl:virtual"
        }
        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("Process name mismatch") }).isTrue()
    }

    @Test
    fun `detect does not flag matching process name`() {
        val myPid = android.os.Process.myPid()

        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            pid = myPid
            processName = "com.example.testapp"
        }
        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = VirtualSpaceDetector.detect(context)
        // May still be clean if no other signals fire
        assertThat(result.signals.none { it.contains("Process name mismatch") }).isTrue()
    }

    @Test
    fun `detect handles PackageManager exception gracefully`() {
        every { packageManager.getPackageInfo(any<String>(), any<Int>()) } throws RuntimeException("test error")

        // Should not crash
        val result = VirtualSpaceDetector.detect(context)
        assertThat(result).isNotNull()
    }

    @Test
    fun `detect handles null ActivityManager gracefully`() {
        every { context.getSystemService(Context.ACTIVITY_SERVICE) } returns null

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result).isNotNull()
    }

    @Test
    fun `detect score is 40 for single signal`() {
        every {
            packageManager.getPackageInfo("com.lbe.parallel.intl", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.score).isAtMost(40)
    }

    @Test
    fun `detect score is 0 for multiple signals`() {
        // Install a virtual space app AND have a suspicious path
        every {
            packageManager.getPackageInfo("com.lbe.parallel.intl", 0)
        } returns PackageInfo()
        applicationInfo.dataDir = "/data/user/0/com.lbe.parallel.intl/virtual/data/user/0/com.example.testapp"

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.score).isEqualTo(0)
    }

    @Test
    fun `detect identifies running virtual space process`() {
        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.lbe.parallel.intl"
        }
        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.any { it.contains("running") }).isTrue()
    }

    @Test
    fun `detect identifies multiple virtual space apps`() {
        every {
            packageManager.getPackageInfo("com.lbe.parallel.intl", 0)
        } returns PackageInfo()
        every {
            packageManager.getPackageInfo("com.ludashi.dualspace", 0)
        } returns PackageInfo()

        val result = VirtualSpaceDetector.detect(context)
        assertThat(result.detected).isTrue()
        assertThat(result.signals.size).isAtLeast(2)
    }

    companion object {
        /**
         * Subset of known virtual space package names for test setup.
         */
        private val VIRTUAL_SPACE_PACKAGES = listOf(
            "com.lbe.parallel.intl",
            "com.lbe.parallel.intl.arm64",
            "com.parallel.space",
            "com.parallel.space.lite",
            "com.ludashi.dualspace",
            "com.newtech.dualspace",
            "com.excelliance.dualaid",
            "io.va.exposed",
            "com.polestar.super.clone",
            "com.polestar.domultiple",
            "com.vmos.pro",
            "com.vmos.glb",
            "com.vphonegaga.titan",
            "com.excean.dual",
            "com.trendmicro.tmas",
            "com.jumobile.smartapp.dual",
            "com.jiubang.commerce.buynow",
            "com.applisto.appcloner",
            "com.applisto.appcloner.premium",
            "com.cloneapp.parallelspace",
            "com.excelliance.multiaccounts",
            "com.zhiliaoapp.musically.go",
            "info.nicehash.clone"
        )
    }
}
