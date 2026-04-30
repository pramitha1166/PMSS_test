/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.app.ActivityManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [RemoteDesktopDetector].
 *
 * Tests verify detection behaviour for various remote desktop apps,
 * trusted package exclusions, and result construction.
 */
class RemoteDesktopDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager
    private lateinit var activityManager: ActivityManager

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        packageManager = mockk(relaxed = true)
        activityManager = mockk(relaxed = true)

        every { context.packageManager } returns packageManager
        every { context.getSystemService(Context.ACTIVITY_SERVICE) } returns activityManager
        every { context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) } returns null
        every { context.packageName } returns "com.test.bankapp"

        // Default: no packages installed, no running processes
        every {
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()
        @Suppress("DEPRECATION")
        every { activityManager.runningAppProcesses } returns emptyList()
    }

    // ── No Remote Desktop Apps Installed ─────────────────────────────

    @Test
    fun `scan returns CLEAN when no remote desktop apps installed`() {
        // All package lookups throw NameNotFoundException
        every {
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
        assertThat(result.activeApps).isEmpty()
    }

    // ── AnyDesk Installed ────────────────────────────────────────────

    @Test
    fun `scan detects running AnyDesk`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        setupRunningProcesses("com.anydesk.anydeskandroid")

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        assertThat(result.activeApps).isNotEmpty()

        val anydesk = result.activeApps.find {
            it.packageName == "com.anydesk.anydeskandroid"
        }
        assertThat(anydesk).isNotNull()
        assertThat(anydesk!!.appName).isEqualTo("AnyDesk")
    }

    // ── TeamViewer Installed ─────────────────────────────────────────

    @Test
    fun `scan detects running TeamViewer`() {
        setupInstalledPackage("com.teamviewer.teamviewer.market.mobile")
        setupRunningProcesses("com.teamviewer.teamviewer.market.mobile")

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()

        val teamviewer = result.activeApps.find {
            it.packageName == "com.teamviewer.teamviewer.market.mobile"
        }
        assertThat(teamviewer).isNotNull()
        assertThat(teamviewer!!.appName).isEqualTo("TeamViewer")
    }

    // ── Trusted Package Exclusion ────────────────────────────────────

    @Test
    fun `scan does not flag trusted packages`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        setupRunningProcesses("com.anydesk.anydeskandroid")

        val detector = RemoteDesktopDetector(
            trustedPackages = setOf("com.anydesk.anydeskandroid")
        )
        val result = detector.scan(context)

        // The app should be in the list but not flagged
        assertThat(result.detected).isFalse()
        assertThat(result.activeApps).isNotEmpty()
        assertThat(result.activeApps[0].isTrusted).isTrue()
    }

    @Test
    fun `scan flags untrusted apps alongside trusted ones`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        setupInstalledPackage("net.rustdesk.rustdesk")
        setupRunningProcesses("com.anydesk.anydeskandroid", "net.rustdesk.rustdesk")

        val detector = RemoteDesktopDetector(
            trustedPackages = setOf("com.anydesk.anydeskandroid")
        )
        val result = detector.scan(context)

        // Should be detected because RustDesk is not trusted
        assertThat(result.detected).isTrue()

        val rustdesk = result.activeApps.find {
            it.packageName == "net.rustdesk.rustdesk"
        }
        assertThat(rustdesk).isNotNull()
        assertThat(rustdesk!!.isTrusted).isFalse()
    }

    // ── Running Detection ────────────────────────────────────────────

    @Test
    fun `scan marks running remote desktop app`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        setupRunningProcess("com.anydesk.anydeskandroid")

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)

        val anydesk = result.activeApps.find {
            it.packageName == "com.anydesk.anydeskandroid"
        }
        assertThat(anydesk).isNotNull()
        assertThat(anydesk!!.isRunning).isTrue()
    }

    @Test
    fun `scan skips installed but not running app`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        // No running process setup — app should be skipped entirely

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)

        // Non-running apps are not included in results (not a threat)
        assertThat(result.detected).isFalse()
        assertThat(result.activeApps).isEmpty()
    }

    // ── Result Structure ─────────────────────────────────────────────

    @Test
    fun `CLEAN result has detected false and empty list`() {
        val clean = RemoteDesktopDetectionResult.CLEAN
        assertThat(clean.detected).isFalse()
        assertThat(clean.activeApps).isEmpty()
    }

    @Test
    fun `RemoteDesktopApp data class contains all fields`() {
        val app = RemoteDesktopApp(
            packageName = "com.anydesk.anydeskandroid",
            appName = "AnyDesk",
            isRunning = true,
            isScreenSharing = false,
            isTrusted = false
        )
        assertThat(app.packageName).isEqualTo("com.anydesk.anydeskandroid")
        assertThat(app.appName).isEqualTo("AnyDesk")
        assertThat(app.isRunning).isTrue()
        assertThat(app.isScreenSharing).isFalse()
        assertThat(app.isTrusted).isFalse()
    }

    // ── Multiple Remote Desktop Apps ─────────────────────────────────

    @Test
    fun `scan detects multiple running remote desktop apps`() {
        setupInstalledPackage("com.anydesk.anydeskandroid")
        setupInstalledPackage("net.rustdesk.rustdesk")
        setupInstalledPackage("com.google.chromeremotedesktop")
        setupRunningProcesses(
            "com.anydesk.anydeskandroid",
            "net.rustdesk.rustdesk",
            "com.google.chromeremotedesktop"
        )

        val detector = RemoteDesktopDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        assertThat(result.activeApps).hasSize(3)
    }

    // ── Helper Methods ───────────────────────────────────────────────

    @Suppress("DEPRECATION")
    private fun setupInstalledPackage(packageName: String) {
        val packageInfo = PackageInfo().apply {
            this.packageName = packageName
        }
        every {
            packageManager.getPackageInfo(packageName, 0)
        } returns packageInfo
    }

    @Suppress("DEPRECATION")
    private fun setupRunningProcess(packageName: String) {
        setupRunningProcesses(packageName)
    }

    @Suppress("DEPRECATION")
    private fun setupRunningProcesses(vararg packageNames: String) {
        val processes = packageNames.map { pkg ->
            ActivityManager.RunningAppProcessInfo().apply {
                this.pkgList = arrayOf(pkg)
            }
        }
        every { activityManager.runningAppProcesses } returns processes
    }
}
