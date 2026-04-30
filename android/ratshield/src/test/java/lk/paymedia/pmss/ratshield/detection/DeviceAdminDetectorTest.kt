/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [DeviceAdminDetector].
 *
 * Tests verify detection of suspicious device administrator grants,
 * exclusion of the host app and trusted MDM providers, and
 * uninstall-prevention detection.
 */
class DeviceAdminDetectorTest {

    private lateinit var context: Context
    private lateinit var dpm: DevicePolicyManager
    private lateinit var packageManager: PackageManager

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        dpm = mockk(relaxed = true)
        packageManager = mockk(relaxed = true)

        every { context.getSystemService(Context.DEVICE_POLICY_SERVICE) } returns dpm
        every { context.packageManager } returns packageManager
        every { context.packageName } returns "com.test.bankapp"
    }

    // ── No Active Admins ─────────────────────────────────────────────

    @Test
    fun `scan returns CLEAN when no active admins`() {
        every { dpm.activeAdmins } returns emptyList()

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
        assertThat(result.suspiciousAdmins).isEmpty()
    }

    @Test
    fun `scan returns CLEAN when activeAdmins is null`() {
        every { dpm.activeAdmins } returns null

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    // ── Host App Exclusion ───────────────────────────────────────────

    @Test
    fun `scan excludes host app device admin`() {
        val hostAdmin = mockComponentName("com.mybank.app", "com.mybank.app.AdminReceiver")
        every { dpm.activeAdmins } returns listOf(hostAdmin)
        every { dpm.isAdminActive(hostAdmin) } returns true

        val detector = DeviceAdminDetector(hostAppPackageName = "com.mybank.app")
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    @Test
    fun `scan excludes current app device admin`() {
        val selfAdmin = mockComponentName("com.test.bankapp", "com.test.bankapp.AdminReceiver")
        every { dpm.activeAdmins } returns listOf(selfAdmin)
        every { dpm.isAdminActive(selfAdmin) } returns true

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    // ── Trusted MDM Exclusion ────────────────────────────────────────

    @Test
    fun `scan excludes Google system admin`() {
        val googleAdmin = mockComponentName(
            "com.google.android.gms",
            "com.google.android.gms.DeviceAdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(googleAdmin)
        every { dpm.isAdminActive(googleAdmin) } returns true

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    @Test
    fun `scan excludes Microsoft Intune admin`() {
        val intuneAdmin = mockComponentName(
            "com.microsoft.intune",
            "com.microsoft.intune.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(intuneAdmin)
        every { dpm.isAdminActive(intuneAdmin) } returns true

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    @Test
    fun `scan excludes Samsung system admin`() {
        val samsungAdmin = mockComponentName(
            "com.samsung.android.mdm",
            "com.samsung.android.mdm.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(samsungAdmin)
        every { dpm.isAdminActive(samsungAdmin) } returns true

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    // ── Suspicious Admin Detection ───────────────────────────────────

    @Test
    fun `scan flags unknown third-party device admin`() {
        val suspiciousAdmin = mockComponentName(
            "com.suspicious.app",
            "com.suspicious.app.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(suspiciousAdmin)
        every { dpm.isAdminActive(suspiciousAdmin) } returns true
        setupPackagePermissions("com.suspicious.app", emptyArray())

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        assertThat(result.suspiciousAdmins).hasSize(1)
        assertThat(result.suspiciousAdmins[0].packageName).isEqualTo("com.suspicious.app")
    }

    @Test
    fun `scan flags admin with camera and microphone permissions`() {
        val spyAdmin = mockComponentName(
            "com.spy.admin",
            "com.spy.admin.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(spyAdmin)
        every { dpm.isAdminActive(spyAdmin) } returns true
        setupPackagePermissions(
            "com.spy.admin",
            arrayOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO"
            )
        )

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()

        val admin = result.suspiciousAdmins[0]
        assertThat(admin.reasons).isNotEmpty()
        assertThat(admin.reasons.any { it.contains("camera") }).isTrue()
    }

    @Test
    fun `scan flags admin with SMS permissions`() {
        val smsAdmin = mockComponentName(
            "com.sms.spy",
            "com.sms.spy.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(smsAdmin)
        every { dpm.isAdminActive(smsAdmin) } returns true
        setupPackagePermissions(
            "com.sms.spy",
            arrayOf("android.permission.RECEIVE_SMS", "android.permission.READ_SMS")
        )

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        assertThat(result.suspiciousAdmins[0].reasons.any { it.contains("SMS") }).isTrue()
    }

    // ── Prevents Uninstall ───────────────────────────────────────────

    @Test
    fun `scan detects admin that prevents uninstall`() {
        val persistentAdmin = mockComponentName(
            "com.persistent.malware",
            "com.persistent.malware.AdminReceiver"
        )
        every { dpm.activeAdmins } returns listOf(persistentAdmin)
        every { dpm.isAdminActive(persistentAdmin) } returns true
        setupPackagePermissions("com.persistent.malware", emptyArray())

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        assertThat(result.suspiciousAdmins[0].preventsUninstall).isTrue()
    }

    // ── Multiple Admins ──────────────────────────────────────────────

    @Test
    fun `scan handles mix of trusted and suspicious admins`() {
        val googleAdmin = mockComponentName(
            "com.google.android.gms",
            "com.google.android.gms.AdminReceiver"
        )
        val suspiciousAdmin = mockComponentName(
            "com.malware.rat",
            "com.malware.rat.AdminReceiver"
        )

        every { dpm.activeAdmins } returns listOf(googleAdmin, suspiciousAdmin)
        every { dpm.isAdminActive(any()) } returns true
        setupPackagePermissions("com.malware.rat", emptyArray())

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isTrue()
        // Only the suspicious one should be flagged
        assertThat(result.suspiciousAdmins).hasSize(1)
        assertThat(result.suspiciousAdmins[0].packageName).isEqualTo("com.malware.rat")
    }

    // ── Result Structure ─────────────────────────────────────────────

    @Test
    fun `CLEAN result has correct defaults`() {
        val clean = DeviceAdminDetectionResult.CLEAN
        assertThat(clean.detected).isFalse()
        assertThat(clean.suspiciousAdmins).isEmpty()
    }

    @Test
    fun `SuspiciousDeviceAdmin contains all fields`() {
        val admin = SuspiciousDeviceAdmin(
            componentName = "com.test/com.test.Receiver",
            packageName = "com.test",
            reasons = listOf("Unknown admin"),
            preventsUninstall = true
        )
        assertThat(admin.componentName).isEqualTo("com.test/com.test.Receiver")
        assertThat(admin.packageName).isEqualTo("com.test")
        assertThat(admin.reasons).hasSize(1)
        assertThat(admin.preventsUninstall).isTrue()
    }

    // ── DevicePolicyManager Not Available ────────────────────────────

    @Test
    fun `scan returns CLEAN when DPM service not available`() {
        every { context.getSystemService(Context.DEVICE_POLICY_SERVICE) } returns null

        val detector = DeviceAdminDetector()
        val result = detector.scan(context)
        assertThat(result.detected).isFalse()
    }

    // ── Helper Methods ───────────────────────────────────────────────

    private fun mockComponentName(pkg: String, cls: String): ComponentName {
        return mockk<ComponentName> {
            every { packageName } returns pkg
            every { flattenToString() } returns "$pkg/$cls"
        }
    }

    @Suppress("DEPRECATION")
    private fun setupPackagePermissions(
        packageName: String,
        permissions: Array<String>
    ) {
        val packageInfo = PackageInfo().apply {
            this.packageName = packageName
            this.requestedPermissions = permissions
        }
        every {
            packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
        } returns packageInfo
    }
}
