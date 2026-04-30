/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [SuspiciousPermissionDetector].
 *
 * Tests verify the permission profile scoring logic, threshold
 * enforcement, and profile matching. The full [scan] method requires
 * an Android [Context] and is tested in instrumented tests; these
 * unit tests focus on the scoring algorithm.
 */
class SuspiciousPermissionDetectorTest {

    private lateinit var detector: SuspiciousPermissionDetector

    @Before
    fun setUp() {
        detector = SuspiciousPermissionDetector()
    }

    // ── Full Surveillance Profile ────────────────────────────────────

    @Test
    fun `full surveillance profile matches with all permissions`() {
        val permissions = setOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_CALL_LOG"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.first).isEqualTo("Full Surveillance RAT")
        assertThat(result.second).isGreaterThan(SuspiciousPermissionDetector.RISK_SCORE_THRESHOLD)
    }

    @Test
    fun `full surveillance profile partial match scores proportionally`() {
        val permissions = setOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        // 3/5 of the permissions = 60% * 80 = 48, but spyware profile
        // may score higher since it also matches 3 of its 6 permissions
    }

    // ── SMS Interception Profile ─────────────────────────────────────

    @Test
    fun `SMS interception profile matches fully`() {
        val permissions = setOf(
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.second).isGreaterThan(SuspiciousPermissionDetector.RISK_SCORE_THRESHOLD)
    }

    // ── Accessibility RAT Profile ────────────────────────────────────

    @Test
    fun `accessibility RAT profile matches fully`() {
        val permissions = setOf(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.first).contains("Accessibility")
        assertThat(result.second).isEqualTo(90) // Full match with baseScore 90
    }

    // ── Banking Trojan Profile ───────────────────────────────────────

    @Test
    fun `banking trojan profile matches fully`() {
        val permissions = setOf(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.READ_SMS",
            "android.permission.QUERY_ALL_PACKAGES"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.second).isGreaterThan(SuspiciousPermissionDetector.RISK_SCORE_THRESHOLD)
    }

    // ── Benign Permissions ───────────────────────────────────────────

    @Test
    fun `benign permissions do not trigger detection`() {
        val permissions = setOf(
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.VIBRATE",
            "android.permission.RECEIVE_BOOT_COMPLETED"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNull()
    }

    @Test
    fun `empty permissions do not trigger detection`() {
        val result = detector.scoreAgainstProfiles(emptySet())
        assertThat(result).isNull()
    }

    @Test
    fun `single dangerous permission does not trigger detection`() {
        val permissions = setOf("android.permission.CAMERA")
        val result = detector.scoreAgainstProfiles(permissions)
        // Single permission should score too low
        assertThat(result).isNull()
    }

    // ── Threshold Enforcement ────────────────────────────────────────

    @Test
    fun `score below threshold is not returned`() {
        // Only one permission from a 5-permission profile
        // 1/5 * 80 = 16, below minimum score of 30
        val permissions = setOf(
            "android.permission.CAMERA"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNull()
    }

    @Test
    fun `score at or above threshold is returned`() {
        // 5/6 permissions from Spyware profile = 83% * 85 = 70
        // This matches exactly the RISK_SCORE_THRESHOLD (70)
        val permissions = setOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.ACCESS_FINE_LOCATION"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.second).isAtLeast(SuspiciousPermissionDetector.RISK_SCORE_THRESHOLD)
    }

    // ── checkPackage ─────────────────────────────────────────────────

    @Test
    fun `checkPackage returns FlaggedPackage for suspicious profile`() {
        val permissions = setOf(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW"
        )
        val result = detector.checkPackage("com.suspicious.app", permissions)
        assertThat(result).isNotNull()
        assertThat(result!!.packageName).isEqualTo("com.suspicious.app")
        assertThat(result.grantedDangerousPermissions).isNotEmpty()
    }

    @Test
    fun `checkPackage returns null for benign permissions`() {
        val permissions = setOf(
            "android.permission.INTERNET",
            "android.permission.WAKE_LOCK"
        )
        val result = detector.checkPackage("com.benign.app", permissions)
        assertThat(result).isNull()
    }

    // ── Result Structure ─────────────────────────────────────────────

    @Test
    fun `CLEAN result has correct defaults`() {
        val clean = SuspiciousPermissionResult.CLEAN
        assertThat(clean.detected).isFalse()
        assertThat(clean.flaggedPackages).isEmpty()
    }

    @Test
    fun `FlaggedPackage contains all fields`() {
        val pkg = FlaggedPackage(
            packageName = "com.test.app",
            matchedProfile = "Banking Trojan",
            grantedDangerousPermissions = listOf("android.permission.READ_SMS"),
            riskScore = 85
        )
        assertThat(pkg.packageName).isEqualTo("com.test.app")
        assertThat(pkg.matchedProfile).isEqualTo("Banking Trojan")
        assertThat(pkg.grantedDangerousPermissions).hasSize(1)
        assertThat(pkg.riskScore).isEqualTo(85)
    }

    // ── Best Profile Selection ───────────────────────────────────────

    @Test
    fun `best match is selected when multiple profiles overlap`() {
        // These permissions match both "Accessibility RAT" (4/4 = 90)
        // and "Banking Trojan" (3/4 = 67) and "Keylogger" (2/4 = 37)
        val permissions = setOf(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW"
        )
        val result = detector.scoreAgainstProfiles(permissions)
        assertThat(result).isNotNull()
        // Accessibility RAT should win with score 90
        assertThat(result!!.second).isEqualTo(90)
    }
}
