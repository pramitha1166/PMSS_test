/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield

/**
 * Configuration specific to the RATShield module.
 *
 * Controls which detection engines are active, scan frequencies,
 * trusted remote desktop packages, and the local RAT signature
 * database version.
 *
 * ## Usage
 *
 * ```kotlin
 * val config = RATShieldConfig(
 *     enableC2Monitoring = true,
 *     c2ScanIntervalMs = 60_000L,
 *     trustedRemoteDesktopPackages = emptySet()
 * )
 * ```
 *
 * @property signatureDbVersion The expected version of the local RAT
 *   signature database. If the bundled database is older, an update
 *   will be requested from the Config Service.
 * @property enableC2Monitoring Whether Command & Control traffic
 *   monitoring is active. When enabled, the module periodically
 *   parses `/proc/net/tcp` and `/proc/net/tcp6` for suspicious
 *   connections.
 * @property c2ScanIntervalMs Interval in milliseconds between C2
 *   traffic scans. Defaults to 60 000 ms (1 minute). Must be at
 *   least [MIN_C2_SCAN_INTERVAL_MS].
 * @property trustedRemoteDesktopPackages Package names of remote
 *   desktop applications that are explicitly trusted by the
 *   integrator. These packages will not trigger a
 *   [ThreatClass.REMOTE_DESKTOP_ACTIVE] event. Empty by default,
 *   meaning all remote desktop apps trigger detection.
 * @property enablePermissionScanning Whether on-install permission
 *   profile scanning is active. When enabled, installed packages
 *   are checked against known RAT permission combinations.
 * @property enableKnownRATDetection Whether known RAT signature
 *   matching is enabled.
 * @property enableAccessibilityGuard Whether RAT-specific
 *   accessibility abuse detection is enabled.
 * @property enableProcessInjectionMonitor Whether process injection
 *   detection is enabled.
 * @property enableRemoteDesktopDetection Whether remote desktop
 *   tool detection is enabled.
 * @property enableDeviceAdminDetection Whether device admin abuse
 *   detection is enabled.
 * @property periodicScanIntervalMs Interval in milliseconds between
 *   full periodic scans. Defaults to 120 000 ms (2 minutes).
 * @property hostAppPackageName Package name of the host bank app.
 *   Used by [DeviceAdminDetector] to distinguish legitimate admin
 *   grants. If `null`, all device admin grants are flagged.
 */
data class RATShieldConfig(
    val signatureDbVersion: Int = 1,
    val enableC2Monitoring: Boolean = true,
    val c2ScanIntervalMs: Long = DEFAULT_C2_SCAN_INTERVAL_MS,
    val trustedRemoteDesktopPackages: Set<String> = emptySet(),
    val enablePermissionScanning: Boolean = true,
    val enableKnownRATDetection: Boolean = true,
    val enableAccessibilityGuard: Boolean = true,
    val enableProcessInjectionMonitor: Boolean = true,
    val enableRemoteDesktopDetection: Boolean = true,
    val enableDeviceAdminDetection: Boolean = true,
    val enableNotificationListenerDetection: Boolean = true,
    val periodicScanIntervalMs: Long = DEFAULT_PERIODIC_SCAN_INTERVAL_MS,
    val hostAppPackageName: String? = null
) {

    init {
        require(c2ScanIntervalMs >= MIN_C2_SCAN_INTERVAL_MS) {
            "c2ScanIntervalMs must be at least $MIN_C2_SCAN_INTERVAL_MS ms, was: $c2ScanIntervalMs"
        }
        require(periodicScanIntervalMs >= MIN_PERIODIC_SCAN_INTERVAL_MS) {
            "periodicScanIntervalMs must be at least $MIN_PERIODIC_SCAN_INTERVAL_MS ms, " +
                "was: $periodicScanIntervalMs"
        }
        require(signatureDbVersion >= 1) {
            "signatureDbVersion must be at least 1, was: $signatureDbVersion"
        }
    }

    companion object {
        /** Default interval between C2 traffic scans (60 seconds). */
        const val DEFAULT_C2_SCAN_INTERVAL_MS = 60_000L

        /** Minimum allowed C2 scan interval (10 seconds). */
        const val MIN_C2_SCAN_INTERVAL_MS = 10_000L

        /** Default interval between full periodic scans (2 minutes). */
        const val DEFAULT_PERIODIC_SCAN_INTERVAL_MS = 120_000L

        /** Minimum allowed periodic scan interval (30 seconds). */
        const val MIN_PERIODIC_SCAN_INTERVAL_MS = 30_000L
    }
}
