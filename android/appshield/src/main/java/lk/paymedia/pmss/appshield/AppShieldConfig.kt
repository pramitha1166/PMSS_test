/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

/**
 * Configuration specific to the AppShield module.
 *
 * Controls which detection engines are active, scanning intervals,
 * and threshold values for heuristic-based detectors (e.g. emulator
 * detection).
 *
 * ## Usage
 *
 * ```kotlin
 * val config = AppShieldConfig(
 *     pinnedCertHash = "a1b2c3d4...",
 *     enablePeriodicScanning = true,
 *     scanIntervalMs = 30_000L,
 *     emulatorDetectionThreshold = 4
 * )
 * ```
 *
 * @property pinnedCertHash SHA-256 hash of the expected APK signing certificate.
 *   Used by [detection.RepackagingDetector] to verify the app has not been
 *   re-signed. An empty string disables the check.
 * @property enablePeriodicScanning Whether background periodic scanning is
 *   enabled. When `true`, detection checks run on a timer. When `false`,
 *   checks only run on [AppShieldModule.initialize] and [AppShieldModule.onResume].
 * @property scanIntervalMs Interval in milliseconds between periodic scans.
 *   Defaults to 30 000 ms (30 seconds). Ignored when [enablePeriodicScanning]
 *   is `false`.
 * @property emulatorDetectionThreshold Minimum number of emulator signals
 *   that must trigger before the device is flagged as an emulator.
 *   A higher value reduces false positives on unusual real hardware.
 *   Defaults to 4.
 * @property enableFridaDetection Whether Frida detection is enabled.
 * @property enableXposedDetection Whether Xposed/LSPosed detection is enabled.
 * @property enableDebuggerDetection Whether debugger detection is enabled.
 * @property enableEmulatorDetection Whether emulator detection is enabled.
 * @property enableRepackagingDetection Whether repackaging detection is enabled.
 * @property enableTamperDetection Whether binary tamper detection is enabled.
 * @property enableVirtualSpaceDetection Whether virtual space / dual app detection
 *   is enabled. When `true`, detects if the app is running inside a cloned or
 *   virtual environment (Parallel Space, Dual Space, VMOS, etc.).
 * @property expectedPackageName The expected package name of the host app.
 *   Used by [detection.RepackagingDetector]. If `null`, the check uses the
 *   current app's package name (no validation against a pinned value).
 * @property expectedDexHash SHA-256 hash of the expected classes.dex file.
 *   Used by [detection.TamperDetector]. An empty string disables the check.
 * @property expectedApkHash SHA-256 hash of the expected APK file.
 *   Used by [detection.TamperDetector]. An empty string disables the check.
 */
data class AppShieldConfig(
    val pinnedCertHash: String = "",
    val enablePeriodicScanning: Boolean = true,
    val scanIntervalMs: Long = DEFAULT_SCAN_INTERVAL_MS,
    val emulatorDetectionThreshold: Int = DEFAULT_EMULATOR_THRESHOLD,
    val enableFridaDetection: Boolean = true,
    val enableXposedDetection: Boolean = true,
    val enableDebuggerDetection: Boolean = true,
    val enableEmulatorDetection: Boolean = true,
    val enableRepackagingDetection: Boolean = true,
    val enableTamperDetection: Boolean = true,
    val enableVirtualSpaceDetection: Boolean = true,
    val expectedPackageName: String? = null,
    val expectedDexHash: String = "",
    val expectedApkHash: String = ""
) {

    init {
        require(scanIntervalMs >= MIN_SCAN_INTERVAL_MS) {
            "scanIntervalMs must be at least $MIN_SCAN_INTERVAL_MS ms, was: $scanIntervalMs"
        }
        require(emulatorDetectionThreshold in 1..MAX_EMULATOR_THRESHOLD) {
            "emulatorDetectionThreshold must be between 1 and $MAX_EMULATOR_THRESHOLD, " +
                "was: $emulatorDetectionThreshold"
        }
    }

    companion object {
        /** Default interval between periodic detection scans (30 seconds). */
        const val DEFAULT_SCAN_INTERVAL_MS = 30_000L

        /** Minimum allowed scan interval (5 seconds). */
        const val MIN_SCAN_INTERVAL_MS = 5_000L

        /** Default emulator detection threshold. */
        const val DEFAULT_EMULATOR_THRESHOLD = 4

        /** Maximum emulator detection threshold. */
        const val MAX_EMULATOR_THRESHOLD = 15
    }
}
