/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield

/**
 * Configuration specific to the DeviceShield module.
 *
 * Controls the device trust scoring behaviour, signal weights, refresh
 * intervals, and which detection engines are active. The composite
 * Device Trust Score is computed as a weighted sum of individual signal
 * scores, where each signal evaluates a specific device security posture.
 *
 * ## Signal Weights
 *
 * Default weights are calibrated for typical mobile banking applications.
 * Integrators may customise weights via [signalWeights] to match their
 * risk tolerance. All weights must sum to 1.0 (100%).
 *
 * ## Usage
 *
 * ```kotlin
 * val config = DeviceShieldConfig(
 *     scoreRefreshIntervalMs = 600_000L, // 10 minutes
 *     enablePlayIntegrity = true,
 *     signalWeights = mapOf(
 *         DeviceShieldConfig.SIGNAL_ROOT to 0.30,
 *         DeviceShieldConfig.SIGNAL_OS_VERSION to 0.20
 *         // ... remaining weights
 *     )
 * )
 * ```
 *
 * @property scoreRefreshIntervalMs Interval in milliseconds between automatic
 *   trust score refresh cycles. Defaults to 300 000 ms (5 minutes). Must be
 *   at least [MIN_REFRESH_INTERVAL_MS].
 * @property enablePlayIntegrity Whether to integrate with Google Play Integrity
 *   API for server-side device attestation. Defaults to `true`. Requires a
 *   properly configured Google Cloud project.
 * @property signalWeights Map of signal identifiers to their weights in the
 *   composite scoring formula. Weights must be non-negative and sum to 1.0.
 *   If `null`, the [DEFAULT_SIGNAL_WEIGHTS] are used.
 * @property trustedInstallers Set of package installer names considered trusted
 *   beyond the Google Play Store. By default includes Samsung Galaxy Store,
 *   Huawei AppGallery, and Amazon Appstore.
 * @property enableRootDetection Whether root/jailbreak detection is enabled.
 * @property enableOSVersionCheck Whether OS version and security patch
 *   assessment is enabled.
 * @property enableInstallSourceCheck Whether install source verification is
 *   enabled.
 * @property enableScreenLockCheck Whether screen lock posture assessment is
 *   enabled.
 * @property enableDeveloperOptionsCheck Whether developer options and ADB
 *   detection is enabled.
 * @property enableHardwareSecurityCheck Whether hardware security module
 *   (StrongBox/TEE) assessment is enabled.
 * @property enableThreatAppCheck Whether threat app scanning is enabled.
 * @property enableNetworkSecurityCheck Whether network security assessment
 *   is enabled.
 */
data class DeviceShieldConfig(
    val scoreRefreshIntervalMs: Long = DEFAULT_REFRESH_INTERVAL_MS,
    val enablePlayIntegrity: Boolean = true,
    val signalWeights: Map<String, Double>? = null,
    val trustedInstallers: Set<String> = DEFAULT_TRUSTED_INSTALLERS,
    val enableRootDetection: Boolean = true,
    val enableOSVersionCheck: Boolean = true,
    val enableInstallSourceCheck: Boolean = true,
    val enableScreenLockCheck: Boolean = true,
    val enableDeveloperOptionsCheck: Boolean = true,
    val enableHardwareSecurityCheck: Boolean = true,
    val enableThreatAppCheck: Boolean = true,
    val enableNetworkSecurityCheck: Boolean = true
) {

    /**
     * Returns the effective signal weights, using the configured overrides
     * or falling back to the defaults.
     *
     * @return An immutable map of signal name to weight (sums to 1.0).
     */
    fun effectiveWeights(): Map<String, Double> {
        return signalWeights ?: DEFAULT_SIGNAL_WEIGHTS
    }

    init {
        require(scoreRefreshIntervalMs >= MIN_REFRESH_INTERVAL_MS) {
            "scoreRefreshIntervalMs must be at least $MIN_REFRESH_INTERVAL_MS ms, " +
                "was: $scoreRefreshIntervalMs"
        }

        signalWeights?.let { weights ->
            require(weights.values.all { it >= 0.0 }) {
                "All signal weights must be non-negative"
            }
            val sum = weights.values.sum()
            require(sum in 0.99..1.01) {
                "Signal weights must sum to 1.0, was: $sum"
            }
        }
    }

    companion object {
        // Signal identifiers — used as keys in [signalWeights] map
        const val SIGNAL_ROOT = "rootJailbreakScore"
        const val SIGNAL_OS_VERSION = "osVersionScore"
        const val SIGNAL_INSTALL_SOURCE = "appInstallSourceScore"
        const val SIGNAL_SCREEN_LOCK = "screenLockScore"
        const val SIGNAL_DEVELOPER_OPTIONS = "developerOptionsScore"
        const val SIGNAL_HARDWARE_SECURITY = "hardwareSecurityScore"
        const val SIGNAL_THREAT_APP = "knownThreatAppScore"
        const val SIGNAL_NETWORK_SECURITY = "networkSecurityScore"

        /** Default refresh interval: 5 minutes. */
        const val DEFAULT_REFRESH_INTERVAL_MS = 300_000L

        /** Minimum allowed refresh interval: 30 seconds. */
        const val MIN_REFRESH_INTERVAL_MS = 30_000L

        /** Default signal weights calibrated for mobile banking. */
        val DEFAULT_SIGNAL_WEIGHTS: Map<String, Double> = mapOf(
            SIGNAL_ROOT to 0.25,
            SIGNAL_OS_VERSION to 0.15,
            SIGNAL_INSTALL_SOURCE to 0.15,
            SIGNAL_SCREEN_LOCK to 0.10,
            SIGNAL_DEVELOPER_OPTIONS to 0.10,
            SIGNAL_HARDWARE_SECURITY to 0.10,
            SIGNAL_THREAT_APP to 0.10,
            SIGNAL_NETWORK_SECURITY to 0.05
        )

        /** Default set of trusted installer package names. */
        val DEFAULT_TRUSTED_INSTALLERS: Set<String> = setOf(
            "com.android.vending",                   // Google Play Store
            "com.sec.android.app.samsungapps",       // Samsung Galaxy Store
            "com.huawei.appmarket",                  // Huawei AppGallery
            "com.amazon.venezia"                     // Amazon Appstore
        )
    }
}
