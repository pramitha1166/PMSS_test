/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.scoring

import android.content.Context
import lk.paymedia.pmss.core.models.RiskLevel
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.deviceshield.DeviceShieldConfig
import lk.paymedia.pmss.deviceshield.detection.DeveloperOptionsChecker
import lk.paymedia.pmss.deviceshield.detection.DeveloperOptionsResult
import lk.paymedia.pmss.deviceshield.detection.HardwareSecurityChecker
import lk.paymedia.pmss.deviceshield.detection.HardwareSecurityResult
import lk.paymedia.pmss.deviceshield.detection.InstallSourceChecker
import lk.paymedia.pmss.deviceshield.detection.InstallSourceResult
import lk.paymedia.pmss.deviceshield.detection.NetworkSecurityChecker
import lk.paymedia.pmss.deviceshield.detection.NetworkSecurityResult
import lk.paymedia.pmss.deviceshield.detection.OSVersionChecker
import lk.paymedia.pmss.deviceshield.detection.OSVersionResult
import lk.paymedia.pmss.deviceshield.detection.RootDetectionResult
import lk.paymedia.pmss.deviceshield.detection.RootDetector
import lk.paymedia.pmss.deviceshield.detection.ScreenLockChecker
import lk.paymedia.pmss.deviceshield.detection.ScreenLockResult
import lk.paymedia.pmss.deviceshield.detection.ThreatAppChecker
import lk.paymedia.pmss.deviceshield.detection.ThreatAppResult
import kotlin.math.roundToInt

/**
 * Represents a single signal contribution to the composite trust score.
 *
 * @property name The signal identifier (matches [DeviceShieldConfig] signal constants).
 * @property rawScore The raw score from the detector (0-100).
 * @property weight The weight applied to this signal (0.0-1.0).
 * @property weightedScore The weighted contribution to the final score.
 */
data class SignalScore(
    val name: String,
    val rawScore: Int,
    val weight: Double,
    val weightedScore: Double
)

/**
 * Composite result of the device trust scoring.
 *
 * @property overallScore The final composite trust score (0-100).
 * @property riskLevel The [RiskLevel] derived from the overall score.
 * @property signalScores Breakdown of individual signal contributions.
 * @property rootResult Detailed root detection result, or `null` if disabled.
 * @property osVersionResult Detailed OS version result, or `null` if disabled.
 * @property installSourceResult Detailed install source result, or `null` if disabled.
 * @property screenLockResult Detailed screen lock result, or `null` if disabled.
 * @property developerOptionsResult Detailed developer options result, or `null` if disabled.
 * @property hardwareSecurityResult Detailed hardware security result, or `null` if disabled.
 * @property threatAppResult Detailed threat app result, or `null` if disabled.
 * @property networkSecurityResult Detailed network security result, or `null` if disabled.
 * @property timestamp The wall-clock time when this score was computed.
 */
data class DeviceTrustResult(
    val overallScore: Int,
    val riskLevel: RiskLevel,
    val signalScores: List<SignalScore>,
    val rootResult: RootDetectionResult?,
    val osVersionResult: OSVersionResult?,
    val installSourceResult: InstallSourceResult?,
    val screenLockResult: ScreenLockResult?,
    val developerOptionsResult: DeveloperOptionsResult?,
    val hardwareSecurityResult: HardwareSecurityResult?,
    val threatAppResult: ThreatAppResult?,
    val networkSecurityResult: NetworkSecurityResult?,
    val timestamp: Long
)

/**
 * Composite scoring engine that evaluates 8 weighted security signals
 * to produce a Device Trust Score (0-100).
 *
 * ## Signal Weights (defaults)
 *
 * | Signal                  | Weight |
 * |-------------------------|--------|
 * | rootJailbreakScore      | 25%    |
 * | osVersionScore          | 15%    |
 * | appInstallSourceScore   | 15%    |
 * | screenLockScore         | 10%    |
 * | developerOptionsScore   | 10%    |
 * | hardwareSecurityScore   | 10%    |
 * | knownThreatAppScore     | 10%    |
 * | networkSecurityScore    | 5%     |
 *
 * Each signal returns a score from 0 (untrusted) to 100 (fully trusted).
 * The final score is the weighted sum of all enabled signals, normalised
 * to the total weight of enabled signals.
 *
 * ## Risk Level Mapping
 *
 * - **TRUSTED** (85-100): All signals healthy.
 * - **MODERATE** (65-84): Minor concerns present.
 * - **LOW** (40-64): Significant concerns requiring attention.
 * - **UNTRUSTED** (0-39): Critical issues detected.
 *
 * ## Thread Safety
 *
 * This class delegates to stateless detectors and is safe to call
 * from any thread. However, callers should avoid concurrent invocations
 * of [computeScore] from multiple threads to prevent redundant CPU work.
 *
 * @param config The DeviceShield configuration with weights and toggles.
 * @param rootDetector The root detection engine.
 * @param osVersionChecker The OS version checker.
 * @param installSourceChecker The install source checker.
 * @param screenLockChecker The screen lock checker.
 * @param developerOptionsChecker The developer options checker.
 * @param hardwareSecurityChecker The hardware security checker.
 * @param threatAppChecker The threat app scanner.
 * @param networkSecurityChecker The network security checker.
 */
class DeviceTrustScorer(
    private val config: DeviceShieldConfig,
    private val rootDetector: RootDetector = RootDetector(),
    private val osVersionChecker: OSVersionChecker = OSVersionChecker(),
    private val installSourceChecker: InstallSourceChecker = InstallSourceChecker(),
    private val screenLockChecker: ScreenLockChecker = ScreenLockChecker(),
    private val developerOptionsChecker: DeveloperOptionsChecker = DeveloperOptionsChecker(),
    private val hardwareSecurityChecker: HardwareSecurityChecker = HardwareSecurityChecker(),
    private val threatAppChecker: ThreatAppChecker = ThreatAppChecker(),
    private val networkSecurityChecker: NetworkSecurityChecker = NetworkSecurityChecker()
) {

    /**
     * Computes the composite Device Trust Score by evaluating all enabled
     * security signals and applying their configured weights.
     *
     * Disabled signals are excluded from both the numerator and the
     * denominator, so the result always reflects only the active signals
     * normalised to a 0-100 range.
     *
     * @param context The application [Context] for system queries.
     * @return A [DeviceTrustResult] containing the overall score, risk level,
     *   individual signal breakdowns, and detailed detection results.
     */
    fun computeScore(context: Context): DeviceTrustResult {
        val weights = config.effectiveWeights()
        val signalScores = mutableListOf<SignalScore>()

        // Collect individual results
        var rootResult: RootDetectionResult? = null
        var osVersionResult: OSVersionResult? = null
        var installSourceResult: InstallSourceResult? = null
        var screenLockResult: ScreenLockResult? = null
        var developerOptionsResult: DeveloperOptionsResult? = null
        var hardwareSecurityResult: HardwareSecurityResult? = null
        var threatAppResult: ThreatAppResult? = null
        var networkSecurityResult: NetworkSecurityResult? = null

        // 1. Root/Jailbreak detection
        if (config.enableRootDetection) {
            rootResult = rootDetector.detect(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_ROOT,
                rootResult.score,
                weights
            )
        }

        // 2. OS version check
        if (config.enableOSVersionCheck) {
            osVersionResult = osVersionChecker.check()
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_OS_VERSION,
                osVersionResult.score,
                weights
            )
        }

        // 3. Install source check
        if (config.enableInstallSourceCheck) {
            installSourceResult = installSourceChecker.check(
                context,
                config.trustedInstallers
            )
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_INSTALL_SOURCE,
                installSourceResult.score,
                weights
            )
        }

        // 4. Screen lock check
        if (config.enableScreenLockCheck) {
            screenLockResult = screenLockChecker.check(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_SCREEN_LOCK,
                screenLockResult.score,
                weights
            )
        }

        // 5. Developer options check
        if (config.enableDeveloperOptionsCheck) {
            developerOptionsResult = developerOptionsChecker.check(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_DEVELOPER_OPTIONS,
                developerOptionsResult.score,
                weights
            )
        }

        // 6. Hardware security check
        if (config.enableHardwareSecurityCheck) {
            hardwareSecurityResult = hardwareSecurityChecker.check(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_HARDWARE_SECURITY,
                hardwareSecurityResult.score,
                weights
            )
        }

        // 7. Threat app check
        if (config.enableThreatAppCheck) {
            threatAppResult = threatAppChecker.check(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_THREAT_APP,
                threatAppResult.score,
                weights
            )
        }

        // 8. Network security check
        if (config.enableNetworkSecurityCheck) {
            networkSecurityResult = networkSecurityChecker.check(context)
            addSignalScore(
                signalScores,
                DeviceShieldConfig.SIGNAL_NETWORK_SECURITY,
                networkSecurityResult.score,
                weights
            )
        }

        // Compute weighted sum normalised to active signals
        val overallScore = computeWeightedScore(signalScores)
        val riskLevel = RiskLevel.fromScore(overallScore)

        PMSSLogger.i(
            TAG,
            "Device trust score computed: $overallScore ($riskLevel), " +
                "signals=${signalScores.size}"
        )

        return DeviceTrustResult(
            overallScore = overallScore,
            riskLevel = riskLevel,
            signalScores = signalScores.toList(),
            rootResult = rootResult,
            osVersionResult = osVersionResult,
            installSourceResult = installSourceResult,
            screenLockResult = screenLockResult,
            developerOptionsResult = developerOptionsResult,
            hardwareSecurityResult = hardwareSecurityResult,
            threatAppResult = threatAppResult,
            networkSecurityResult = networkSecurityResult,
            timestamp = System.currentTimeMillis()
        )
    }

    /**
     * Adds a signal score entry if the signal has a configured weight.
     */
    private fun addSignalScore(
        scores: MutableList<SignalScore>,
        signalName: String,
        rawScore: Int,
        weights: Map<String, Double>
    ) {
        val weight = weights[signalName] ?: return
        val weightedScore = rawScore * weight
        scores.add(
            SignalScore(
                name = signalName,
                rawScore = rawScore,
                weight = weight,
                weightedScore = weightedScore
            )
        )
    }

    /**
     * Computes the overall score as a weighted sum normalised by the
     * total weight of active (scored) signals.
     *
     * If all signals are disabled (empty list), returns a default
     * score of 50 (unknown trust).
     */
    private fun computeWeightedScore(signalScores: List<SignalScore>): Int {
        if (signalScores.isEmpty()) {
            return DEFAULT_UNKNOWN_SCORE
        }

        val totalWeight = signalScores.sumOf { it.weight }
        if (totalWeight <= 0.0) {
            return DEFAULT_UNKNOWN_SCORE
        }

        val weightedSum = signalScores.sumOf { it.weightedScore }
        val normalised = weightedSum / totalWeight

        return normalised.roundToInt().coerceIn(0, 100)
    }

    companion object {
        private const val TAG = "DeviceTrustScorer"

        /** Default score when no signals are available. */
        private const val DEFAULT_UNKNOWN_SCORE = 50
    }
}
