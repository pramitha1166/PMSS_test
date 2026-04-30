/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.scoring

import android.content.Context
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import lk.paymedia.pmss.core.models.RiskLevel
import lk.paymedia.pmss.deviceshield.DeviceShieldConfig
import lk.paymedia.pmss.deviceshield.detection.DeveloperOptionsChecker
import lk.paymedia.pmss.deviceshield.detection.DeveloperOptionsResult
import lk.paymedia.pmss.deviceshield.detection.HardwareSecurityChecker
import lk.paymedia.pmss.deviceshield.detection.HardwareSecurityResult
import lk.paymedia.pmss.deviceshield.detection.InstallSourceChecker
import lk.paymedia.pmss.deviceshield.detection.InstallSourceResult
import lk.paymedia.pmss.deviceshield.detection.NetworkSecurityChecker
import lk.paymedia.pmss.deviceshield.detection.NetworkSecurityResult
import lk.paymedia.pmss.deviceshield.detection.NetworkType
import lk.paymedia.pmss.deviceshield.detection.OSVersionChecker
import lk.paymedia.pmss.deviceshield.detection.OSVersionResult
import lk.paymedia.pmss.deviceshield.detection.RootDetectionResult
import lk.paymedia.pmss.deviceshield.detection.RootDetector
import lk.paymedia.pmss.deviceshield.detection.ScreenLockChecker
import lk.paymedia.pmss.deviceshield.detection.ScreenLockResult
import lk.paymedia.pmss.deviceshield.detection.ThreatAppChecker
import lk.paymedia.pmss.deviceshield.detection.ThreatAppResult
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [DeviceTrustScorer].
 *
 * Verifies that the composite scoring engine correctly applies weights
 * to individual signal scores and produces the expected overall score
 * and risk level.
 */
class DeviceTrustScorerTest {

    private lateinit var context: Context
    private lateinit var rootDetector: RootDetector
    private lateinit var osVersionChecker: OSVersionChecker
    private lateinit var installSourceChecker: InstallSourceChecker
    private lateinit var screenLockChecker: ScreenLockChecker
    private lateinit var developerOptionsChecker: DeveloperOptionsChecker
    private lateinit var hardwareSecurityChecker: HardwareSecurityChecker
    private lateinit var threatAppChecker: ThreatAppChecker
    private lateinit var networkSecurityChecker: NetworkSecurityChecker

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        rootDetector = mockk()
        osVersionChecker = mockk()
        installSourceChecker = mockk()
        screenLockChecker = mockk()
        developerOptionsChecker = mockk()
        hardwareSecurityChecker = mockk()
        threatAppChecker = mockk()
        networkSecurityChecker = mockk()
    }

    @Test
    fun `all signals perfect returns score 100 and TRUSTED risk level`() {
        mockAllSignals(
            rootScore = 100,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 100
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        assertThat(result.overallScore).isEqualTo(100)
        assertThat(result.riskLevel).isEqualTo(RiskLevel.TRUSTED)
        assertThat(result.signalScores).hasSize(8)
    }

    @Test
    fun `all signals zero returns score 0 and UNTRUSTED risk level`() {
        mockAllSignals(
            rootScore = 0,
            osScore = 0,
            installScore = 0,
            screenLockScore = 0,
            devOptionsScore = 0,
            hwSecurityScore = 0,
            threatAppScore = 0,
            networkScore = 0
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        assertThat(result.overallScore).isEqualTo(0)
        assertThat(result.riskLevel).isEqualTo(RiskLevel.UNTRUSTED)
    }

    @Test
    fun `weighted scoring applies correct weights`() {
        // Root=0 (weight 0.25), all others=100
        // Expected: (0*0.25 + 100*0.15 + 100*0.15 + 100*0.10 + 100*0.10 + 100*0.10 + 100*0.10 + 100*0.05) / 1.0
        //         = 0 + 15 + 15 + 10 + 10 + 10 + 10 + 5 = 75
        mockAllSignals(
            rootScore = 0,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 100
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        assertThat(result.overallScore).isEqualTo(75)
        assertThat(result.riskLevel).isEqualTo(RiskLevel.MODERATE)
    }

    @Test
    fun `root detection has highest weight impact`() {
        // Root detection score 0 (weight 25%) should reduce total more than
        // network security score 0 (weight 5%)
        mockAllSignals(
            rootScore = 0,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 100
        )
        val scorer1 = createScorer()
        val result1 = scorer1.computeScore(context)

        mockAllSignals(
            rootScore = 100,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 0
        )
        val scorer2 = createScorer()
        val result2 = scorer2.computeScore(context)

        // Root=0 should produce a lower overall score than network=0
        assertThat(result1.overallScore).isLessThan(result2.overallScore)
    }

    @Test
    fun `disabled signals are excluded from computation`() {
        val config = DeviceShieldConfig(
            enableRootDetection = false,
            enableOSVersionCheck = false,
            enableInstallSourceCheck = false,
            enableScreenLockCheck = false,
            enableDeveloperOptionsCheck = false,
            enableHardwareSecurityCheck = false,
            enableThreatAppCheck = false,
            enableNetworkSecurityCheck = true
        )

        every { networkSecurityChecker.check(any()) } returns NetworkSecurityResult(
            score = 80,
            networkType = NetworkType.WIFI,
            isVpnActive = false,
            isOpenWifi = false,
            connectionDetail = "encrypted_wifi"
        )

        val scorer = DeviceTrustScorer(
            config = config,
            rootDetector = rootDetector,
            osVersionChecker = osVersionChecker,
            installSourceChecker = installSourceChecker,
            screenLockChecker = screenLockChecker,
            developerOptionsChecker = developerOptionsChecker,
            hardwareSecurityChecker = hardwareSecurityChecker,
            threatAppChecker = threatAppChecker,
            networkSecurityChecker = networkSecurityChecker
        )
        val result = scorer.computeScore(context)

        // Only network signal should be active, score normalised to its value
        assertThat(result.overallScore).isEqualTo(80)
        assertThat(result.signalScores).hasSize(1)
        assertThat(result.signalScores[0].name).isEqualTo(DeviceShieldConfig.SIGNAL_NETWORK_SECURITY)
    }

    @Test
    fun `all signals disabled returns default score 50`() {
        val config = DeviceShieldConfig(
            enableRootDetection = false,
            enableOSVersionCheck = false,
            enableInstallSourceCheck = false,
            enableScreenLockCheck = false,
            enableDeveloperOptionsCheck = false,
            enableHardwareSecurityCheck = false,
            enableThreatAppCheck = false,
            enableNetworkSecurityCheck = false
        )

        val scorer = DeviceTrustScorer(
            config = config,
            rootDetector = rootDetector,
            osVersionChecker = osVersionChecker,
            installSourceChecker = installSourceChecker,
            screenLockChecker = screenLockChecker,
            developerOptionsChecker = developerOptionsChecker,
            hardwareSecurityChecker = hardwareSecurityChecker,
            threatAppChecker = threatAppChecker,
            networkSecurityChecker = networkSecurityChecker
        )
        val result = scorer.computeScore(context)

        assertThat(result.overallScore).isEqualTo(50)
        assertThat(result.signalScores).isEmpty()
    }

    @Test
    fun `custom weights are applied correctly`() {
        val customWeights = mapOf(
            DeviceShieldConfig.SIGNAL_ROOT to 0.50,
            DeviceShieldConfig.SIGNAL_OS_VERSION to 0.10,
            DeviceShieldConfig.SIGNAL_INSTALL_SOURCE to 0.10,
            DeviceShieldConfig.SIGNAL_SCREEN_LOCK to 0.05,
            DeviceShieldConfig.SIGNAL_DEVELOPER_OPTIONS to 0.05,
            DeviceShieldConfig.SIGNAL_HARDWARE_SECURITY to 0.05,
            DeviceShieldConfig.SIGNAL_THREAT_APP to 0.10,
            DeviceShieldConfig.SIGNAL_NETWORK_SECURITY to 0.05
        )

        val config = DeviceShieldConfig(signalWeights = customWeights)

        mockAllSignals(
            rootScore = 0,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 100
        )

        val scorer = DeviceTrustScorer(
            config = config,
            rootDetector = rootDetector,
            osVersionChecker = osVersionChecker,
            installSourceChecker = installSourceChecker,
            screenLockChecker = screenLockChecker,
            developerOptionsChecker = developerOptionsChecker,
            hardwareSecurityChecker = hardwareSecurityChecker,
            threatAppChecker = threatAppChecker,
            networkSecurityChecker = networkSecurityChecker
        )

        val result = scorer.computeScore(context)

        // Root=0 at weight 0.50 means loss of 50 points
        // Expected: 0*0.50 + 100*0.10 + 100*0.10 + 100*0.05 + 100*0.05 + 100*0.05 + 100*0.10 + 100*0.05 = 50
        assertThat(result.overallScore).isEqualTo(50)
    }

    @Test
    fun `moderate risk scenario with mixed signals`() {
        // Rooted but otherwise decent device
        mockAllSignals(
            rootScore = 25,     // Rooted (some signals detected)
            osScore = 70,       // Slightly outdated
            installScore = 100, // Play Store
            screenLockScore = 70,  // PIN only
            devOptionsScore = 50,  // Dev options on
            hwSecurityScore = 70,  // TEE available
            threatAppScore = 100,  // No threats
            networkScore = 80     // Encrypted WiFi
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        // Expected: 25*0.25 + 70*0.15 + 100*0.15 + 70*0.10 + 50*0.10 + 70*0.10 + 100*0.10 + 80*0.05
        //         = 6.25 + 10.5 + 15.0 + 7.0 + 5.0 + 7.0 + 10.0 + 4.0 = 64.75 -> 65
        assertThat(result.overallScore).isIn(64..66)
        assertThat(result.riskLevel).isIn(listOf(RiskLevel.LOW, RiskLevel.MODERATE))
    }

    @Test
    fun `result contains all detection result details`() {
        mockAllSignals(
            rootScore = 100,
            osScore = 100,
            installScore = 100,
            screenLockScore = 100,
            devOptionsScore = 100,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 100
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        assertThat(result.rootResult).isNotNull()
        assertThat(result.osVersionResult).isNotNull()
        assertThat(result.installSourceResult).isNotNull()
        assertThat(result.screenLockResult).isNotNull()
        assertThat(result.developerOptionsResult).isNotNull()
        assertThat(result.hardwareSecurityResult).isNotNull()
        assertThat(result.threatAppResult).isNotNull()
        assertThat(result.networkSecurityResult).isNotNull()
        assertThat(result.timestamp).isGreaterThan(0)
    }

    @Test
    fun `signal scores contain correct weight information`() {
        mockAllSignals(
            rootScore = 80,
            osScore = 60,
            installScore = 100,
            screenLockScore = 70,
            devOptionsScore = 50,
            hwSecurityScore = 100,
            threatAppScore = 100,
            networkScore = 80
        )

        val scorer = createScorer()
        val result = scorer.computeScore(context)

        val rootSignal = result.signalScores.find {
            it.name == DeviceShieldConfig.SIGNAL_ROOT
        }
        assertThat(rootSignal).isNotNull()
        assertThat(rootSignal!!.rawScore).isEqualTo(80)
        assertThat(rootSignal.weight).isWithin(0.001).of(0.25)
        assertThat(rootSignal.weightedScore).isWithin(0.001).of(20.0)

        val networkSignal = result.signalScores.find {
            it.name == DeviceShieldConfig.SIGNAL_NETWORK_SECURITY
        }
        assertThat(networkSignal).isNotNull()
        assertThat(networkSignal!!.rawScore).isEqualTo(80)
        assertThat(networkSignal.weight).isWithin(0.001).of(0.05)
        assertThat(networkSignal.weightedScore).isWithin(0.001).of(4.0)
    }

    // ─── Helpers ───────────────────────────────────────────────────

    private fun createScorer(): DeviceTrustScorer {
        return DeviceTrustScorer(
            config = DeviceShieldConfig(),
            rootDetector = rootDetector,
            osVersionChecker = osVersionChecker,
            installSourceChecker = installSourceChecker,
            screenLockChecker = screenLockChecker,
            developerOptionsChecker = developerOptionsChecker,
            hardwareSecurityChecker = hardwareSecurityChecker,
            threatAppChecker = threatAppChecker,
            networkSecurityChecker = networkSecurityChecker
        )
    }

    private fun mockAllSignals(
        rootScore: Int,
        osScore: Int,
        installScore: Int,
        screenLockScore: Int,
        devOptionsScore: Int,
        hwSecurityScore: Int,
        threatAppScore: Int,
        networkScore: Int
    ) {
        every { rootDetector.detect(any()) } returns RootDetectionResult(
            score = rootScore,
            isRooted = rootScore < 50,
            confidence = if (rootScore < 50) 0.8 else 0.0,
            detectedSignals = if (rootScore < 50) listOf("test_signal") else emptyList()
        )

        every { osVersionChecker.check() } returns OSVersionResult(
            score = osScore,
            sdkInt = 35,
            securityPatchLevel = "2025-06-01",
            osAgeBracket = "current",
            patchAgeMonths = 0
        )

        every { installSourceChecker.check(any(), any()) } returns InstallSourceResult(
            score = installScore,
            installerPackage = "com.android.vending",
            sourceCategory = "google_play_store"
        )

        every { screenLockChecker.check(any()) } returns ScreenLockResult(
            score = screenLockScore,
            isDeviceSecure = screenLockScore > 0,
            isBiometricAvailable = screenLockScore >= 100,
            lockType = when {
                screenLockScore >= 100 -> "biometric_and_credential"
                screenLockScore > 0 -> "credential_only"
                else -> "none"
            }
        )

        every { developerOptionsChecker.check(any()) } returns DeveloperOptionsResult(
            score = devOptionsScore,
            isDeveloperOptionsEnabled = devOptionsScore < 100,
            isAdbEnabled = devOptionsScore <= 20,
            isMockLocationEnabled = false
        )

        every { hardwareSecurityChecker.check(any()) } returns HardwareSecurityResult(
            score = hwSecurityScore,
            hasStrongBox = hwSecurityScore >= 100,
            hasHardwareKeystore = hwSecurityScore >= 70,
            securityLevel = when {
                hwSecurityScore >= 100 -> "strongbox"
                hwSecurityScore >= 70 -> "hardware_backed_tee"
                else -> "software_only"
            }
        )

        every { threatAppChecker.check(any()) } returns ThreatAppResult(
            score = threatAppScore,
            detectedThreatApps = emptyList(),
            suspiciousAppCount = 0,
            malwareAppCount = if (threatAppScore == 0) 1 else 0
        )

        every { networkSecurityChecker.check(any()) } returns NetworkSecurityResult(
            score = networkScore,
            networkType = NetworkType.WIFI,
            isVpnActive = false,
            isOpenWifi = networkScore < 50,
            connectionDetail = if (networkScore >= 80) "encrypted_wifi" else "open_wifi_no_vpn"
        )
    }
}
