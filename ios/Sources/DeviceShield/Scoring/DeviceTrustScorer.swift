// PMSS - PayMedia Mobile Security Suite
// DeviceTrustScorer.swift - Composite device trust scoring engine
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Computes a composite Device Trust Score from multiple weighted signals.
///
/// Each signal produces a sub-score from 0 to 100. The final trust score
/// is the weighted sum of all signal scores, mapped to a ``RiskLevel``.
///
/// ## Signal Weights (defaults)
///
/// | Signal              | Weight |
/// |---------------------|--------|
/// | Jailbreak           | 25%    |
/// | OS Version          | 15%    |
/// | App Install Source  | 15%    |
/// | Screen Lock         | 10%    |
/// | Developer Mode      | 10%    |
/// | Hardware Security   | 10%    |
/// | Known Threats       | 10%    |
/// | Network Security    |  5%    |
///
/// Developer Mode is not applicable on iOS and defaults to a score of 100.
///
/// ## Thread Safety
///
/// `DeviceTrustScorer` is implemented as an actor for serialized access.
public actor DeviceTrustScorer {

    // MARK: - Dependencies

    private let jailbreakDetector: JailbreakDetector
    private let osVersionChecker: OSVersionChecker
    private let installSourceChecker: InstallSourceChecker
    private let screenLockChecker: ScreenLockChecker
    private let secureEnclaveChecker: SecureEnclaveChecker
    private let threatIndicatorChecker: ThreatIndicatorChecker
    private let networkSecurityChecker: NetworkSecurityChecker
    private let config: DeviceShieldConfig

    // MARK: - Initialization

    /// Creates a new trust scorer with the specified detectors and configuration.
    ///
    /// - Parameters:
    ///   - jailbreakDetector: Jailbreak detection component.
    ///   - osVersionChecker: OS version assessment component.
    ///   - installSourceChecker: Install source verification component.
    ///   - screenLockChecker: Screen lock detection component.
    ///   - secureEnclaveChecker: Secure Enclave verification component.
    ///   - threatIndicatorChecker: Threat indicator assessment component.
    ///   - networkSecurityChecker: Network security assessment component.
    ///   - config: DeviceShield configuration with weights and toggles.
    public init(
        jailbreakDetector: JailbreakDetector = JailbreakDetector(),
        osVersionChecker: OSVersionChecker = OSVersionChecker(),
        installSourceChecker: InstallSourceChecker = InstallSourceChecker(),
        screenLockChecker: ScreenLockChecker = ScreenLockChecker(),
        secureEnclaveChecker: SecureEnclaveChecker = SecureEnclaveChecker(),
        threatIndicatorChecker: ThreatIndicatorChecker = ThreatIndicatorChecker(),
        networkSecurityChecker: NetworkSecurityChecker = NetworkSecurityChecker(),
        config: DeviceShieldConfig = .default
    ) {
        self.jailbreakDetector = jailbreakDetector
        self.osVersionChecker = osVersionChecker
        self.installSourceChecker = installSourceChecker
        self.screenLockChecker = screenLockChecker
        self.secureEnclaveChecker = secureEnclaveChecker
        self.threatIndicatorChecker = threatIndicatorChecker
        self.networkSecurityChecker = networkSecurityChecker
        self.config = config
    }

    // MARK: - Scoring

    /// Computes the composite Device Trust Score by evaluating all enabled signals.
    ///
    /// Each enabled signal is evaluated and weighted according to the configuration.
    /// Disabled signals use a default score of 100 and their weight is redistributed
    /// proportionally among enabled signals.
    ///
    /// - Returns: A ``DeviceTrustScore`` with the composite score, breakdown, and risk level.
    public func computeScore() async -> DeviceTrustScore {
        let weights = config.effectiveWeights

        // Evaluate each signal
        var breakdown: [String: SignalScore] = [:]

        // 1. Jailbreak
        let jailbreakResult: JailbreakDetectionResult
        if config.enableJailbreakDetection {
            jailbreakResult = jailbreakDetector.detect()
        } else {
            jailbreakResult = JailbreakDetectionResult(isJailbroken: false, confidence: 0.0, signals: [], score: 100)
        }
        let jailbreakWeight = weights[DeviceShieldConfig.SignalKey.jailbreak] ?? 0.25
        breakdown[DeviceShieldConfig.SignalKey.jailbreak] = SignalScore(
            score: jailbreakResult.score,
            weight: jailbreakWeight,
            details: jailbreakResult.isJailbroken
                ? "Jailbreak detected (confidence: \(String(format: "%.0f%%", jailbreakResult.confidence * 100)))"
                : "No jailbreak indicators found"
        )

        // 2. OS Version
        let osVersionResult: OSVersionResult
        if config.enableOSVersionCheck {
            osVersionResult = osVersionChecker.check()
        } else {
            osVersionResult = OSVersionResult(score: 100, currentVersion: ProcessInfo.processInfo.operatingSystemVersion, details: "Check disabled")
        }
        let osVersionWeight = weights[DeviceShieldConfig.SignalKey.osVersion] ?? 0.15
        breakdown[DeviceShieldConfig.SignalKey.osVersion] = SignalScore(
            score: osVersionResult.score,
            weight: osVersionWeight,
            details: osVersionResult.details
        )

        // 3. App Install Source
        let installSourceResult: InstallSourceResult
        if config.enableInstallSourceCheck {
            installSourceResult = installSourceChecker.check()
        } else {
            installSourceResult = InstallSourceResult(score: 100, source: .appStore, details: "Check disabled")
        }
        let installSourceWeight = weights[DeviceShieldConfig.SignalKey.appInstallSource] ?? 0.15
        breakdown[DeviceShieldConfig.SignalKey.appInstallSource] = SignalScore(
            score: installSourceResult.score,
            weight: installSourceWeight,
            details: installSourceResult.details
        )

        // 4. Screen Lock
        let screenLockResult: ScreenLockResult
        if config.enableScreenLockCheck {
            screenLockResult = screenLockChecker.check()
        } else {
            screenLockResult = ScreenLockResult(score: 100, hasBiometric: true, hasPasscode: true, details: "Check disabled")
        }
        let screenLockWeight = weights[DeviceShieldConfig.SignalKey.screenLock] ?? 0.10
        breakdown[DeviceShieldConfig.SignalKey.screenLock] = SignalScore(
            score: screenLockResult.score,
            weight: screenLockWeight,
            details: screenLockResult.details
        )

        // 5. Developer Mode (not applicable on iOS - always 100)
        let developerModeWeight = weights[DeviceShieldConfig.SignalKey.developerMode] ?? 0.10
        breakdown[DeviceShieldConfig.SignalKey.developerMode] = SignalScore(
            score: 100,
            weight: developerModeWeight,
            details: "Not applicable on iOS"
        )

        // 6. Hardware Security (Secure Enclave)
        let secureEnclaveResult: SecureEnclaveResult
        if config.enableSecureEnclaveCheck {
            secureEnclaveResult = secureEnclaveChecker.check()
        } else {
            secureEnclaveResult = SecureEnclaveResult(score: 100, isAvailable: true, details: "Check disabled")
        }
        let hardwareSecurityWeight = weights[DeviceShieldConfig.SignalKey.hardwareSecurity] ?? 0.10
        breakdown[DeviceShieldConfig.SignalKey.hardwareSecurity] = SignalScore(
            score: secureEnclaveResult.score,
            weight: hardwareSecurityWeight,
            details: secureEnclaveResult.details
        )

        // 7. Known Threats
        let threatIndicatorResult: ThreatIndicatorResult
        if config.enableThreatIndicatorCheck {
            threatIndicatorResult = threatIndicatorChecker.check(jailbreakResult: jailbreakResult)
        } else {
            threatIndicatorResult = ThreatIndicatorResult(score: 100, threats: [], details: "Check disabled")
        }
        let knownThreatWeight = weights[DeviceShieldConfig.SignalKey.knownThreat] ?? 0.10
        breakdown[DeviceShieldConfig.SignalKey.knownThreat] = SignalScore(
            score: threatIndicatorResult.score,
            weight: knownThreatWeight,
            details: threatIndicatorResult.details
        )

        // 8. Network Security
        let networkSecurityResult: NetworkSecurityResult
        if config.enableNetworkSecurityCheck {
            networkSecurityResult = await networkSecurityChecker.check()
        } else {
            networkSecurityResult = NetworkSecurityResult(score: 100, connectionType: .cellular, vpnActive: false, details: "Check disabled")
        }
        let networkSecurityWeight = weights[DeviceShieldConfig.SignalKey.networkSecurity] ?? 0.05
        breakdown[DeviceShieldConfig.SignalKey.networkSecurity] = SignalScore(
            score: networkSecurityResult.score,
            weight: networkSecurityWeight,
            details: networkSecurityResult.details
        )

        // Compute weighted composite score
        var totalWeightedScore: Double = 0.0
        var totalWeight: Double = 0.0

        for (_, signalScore) in breakdown {
            totalWeightedScore += Double(signalScore.score) * signalScore.weight
            totalWeight += signalScore.weight
        }

        // Normalize if weights do not sum to 1.0
        let compositeScore: Int
        if totalWeight > 0 {
            compositeScore = min(100, max(0, Int(round(totalWeightedScore / totalWeight))))
        } else {
            compositeScore = 100
        }

        let riskLevel = RiskLevel(score: compositeScore)

        PMSSLogger.shared.debug(
            "Device Trust Score computed: \(compositeScore) (\(riskLevel))",
            module: "DeviceShield"
        )

        return DeviceTrustScore(
            overallScore: compositeScore,
            riskLevel: riskLevel,
            breakdown: breakdown,
            timestamp: Date(),
            jailbreakResult: jailbreakResult,
            osVersionResult: osVersionResult,
            installSourceResult: installSourceResult,
            screenLockResult: screenLockResult,
            secureEnclaveResult: secureEnclaveResult,
            threatIndicatorResult: threatIndicatorResult,
            networkSecurityResult: networkSecurityResult
        )
    }
}

// MARK: - Device Trust Score

/// The composite device trust assessment produced by ``DeviceTrustScorer``.
///
/// Contains the overall score, risk level, per-signal breakdown, and
/// individual detection results for detailed inspection.
public struct DeviceTrustScore: Sendable {

    /// The composite trust score from 0 (untrusted) to 100 (fully trusted).
    public let overallScore: Int

    /// The risk level derived from ``overallScore``.
    public let riskLevel: RiskLevel

    /// Per-signal score breakdown keyed by signal identifier.
    public let breakdown: [String: SignalScore]

    /// Timestamp when this score was computed.
    public let timestamp: Date

    /// Detailed jailbreak detection result.
    public let jailbreakResult: JailbreakDetectionResult

    /// Detailed OS version assessment result.
    public let osVersionResult: OSVersionResult

    /// Detailed install source verification result.
    public let installSourceResult: InstallSourceResult

    /// Detailed screen lock detection result.
    public let screenLockResult: ScreenLockResult

    /// Detailed Secure Enclave verification result.
    public let secureEnclaveResult: SecureEnclaveResult

    /// Detailed threat indicator assessment result.
    public let threatIndicatorResult: ThreatIndicatorResult

    /// Detailed network security assessment result.
    public let networkSecurityResult: NetworkSecurityResult
}

// MARK: - Signal Score

/// A single signal's contribution to the composite trust score.
public struct SignalScore: Sendable {

    /// The raw score for this signal (0-100).
    public let score: Int

    /// The weight applied to this signal in the composite calculation.
    public let weight: Double

    /// Human-readable description of the signal assessment.
    public let details: String

    /// The weighted contribution of this signal: `score * weight`.
    public var weightedScore: Double {
        Double(score) * weight
    }
}
