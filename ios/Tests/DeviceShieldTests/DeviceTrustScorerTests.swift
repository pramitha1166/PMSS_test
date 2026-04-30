// PMSS - PayMedia Mobile Security Suite
// DeviceTrustScorerTests.swift - Tests for DeviceTrustScorer
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import DeviceShield
@testable import Core

final class DeviceTrustScorerTests: XCTestCase {

    // MARK: - Default Weights

    func testDefaultWeightsExistence() {
        let weights = DeviceShieldConfig.defaultWeights
        XCTAssertEqual(weights.count, 8, "Should have 8 default signal weights")
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.jailbreak])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.osVersion])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.appInstallSource])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.screenLock])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.developerMode])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.hardwareSecurity])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.knownThreat])
        XCTAssertNotNil(weights[DeviceShieldConfig.SignalKey.networkSecurity])
    }

    func testDefaultWeightsSumToOne() {
        let weights = DeviceShieldConfig.defaultWeights
        let sum = weights.values.reduce(0.0, +)
        XCTAssertEqual(sum, 1.0, accuracy: 0.001, "Default weights should sum to 1.0")
    }

    // MARK: - Score Computation

    func testComputeScoreReturnsValidRange() async {
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        XCTAssertGreaterThanOrEqual(score.overallScore, 0, "Score should be >= 0")
        XCTAssertLessThanOrEqual(score.overallScore, 100, "Score should be <= 100")
    }

    func testComputeScoreBreakdownContainsAllSignals() async {
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.jailbreak])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.osVersion])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.appInstallSource])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.screenLock])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.developerMode])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.hardwareSecurity])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.knownThreat])
        XCTAssertNotNil(score.breakdown[DeviceShieldConfig.SignalKey.networkSecurity])
    }

    func testDeveloperModeAlways100OnIOS() async {
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        let developerModeSignal = score.breakdown[DeviceShieldConfig.SignalKey.developerMode]
        XCTAssertNotNil(developerModeSignal)
        XCTAssertEqual(developerModeSignal?.score, 100, "Developer mode score should always be 100 on iOS")
        XCTAssertEqual(developerModeSignal?.details, "Not applicable on iOS")
    }

    func testComputeScoreTimestampIsRecent() async {
        let before = Date()
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()
        let after = Date()

        XCTAssertGreaterThanOrEqual(score.timestamp, before)
        XCTAssertLessThanOrEqual(score.timestamp, after)
    }

    func testComputeScoreRiskLevelMatchesScore() async {
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        let expectedRiskLevel = RiskLevel(score: score.overallScore)
        XCTAssertEqual(score.riskLevel, expectedRiskLevel)
    }

    // MARK: - Disabled Checks

    func testDisabledChecksUseDefaultScores() async {
        let config = DeviceShieldConfig(
            enableJailbreakDetection: false,
            enableOSVersionCheck: false,
            enableInstallSourceCheck: false,
            enableScreenLockCheck: false,
            enableSecureEnclaveCheck: false,
            enableNetworkSecurityCheck: false,
            enableThreatIndicatorCheck: false
        )
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        // With all checks disabled, all signals should be 100
        XCTAssertEqual(score.overallScore, 100, "Score should be 100 when all checks are disabled")
    }

    // MARK: - Custom Weights

    func testCustomWeightsAreUsed() async {
        let customWeights: [String: Double] = [
            DeviceShieldConfig.SignalKey.jailbreak: 0.50,
            DeviceShieldConfig.SignalKey.osVersion: 0.10,
            DeviceShieldConfig.SignalKey.appInstallSource: 0.10,
            DeviceShieldConfig.SignalKey.screenLock: 0.05,
            DeviceShieldConfig.SignalKey.developerMode: 0.05,
            DeviceShieldConfig.SignalKey.hardwareSecurity: 0.05,
            DeviceShieldConfig.SignalKey.knownThreat: 0.10,
            DeviceShieldConfig.SignalKey.networkSecurity: 0.05
        ]

        let config = DeviceShieldConfig(signalWeights: customWeights)
        XCTAssertEqual(config.effectiveWeights, customWeights)

        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        let jailbreakWeight = score.breakdown[DeviceShieldConfig.SignalKey.jailbreak]?.weight
        XCTAssertEqual(jailbreakWeight, 0.50, accuracy: 0.001)
    }

    // MARK: - Signal Score

    func testSignalScoreWeightedScore() {
        let signal = SignalScore(score: 80, weight: 0.25, details: "Test")
        XCTAssertEqual(signal.weightedScore, 20.0, accuracy: 0.001)
    }

    func testSignalScoreZeroWeight() {
        let signal = SignalScore(score: 100, weight: 0.0, details: "Test")
        XCTAssertEqual(signal.weightedScore, 0.0, accuracy: 0.001)
    }

    func testSignalScoreFullWeight() {
        let signal = SignalScore(score: 50, weight: 1.0, details: "Test")
        XCTAssertEqual(signal.weightedScore, 50.0, accuracy: 0.001)
    }

    // MARK: - Individual Results Populated

    func testAllIndividualResultsArePopulated() async {
        let config = DeviceShieldConfig.default
        let scorer = DeviceTrustScorer(config: config)
        let score = await scorer.computeScore()

        // Verify all individual result properties are accessible
        XCTAssertGreaterThanOrEqual(score.jailbreakResult.score, 0)
        XCTAssertLessThanOrEqual(score.jailbreakResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.osVersionResult.score, 0)
        XCTAssertLessThanOrEqual(score.osVersionResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.installSourceResult.score, 0)
        XCTAssertLessThanOrEqual(score.installSourceResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.screenLockResult.score, 0)
        XCTAssertLessThanOrEqual(score.screenLockResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.secureEnclaveResult.score, 0)
        XCTAssertLessThanOrEqual(score.secureEnclaveResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.threatIndicatorResult.score, 0)
        XCTAssertLessThanOrEqual(score.threatIndicatorResult.score, 100)

        XCTAssertGreaterThanOrEqual(score.networkSecurityResult.score, 0)
        XCTAssertLessThanOrEqual(score.networkSecurityResult.score, 100)
    }
}
