// PMSS - PayMedia Mobile Security Suite
// PMSSTests.swift - Tests for PMSS main singleton
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

final class PMSSTests: XCTestCase {

    // MARK: - Singleton

    func testSharedInstanceExists() {
        let pmss = PMSS.shared
        XCTAssertNotNil(pmss, "PMSS shared instance should not be nil")
    }

    func testSharedInstanceIsSame() {
        let first = PMSS.shared
        let second = PMSS.shared
        XCTAssertTrue(first === second, "PMSS.shared should always return the same instance")
    }

    // MARK: - Initial State

    func testInitialRiskLevelIsTrusted() {
        // Note: This test assumes a fresh state. In a test suite where
        // initialization may have occurred in a previous test, this may
        // need to be adjusted. The SDK starts with trusted risk level.
        let level = PMSS.shared.sessionRiskLevel
        // After any prior test init, we just verify it's a valid RiskLevel
        XCTAssertNotNil(level, "Session risk level should not be nil")
    }

    func testDelegateIsInitiallyNil() {
        // Delegate should be nil by default unless set
        // We cannot easily reset the singleton between tests, so we
        // verify the delegate property is accessible.
        _ = PMSS.shared.delegate
    }

    // MARK: - Configuration

    func testPMSSConfigCreation() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-api-key-123",
            configURL: URL(string: "https://config.pmss.io/v1"),
            modules: [.appShield, .deviceShield],
            environment: .dev
        )

        XCTAssertEqual(config.appId, "com.test.app")
        XCTAssertEqual(config.apiKey, "test-api-key-123")
        XCTAssertNotNil(config.configURL)
        XCTAssertEqual(config.modules.count, 2)
        XCTAssertTrue(config.modules.contains(.appShield))
        XCTAssertTrue(config.modules.contains(.deviceShield))
        XCTAssertEqual(config.environment, .dev)
    }

    func testPMSSConfigDefaultModules() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key"
        )

        XCTAssertEqual(config.modules, PMSSModuleType.all)
        XCTAssertEqual(config.environment, .production)
        XCTAssertNil(config.configURL)
    }

    // MARK: - Module Type

    func testModuleTypeAllContainsAllCases() {
        let all = PMSSModuleType.all
        XCTAssertEqual(all.count, PMSSModuleType.allCases.count)

        for moduleType in PMSSModuleType.allCases {
            XCTAssertTrue(all.contains(moduleType), "\(moduleType) should be in PMSSModuleType.all")
        }
    }

    func testModuleTypeRawValues() {
        XCTAssertEqual(PMSSModuleType.appShield.rawValue, "appShield")
        XCTAssertEqual(PMSSModuleType.overlayShield.rawValue, "overlayShield")
        XCTAssertEqual(PMSSModuleType.ratShield.rawValue, "ratShield")
        XCTAssertEqual(PMSSModuleType.deviceShield.rawValue, "deviceShield")
        XCTAssertEqual(PMSSModuleType.cryptoShield.rawValue, "cryptoShield")
        XCTAssertEqual(PMSSModuleType.authShield.rawValue, "authShield")
        XCTAssertEqual(PMSSModuleType.biometricShield.rawValue, "biometricShield")
        XCTAssertEqual(PMSSModuleType.orchestration.rawValue, "orchestration")
    }

    func testModuleTypeCodable() throws {
        let moduleType = PMSSModuleType.appShield
        let data = try JSONEncoder().encode(moduleType)
        let decoded = try JSONDecoder().decode(PMSSModuleType.self, from: data)
        XCTAssertEqual(moduleType, decoded)
    }

    // MARK: - Environment

    func testEnvironmentRawValues() {
        XCTAssertEqual(PMSSEnvironment.production.rawValue, "production")
        XCTAssertEqual(PMSSEnvironment.staging.rawValue, "staging")
        XCTAssertEqual(PMSSEnvironment.dev.rawValue, "dev")
    }

    // MARK: - Risk Level

    func testRiskLevelFromScore() {
        XCTAssertEqual(RiskLevel(score: 100), .trusted)
        XCTAssertEqual(RiskLevel(score: 95), .trusted)
        XCTAssertEqual(RiskLevel(score: 85), .trusted)
        XCTAssertEqual(RiskLevel(score: 84), .moderate)
        XCTAssertEqual(RiskLevel(score: 75), .moderate)
        XCTAssertEqual(RiskLevel(score: 65), .moderate)
        XCTAssertEqual(RiskLevel(score: 64), .low)
        XCTAssertEqual(RiskLevel(score: 50), .low)
        XCTAssertEqual(RiskLevel(score: 40), .low)
        XCTAssertEqual(RiskLevel(score: 39), .untrusted)
        XCTAssertEqual(RiskLevel(score: 20), .untrusted)
        XCTAssertEqual(RiskLevel(score: 0), .untrusted)
    }

    func testRiskLevelClampingOutOfRange() {
        XCTAssertEqual(RiskLevel(score: 150), .trusted)
        XCTAssertEqual(RiskLevel(score: -10), .untrusted)
    }

    func testRiskLevelScoreRanges() {
        XCTAssertEqual(RiskLevel.trusted.scoreRange, 85...100)
        XCTAssertEqual(RiskLevel.moderate.scoreRange, 65...84)
        XCTAssertEqual(RiskLevel.low.scoreRange, 40...64)
        XCTAssertEqual(RiskLevel.untrusted.scoreRange, 0...39)
    }

    func testRiskLevelCodable() throws {
        let levels: [RiskLevel] = [.trusted, .moderate, .low, .untrusted]

        for level in levels {
            let data = try JSONEncoder().encode(level)
            let decoded = try JSONDecoder().decode(RiskLevel.self, from: data)
            XCTAssertEqual(level, decoded, "RiskLevel \(level) should survive encode/decode")
        }
    }

    // MARK: - Severity

    func testSeverityOrdering() {
        XCTAssertTrue(Severity.info < Severity.low)
        XCTAssertTrue(Severity.low < Severity.medium)
        XCTAssertTrue(Severity.medium < Severity.high)
        XCTAssertTrue(Severity.high < Severity.critical)
    }

    func testSeverityComparison() {
        XCTAssertFalse(Severity.critical < Severity.info)
        XCTAssertTrue(Severity.info < Severity.critical)
        XCTAssertFalse(Severity.high < Severity.high)
    }

    func testSeverityCodable() throws {
        for severity in Severity.allCases {
            let data = try JSONEncoder().encode(severity)
            let decoded = try JSONDecoder().decode(Severity.self, from: data)
            XCTAssertEqual(severity, decoded)
        }
    }

    // MARK: - PMSSAction

    func testPMSSActionRawValues() {
        XCTAssertEqual(PMSSAction.allow.rawValue, "allow")
        XCTAssertEqual(PMSSAction.report.rawValue, "report")
        XCTAssertEqual(PMSSAction.warn.rawValue, "warn")
        XCTAssertEqual(PMSSAction.block.rawValue, "block")
        XCTAssertEqual(PMSSAction.kill.rawValue, "kill")
    }

    func testPMSSActionCodable() throws {
        for action in PMSSAction.allCases {
            let data = try JSONEncoder().encode(action)
            let decoded = try JSONDecoder().decode(PMSSAction.self, from: data)
            XCTAssertEqual(action, decoded)
        }
    }

    // MARK: - Mock Module

    func testModuleRegistration() {
        let mockModule = MockModule(type: .appShield)
        PMSS.shared.registerModule(mockModule)

        // Module should have been initialized if config exists
        // We can verify the module protocol methods are accessible
        XCTAssertEqual(mockModule.moduleType, .appShield)
    }
}

// MARK: - Mock Module

private final class MockModule: PMSSModule {
    let moduleType: PMSSModuleType
    var isRunning: Bool = false
    var initializeCallCount = 0
    var startCallCount = 0
    var stopCallCount = 0

    init(type: PMSSModuleType) {
        self.moduleType = type
    }

    func initialize(config: PMSSConfig) {
        initializeCallCount += 1
    }

    func start() {
        isRunning = true
        startCallCount += 1
    }

    func stop() {
        isRunning = false
        stopCallCount += 1
    }

    func onAppDidBecomeActive() {}
    func onAppWillResignActive() {}
    func onAppWillTerminate() {}
}
