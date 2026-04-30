// PMSS - PayMedia Mobile Security Suite
// RATShieldModuleTests.swift - Tests for the RATShield module
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import RATShield
@testable import Core

final class RATShieldModuleTests: XCTestCase {

    // MARK: - Properties

    private var module: RATShieldModule!

    // MARK: - Setup

    override func setUp() async throws {
        try await super.setUp()
        module = RATShieldModule.shared
    }

    override func tearDown() async throws {
        module.stop()
        try await super.tearDown()
    }

    // MARK: - Singleton

    func testSharedInstanceExists() {
        XCTAssertNotNil(RATShieldModule.shared)
    }

    func testSharedInstanceIsSame() {
        let first = RATShieldModule.shared
        let second = RATShieldModule.shared
        XCTAssertTrue(first === second, "shared should return the same instance")
    }

    // MARK: - Module Type

    func testModuleType() {
        XCTAssertEqual(module.moduleType, .ratShield)
    }

    // MARK: - PMSSModule Conformance

    func testConformsToPMSSModule() {
        // Verify the module conforms to PMSSModule protocol
        let pmssModule: PMSSModule = module
        XCTAssertEqual(pmssModule.moduleType, .ratShield)
    }

    // MARK: - Initial State

    func testInitiallyNotRunning() {
        // After tearDown stops the module, it should not be running
        // Note: since we use a singleton, state may persist between tests
        // We rely on tearDown calling stop()
        let running = module.isRunning
        XCTAssertFalse(running, "Module should not be running after stop")
    }

    // MARK: - Initialize

    func testInitializeWithConfig() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        // Should not crash and should prepare subsystems
    }

    // MARK: - Start / Stop

    func testStartSetsRunning() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()

        XCTAssertTrue(module.isRunning, "Module should be running after start")
    }

    func testStopClearsRunning() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.stop()

        XCTAssertFalse(module.isRunning, "Module should not be running after stop")
    }

    func testDoubleStartIsIdempotent() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.start() // Should not crash

        XCTAssertTrue(module.isRunning)
    }

    func testDoubleStopIsIdempotent() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.stop()
        module.stop() // Should not crash

        XCTAssertFalse(module.isRunning)
    }

    // MARK: - Lifecycle Callbacks

    func testOnAppDidBecomeActive() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.onAppDidBecomeActive() // Should not crash
    }

    func testOnAppWillResignActive() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.onAppWillResignActive() // Should not crash
    }

    func testOnAppWillTerminate() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: config)
        module.start()
        module.onAppWillTerminate()

        XCTAssertFalse(module.isRunning, "Module should be stopped after terminate")
    }

    func testOnAppDidBecomeActiveWhenNotRunning() {
        // Should not crash even when not running
        module.onAppDidBecomeActive()
    }

    // MARK: - Configuration

    func testDefaultConfig() {
        let config = module.currentConfig()
        XCTAssertTrue(config.enableC2Monitoring)
        XCTAssertEqual(config.c2ScanInterval, 60)
        XCTAssertTrue(config.enableNetworkAnomalyDetection)
        XCTAssertTrue(config.enableProcessInjectionDetection)
        XCTAssertTrue(config.enableRemoteDesktopDetection)
    }

    func testUpdateConfig() {
        var newConfig = RATShieldConfig()
        newConfig.enableC2Monitoring = false
        newConfig.c2ScanInterval = 120
        newConfig.enableNetworkAnomalyDetection = false

        module.updateConfig(newConfig)

        let current = module.currentConfig()
        XCTAssertFalse(current.enableC2Monitoring)
        XCTAssertEqual(current.c2ScanInterval, 120)
        XCTAssertFalse(current.enableNetworkAnomalyDetection)
        XCTAssertTrue(current.enableProcessInjectionDetection) // Unchanged
        XCTAssertTrue(current.enableRemoteDesktopDetection) // Unchanged

        // Restore default
        module.updateConfig(.default)
    }

    func testUpdateConfigWhileRunning() {
        let sdkConfig = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key",
            modules: [.ratShield],
            environment: .dev
        )

        module.initialize(config: sdkConfig)
        module.start()

        var newConfig = RATShieldConfig()
        newConfig.c2ScanInterval = 30

        module.updateConfig(newConfig) // Should restart periodic scans

        let current = module.currentConfig()
        XCTAssertEqual(current.c2ScanInterval, 30)
        XCTAssertTrue(module.isRunning, "Module should remain running")
    }

    // MARK: - RATShieldConfig

    func testRATShieldConfigDefaults() {
        let config = RATShieldConfig()

        XCTAssertTrue(config.enableC2Monitoring)
        XCTAssertEqual(config.c2ScanInterval, 60)
        XCTAssertTrue(config.enableProcessInjectionDetection)
        XCTAssertEqual(config.processInjectionScanInterval, 120)
        XCTAssertTrue(config.enableRemoteDesktopDetection)
        XCTAssertEqual(config.remoteDesktopScanInterval, 30)
        XCTAssertTrue(config.enableNetworkAnomalyDetection)
        XCTAssertEqual(config.networkAnomalyScanInterval, 60)
        XCTAssertEqual(config.signatureDbVersion, 0)
        XCTAssertEqual(config.maxCachedResults, 50)
    }

    func testRATShieldConfigCustomValues() {
        let config = RATShieldConfig(
            enableC2Monitoring: false,
            c2ScanInterval: 120,
            enableProcessInjectionDetection: false,
            processInjectionScanInterval: 240,
            enableRemoteDesktopDetection: false,
            remoteDesktopScanInterval: 60,
            enableNetworkAnomalyDetection: false,
            networkAnomalyScanInterval: 120,
            signatureDbVersion: 5,
            maxCachedResults: 100
        )

        XCTAssertFalse(config.enableC2Monitoring)
        XCTAssertEqual(config.c2ScanInterval, 120)
        XCTAssertFalse(config.enableProcessInjectionDetection)
        XCTAssertEqual(config.processInjectionScanInterval, 240)
        XCTAssertFalse(config.enableRemoteDesktopDetection)
        XCTAssertEqual(config.remoteDesktopScanInterval, 60)
        XCTAssertFalse(config.enableNetworkAnomalyDetection)
        XCTAssertEqual(config.networkAnomalyScanInterval, 120)
        XCTAssertEqual(config.signatureDbVersion, 5)
        XCTAssertEqual(config.maxCachedResults, 100)
    }

    func testRATShieldConfigMinimumIntervals() {
        let config = RATShieldConfig(
            c2ScanInterval: 1,           // Below minimum of 10
            processInjectionScanInterval: 1, // Below minimum of 10
            remoteDesktopScanInterval: 1,    // Below minimum of 5
            networkAnomalyScanInterval: 1,   // Below minimum of 10
            maxCachedResults: 1              // Below minimum of 10
        )

        XCTAssertEqual(config.c2ScanInterval, 10, "C2 scan interval should be clamped to 10")
        XCTAssertEqual(
            config.processInjectionScanInterval, 10,
            "Injection scan interval should be clamped to 10"
        )
        XCTAssertEqual(
            config.remoteDesktopScanInterval, 5,
            "Remote desktop scan interval should be clamped to 5"
        )
        XCTAssertEqual(
            config.networkAnomalyScanInterval, 10,
            "Anomaly scan interval should be clamped to 10"
        )
        XCTAssertEqual(config.maxCachedResults, 10, "Max cached results should be clamped to 10")
    }

    func testRATShieldConfigEquatable() {
        let config1 = RATShieldConfig()
        let config2 = RATShieldConfig()
        XCTAssertEqual(config1, config2, "Default configs should be equal")

        var config3 = RATShieldConfig()
        config3.enableC2Monitoring = false
        XCTAssertNotEqual(config1, config3, "Modified config should not equal default")
    }

    func testRATShieldConfigCodable() throws {
        let config = RATShieldConfig(
            enableC2Monitoring: false,
            c2ScanInterval: 90,
            signatureDbVersion: 3
        )

        let encoder = JSONEncoder()
        let data = try encoder.encode(config)
        let decoder = JSONDecoder()
        let decoded = try decoder.decode(RATShieldConfig.self, from: data)

        XCTAssertEqual(config, decoded)
    }

    func testRATShieldConfigStaticDefault() {
        let defaultConfig = RATShieldConfig.default
        let freshConfig = RATShieldConfig()
        XCTAssertEqual(defaultConfig, freshConfig)
    }

    // MARK: - Registration with PMSS

    func testModuleCanBeRegisteredWithPMSS() {
        // This tests that the module protocol conformance is correct
        let pmss = PMSS.shared
        pmss.registerModule(module)

        XCTAssertEqual(module.moduleType, .ratShield)
    }
}
