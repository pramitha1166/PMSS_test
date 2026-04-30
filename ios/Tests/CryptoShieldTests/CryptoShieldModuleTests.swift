// PMSS - PayMedia Mobile Security Suite
// CryptoShieldModuleTests.swift - Tests for CryptoShield module
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import CryptoShield
@testable import Core

final class CryptoShieldModuleTests: XCTestCase {

    private var module: CryptoShieldModule!

    override func setUp() {
        super.setUp()
        module = CryptoShieldModule(config: CryptoShieldConfig(
            enableMemoryProtection: false,
            enablePeriodicScanning: false
        ))
    }

    override func tearDown() {
        module.stop()
        module = nil
        super.tearDown()
    }

    // MARK: - Module Type

    func testModuleType() {
        XCTAssertEqual(module.moduleType, .cryptoShield)
    }

    // MARK: - Lifecycle

    func testInitialState() {
        XCTAssertFalse(module.isRunning)
    }

    func testStartSetsIsRunning() {
        module.start()
        XCTAssertTrue(module.isRunning)
    }

    func testStopClearsIsRunning() {
        module.start()
        XCTAssertTrue(module.isRunning)

        module.stop()
        XCTAssertFalse(module.isRunning)
    }

    func testDoubleStartIsIdempotent() {
        module.start()
        module.start()
        XCTAssertTrue(module.isRunning)
    }

    func testStopBeforeStartIsSafe() {
        module.stop()
        XCTAssertFalse(module.isRunning)
    }

    func testOnAppWillTerminateStopsModule() {
        module.start()
        XCTAssertTrue(module.isRunning)

        module.onAppWillTerminate()
        XCTAssertFalse(module.isRunning)
    }

    func testOnAppDidBecomeActiveWhenNotRunning() {
        // Should not crash when not running
        module.onAppDidBecomeActive()
    }

    func testOnAppWillResignActiveWhenRunning() {
        module.start()
        module.onAppWillResignActive()
        XCTAssertTrue(module.isRunning)
    }

    // MARK: - PMSSModule Conformance

    func testConformsToModule() {
        let pmssModule: PMSSModule = module
        XCTAssertEqual(pmssModule.moduleType, .cryptoShield)
    }

    func testInitializeWithConfig() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-api-key"
        )
        // Should not crash
        module.initialize(config: config)
    }

    // MARK: - Configuration

    func testDefaultConfiguration() {
        let defaultModule = CryptoShieldModule()
        XCTAssertEqual(defaultModule.moduleType, .cryptoShield)
        XCTAssertFalse(defaultModule.isRunning)
    }

    func testCustomConfiguration() {
        let customModule = CryptoShieldModule(config: CryptoShieldConfig(
            minimumTLSVersion: .v1_2,
            enableATSValidation: false,
            enableTLSEnforcement: true,
            pinnedDomains: [
                PinnedDomain(
                    hostname: "test.paymedia.lk",
                    spkiHashes: ["testHash"],
                    includeSubdomains: true
                )
            ],
            enableCertificatePinning: true,
            enableSecureChannel: false,
            replayWindowSeconds: 60,
            maxNonceCacheSize: 5000,
            enableSecureStorage: true,
            enableSecureDatabase: false,
            enableMemoryProtection: false,
            clipboardClearDelay: 30,
            enablePeriodicScanning: false,
            scanInterval: 120
        ))
        XCTAssertEqual(customModule.moduleType, .cryptoShield)
    }

    // MARK: - Subsystem Accessors

    func testTLSEnforcerAccessor() {
        XCTAssertNotNil(module.tlsEnforcerInstance)
    }

    func testCertPinManagerAccessor() {
        XCTAssertNotNil(module.certPinManagerInstance)
    }

    func testMemoryProtectorAccessor() {
        XCTAssertNotNil(module.memoryProtectorInstance)
    }

    // MARK: - Secure Session

    func testCreateSecureSession() {
        let session = module.createSecureSession()
        XCTAssertNotNil(session)
    }

    func testCreateSecureSessionWithConfig() {
        let config = URLSessionConfiguration.ephemeral
        let session = module.createSecureSession(configuration: config)
        XCTAssertNotNil(session)
    }

    // MARK: - Detection Checks

    func testRunAllDetectionChecks() async {
        module.initialize(config: PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key"
        ))

        // Should complete without crashing
        await module.runAllDetectionChecks()
    }

    func testRunAllDetectionChecksWithDisabledFeatures() async {
        let limitedModule = CryptoShieldModule(config: CryptoShieldConfig(
            enableATSValidation: false,
            enableTLSEnforcement: false,
            enableCertificatePinning: false,
            enableSecureChannel: false,
            enableSecureStorage: false,
            enableSecureDatabase: false,
            enableMemoryProtection: false,
            enablePeriodicScanning: false
        ))

        limitedModule.initialize(config: PMSSConfig(
            appId: "com.test.app",
            apiKey: "test-key"
        ))

        // With all features disabled, should complete quickly
        await limitedModule.runAllDetectionChecks()
    }

    // MARK: - Thread Safety

    func testConcurrentStartStop() async {
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<20 {
                group.addTask { [module] in
                    if i % 2 == 0 {
                        module!.start()
                    } else {
                        module!.stop()
                    }
                }
            }
        }
        // Should not crash due to race conditions
    }

    func testConcurrentIsRunningAccess() async {
        module.start()

        await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<20 {
                group.addTask { [module] in
                    module!.isRunning
                }
            }

            for await _ in group {
                // Just consume results; verifying no crash
            }
        }
    }

    // MARK: - Sendable Conformance

    func testSendableConformance() {
        let sendable: any Sendable = module as Any as! any Sendable
        XCTAssertNotNil(sendable)
    }
}

// MARK: - CryptoShieldConfig Tests

final class CryptoShieldConfigTests: XCTestCase {

    func testDefaultConfig() {
        let config = CryptoShieldConfig.default
        XCTAssertEqual(config.minimumTLSVersion, .v1_3)
        XCTAssertTrue(config.enableATSValidation)
        XCTAssertTrue(config.enableTLSEnforcement)
        XCTAssertTrue(config.pinnedDomains.isEmpty)
        XCTAssertTrue(config.enableCertificatePinning)
        XCTAssertTrue(config.enableSecureChannel)
        XCTAssertEqual(config.replayWindowSeconds, 30)
        XCTAssertEqual(config.maxNonceCacheSize, 10_000)
        XCTAssertTrue(config.enableSecureStorage)
        XCTAssertTrue(config.enableSecureDatabase)
        XCTAssertTrue(config.enableMemoryProtection)
        XCTAssertEqual(config.clipboardClearDelay, 60)
        XCTAssertTrue(config.enablePeriodicScanning)
        XCTAssertEqual(config.scanInterval, 60)
    }

    func testCustomConfig() {
        let config = CryptoShieldConfig(
            minimumTLSVersion: .v1_2,
            enableATSValidation: false,
            enableTLSEnforcement: false,
            pinnedDomains: [
                PinnedDomain(hostname: "test.com", spkiHashes: ["hash1"])
            ],
            enableCertificatePinning: false,
            enableSecureChannel: false,
            replayWindowSeconds: 60,
            maxNonceCacheSize: 5000,
            enableSecureStorage: false,
            enableSecureDatabase: false,
            enableMemoryProtection: false,
            clipboardClearDelay: 30,
            enablePeriodicScanning: false,
            scanInterval: 120
        )

        XCTAssertEqual(config.minimumTLSVersion, .v1_2)
        XCTAssertFalse(config.enableATSValidation)
        XCTAssertFalse(config.enableTLSEnforcement)
        XCTAssertEqual(config.pinnedDomains.count, 1)
        XCTAssertFalse(config.enableCertificatePinning)
        XCTAssertFalse(config.enableSecureChannel)
        XCTAssertEqual(config.replayWindowSeconds, 60)
        XCTAssertEqual(config.maxNonceCacheSize, 5000)
        XCTAssertFalse(config.enableSecureStorage)
        XCTAssertFalse(config.enableSecureDatabase)
        XCTAssertFalse(config.enableMemoryProtection)
        XCTAssertEqual(config.clipboardClearDelay, 30)
        XCTAssertFalse(config.enablePeriodicScanning)
        XCTAssertEqual(config.scanInterval, 120)
    }

    func testScanIntervalMinimum() {
        let config = CryptoShieldConfig(scanInterval: 1)
        XCTAssertEqual(config.scanInterval, 10, "Scan interval should be clamped to minimum of 10")
    }

    func testScanIntervalNegative() {
        let config = CryptoShieldConfig(scanInterval: -10)
        XCTAssertEqual(config.scanInterval, 10, "Negative scan interval should be clamped to minimum of 10")
    }

    func testReplayWindowMinimum() {
        let config = CryptoShieldConfig(replayWindowSeconds: 1)
        XCTAssertEqual(config.replayWindowSeconds, 5, "Replay window should be clamped to minimum of 5")
    }

    func testMaxNonceCacheSizeMinimum() {
        let config = CryptoShieldConfig(maxNonceCacheSize: 10)
        XCTAssertEqual(config.maxNonceCacheSize, 100, "Max nonce cache size should be clamped to minimum of 100")
    }

    func testClipboardClearDelayMinimum() {
        let config = CryptoShieldConfig(clipboardClearDelay: 1)
        XCTAssertEqual(config.clipboardClearDelay, 5, "Clipboard clear delay should be clamped to minimum of 5")
    }

    func testConfigIsSendable() {
        let config: any Sendable = CryptoShieldConfig.default
        XCTAssertNotNil(config)
    }
}
