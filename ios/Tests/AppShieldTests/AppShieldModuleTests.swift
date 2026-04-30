// PMSS - PayMedia Mobile Security Suite
// AppShieldModuleTests.swift - Tests for AppShield module
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield
@testable import Core

final class AppShieldModuleTests: XCTestCase {

    private var module: AppShieldModule!

    override func setUp() {
        super.setUp()
        module = AppShieldModule(config: AppShieldConfig(
            pinnedTeamId: nil,
            expectedBundleId: nil,
            enablePeriodicScanning: false,
            scanInterval: 30,
            simulatorAllowedInDebug: true
        ))
    }

    override func tearDown() {
        module.stop()
        module = nil
        super.tearDown()
    }

    // MARK: - Module Type

    func testModuleType() {
        XCTAssertEqual(module.moduleType, .appShield)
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
        // Should not crash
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
        // Should not crash
        module.onAppWillResignActive()
        XCTAssertTrue(module.isRunning)
    }

    // MARK: - PMSSModule Conformance

    func testConformsToModule() {
        let pmssModule: PMSSModule = module
        XCTAssertEqual(pmssModule.moduleType, .appShield)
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
        let defaultModule = AppShieldModule()
        XCTAssertEqual(defaultModule.moduleType, .appShield)
        XCTAssertFalse(defaultModule.isRunning)
    }

    func testCustomConfiguration() {
        let customModule = AppShieldModule(config: AppShieldConfig(
            pinnedTeamId: "ABCDE12345",
            expectedBundleId: "com.example.app",
            enablePeriodicScanning: true,
            scanInterval: 60,
            simulatorAllowedInDebug: false,
            enableFridaDetection: false,
            enableSubstrateDetection: true,
            enableDebuggerDetection: true,
            enableSimulatorDetection: false,
            enableRepackagingDetection: true,
            enableTamperDetection: false
        ))
        XCTAssertEqual(customModule.moduleType, .appShield)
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

    // MARK: - Detection Checks

    func testRunAllDetectionChecks() async {
        // Should complete without crashing
        await module.runAllDetectionChecks()
    }

    func testRunAllDetectionChecksWithDisabledDetectors() async {
        let limitedModule = AppShieldModule(config: AppShieldConfig(
            enableFridaDetection: false,
            enableSubstrateDetection: false,
            enableDebuggerDetection: false,
            enableSimulatorDetection: false,
            enableRepackagingDetection: false,
            enableTamperDetection: false
        ))

        // With all detectors disabled, should complete quickly
        await limitedModule.runAllDetectionChecks()
    }

    // MARK: - Sendable Conformance

    func testSendableConformance() {
        let sendable: any Sendable = module as Any as! any Sendable
        XCTAssertNotNil(sendable)
    }
}

// MARK: - AppShieldConfig Tests

final class AppShieldConfigTests: XCTestCase {

    func testDefaultConfig() {
        let config = AppShieldConfig.default
        XCTAssertNil(config.pinnedTeamId)
        XCTAssertNil(config.expectedBundleId)
        XCTAssertTrue(config.enablePeriodicScanning)
        XCTAssertEqual(config.scanInterval, 30)
        XCTAssertTrue(config.simulatorAllowedInDebug)
        XCTAssertTrue(config.enableFridaDetection)
        XCTAssertTrue(config.enableSubstrateDetection)
        XCTAssertTrue(config.enableDebuggerDetection)
        XCTAssertTrue(config.enableSimulatorDetection)
        XCTAssertTrue(config.enableRepackagingDetection)
        XCTAssertTrue(config.enableTamperDetection)
    }

    func testCustomConfig() {
        let config = AppShieldConfig(
            pinnedTeamId: "TEAM123",
            expectedBundleId: "com.test.app",
            enablePeriodicScanning: false,
            scanInterval: 60,
            simulatorAllowedInDebug: false,
            enableFridaDetection: false,
            enableSubstrateDetection: false,
            enableDebuggerDetection: false,
            enableSimulatorDetection: false,
            enableRepackagingDetection: false,
            enableTamperDetection: false
        )

        XCTAssertEqual(config.pinnedTeamId, "TEAM123")
        XCTAssertEqual(config.expectedBundleId, "com.test.app")
        XCTAssertFalse(config.enablePeriodicScanning)
        XCTAssertEqual(config.scanInterval, 60)
        XCTAssertFalse(config.simulatorAllowedInDebug)
        XCTAssertFalse(config.enableFridaDetection)
        XCTAssertFalse(config.enableSubstrateDetection)
        XCTAssertFalse(config.enableDebuggerDetection)
        XCTAssertFalse(config.enableSimulatorDetection)
        XCTAssertFalse(config.enableRepackagingDetection)
        XCTAssertFalse(config.enableTamperDetection)
    }

    func testScanIntervalMinimum() {
        let config = AppShieldConfig(scanInterval: 1)
        XCTAssertEqual(config.scanInterval, 5, "Scan interval should be clamped to minimum of 5")
    }

    func testScanIntervalNegative() {
        let config = AppShieldConfig(scanInterval: -10)
        XCTAssertEqual(config.scanInterval, 5, "Negative scan interval should be clamped to minimum of 5")
    }

    func testScanIntervalExactMinimum() {
        let config = AppShieldConfig(scanInterval: 5)
        XCTAssertEqual(config.scanInterval, 5)
    }

    func testScanIntervalAboveMinimum() {
        let config = AppShieldConfig(scanInterval: 120)
        XCTAssertEqual(config.scanInterval, 120)
    }

    func testConfigIsSendable() {
        let config: any Sendable = AppShieldConfig.default
        XCTAssertNotNil(config)
    }
}
