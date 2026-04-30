// PMSS - PayMedia Mobile Security Suite
// OverlayShieldModuleTests.swift - OverlayShield module integration tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import OverlayShield
@testable import Core

final class OverlayShieldModuleTests: XCTestCase {

    // MARK: - Properties

    private var module: OverlayShieldModule!

    // MARK: - Setup / Teardown

    override func setUp() {
        super.setUp()
        module = OverlayShieldModule.shared
        module.stop() // Ensure clean state
    }

    override func tearDown() {
        module.stop()
        super.tearDown()
    }

    // MARK: - Module Identity Tests

    func testModuleType() {
        XCTAssertEqual(module.moduleType, .overlayShield)
    }

    func testSingletonIdentity() {
        let instance1 = OverlayShieldModule.shared
        let instance2 = OverlayShieldModule.shared
        XCTAssertTrue(instance1 === instance2, "Shared should return the same instance")
    }

    // MARK: - Lifecycle Tests

    func testInitialState() {
        XCTAssertFalse(module.isRunning, "Module should not be running initially")
    }

    func testInitialize() {
        let config = PMSSConfig(
            appId: "com.test.overlayshield",
            apiKey: "test-api-key"
        )
        module.initialize(config: config)
        // Initialize should not start the module
        XCTAssertFalse(module.isRunning)
    }

    func testStartAndStop() {
        let config = PMSSConfig(
            appId: "com.test.overlayshield",
            apiKey: "test-api-key"
        )
        module.initialize(config: config)

        module.start()
        XCTAssertTrue(module.isRunning, "Module should be running after start")

        module.stop()
        XCTAssertFalse(module.isRunning, "Module should not be running after stop")
    }

    func testDoubleStartIsIdempotent() {
        module.start()
        module.start()
        XCTAssertTrue(module.isRunning)
    }

    func testDoubleStopIsIdempotent() {
        module.start()
        module.stop()
        module.stop()
        XCTAssertFalse(module.isRunning)
    }

    // MARK: - Configuration Tests

    func testDefaultConfiguration() {
        let config = module.overlayConfig
        XCTAssertTrue(config.enableScreenCaptureDetection)
        XCTAssertTrue(config.enableScreenshotLogging)
        XCTAssertTrue(config.enableKeyboardDetection)
        XCTAssertTrue(config.enableAccessibilityDetection)
        XCTAssertTrue(config.enableBackgroundBlur)
        XCTAssertTrue(config.trustedKeyboardBundleIds.isEmpty)
        XCTAssertEqual(config.screenshotAnomalyThreshold, 5)
    }

    func testCustomConfiguration() {
        var customConfig = OverlayShieldConfig()
        customConfig.enableScreenCaptureDetection = false
        customConfig.enableScreenshotLogging = false
        customConfig.enableKeyboardDetection = false
        customConfig.enableAccessibilityDetection = false
        customConfig.enableBackgroundBlur = false
        customConfig.trustedKeyboardBundleIds = ["com.example.kb"]
        customConfig.screenshotAnomalyThreshold = 10

        module.configure(customConfig)

        let config = module.overlayConfig
        XCTAssertFalse(config.enableScreenCaptureDetection)
        XCTAssertFalse(config.enableScreenshotLogging)
        XCTAssertFalse(config.enableKeyboardDetection)
        XCTAssertFalse(config.enableAccessibilityDetection)
        XCTAssertFalse(config.enableBackgroundBlur)
        XCTAssertTrue(config.trustedKeyboardBundleIds.contains("com.example.kb"))
        XCTAssertEqual(config.screenshotAnomalyThreshold, 10)
    }

    func testConfigureUpdatesKeyboardDetector() {
        var customConfig = OverlayShieldConfig()
        customConfig.trustedKeyboardBundleIds = ["com.trusted.kb"]

        module.configure(customConfig)

        XCTAssertTrue(module.keyboardDetector.trustedKeyboardIds.contains("com.trusted.kb"))
    }

    // MARK: - Detector State Tests

    func testDetectorsStartWithModule() {
        var config = OverlayShieldConfig()
        config.enableScreenCaptureDetection = true
        config.enableScreenshotLogging = true
        config.enableKeyboardDetection = true
        config.enableAccessibilityDetection = true

        module.configure(config)
        module.start()

        XCTAssertTrue(module.screenCaptureDetector.isMonitoring)
        XCTAssertTrue(module.screenshotDetector.isMonitoring)
        XCTAssertTrue(module.keyboardDetector.isMonitoring)
        XCTAssertTrue(module.accessibilityDetector.isMonitoring)
    }

    func testDetectorsStopWithModule() {
        module.start()
        module.stop()

        XCTAssertFalse(module.screenCaptureDetector.isMonitoring)
        XCTAssertFalse(module.screenshotDetector.isMonitoring)
        XCTAssertFalse(module.keyboardDetector.isMonitoring)
        XCTAssertFalse(module.accessibilityDetector.isMonitoring)
    }

    func testDisabledDetectorsDoNotStart() {
        var config = OverlayShieldConfig()
        config.enableScreenCaptureDetection = false
        config.enableScreenshotLogging = false
        config.enableKeyboardDetection = false
        config.enableAccessibilityDetection = false

        module.configure(config)
        module.start()

        XCTAssertFalse(module.screenCaptureDetector.isMonitoring,
                        "Disabled detector should not start")
        XCTAssertFalse(module.screenshotDetector.isMonitoring,
                        "Disabled detector should not start")
        XCTAssertFalse(module.keyboardDetector.isMonitoring,
                        "Disabled detector should not start")
        XCTAssertFalse(module.accessibilityDetector.isMonitoring,
                        "Disabled detector should not start")
    }

    // MARK: - App Lifecycle Tests

    func testOnAppDidBecomeActive() {
        module.start()
        // Should not crash
        module.onAppDidBecomeActive()
    }

    func testOnAppWillResignActive() {
        module.start()
        // Should not crash
        module.onAppWillResignActive()
    }

    func testOnAppWillTerminate() {
        module.start()
        module.onAppWillTerminate()
        XCTAssertFalse(module.isRunning, "Module should stop on app termination")
    }

    // MARK: - Configuration Equality Tests

    func testConfigEquality() {
        let config1 = OverlayShieldConfig()
        let config2 = OverlayShieldConfig()
        XCTAssertEqual(config1, config2)
    }

    func testConfigInequality() {
        var config1 = OverlayShieldConfig()
        config1.enableScreenCaptureDetection = false

        let config2 = OverlayShieldConfig()
        XCTAssertNotEqual(config1, config2)
    }

    // MARK: - PMSSModule Protocol Conformance Tests

    func testConformsToProtocol() {
        let pmssModule: PMSSModule = module
        XCTAssertEqual(pmssModule.moduleType, .overlayShield)
    }

    func testInitializeWithConfig() {
        let config = PMSSConfig(
            appId: "com.test.app",
            apiKey: "key-123"
        )
        module.initialize(config: config)
        // Verify no crash and module accepts config
        XCTAssertFalse(module.isRunning)
    }

    // MARK: - ConfigureWhileRunning Tests

    func testConfigureWhileRunningRestartsModule() {
        module.start()
        XCTAssertTrue(module.isRunning)

        var newConfig = OverlayShieldConfig()
        newConfig.enableScreenCaptureDetection = false

        module.configure(newConfig)

        // Module should still be running after reconfiguration
        XCTAssertTrue(module.isRunning)
        XCTAssertFalse(module.overlayConfig.enableScreenCaptureDetection)
    }

    // MARK: - Secure Window Manager Tests

    func testSecureWindowManagerActivatesWithBlurEnabled() {
        var config = OverlayShieldConfig()
        config.enableBackgroundBlur = true
        module.configure(config)
        module.start()

        XCTAssertTrue(module.secureWindowManager.isActive)
    }

    func testSecureWindowManagerDoesNotActivateWithBlurDisabled() {
        var config = OverlayShieldConfig()
        config.enableBackgroundBlur = false
        module.configure(config)
        module.start()

        XCTAssertFalse(module.secureWindowManager.isActive)
    }
}
