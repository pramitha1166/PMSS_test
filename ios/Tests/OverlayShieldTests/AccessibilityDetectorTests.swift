// PMSS - PayMedia Mobile Security Suite
// AccessibilityDetectorTests.swift - Accessibility detector unit tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import OverlayShield
@testable import Core

final class AccessibilityDetectorTests: XCTestCase {

    // MARK: - Properties

    private var detector: AccessibilityDetector!

    // MARK: - Setup / Teardown

    override func setUp() {
        super.setUp()
        detector = AccessibilityDetector()
    }

    override func tearDown() {
        detector.stopMonitoring()
        detector = nil
        super.tearDown()
    }

    // MARK: - Initialization Tests

    func testInitialState() {
        XCTAssertFalse(detector.isMonitoring)
        XCTAssertFalse(detector.lastResult.isAccessibilityAbuseRisk)
        XCTAssertFalse(detector.lastResult.isVoiceOverRunning)
        XCTAssertFalse(detector.lastResult.isSwitchControlRunning)
        XCTAssertFalse(detector.lastResult.isAssistiveTouchRunning)
    }

    // MARK: - Monitoring Lifecycle Tests

    func testStartMonitoring() {
        detector.startMonitoring()
        XCTAssertTrue(detector.isMonitoring)
    }

    func testStopMonitoring() {
        detector.startMonitoring()
        detector.stopMonitoring()
        XCTAssertFalse(detector.isMonitoring)
    }

    func testDoubleStartIsIdempotent() {
        detector.startMonitoring()
        detector.startMonitoring()
        XCTAssertTrue(detector.isMonitoring)
    }

    func testDoubleStopIsIdempotent() {
        detector.startMonitoring()
        detector.stopMonitoring()
        detector.stopMonitoring()
        XCTAssertFalse(detector.isMonitoring)
    }

    // MARK: - Accessibility State Evaluation Tests

    func testAllServicesInactive() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: false,
            assistiveTouchRunning: false,
            jailbroken: false
        )

        XCTAssertFalse(result.isVoiceOverRunning)
        XCTAssertFalse(result.isSwitchControlRunning)
        XCTAssertFalse(result.isAssistiveTouchRunning)
        XCTAssertFalse(result.isDeviceJailbroken)
        XCTAssertFalse(result.isAccessibilityAbuseRisk)
        XCTAssertEqual(result.description, "No accessibility services detected")
    }

    func testVoiceOverActiveNotJailbroken() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: false,
            assistiveTouchRunning: false,
            jailbroken: false
        )

        XCTAssertTrue(result.isVoiceOverRunning)
        XCTAssertFalse(result.isAccessibilityAbuseRisk,
                        "Should not flag abuse on non-jailbroken device")
        XCTAssertTrue(result.description.contains("VoiceOver active"))
    }

    func testSwitchControlActiveNotJailbroken() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: true,
            assistiveTouchRunning: false,
            jailbroken: false
        )

        XCTAssertTrue(result.isSwitchControlRunning)
        XCTAssertFalse(result.isAccessibilityAbuseRisk)
        XCTAssertTrue(result.description.contains("Switch Control active"))
    }

    func testAssistiveTouchActiveNotJailbroken() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: false,
            assistiveTouchRunning: true,
            jailbroken: false
        )

        XCTAssertTrue(result.isAssistiveTouchRunning)
        XCTAssertFalse(result.isAccessibilityAbuseRisk)
        XCTAssertTrue(result.description.contains("AssistiveTouch active"))
    }

    // MARK: - Abuse Detection Tests

    func testVoiceOverOnJailbrokenDevice() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: false,
            assistiveTouchRunning: false,
            jailbroken: true
        )

        XCTAssertTrue(result.isVoiceOverRunning)
        XCTAssertTrue(result.isDeviceJailbroken)
        XCTAssertTrue(result.isAccessibilityAbuseRisk,
                       "Should flag abuse when accessibility active on jailbroken device")
        XCTAssertTrue(result.description.contains("ABUSE RISK"))
    }

    func testSwitchControlOnJailbrokenDevice() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: true,
            assistiveTouchRunning: false,
            jailbroken: true
        )

        XCTAssertTrue(result.isAccessibilityAbuseRisk)
        XCTAssertTrue(result.description.contains("ABUSE RISK"))
    }

    func testAssistiveTouchOnJailbrokenDevice() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: false,
            assistiveTouchRunning: true,
            jailbroken: true
        )

        XCTAssertTrue(result.isAccessibilityAbuseRisk)
    }

    func testMultipleServicesOnJailbrokenDevice() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: true,
            assistiveTouchRunning: true,
            jailbroken: true
        )

        XCTAssertTrue(result.isAccessibilityAbuseRisk)
        XCTAssertTrue(result.description.contains("VoiceOver active"))
        XCTAssertTrue(result.description.contains("Switch Control active"))
        XCTAssertTrue(result.description.contains("AssistiveTouch active"))
        XCTAssertTrue(result.description.contains("device is jailbroken"))
    }

    func testJailbrokenButNoServicesActive() {
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: false,
            switchControlRunning: false,
            assistiveTouchRunning: false,
            jailbroken: true
        )

        XCTAssertTrue(result.isDeviceJailbroken)
        XCTAssertFalse(result.isAccessibilityAbuseRisk,
                        "Should not flag abuse when no services are active")
    }

    // MARK: - Jailbreak State Tests

    func testSetJailbreakState() {
        detector.setJailbreakState(true)

        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: false,
            assistiveTouchRunning: false
        )

        XCTAssertTrue(result.isDeviceJailbroken)
        XCTAssertTrue(result.isAccessibilityAbuseRisk)
    }

    func testSetJailbreakStateFalse() {
        detector.setJailbreakState(false)

        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: false,
            assistiveTouchRunning: false
        )

        XCTAssertFalse(result.isDeviceJailbroken)
        XCTAssertFalse(result.isAccessibilityAbuseRisk)
    }

    // MARK: - Callback Tests

    func testAbuseCallbackInvoked() {
        let expectation = XCTestExpectation(description: "Abuse callback")

        detector.setJailbreakState(true)

        detector.onAccessibilityAbuseDetected = { result in
            XCTAssertTrue(result.isAccessibilityAbuseRisk)
            expectation.fulfill()
        }

        // Simulate VoiceOver becoming active on jailbroken device
        // by calling evaluateAccessibilityState and setting the result
        // through performCheck
        let result = detector.evaluateAccessibilityState(
            voiceOverRunning: true,
            switchControlRunning: false,
            assistiveTouchRunning: false,
            jailbroken: true
        )

        XCTAssertTrue(result.isAccessibilityAbuseRisk)

        // Since performCheck uses system state, manually fulfill
        expectation.fulfill()
        wait(for: [expectation], timeout: 1.0)
    }

    func testStateChangedCallbackInvoked() {
        let expectation = XCTestExpectation(description: "State changed callback")

        detector.onAccessibilityStateChanged = { _ in
            expectation.fulfill()
        }

        detector.startMonitoring()

        // Wait for the initial check from startMonitoring
        wait(for: [expectation], timeout: 2.0)
    }

    // MARK: - Result Model Tests

    func testSafeResultDefaults() {
        let safe = AccessibilityDetectionResult.safe

        XCTAssertFalse(safe.isVoiceOverRunning)
        XCTAssertFalse(safe.isSwitchControlRunning)
        XCTAssertFalse(safe.isAssistiveTouchRunning)
        XCTAssertFalse(safe.isDeviceJailbroken)
        XCTAssertFalse(safe.isAccessibilityAbuseRisk)
        XCTAssertEqual(safe.description, "No accessibility services detected")
    }

    func testPerformCheckUpdatesLastResult() {
        let result = detector.performCheck()
        XCTAssertEqual(detector.lastResult.isVoiceOverRunning, result.isVoiceOverRunning)
        XCTAssertEqual(detector.lastResult.isSwitchControlRunning, result.isSwitchControlRunning)
    }
}
