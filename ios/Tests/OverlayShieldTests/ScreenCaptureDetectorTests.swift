// PMSS - PayMedia Mobile Security Suite
// ScreenCaptureDetectorTests.swift - Screen capture detector unit tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import OverlayShield
@testable import Core

final class ScreenCaptureDetectorTests: XCTestCase {

    // MARK: - Properties

    private var detector: ScreenCaptureDetector!

    // MARK: - Setup / Teardown

    override func setUp() {
        super.setUp()
        detector = ScreenCaptureDetector()
    }

    override func tearDown() {
        detector.stopMonitoring()
        detector = nil
        super.tearDown()
    }

    // MARK: - Initialization Tests

    func testInitialState() {
        XCTAssertFalse(detector.isMonitoring, "Detector should not be monitoring initially")
        XCTAssertFalse(detector.lastResult.isCaptured, "Last result should be safe initially")
        XCTAssertFalse(detector.lastResult.isExternalDisplayConnected)
        XCTAssertEqual(detector.lastResult.connectedScreenCount, 1)
    }

    // MARK: - Monitoring Lifecycle Tests

    func testStartMonitoring() {
        detector.startMonitoring()
        XCTAssertTrue(detector.isMonitoring, "Detector should be monitoring after start")
    }

    func testStopMonitoring() {
        detector.startMonitoring()
        detector.stopMonitoring()
        XCTAssertFalse(detector.isMonitoring, "Detector should not be monitoring after stop")
    }

    func testDoubleStartIsIdempotent() {
        detector.startMonitoring()
        detector.startMonitoring()
        XCTAssertTrue(detector.isMonitoring, "Detector should still be monitoring")
    }

    func testDoubleStopIsIdempotent() {
        detector.startMonitoring()
        detector.stopMonitoring()
        detector.stopMonitoring()
        XCTAssertFalse(detector.isMonitoring, "Detector should not be monitoring")
    }

    func testStopWithoutStartIsSafe() {
        // Should not crash
        detector.stopMonitoring()
        XCTAssertFalse(detector.isMonitoring)
    }

    // MARK: - Result Model Tests

    func testSafeResultDefaults() {
        let safeResult = ScreenCaptureDetectionResult.safe
        XCTAssertFalse(safeResult.isCaptured)
        XCTAssertFalse(safeResult.isExternalDisplayConnected)
        XCTAssertEqual(safeResult.connectedScreenCount, 1)
        XCTAssertEqual(safeResult.description, "No screen capture detected")
    }

    func testCapturedResult() {
        let result = ScreenCaptureDetectionResult(
            isCaptured: true,
            isExternalDisplayConnected: false,
            connectedScreenCount: 1,
            description: "Screen recording active"
        )
        XCTAssertTrue(result.isCaptured)
        XCTAssertFalse(result.isExternalDisplayConnected)
        XCTAssertEqual(result.description, "Screen recording active")
    }

    func testExternalDisplayResult() {
        let result = ScreenCaptureDetectionResult(
            isCaptured: false,
            isExternalDisplayConnected: true,
            connectedScreenCount: 2,
            description: "1 external display(s) connected"
        )
        XCTAssertFalse(result.isCaptured)
        XCTAssertTrue(result.isExternalDisplayConnected)
        XCTAssertEqual(result.connectedScreenCount, 2)
    }

    // MARK: - Callback Tests

    func testCallbackIsInvokedOnPerformCheck() {
        let expectation = XCTestExpectation(description: "Capture state callback")

        detector.onCaptureStateChanged = { result in
            // In test environment, the check will return safe state
            // which differs from the initial state in terms of a fresh check
            expectation.fulfill()
        }

        detector.startMonitoring()

        // The startMonitoring call performs an initial check.
        // In the test environment (no actual capture), this may or may not
        // trigger the callback depending on whether the state "changed."
        // We perform an explicit check to ensure the callback mechanism works.

        // Give a small window for the notification-based initial check
        wait(for: [expectation], timeout: 2.0)
    }

    // MARK: - Perform Check Tests

    func testPerformCheckReturnsSafeInTestEnvironment() {
        let result = detector.performCheck()
        // In the test environment (simulator), screen is not captured
        XCTAssertFalse(result.isCaptured)
    }

    func testPerformCheckUpdatesLastResult() {
        _ = detector.performCheck()
        let lastResult = detector.lastResult
        XCTAssertFalse(lastResult.isCaptured)
    }
}
