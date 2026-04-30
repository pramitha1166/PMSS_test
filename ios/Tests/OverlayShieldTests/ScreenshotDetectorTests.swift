// PMSS - PayMedia Mobile Security Suite
// ScreenshotDetectorTests.swift - Screenshot detector unit tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import OverlayShield
@testable import Core

final class ScreenshotDetectorTests: XCTestCase {

    // MARK: - Properties

    private var detector: ScreenshotDetector!

    // MARK: - Setup / Teardown

    override func setUp() {
        super.setUp()
        detector = ScreenshotDetector(anomalyThreshold: 3)
    }

    override func tearDown() {
        detector.stopMonitoring()
        detector = nil
        super.tearDown()
    }

    // MARK: - Initialization Tests

    func testInitialState() {
        XCTAssertFalse(detector.isMonitoring, "Detector should not be monitoring initially")
        XCTAssertNil(detector.lastResult, "Last result should be nil initially")
        XCTAssertEqual(detector.anomalyThreshold, 3)
    }

    func testDefaultAnomalyThreshold() {
        let defaultDetector = ScreenshotDetector()
        XCTAssertEqual(defaultDetector.anomalyThreshold, 5)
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

    // MARK: - Screenshot Recording Tests

    func testRecordSingleScreenshot() {
        let result = detector.recordScreenshot()

        XCTAssertEqual(result.recentCount, 1)
        XCTAssertFalse(result.isAnomalous)
        XCTAssertNotNil(detector.lastResult)
    }

    func testRecordMultipleScreenshotsBelowThreshold() {
        _ = detector.recordScreenshot()
        let result = detector.recordScreenshot()

        XCTAssertEqual(result.recentCount, 2)
        XCTAssertFalse(result.isAnomalous)
    }

    func testRecordScreenshotsAtThreshold() {
        // Threshold is 3 for this test
        _ = detector.recordScreenshot()
        _ = detector.recordScreenshot()
        let result = detector.recordScreenshot()

        XCTAssertEqual(result.recentCount, 3)
        XCTAssertTrue(result.isAnomalous, "Should be anomalous at threshold")
    }

    func testRecordScreenshotsAboveThreshold() {
        for _ in 0..<4 {
            _ = detector.recordScreenshot()
        }
        let result = detector.recordScreenshot()

        XCTAssertEqual(result.recentCount, 5)
        XCTAssertTrue(result.isAnomalous)
    }

    // MARK: - Rolling Window Tests

    func testOldScreenshotsExpire() {
        // Record a screenshot with a timestamp 61 seconds ago
        let oldTimestamp = Date().addingTimeInterval(-61)
        _ = detector.recordScreenshot(at: oldTimestamp)

        // Record a new screenshot
        let result = detector.recordScreenshot()

        // The old screenshot should have been pruned
        XCTAssertEqual(result.recentCount, 1, "Old screenshots should expire after 60 seconds")
        XCTAssertFalse(result.isAnomalous)
    }

    func testRecentScreenshotsAreKept() {
        // Record screenshots within the window
        let recentTimestamp = Date().addingTimeInterval(-30) // 30 seconds ago
        _ = detector.recordScreenshot(at: recentTimestamp)

        let result = detector.recordScreenshot()

        XCTAssertEqual(result.recentCount, 2, "Recent screenshots should be kept")
    }

    // MARK: - Frequency Tracking Tests

    func testCurrentFrequency() {
        _ = detector.recordScreenshot()
        _ = detector.recordScreenshot()

        XCTAssertEqual(detector.currentFrequency(), 2)
    }

    func testCurrentFrequencyWithExpiredEntries() {
        let oldTimestamp = Date().addingTimeInterval(-61)
        _ = detector.recordScreenshot(at: oldTimestamp)

        XCTAssertEqual(detector.currentFrequency(), 0, "Expired entries should be pruned")
    }

    func testResetFrequencyTracking() {
        _ = detector.recordScreenshot()
        _ = detector.recordScreenshot()

        detector.resetFrequencyTracking()

        XCTAssertEqual(detector.currentFrequency(), 0)
        XCTAssertNil(detector.lastResult, "Last result should be cleared on reset")
    }

    // MARK: - Callback Tests

    func testCallbackIsInvoked() {
        let expectation = XCTestExpectation(description: "Screenshot callback")

        detector.onScreenshotDetected = { result in
            XCTAssertEqual(result.recentCount, 1)
            expectation.fulfill()
        }

        _ = detector.recordScreenshot()

        wait(for: [expectation], timeout: 1.0)
    }

    func testCallbackReceivesAnomalousResult() {
        let expectation = XCTestExpectation(description: "Anomalous callback")

        var callCount = 0
        detector.onScreenshotDetected = { result in
            callCount += 1
            if callCount == 3 {
                XCTAssertTrue(result.isAnomalous)
                expectation.fulfill()
            }
        }

        for _ in 0..<3 {
            _ = detector.recordScreenshot()
        }

        wait(for: [expectation], timeout: 1.0)
    }

    // MARK: - Result Model Tests

    func testResultDescription() {
        let result = detector.recordScreenshot()
        XCTAssertTrue(result.description.contains("1 in last 60s"))
    }

    func testAnomalousResultDescription() {
        for _ in 0..<3 {
            _ = detector.recordScreenshot()
        }

        guard let lastResult = detector.lastResult else {
            XCTFail("Last result should not be nil")
            return
        }

        XCTAssertTrue(lastResult.description.contains("exceeds threshold"))
    }

    func testResultTimestamp() {
        let before = Date()
        let result = detector.recordScreenshot()
        let after = Date()

        XCTAssertGreaterThanOrEqual(result.timestamp, before)
        XCTAssertLessThanOrEqual(result.timestamp, after)
    }
}
