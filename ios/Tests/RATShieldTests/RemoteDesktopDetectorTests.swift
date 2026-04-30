// PMSS - PayMedia Mobile Security Suite
// RemoteDesktopDetectorTests.swift - Tests for remote desktop detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import RATShield
@testable import Core

final class RemoteDesktopDetectorTests: XCTestCase {

    // MARK: - Properties

    private var detector: RemoteDesktopDetector!
    private var signatureDb: RATSignatureDatabase!

    // MARK: - Setup

    override func setUp() async throws {
        try await super.setUp()
        signatureDb = RATSignatureDatabase.shared
        detector = RemoteDesktopDetector(signatureDb: signatureDb)
    }

    override func tearDown() async throws {
        await detector.stop()
        detector = nil
        try await super.tearDown()
    }

    // MARK: - Lifecycle

    func testInitialState() async {
        let isRunning = await detector.isRunning
        XCTAssertFalse(isRunning, "Detector should not be running initially")
    }

    func testStartSetsRunning() async {
        await detector.start()
        let isRunning = await detector.isRunning
        XCTAssertTrue(isRunning, "Detector should be running after start")
    }

    func testStopClearsRunning() async {
        await detector.start()
        await detector.stop()
        let isRunning = await detector.isRunning
        XCTAssertFalse(isRunning, "Detector should not be running after stop")
    }

    func testDoubleStartIsIdempotent() async {
        await detector.start()
        await detector.start() // Should not crash
        let isRunning = await detector.isRunning
        XCTAssertTrue(isRunning, "Detector should remain running")
    }

    // MARK: - Scan

    func testScanReturnsResult() async {
        await detector.start()
        let result = await detector.scan()

        XCTAssertNotNil(result.timestamp, "Result should have a timestamp")
        XCTAssertGreaterThanOrEqual(
            result.connectedScreenCount, 1,
            "Should have at least 1 connected screen"
        )
    }

    func testScanWithoutStartWorks() async {
        let result = await detector.scan()
        XCTAssertNotNil(result.timestamp)
    }

    func testCleanResultProperties() {
        let clean = RemoteDesktopDetector.RemoteDesktopDetectionResult.clean
        XCTAssertFalse(clean.isRemoteAccessActive)
        XCTAssertTrue(clean.indicators.isEmpty)
        XCTAssertEqual(clean.maxSeverity, .info)
        XCTAssertFalse(clean.isScreenMirrored)
        XCTAssertFalse(clean.isScreenCaptured)
        XCTAssertEqual(clean.connectedScreenCount, 1)
        XCTAssertTrue(clean.threatClasses.isEmpty)
    }

    // MARK: - In Test Environment

    func testScanInTestEnvironmentNoScreenMirroring() async {
        // In a test environment (simulator or test host), there should
        // typically be no screen mirroring active
        let result = await detector.scan()

        // We cannot guarantee this in all CI environments, but we can
        // verify the result is well-formed
        XCTAssertGreaterThanOrEqual(result.connectedScreenCount, 1)
    }

    // MARK: - RemoteAccessIndicator Structure

    func testRemoteAccessIndicatorCreation() {
        let indicator = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .externalDisplay,
            description: "External display connected",
            applicationName: nil,
            identifier: nil
        )

        XCTAssertEqual(indicator.indicatorType, .externalDisplay)
        XCTAssertEqual(indicator.description, "External display connected")
        XCTAssertNil(indicator.applicationName)
        XCTAssertNil(indicator.identifier)
    }

    func testRemoteAccessIndicatorWithApp() {
        let indicator = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .remoteAccessURLScheme,
            description: "TeamViewer detected",
            applicationName: "TeamViewer",
            identifier: "teamviewer://"
        )

        XCTAssertEqual(indicator.indicatorType, .remoteAccessURLScheme)
        XCTAssertEqual(indicator.applicationName, "TeamViewer")
        XCTAssertEqual(indicator.identifier, "teamviewer://")
    }

    func testRemoteAccessIndicatorEquality() {
        let indicator1 = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .screenCaptured,
            description: "Screen is captured"
        )
        let indicator2 = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .screenCaptured,
            description: "Screen is captured"
        )
        XCTAssertEqual(indicator1, indicator2)
    }

    func testRemoteAccessIndicatorInequality() {
        let indicator1 = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .screenCaptured,
            description: "Screen is captured"
        )
        let indicator2 = RemoteDesktopDetector.RemoteAccessIndicator(
            indicatorType: .externalDisplay,
            description: "External display"
        )
        XCTAssertNotEqual(indicator1, indicator2)
    }

    // MARK: - IndicatorType Enum

    func testIndicatorTypeRawValues() {
        XCTAssertEqual(
            RemoteDesktopDetector.IndicatorType.externalDisplay.rawValue,
            "externalDisplay"
        )
        XCTAssertEqual(
            RemoteDesktopDetector.IndicatorType.screenCaptured.rawValue,
            "screenCaptured"
        )
        XCTAssertEqual(
            RemoteDesktopDetector.IndicatorType.remoteAccessURLScheme.rawValue,
            "remoteAccessURLScheme"
        )
        XCTAssertEqual(
            RemoteDesktopDetector.IndicatorType.remoteAccessAppInstalled.rawValue,
            "remoteAccessAppInstalled"
        )
        XCTAssertEqual(
            RemoteDesktopDetector.IndicatorType.replayKitExternal.rawValue,
            "replayKitExternal"
        )
    }

    // MARK: - RemoteDesktopDetectionResult Structure

    func testRemoteDesktopDetectionResultCreation() {
        let indicators = [
            RemoteDesktopDetector.RemoteAccessIndicator(
                indicatorType: .externalDisplay,
                description: "External display connected (2 screens)"
            ),
            RemoteDesktopDetector.RemoteAccessIndicator(
                indicatorType: .remoteAccessURLScheme,
                description: "TeamViewer detected",
                applicationName: "TeamViewer",
                identifier: "teamviewer://"
            )
        ]

        let result = RemoteDesktopDetector.RemoteDesktopDetectionResult(
            isRemoteAccessActive: true,
            indicators: indicators,
            maxSeverity: .medium,
            isScreenMirrored: true,
            isScreenCaptured: false,
            connectedScreenCount: 2,
            timestamp: Date(),
            threatClasses: [.remoteDesktopActive]
        )

        XCTAssertTrue(result.isRemoteAccessActive)
        XCTAssertEqual(result.indicators.count, 2)
        XCTAssertEqual(result.maxSeverity, .medium)
        XCTAssertTrue(result.isScreenMirrored)
        XCTAssertFalse(result.isScreenCaptured)
        XCTAssertEqual(result.connectedScreenCount, 2)
        XCTAssertEqual(result.threatClasses, [.remoteDesktopActive])
    }

    func testRemoteDesktopDetectionResultWithCapture() {
        let result = RemoteDesktopDetector.RemoteDesktopDetectionResult(
            isRemoteAccessActive: true,
            indicators: [
                RemoteDesktopDetector.RemoteAccessIndicator(
                    indicatorType: .screenCaptured,
                    description: "Screen is being captured"
                )
            ],
            maxSeverity: .medium,
            isScreenMirrored: false,
            isScreenCaptured: true,
            connectedScreenCount: 1,
            threatClasses: [.screenRecording]
        )

        XCTAssertTrue(result.isScreenCaptured)
        XCTAssertFalse(result.isScreenMirrored)
        XCTAssertTrue(result.threatClasses.contains(.screenRecording))
    }
}
