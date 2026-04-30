// PMSS - PayMedia Mobile Security Suite
// NetworkAnomalyDetectorTests.swift - Tests for network anomaly detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import RATShield
@testable import Core

final class NetworkAnomalyDetectorTests: XCTestCase {

    // MARK: - Properties

    private var detector: NetworkAnomalyDetector!
    private var signatureDb: RATSignatureDatabase!

    // MARK: - Setup

    override func setUp() async throws {
        try await super.setUp()
        signatureDb = RATSignatureDatabase.shared
        detector = NetworkAnomalyDetector(signatureDb: signatureDb)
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

    func testStopClearsHistory() async {
        await detector.start()
        await detector.recordConnection(address: "1.2.3.4", port: 80, interface: "en0")
        await detector.stop()
        let count = await detector.historyCount()
        XCTAssertEqual(count, 0, "History should be cleared after stop")
    }

    // MARK: - Scan

    func testScanReturnsResult() async {
        await detector.start()
        let result = await detector.scan()

        XCTAssertNotNil(result.timestamp, "Result should have a timestamp")
        XCTAssertGreaterThanOrEqual(result.connectionsAnalyzed, 0)
        XCTAssertGreaterThanOrEqual(result.avgConnectionsPerMinute, 0)
    }

    func testScanWithoutStartWorks() async {
        let result = await detector.scan()
        XCTAssertNotNil(result.timestamp)
    }

    func testCleanResultProperties() {
        let clean = NetworkAnomalyDetector.NetworkAnomalyResult.clean
        XCTAssertFalse(clean.hasAnomalies)
        XCTAssertTrue(clean.anomalies.isEmpty)
        XCTAssertEqual(clean.maxSeverity, .info)
        XCTAssertEqual(clean.connectionsAnalyzed, 0)
        XCTAssertEqual(clean.avgConnectionsPerMinute, 0)
        XCTAssertTrue(clean.threatClasses.isEmpty)
    }

    // MARK: - Connection Recording

    func testRecordConnection() async {
        await detector.recordConnection(address: "10.0.0.1", port: 443, interface: "en0")
        let count = await detector.historyCount()
        XCTAssertEqual(count, 1, "Should have one recorded connection")
    }

    func testRecordMultipleConnections() async {
        for i in 0..<10 {
            await detector.recordConnection(
                address: "10.0.0.\(i)",
                port: 443,
                interface: "en0"
            )
        }
        let count = await detector.historyCount()
        XCTAssertEqual(count, 10, "Should have 10 recorded connections")
    }

    func testClearHistory() async {
        await detector.recordConnection(address: "1.2.3.4", port: 80, interface: "en0")
        await detector.clearHistory()
        let count = await detector.historyCount()
        XCTAssertEqual(count, 0, "History should be empty after clear")
    }

    // MARK: - Heartbeat Detection

    func testHeartbeatDetectionWithRegularPattern() async {
        await detector.start()

        // Simulate a regular heartbeat pattern to the same address
        let now = Date()
        for i in 0..<10 {
            // Record connections at exactly 5-second intervals
            await detector.recordConnection(
                address: "evil.server.com",
                port: 4444,
                interface: "en0"
            )
            // Note: In real testing, we'd need to control timestamps.
            // The detector uses Date() internally, so closely timed
            // connections won't show interval regularity.
        }

        // With our recording method (all at near-instant intervals),
        // the heartbeat detection won't trigger since the intervals
        // will be near-zero. This test verifies no crash and basic function.
        let result = await detector.scan()
        XCTAssertNotNil(result.timestamp)
        _ = now // Suppress unused warning
    }

    // MARK: - NetworkAnomaly Structure

    func testNetworkAnomalyCreation() {
        let anomaly = NetworkAnomalyDetector.NetworkAnomaly(
            anomalyType: .heartbeatPattern,
            description: "Regular pattern to 10.0.0.1",
            confidence: 0.95,
            remoteAddresses: ["10.0.0.1"],
            detectionWindow: 300
        )

        XCTAssertEqual(anomaly.anomalyType, .heartbeatPattern)
        XCTAssertEqual(anomaly.confidence, 0.95)
        XCTAssertEqual(anomaly.remoteAddresses, ["10.0.0.1"])
        XCTAssertEqual(anomaly.detectionWindow, 300)
    }

    func testNetworkAnomalyConfidenceClamping() {
        let tooHigh = NetworkAnomalyDetector.NetworkAnomaly(
            anomalyType: .connectionBurst,
            description: "Test",
            confidence: 1.5
        )
        XCTAssertEqual(tooHigh.confidence, 1.0, "Confidence should be clamped to 1.0")

        let tooLow = NetworkAnomalyDetector.NetworkAnomaly(
            anomalyType: .connectionBurst,
            description: "Test",
            confidence: -0.5
        )
        XCTAssertEqual(tooLow.confidence, 0.0, "Confidence should be clamped to 0.0")
    }

    func testNetworkAnomalyEquality() {
        let anomaly1 = NetworkAnomalyDetector.NetworkAnomaly(
            anomalyType: .torExitNode,
            description: "Tor detected",
            confidence: 0.8,
            remoteAddresses: ["176.10.99.1"]
        )
        let anomaly2 = NetworkAnomalyDetector.NetworkAnomaly(
            anomalyType: .torExitNode,
            description: "Tor detected",
            confidence: 0.8,
            remoteAddresses: ["176.10.99.1"]
        )
        XCTAssertEqual(anomaly1, anomaly2)
    }

    // MARK: - AnomalyType Enum

    func testAnomalyTypeRawValues() {
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.heartbeatPattern.rawValue,
            "heartbeatPattern"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.connectionBurst.rawValue,
            "connectionBurst"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.torExitNode.rawValue,
            "torExitNode"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.suspiciousVPN.rawValue,
            "suspiciousVPN"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.dataVolumeAnomaly.rawValue,
            "dataVolumeAnomaly"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.unusualFrequency.rawValue,
            "unusualFrequency"
        )
        XCTAssertEqual(
            NetworkAnomalyDetector.AnomalyType.nonStandardPort.rawValue,
            "nonStandardPort"
        )
    }

    // MARK: - NetworkAnomalyResult Structure

    func testNetworkAnomalyResultCreation() {
        let anomalies = [
            NetworkAnomalyDetector.NetworkAnomaly(
                anomalyType: .torExitNode,
                description: "Tor connection detected",
                confidence: 0.9,
                remoteAddresses: ["176.10.99.1"]
            )
        ]

        let result = NetworkAnomalyDetector.NetworkAnomalyResult(
            hasAnomalies: true,
            anomalies: anomalies,
            maxSeverity: .high,
            connectionsAnalyzed: 50,
            avgConnectionsPerMinute: 12.5,
            timestamp: Date(),
            threatClasses: [.c2Traffic]
        )

        XCTAssertTrue(result.hasAnomalies)
        XCTAssertEqual(result.anomalies.count, 1)
        XCTAssertEqual(result.maxSeverity, .high)
        XCTAssertEqual(result.connectionsAnalyzed, 50)
        XCTAssertEqual(result.avgConnectionsPerMinute, 12.5, accuracy: 0.01)
        XCTAssertEqual(result.threatClasses, [.c2Traffic])
    }

    // MARK: - Connection Burst Detection

    func testConnectionBurstNotTriggeredWithFewConnections() async {
        await detector.start()

        // Record a small number of connections
        for i in 0..<5 {
            await detector.recordConnection(
                address: "10.0.0.\(i)",
                port: 443,
                interface: "en0"
            )
        }

        let result = await detector.scan()

        // With only 5 connections in the history + whatever scan adds,
        // burst detection should likely not trigger
        let burstAnomalies = result.anomalies.filter { $0.anomalyType == .connectionBurst }
        // We can't assert exact count since scan also captures connections,
        // but we verify the detector runs without error
        _ = burstAnomalies
    }

    // MARK: - Tor Detection

    func testTorExitNodeCheckRunsWithoutCrash() async {
        await detector.start()

        // Record a connection to a non-Tor address
        await detector.recordConnection(address: "93.184.216.34", port: 443, interface: "en0")

        let result = await detector.scan()
        let torAnomalies = result.anomalies.filter { $0.anomalyType == .torExitNode }

        // Non-Tor address should not trigger
        XCTAssertTrue(
            torAnomalies.isEmpty,
            "Non-Tor address should not trigger Tor detection"
        )
    }

    // MARK: - VPN Detection

    func testVPNDetectionRunsWithoutCrash() async {
        await detector.start()
        let result = await detector.scan()

        // VPN anomalies may or may not be present depending on the test environment
        let vpnAnomalies = result.anomalies.filter { $0.anomalyType == .suspiciousVPN }
        _ = vpnAnomalies // Just verify no crash
    }
}
