// PMSS - PayMedia Mobile Security Suite
// C2TrafficMonitorTests.swift - Tests for C2 traffic detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import RATShield
@testable import Core

final class C2TrafficMonitorTests: XCTestCase {

    // MARK: - Properties

    private var monitor: C2TrafficMonitor!
    private var signatureDb: RATSignatureDatabase!

    // MARK: - Setup

    override func setUp() async throws {
        try await super.setUp()
        signatureDb = RATSignatureDatabase.shared
        monitor = C2TrafficMonitor(signatureDb: signatureDb)
    }

    override func tearDown() async throws {
        await monitor.stop()
        monitor = nil
        try await super.tearDown()
    }

    // MARK: - Lifecycle

    func testInitialState() async {
        let isRunning = await monitor.isRunning
        XCTAssertFalse(isRunning, "Monitor should not be running initially")
    }

    func testStartSetsRunning() async {
        await monitor.start()
        let isRunning = await monitor.isRunning
        XCTAssertTrue(isRunning, "Monitor should be running after start")
    }

    func testStopClearsRunning() async {
        await monitor.start()
        await monitor.stop()
        let isRunning = await monitor.isRunning
        XCTAssertFalse(isRunning, "Monitor should not be running after stop")
    }

    func testDoubleStartIsIdempotent() async {
        await monitor.start()
        await monitor.start() // Should not crash
        let isRunning = await monitor.isRunning
        XCTAssertTrue(isRunning, "Monitor should remain running")
    }

    // MARK: - Scan

    func testScanReturnsResult() async {
        await monitor.start()
        let result = await monitor.scan()

        XCTAssertNotNil(result.timestamp, "Result should have a timestamp")
        XCTAssertGreaterThanOrEqual(result.interfacesScanned, 0, "Should scan at least 0 interfaces")
    }

    func testScanWithoutStartReturnsResult() async {
        // Should still work without starting the path monitor
        let result = await monitor.scan()
        XCTAssertNotNil(result.timestamp)
    }

    func testCleanResultProperties() {
        let clean = C2TrafficMonitor.C2DetectionResult.clean
        XCTAssertFalse(clean.isCompromised)
        XCTAssertTrue(clean.suspiciousConnections.isEmpty)
        XCTAssertEqual(clean.maxSeverity, .info)
        XCTAssertEqual(clean.interfacesScanned, 0)
        XCTAssertTrue(clean.threatClasses.isEmpty)
    }

    // MARK: - DNS Pattern Checking

    func testCheckC2DomainKnown() async {
        let result = await monitor.checkC2Domain("client.teamviewer.com")
        XCTAssertTrue(result, "Known C2 domain should be detected")
    }

    func testCheckC2DomainUnknown() async {
        let result = await monitor.checkC2Domain("www.apple.com")
        XCTAssertFalse(result, "Apple domain should not be flagged as C2")
    }

    func testCheckDNSPatternKnown() async {
        let result = await monitor.checkDNSPattern("update.teamviewer.com")
        XCTAssertTrue(result, "TeamViewer DNS pattern should match")
    }

    func testCheckDNSPatternUnknown() async {
        let result = await monitor.checkDNSPattern("www.example.com")
        XCTAssertFalse(result, "Generic domain should not match DNS patterns")
    }

    // MARK: - DNS Resolution Recording

    func testRecordDNSResolution() async {
        // Should not crash with valid domains
        await monitor.recordDNSResolution("test.example.com")
        await monitor.recordDNSResolution("another.example.com")
    }

    func testRecordDNSResolutionCacheTrimming() async {
        // Record many domains to trigger cache trimming
        for i in 0..<600 {
            await monitor.recordDNSResolution("domain\(i).example.com")
        }
        // Should not crash, cache should be trimmed
    }

    // MARK: - Banking Session

    func testBankingSessionFlag() async {
        await monitor.setBankingSessionActive(true)
        // No crash, flag is set
        await monitor.setBankingSessionActive(false)
    }

    // MARK: - Suspicious Connection Structure

    func testSuspiciousConnectionCreation() {
        let conn = C2TrafficMonitor.SuspiciousConnection(
            remoteAddress: "192.168.1.1",
            remotePort: 4444,
            localPort: 54321,
            interfaceName: "en0",
            reason: .suspiciousPort,
            ratFamily: "Generic"
        )

        XCTAssertEqual(conn.remoteAddress, "192.168.1.1")
        XCTAssertEqual(conn.remotePort, 4444)
        XCTAssertEqual(conn.localPort, 54321)
        XCTAssertEqual(conn.interfaceName, "en0")
        XCTAssertEqual(conn.reason, .suspiciousPort)
        XCTAssertEqual(conn.ratFamily, "Generic")
    }

    func testSuspiciousConnectionEquality() {
        let conn1 = C2TrafficMonitor.SuspiciousConnection(
            remoteAddress: "10.0.0.1",
            remotePort: 8080,
            reason: .knownC2IP
        )
        let conn2 = C2TrafficMonitor.SuspiciousConnection(
            remoteAddress: "10.0.0.1",
            remotePort: 8080,
            reason: .knownC2IP
        )
        XCTAssertEqual(conn1, conn2)
    }

    // MARK: - Detection Reason Enum

    func testDetectionReasonRawValues() {
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.knownC2Domain.rawValue, "knownC2Domain")
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.knownC2IP.rawValue, "knownC2IP")
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.suspiciousPort.rawValue, "suspiciousPort")
        XCTAssertEqual(
            C2TrafficMonitor.DetectionReason.newlyRegisteredDomain.rawValue,
            "newlyRegisteredDomain"
        )
        XCTAssertEqual(
            C2TrafficMonitor.DetectionReason.unusualBankingPort.rawValue,
            "unusualBankingPort"
        )
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.dohTunneling.rawValue, "dohTunneling")
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.c2DNSPattern.rawValue, "c2DNSPattern")
        XCTAssertEqual(C2TrafficMonitor.DetectionReason.fridaPort.rawValue, "fridaPort")
    }

    // MARK: - C2DetectionResult Structure

    func testC2DetectionResultCreation() {
        let connections = [
            C2TrafficMonitor.SuspiciousConnection(
                remoteAddress: "evil.com",
                remotePort: 4444,
                reason: .knownC2Domain,
                ratFamily: "TestRAT"
            )
        ]

        let result = C2TrafficMonitor.C2DetectionResult(
            isCompromised: true,
            suspiciousConnections: connections,
            maxSeverity: .critical,
            interfacesScanned: 3,
            timestamp: Date(),
            threatClasses: [.c2Traffic]
        )

        XCTAssertTrue(result.isCompromised)
        XCTAssertEqual(result.suspiciousConnections.count, 1)
        XCTAssertEqual(result.maxSeverity, .critical)
        XCTAssertEqual(result.interfacesScanned, 3)
        XCTAssertEqual(result.threatClasses, [.c2Traffic])
    }
}
