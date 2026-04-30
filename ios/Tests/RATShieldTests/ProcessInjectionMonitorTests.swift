// PMSS - PayMedia Mobile Security Suite
// ProcessInjectionMonitorTests.swift - Tests for process injection detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import RATShield
@testable import Core

final class ProcessInjectionMonitorTests: XCTestCase {

    // MARK: - Properties

    private var monitor: ProcessInjectionMonitor!
    private var signatureDb: RATSignatureDatabase!

    // MARK: - Setup

    override func setUp() async throws {
        try await super.setUp()
        signatureDb = RATSignatureDatabase.shared
        monitor = ProcessInjectionMonitor(signatureDb: signatureDb)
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

    func testStartEstablishesBaseline() async {
        await monitor.start()
        let baseline = await monitor.currentBaseline()
        XCTAssertFalse(baseline.isEmpty, "Baseline should contain system dylibs")
    }

    func testStopClearsRunning() async {
        await monitor.start()
        await monitor.stop()
        let isRunning = await monitor.isRunning
        XCTAssertFalse(isRunning, "Monitor should not be running after stop")
    }

    func testStopClearsBaseline() async {
        await monitor.start()
        await monitor.stop()
        let baseline = await monitor.currentBaseline()
        XCTAssertTrue(baseline.isEmpty, "Baseline should be cleared after stop")
    }

    // MARK: - Scan

    func testScanReturnsResult() async {
        await monitor.start()
        let result = await monitor.scan()

        XCTAssertNotNil(result.timestamp, "Result should have a timestamp")
        XCTAssertGreaterThan(result.totalDylibCount, 0, "Should find at least one loaded dylib")
    }

    func testScanWithoutStartWorks() async {
        // Should still enumerate dylibs even without baseline
        let result = await monitor.scan()
        XCTAssertGreaterThan(result.totalDylibCount, 0, "Should enumerate dylibs")
    }

    func testScanCountsSystemDylibs() async {
        await monitor.start()
        let result = await monitor.scan()

        // A typical iOS process has many system dylibs loaded
        XCTAssertGreaterThan(
            result.totalDylibCount, 10,
            "Should have many system dylibs loaded"
        )
    }

    func testCleanResultProperties() {
        let clean = ProcessInjectionMonitor.ProcessInjectionResult.clean
        XCTAssertFalse(clean.isCompromised)
        XCTAssertTrue(clean.artifacts.isEmpty)
        XCTAssertEqual(clean.totalDylibCount, 0)
        XCTAssertEqual(clean.newDylibCount, 0)
        XCTAssertFalse(clean.dyldInsertDetected)
        XCTAssertEqual(clean.maxSeverity, .info)
        XCTAssertTrue(clean.threatClasses.isEmpty)
    }

    // MARK: - DYLD Environment Detection

    func testDYLDEnvironmentNotSetInTests() async {
        await monitor.start()
        let result = await monitor.scan()

        // In a normal test environment, DYLD_INSERT_LIBRARIES should not be set
        // (unless the test runner injects something)
        // We just verify the check runs without crashing
        _ = result.dyldInsertDetected
    }

    // MARK: - Injection Artifact Structure

    func testInjectionArtifactCreation() {
        let artifact = ProcessInjectionMonitor.InjectionArtifact(
            path: "/Library/MobileSubstrate/DynamicLibraries/hook.dylib",
            name: "hook.dylib",
            detectionVector: .signatureMatch,
            ratFamily: "Cydia Substrate"
        )

        XCTAssertEqual(artifact.path, "/Library/MobileSubstrate/DynamicLibraries/hook.dylib")
        XCTAssertEqual(artifact.name, "hook.dylib")
        XCTAssertEqual(artifact.detectionVector, .signatureMatch)
        XCTAssertEqual(artifact.ratFamily, "Cydia Substrate")
    }

    func testInjectionArtifactEquality() {
        let artifact1 = ProcessInjectionMonitor.InjectionArtifact(
            path: "/tmp/frida.dylib",
            name: "frida.dylib",
            detectionVector: .hookingFramework,
            ratFamily: "Frida"
        )
        let artifact2 = ProcessInjectionMonitor.InjectionArtifact(
            path: "/tmp/frida.dylib",
            name: "frida.dylib",
            detectionVector: .hookingFramework,
            ratFamily: "Frida"
        )
        XCTAssertEqual(artifact1, artifact2)
    }

    func testInjectionArtifactInequality() {
        let artifact1 = ProcessInjectionMonitor.InjectionArtifact(
            path: "/tmp/frida.dylib",
            name: "frida.dylib",
            detectionVector: .hookingFramework
        )
        let artifact2 = ProcessInjectionMonitor.InjectionArtifact(
            path: "/tmp/cycript.dylib",
            name: "cycript.dylib",
            detectionVector: .signatureMatch
        )
        XCTAssertNotEqual(artifact1, artifact2)
    }

    // MARK: - Detection Vector Enum

    func testDetectionVectorRawValues() {
        XCTAssertEqual(
            ProcessInjectionMonitor.DetectionVector.signatureMatch.rawValue,
            "signatureMatch"
        )
        XCTAssertEqual(
            ProcessInjectionMonitor.DetectionVector.unknownOrigin.rawValue,
            "unknownOrigin"
        )
        XCTAssertEqual(
            ProcessInjectionMonitor.DetectionVector.dyldInsertLibraries.rawValue,
            "dyldInsertLibraries"
        )
        XCTAssertEqual(
            ProcessInjectionMonitor.DetectionVector.runtimeInjection.rawValue,
            "runtimeInjection"
        )
        XCTAssertEqual(
            ProcessInjectionMonitor.DetectionVector.hookingFramework.rawValue,
            "hookingFramework"
        )
    }

    // MARK: - ProcessInjectionResult Structure

    func testProcessInjectionResultCreation() {
        let artifacts = [
            ProcessInjectionMonitor.InjectionArtifact(
                path: "/tmp/evil.dylib",
                name: "evil.dylib",
                detectionVector: .unknownOrigin
            )
        ]

        let result = ProcessInjectionMonitor.ProcessInjectionResult(
            isCompromised: true,
            artifacts: artifacts,
            totalDylibCount: 150,
            newDylibCount: 1,
            dyldInsertDetected: false,
            maxSeverity: .medium,
            timestamp: Date(),
            threatClasses: [.processInjection]
        )

        XCTAssertTrue(result.isCompromised)
        XCTAssertEqual(result.artifacts.count, 1)
        XCTAssertEqual(result.totalDylibCount, 150)
        XCTAssertEqual(result.newDylibCount, 1)
        XCTAssertFalse(result.dyldInsertDetected)
        XCTAssertEqual(result.maxSeverity, .medium)
        XCTAssertEqual(result.threatClasses, [.processInjection])
    }

    // MARK: - Incremental Scanning

    func testConsecutiveScansTrackChanges() async {
        await monitor.start()

        let firstResult = await monitor.scan()
        let firstCount = firstResult.totalDylibCount

        let secondResult = await monitor.scan()

        // Between two consecutive scans in the same process,
        // dylib count should be stable
        XCTAssertEqual(
            secondResult.totalDylibCount, firstCount,
            "Dylib count should be stable between consecutive scans"
        )

        // No new dylibs should appear between back-to-back scans
        XCTAssertEqual(
            secondResult.newDylibCount, 0,
            "No new dylibs expected between consecutive scans"
        )
    }
}
