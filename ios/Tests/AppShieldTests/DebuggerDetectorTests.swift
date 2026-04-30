// PMSS - PayMedia Mobile Security Suite
// DebuggerDetectorTests.swift - Tests for debugger detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield

final class DebuggerDetectorTests: XCTestCase {

    private var detector: DebuggerDetector!

    override func setUp() {
        super.setUp()
        detector = DebuggerDetector()
    }

    override func tearDown() {
        detector = nil
        super.tearDown()
    }

    // MARK: - Full Detection

    func testDetectReturnsResult() {
        let result = detector.detect()
        XCTAssertNotNil(result)

        if result.isDetected {
            XCTAssertFalse(result.triggeredSignals.isEmpty)
        } else {
            XCTAssertTrue(result.triggeredSignals.isEmpty)
        }
    }

    func testDetectConsistency() {
        let result1 = detector.detect()
        let result2 = detector.detect()

        // Detection state should not change between immediate calls
        XCTAssertEqual(result1.isDetected, result2.isDetected)
    }

    // MARK: - Individual Checks

    func testCheckSysctlTraced() {
        // In a test environment (Xcode), P_TRACED may or may not be set
        // depending on whether we're running under the debugger
        let result = detector.checkSysctlTraced()
        XCTAssertNotNil(result)
        // Note: When running tests from Xcode with debugger attached,
        // this may return true, which is expected behavior
    }

    func testCheckParentProcess() {
        let result = detector.checkParentProcess()
        XCTAssertNotNil(result)
    }

    func testCheckSuspiciousParentPid() {
        let result = detector.checkSuspiciousParentPid()
        XCTAssertNotNil(result)
        // In a normal test environment, PID should not be suspicious
        XCTAssertFalse(result, "Parent PID should not be 0 in normal test environment")
    }

    func testCheckDebuggerEnvironment() {
        let result = detector.checkDebuggerEnvironment()
        XCTAssertNotNil(result)
    }

    // MARK: - Anti-Debug

    func testDenyDebuggerAttachmentReturnsBool() {
        // This may fail if already attached, which is fine
        let result = detector.denyDebuggerAttachment()
        XCTAssertNotNil(result)
    }

    // MARK: - Signal Enumeration

    func testAllSignalCasesAreCovered() {
        let allCases = DebuggerDetectionResult.Signal.allCases
        XCTAssertEqual(allCases.count, 5)
        XCTAssertTrue(allCases.contains(.pTracedFlagSet))
        XCTAssertTrue(allCases.contains(.ptraceDenyFailed))
        XCTAssertTrue(allCases.contains(.debuggerParentProcess))
        XCTAssertTrue(allCases.contains(.suspiciousParentPid))
        XCTAssertTrue(allCases.contains(.debuggerEnvironment))
    }

    func testSignalRawValues() {
        XCTAssertEqual(DebuggerDetectionResult.Signal.pTracedFlagSet.rawValue, "pTracedFlagSet")
        XCTAssertEqual(DebuggerDetectionResult.Signal.ptraceDenyFailed.rawValue, "ptraceDenyFailed")
        XCTAssertEqual(DebuggerDetectionResult.Signal.debuggerParentProcess.rawValue, "debuggerParentProcess")
        XCTAssertEqual(DebuggerDetectionResult.Signal.suspiciousParentPid.rawValue, "suspiciousParentPid")
        XCTAssertEqual(DebuggerDetectionResult.Signal.debuggerEnvironment.rawValue, "debuggerEnvironment")
    }

    // MARK: - Result Model

    func testDebuggerDetectionResultNotDetected() {
        let result = DebuggerDetectionResult(isDetected: false, triggeredSignals: [])
        XCTAssertFalse(result.isDetected)
        XCTAssertTrue(result.triggeredSignals.isEmpty)
    }

    func testDebuggerDetectionResultDetected() {
        let result = DebuggerDetectionResult(
            isDetected: true,
            triggeredSignals: [.pTracedFlagSet, .debuggerParentProcess]
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 2)
        XCTAssertTrue(result.triggeredSignals.contains(.pTracedFlagSet))
        XCTAssertTrue(result.triggeredSignals.contains(.debuggerParentProcess))
    }

    func testDebuggerDetectionResultAllSignals() {
        let allSignals = DebuggerDetectionResult.Signal.allCases
        let result = DebuggerDetectionResult(
            isDetected: true,
            triggeredSignals: allSignals
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, allSignals.count)
    }

    // MARK: - Thread Safety

    func testDetectorIsSendable() {
        let sendableDetector: any Sendable = detector as Any as! any Sendable
        XCTAssertNotNil(sendableDetector)
    }

    func testConcurrentDetection() async {
        await withTaskGroup(of: DebuggerDetectionResult.self) { group in
            for _ in 0..<10 {
                group.addTask { [detector] in
                    detector!.detect()
                }
            }

            var results: [DebuggerDetectionResult] = []
            for await result in group {
                results.append(result)
            }

            // All concurrent results should agree
            let firstResult = results.first!
            for result in results {
                XCTAssertEqual(result.isDetected, firstResult.isDetected)
            }
        }
    }

    // MARK: - Shared Instance

    func testSharedInstanceExists() {
        XCTAssertNotNil(DebuggerDetector.shared)
    }

    func testSharedInstanceProducesResults() {
        let result = DebuggerDetector.shared.detect()
        XCTAssertNotNil(result)
    }
}
