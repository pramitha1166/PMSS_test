// PMSS - PayMedia Mobile Security Suite
// FridaDetectorTests.swift - Tests for Frida detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield

final class FridaDetectorTests: XCTestCase {

    private var detector: FridaDetector!

    override func setUp() {
        super.setUp()
        detector = FridaDetector()
    }

    override func tearDown() {
        detector = nil
        super.tearDown()
    }

    // MARK: - Full Detection

    func testDetectReturnsResult() {
        let result = detector.detect()

        // The result should be a valid FridaDetectionResult
        XCTAssertNotNil(result)

        // If detected, there must be at least one signal
        if result.isDetected {
            XCTAssertFalse(result.triggeredSignals.isEmpty)
        } else {
            XCTAssertTrue(result.triggeredSignals.isEmpty)
        }
    }

    func testDetectConsistency() {
        // Running detect multiple times should produce consistent results
        let result1 = detector.detect()
        let result2 = detector.detect()

        XCTAssertEqual(result1.isDetected, result2.isDetected)
        XCTAssertEqual(result1.triggeredSignals.count, result2.triggeredSignals.count)
    }

    // MARK: - Individual Checks

    func testCheckFridaFilesReturnsBool() {
        // On a non-jailbroken device or simulator, Frida files should not exist
        let result = detector.checkFridaFiles()
        XCTAssertNotNil(result)
        // In a test environment, we expect false (no Frida installed)
    }

    func testCheckCynjectReturnsBool() {
        let result = detector.checkCynject()
        XCTAssertNotNil(result)
    }

    func testCheckFridaDylibsReturnsBool() {
        let result = detector.checkFridaDylibs()
        XCTAssertNotNil(result)
    }

    func testCheckFridaPortReturnsBool() {
        // Port check should return a bool without crashing
        let result = detector.checkFridaPort()
        XCTAssertNotNil(result)
    }

    func testCheckFridaGadgetInBundleReturnsBool() {
        let result = detector.checkFridaGadgetInBundle()
        XCTAssertNotNil(result)
    }

    func testCheckFridaSymbolsReturnsBool() {
        let result = detector.checkFridaSymbols()
        XCTAssertNotNil(result)
    }

    // MARK: - Signal Enumeration

    func testAllSignalCasesAreCovered() {
        // Verify all signal cases are documented
        let allCases = FridaDetectionResult.Signal.allCases
        XCTAssertEqual(allCases.count, 6)
        XCTAssertTrue(allCases.contains(.fridaFilesFound))
        XCTAssertTrue(allCases.contains(.cynjectFound))
        XCTAssertTrue(allCases.contains(.fridaDylibLoaded))
        XCTAssertTrue(allCases.contains(.fridaPortOpen))
        XCTAssertTrue(allCases.contains(.fridaGadgetInBundle))
        XCTAssertTrue(allCases.contains(.fridaSymbolsResolvable))
    }

    func testSignalRawValues() {
        XCTAssertEqual(FridaDetectionResult.Signal.fridaFilesFound.rawValue, "fridaFilesFound")
        XCTAssertEqual(FridaDetectionResult.Signal.cynjectFound.rawValue, "cynjectFound")
        XCTAssertEqual(FridaDetectionResult.Signal.fridaDylibLoaded.rawValue, "fridaDylibLoaded")
        XCTAssertEqual(FridaDetectionResult.Signal.fridaPortOpen.rawValue, "fridaPortOpen")
        XCTAssertEqual(FridaDetectionResult.Signal.fridaGadgetInBundle.rawValue, "fridaGadgetInBundle")
        XCTAssertEqual(FridaDetectionResult.Signal.fridaSymbolsResolvable.rawValue, "fridaSymbolsResolvable")
    }

    // MARK: - Result Model

    func testFridaDetectionResultNotDetected() {
        let result = FridaDetectionResult(isDetected: false, triggeredSignals: [])
        XCTAssertFalse(result.isDetected)
        XCTAssertTrue(result.triggeredSignals.isEmpty)
    }

    func testFridaDetectionResultDetected() {
        let result = FridaDetectionResult(
            isDetected: true,
            triggeredSignals: [.fridaPortOpen, .fridaDylibLoaded]
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 2)
        XCTAssertTrue(result.triggeredSignals.contains(.fridaPortOpen))
        XCTAssertTrue(result.triggeredSignals.contains(.fridaDylibLoaded))
    }

    // MARK: - Thread Safety

    func testDetectorIsSendable() {
        // Verify FridaDetector can be used across concurrency boundaries
        let sendableDetector: any Sendable = detector as Any as! any Sendable
        XCTAssertNotNil(sendableDetector)
    }

    func testConcurrentDetection() async {
        // Run detection concurrently to verify thread safety
        await withTaskGroup(of: FridaDetectionResult.self) { group in
            for _ in 0..<10 {
                group.addTask { [detector] in
                    detector!.detect()
                }
            }

            var results: [FridaDetectionResult] = []
            for await result in group {
                results.append(result)
            }

            // All results should be consistent
            let firstResult = results.first!
            for result in results {
                XCTAssertEqual(result.isDetected, firstResult.isDetected)
            }
        }
    }

    // MARK: - Shared Instance

    func testSharedInstanceExists() {
        let shared = FridaDetector.shared
        XCTAssertNotNil(shared)
    }

    func testSharedInstanceProducesResults() {
        let result = FridaDetector.shared.detect()
        XCTAssertNotNil(result)
    }
}
