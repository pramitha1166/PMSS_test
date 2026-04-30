// PMSS - PayMedia Mobile Security Suite
// SubstrateDetectorTests.swift - Tests for Substrate/hooking detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield

final class SubstrateDetectorTests: XCTestCase {

    private var detector: SubstrateDetector!

    override func setUp() {
        super.setUp()
        detector = SubstrateDetector()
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

        XCTAssertEqual(result1.isDetected, result2.isDetected)
        XCTAssertEqual(result1.triggeredSignals.count, result2.triggeredSignals.count)
    }

    // MARK: - Individual Checks

    func testCheckMobileSubstrateFiles() {
        let result = detector.checkMobileSubstrateFiles()
        XCTAssertNotNil(result)
    }

    func testCheckSubstituteFiles() {
        let result = detector.checkSubstituteFiles()
        XCTAssertNotNil(result)
    }

    func testCheckLibhookerFiles() {
        let result = detector.checkLibhookerFiles()
        XCTAssertNotNil(result)
    }

    func testCheckHookingDylibs() {
        let result = detector.checkHookingDylibs()
        XCTAssertNotNil(result)
    }

    func testCheckSubstrateLibraryPaths() {
        let result = detector.checkSubstrateLibraryPaths()
        XCTAssertNotNil(result)
    }

    func testCheckHookingSignatures() {
        let result = detector.checkHookingSignatures()
        XCTAssertNotNil(result)
    }

    // MARK: - Signal Enumeration

    func testAllSignalCasesAreCovered() {
        let allCases = SubstrateDetectionResult.Signal.allCases
        XCTAssertEqual(allCases.count, 6)
        XCTAssertTrue(allCases.contains(.mobileSubstrateFiles))
        XCTAssertTrue(allCases.contains(.substituteFiles))
        XCTAssertTrue(allCases.contains(.libhookerFiles))
        XCTAssertTrue(allCases.contains(.hookingDylibLoaded))
        XCTAssertTrue(allCases.contains(.substrateLibraryPaths))
        XCTAssertTrue(allCases.contains(.hookingSignaturesDetected))
    }

    func testSignalRawValues() {
        XCTAssertEqual(SubstrateDetectionResult.Signal.mobileSubstrateFiles.rawValue, "mobileSubstrateFiles")
        XCTAssertEqual(SubstrateDetectionResult.Signal.substituteFiles.rawValue, "substituteFiles")
        XCTAssertEqual(SubstrateDetectionResult.Signal.libhookerFiles.rawValue, "libhookerFiles")
        XCTAssertEqual(SubstrateDetectionResult.Signal.hookingDylibLoaded.rawValue, "hookingDylibLoaded")
        XCTAssertEqual(SubstrateDetectionResult.Signal.substrateLibraryPaths.rawValue, "substrateLibraryPaths")
        XCTAssertEqual(SubstrateDetectionResult.Signal.hookingSignaturesDetected.rawValue, "hookingSignaturesDetected")
    }

    // MARK: - Result Model

    func testSubstrateDetectionResultNotDetected() {
        let result = SubstrateDetectionResult(isDetected: false, triggeredSignals: [])
        XCTAssertFalse(result.isDetected)
        XCTAssertTrue(result.triggeredSignals.isEmpty)
    }

    func testSubstrateDetectionResultDetected() {
        let result = SubstrateDetectionResult(
            isDetected: true,
            triggeredSignals: [.mobileSubstrateFiles, .hookingDylibLoaded]
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 2)
    }

    // MARK: - Thread Safety

    func testDetectorIsSendable() {
        let sendableDetector: any Sendable = detector as Any as! any Sendable
        XCTAssertNotNil(sendableDetector)
    }

    func testConcurrentDetection() async {
        await withTaskGroup(of: SubstrateDetectionResult.self) { group in
            for _ in 0..<10 {
                group.addTask { [detector] in
                    detector!.detect()
                }
            }

            var results: [SubstrateDetectionResult] = []
            for await result in group {
                results.append(result)
            }

            let firstResult = results.first!
            for result in results {
                XCTAssertEqual(result.isDetected, firstResult.isDetected)
            }
        }
    }

    // MARK: - Shared Instance

    func testSharedInstanceExists() {
        XCTAssertNotNil(SubstrateDetector.shared)
    }

    func testSharedInstanceProducesResults() {
        let result = SubstrateDetector.shared.detect()
        XCTAssertNotNil(result)
    }
}
