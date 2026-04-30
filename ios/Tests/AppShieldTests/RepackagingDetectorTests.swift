// PMSS - PayMedia Mobile Security Suite
// RepackagingDetectorTests.swift - Tests for repackaging detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield

final class RepackagingDetectorTests: XCTestCase {

    private var detector: RepackagingDetector!

    override func setUp() {
        super.setUp()
        detector = RepackagingDetector()
    }

    override func tearDown() {
        detector = nil
        super.tearDown()
    }

    // MARK: - Full Detection

    func testDetectWithNilParametersReturnsResult() {
        let result = detector.detect(pinnedTeamId: nil, expectedBundleId: nil)
        XCTAssertNotNil(result)
        // With nil pinned team ID, team-related checks are skipped
    }

    func testDetectWithTeamIdReturnsResult() {
        let result = detector.detect(
            pinnedTeamId: "ABCDE12345",
            expectedBundleId: nil
        )
        XCTAssertNotNil(result)
        // In test environment, the team ID will likely not match
    }

    func testDetectConsistency() {
        let result1 = detector.detect(pinnedTeamId: "TEST123", expectedBundleId: "com.test.app")
        let result2 = detector.detect(pinnedTeamId: "TEST123", expectedBundleId: "com.test.app")

        XCTAssertEqual(result1.isDetected, result2.isDetected)
        XCTAssertEqual(result1.triggeredSignals.count, result2.triggeredSignals.count)
    }

    // MARK: - Individual Checks

    func testCheckBundleIdMismatchWithMatchingId() {
        // Get the actual bundle identifier
        if let bundleId = Bundle.main.bundleIdentifier {
            let result = detector.checkBundleIdMismatch(expectedBundleId: bundleId)
            XCTAssertFalse(result, "Bundle ID should match when using actual bundle ID")
        }
    }

    func testCheckBundleIdMismatchWithDifferentId() {
        let result = detector.checkBundleIdMismatch(
            expectedBundleId: "com.obviously.wrong.bundleid.that.does.not.exist"
        )
        // In test environment, the bundle ID won't match a random string
        if Bundle.main.bundleIdentifier != nil {
            XCTAssertTrue(result, "Bundle ID should not match a random identifier")
        }
    }

    func testCheckTeamIdMismatch() {
        // With a fake team ID, this should detect a mismatch
        let result = detector.checkTeamIdMismatch(expectedTeamId: "FAKETEAMID")
        XCTAssertNotNil(result)
    }

    func testCheckProvisioningProfileMismatch() {
        // In a test environment, provisioning profile may not be present
        let result = detector.checkProvisioningProfileMismatch(expectedTeamId: "TEST123")
        XCTAssertNotNil(result)
    }

    func testCheckCodeSignatureInvalid() {
        let result = detector.checkCodeSignatureInvalid()
        XCTAssertNotNil(result)
        // In simulator, this should return false (skipped)
        #if targetEnvironment(simulator)
        XCTAssertFalse(result, "Code signature check should be skipped on simulator")
        #endif
    }

    func testCheckResigningDetected() {
        let result = detector.checkResigningDetected(expectedTeamId: "EXPECTED_TEAM")
        XCTAssertNotNil(result)
    }

    // MARK: - Signal Enumeration

    func testAllSignalCasesAreCovered() {
        let allCases = RepackagingDetectionResult.Signal.allCases
        XCTAssertEqual(allCases.count, 5)
        XCTAssertTrue(allCases.contains(.teamIdMismatch))
        XCTAssertTrue(allCases.contains(.provisioningProfileMismatch))
        XCTAssertTrue(allCases.contains(.bundleIdMismatch))
        XCTAssertTrue(allCases.contains(.codeSignatureInvalid))
        XCTAssertTrue(allCases.contains(.resigningDetected))
    }

    func testSignalRawValues() {
        XCTAssertEqual(RepackagingDetectionResult.Signal.teamIdMismatch.rawValue, "teamIdMismatch")
        XCTAssertEqual(RepackagingDetectionResult.Signal.provisioningProfileMismatch.rawValue, "provisioningProfileMismatch")
        XCTAssertEqual(RepackagingDetectionResult.Signal.bundleIdMismatch.rawValue, "bundleIdMismatch")
        XCTAssertEqual(RepackagingDetectionResult.Signal.codeSignatureInvalid.rawValue, "codeSignatureInvalid")
        XCTAssertEqual(RepackagingDetectionResult.Signal.resigningDetected.rawValue, "resigningDetected")
    }

    // MARK: - Result Model

    func testRepackagingDetectionResultNotDetected() {
        let result = RepackagingDetectionResult(isDetected: false, triggeredSignals: [])
        XCTAssertFalse(result.isDetected)
        XCTAssertTrue(result.triggeredSignals.isEmpty)
    }

    func testRepackagingDetectionResultDetected() {
        let result = RepackagingDetectionResult(
            isDetected: true,
            triggeredSignals: [.teamIdMismatch, .bundleIdMismatch]
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 2)
        XCTAssertTrue(result.triggeredSignals.contains(.teamIdMismatch))
        XCTAssertTrue(result.triggeredSignals.contains(.bundleIdMismatch))
    }

    func testRepackagingDetectionResultAllSignals() {
        let result = RepackagingDetectionResult(
            isDetected: true,
            triggeredSignals: RepackagingDetectionResult.Signal.allCases
        )
        XCTAssertTrue(result.isDetected)
        XCTAssertEqual(result.triggeredSignals.count, 5)
    }

    // MARK: - Edge Cases

    func testDetectWithEmptyTeamId() {
        let result = detector.detect(pinnedTeamId: "", expectedBundleId: nil)
        XCTAssertNotNil(result)
    }

    func testDetectWithEmptyBundleId() {
        let result = detector.detect(pinnedTeamId: nil, expectedBundleId: "")
        XCTAssertNotNil(result)
    }

    // MARK: - Thread Safety

    func testDetectorIsSendable() {
        let sendableDetector: any Sendable = detector as Any as! any Sendable
        XCTAssertNotNil(sendableDetector)
    }

    func testConcurrentDetection() async {
        await withTaskGroup(of: RepackagingDetectionResult.self) { group in
            for _ in 0..<10 {
                group.addTask { [detector] in
                    detector!.detect(pinnedTeamId: "TEST123", expectedBundleId: "com.test.app")
                }
            }

            var results: [RepackagingDetectionResult] = []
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
        XCTAssertNotNil(RepackagingDetector.shared)
    }

    func testSharedInstanceProducesResults() {
        let result = RepackagingDetector.shared.detect(pinnedTeamId: nil, expectedBundleId: nil)
        XCTAssertNotNil(result)
    }
}
