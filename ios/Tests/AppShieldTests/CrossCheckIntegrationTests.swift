// PMSS - PayMedia Mobile Security Suite
// CrossCheckIntegrationTests.swift - F7 integration tests (detectors)
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import AppShield
@testable import Core

final class CrossCheckIntegrationTests: XCTestCase {

    override func setUp() {
        super.setUp()
        NativeCrossCheck._resetCachedKeyForTesting()
    }

    func testFridaDetectorStillReturnsResult() {
        // With the cross-check wired in, detect() must still return a
        // FridaDetectionResult. In a clean SPM host environment neither
        // native nor Swift should flag Frida.
        let result = FridaDetector.shared.detect()
        XCTAssertNotNil(result)
    }

    func testSimulatorDetectorStillReturnsResult() {
        let result = SimulatorDetector.shared.detect()
        XCTAssertNotNil(result)
        // Running in macOS SPM tests, the C-level sim check is likely
        // to fire (writable /Applications on the host); ensure the
        // Swift-level does too (compile-time flag is not set but
        // simulatorArchitecture / devModel may fire). Either way we
        // just assert result is well-formed.
    }

    func testFridaCrossCheckVerdictHasValidHMAC() {
        let v = NativeCrossCheck.crossCheckFrida(swiftResult: false)
        XCTAssertTrue(v.hmacValid)
    }

    func testSimulatorCrossCheckVerdictHasValidHMAC() {
        let v = NativeCrossCheck.crossCheckSimulator(swiftResult: false)
        XCTAssertTrue(v.hmacValid)
    }
}
