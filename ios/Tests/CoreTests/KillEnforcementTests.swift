// PMSS - PayMedia Mobile Security Suite
// KillEnforcementTests.swift - F8 persistent flag tests
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

final class KillEnforcementTests: XCTestCase {

    override func setUp() {
        super.setUp()
        KillEnforcement.shared.clearKillRequested()
    }

    override func tearDown() {
        KillEnforcement.shared.clearKillRequested()
        super.tearDown()
    }

    func testInitiallyNoKillRequested() {
        XCTAssertNil(KillEnforcement.shared.readKillRequested())
    }

    func testMarkAndReadKillRequested() {
        KillEnforcement.shared.markKillRequested(reason: "test_reason", timestampMs: 42)
        let rec = KillEnforcement.shared.readKillRequested()
        XCTAssertNotNil(rec)
        XCTAssertEqual(rec?.killRequested, true)
        XCTAssertEqual(rec?.killReason, "test_reason")
        XCTAssertEqual(rec?.killTimestamp, 42)
    }

    func testClearRemovesFlag() {
        KillEnforcement.shared.markKillRequested(reason: "x", timestampMs: 1)
        XCTAssertNotNil(KillEnforcement.shared.readKillRequested())
        KillEnforcement.shared.clearKillRequested()
        XCTAssertNil(KillEnforcement.shared.readKillRequested())
    }

    func testOverwriteUpdatesRecord() {
        KillEnforcement.shared.markKillRequested(reason: "first", timestampMs: 1)
        KillEnforcement.shared.markKillRequested(reason: "second", timestampMs: 2)
        let rec = KillEnforcement.shared.readKillRequested()
        XCTAssertEqual(rec?.killReason, "second")
        XCTAssertEqual(rec?.killTimestamp, 2)
    }
}
