// PMSS - PayMedia Mobile Security Suite
// ThreatEventTests.swift - Tests for ThreatEvent model serialization
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

final class ThreatEventTests: XCTestCase {

    // MARK: - Creation

    func testThreatEventCreation() {
        let eventId = UUID()
        let timestamp = Date()

        let event = ThreatEvent(
            eventId: eventId,
            timestamp: timestamp,
            appId: "com.test.app",
            deviceHash: "device123",
            sessionHash: "session456",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        XCTAssertEqual(event.id, eventId)
        XCTAssertEqual(event.eventId, eventId)
        XCTAssertEqual(event.timestamp, timestamp)
        XCTAssertEqual(event.schemaVersion, 2)
        XCTAssertEqual(event.appId, "com.test.app")
        XCTAssertEqual(event.deviceHash, "device123")
        XCTAssertEqual(event.sessionHash, "session456")
        XCTAssertEqual(event.module, .appShield)
        XCTAssertEqual(event.threatClass, .fridaDetected)
        XCTAssertEqual(event.severity, .critical)
        XCTAssertEqual(event.actionTaken, .kill)
        XCTAssertEqual(event.osPlatform, "ios")
        XCTAssertEqual(event.sdkVersion, ThreatEvent.currentSDKVersion)
        XCTAssertNil(event.offenderPkg)
        XCTAssertEqual(event.riskScore, 10)
        XCTAssertNil(event.hmacSha256)
    }

    func testThreatEventWithOffenderPkg() {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "device123",
            sessionHash: "session456",
            module: .ratShield,
            threatClass: .knownRatInstalled,
            severity: .critical,
            actionTaken: .block,
            offenderPkg: "com.malicious.rat",
            riskScore: 5
        )

        XCTAssertEqual(event.offenderPkg, "com.malicious.rat")
        XCTAssertEqual(event.module, .ratShield)
    }

    // MARK: - Risk Score Clamping

    func testRiskScoreClampedToValidRange() {
        let eventHigh = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 150
        )
        XCTAssertEqual(eventHigh.riskScore, 100, "Risk score above 100 should be clamped to 100")

        let eventLow = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: -20
        )
        XCTAssertEqual(eventLow.riskScore, 0, "Risk score below 0 should be clamped to 0")
    }

    // MARK: - JSON Serialization

    func testJSONRoundTrip() throws {
        let eventId = UUID()
        let timestamp = Date()

        let event = ThreatEvent(
            eventId: eventId,
            timestamp: timestamp,
            appId: "com.test.serialization",
            deviceHash: "abc123def456",
            sessionHash: "session789",
            module: .overlayShield,
            threatClass: .screenRecording,
            severity: .medium,
            actionTaken: .warn,
            offenderPkg: "com.screen.recorder",
            riskScore: 65
        )

        let jsonData = try event.toJSONData()
        XCTAssertFalse(jsonData.isEmpty, "JSON data should not be empty")

        let decoded = try ThreatEvent.from(jsonData: jsonData)

        XCTAssertEqual(decoded.id, eventId)
        XCTAssertEqual(decoded.schemaVersion, 2)
        XCTAssertEqual(decoded.appId, "com.test.serialization")
        XCTAssertEqual(decoded.deviceHash, "abc123def456")
        XCTAssertEqual(decoded.sessionHash, "session789")
        XCTAssertEqual(decoded.module, .overlayShield)
        XCTAssertEqual(decoded.threatClass, .screenRecording)
        XCTAssertEqual(decoded.severity, .medium)
        XCTAssertEqual(decoded.actionTaken, .warn)
        XCTAssertEqual(decoded.osPlatform, "ios")
        XCTAssertEqual(decoded.offenderPkg, "com.screen.recorder")
        XCTAssertEqual(decoded.riskScore, 65)
    }

    func testJSONContainsExpectedKeys() throws {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        let jsonData = try event.toJSONData()
        let jsonString = String(data: jsonData, encoding: .utf8)!

        // Verify key fields are present in the JSON
        XCTAssertTrue(jsonString.contains("\"eventId\""), "JSON should contain eventId key")
        XCTAssertTrue(jsonString.contains("\"timestamp\""), "JSON should contain timestamp key")
        XCTAssertTrue(jsonString.contains("\"schemaVersion\""), "JSON should contain schemaVersion key")
        XCTAssertTrue(jsonString.contains("\"appId\""), "JSON should contain appId key")
        XCTAssertTrue(jsonString.contains("\"deviceHash\""), "JSON should contain deviceHash key")
        XCTAssertTrue(jsonString.contains("\"sessionHash\""), "JSON should contain sessionHash key")
        XCTAssertTrue(jsonString.contains("\"module\""), "JSON should contain module key")
        XCTAssertTrue(jsonString.contains("\"threatClass\""), "JSON should contain threatClass key")
        XCTAssertTrue(jsonString.contains("\"severity\""), "JSON should contain severity key")
        XCTAssertTrue(jsonString.contains("\"actionTaken\""), "JSON should contain actionTaken key")
        XCTAssertTrue(jsonString.contains("\"osPlatform\""), "JSON should contain osPlatform key")
        XCTAssertTrue(jsonString.contains("\"osVersion\""), "JSON should contain osVersion key")
        XCTAssertTrue(jsonString.contains("\"sdkVersion\""), "JSON should contain sdkVersion key")
        XCTAssertTrue(jsonString.contains("\"riskScore\""), "JSON should contain riskScore key")
    }

    func testJSONSortedKeys() throws {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        let jsonData = try event.toJSONData()
        let jsonString = String(data: jsonData, encoding: .utf8)!

        // With sortedKeys, "actionTaken" should appear before "appId" (alphabetical)
        let actionIndex = jsonString.range(of: "actionTaken")!.lowerBound
        let appIdIndex = jsonString.range(of: "appId")!.lowerBound
        XCTAssertTrue(actionIndex < appIdIndex, "Keys should be sorted alphabetically")
    }

    func testHmacFieldSerialization() throws {
        var event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        // Without HMAC
        let jsonWithoutHmac = try event.toJSONData()
        let decodedWithout = try ThreatEvent.from(jsonData: jsonWithoutHmac)
        XCTAssertNil(decodedWithout.hmacSha256)

        // With HMAC
        event.hmacSha256 = "abcdef1234567890"
        let jsonWithHmac = try event.toJSONData()
        let decodedWith = try ThreatEvent.from(jsonData: jsonWithHmac)
        XCTAssertEqual(decodedWith.hmacSha256, "abcdef1234567890")
    }

    // MARK: - ThreatClass

    func testAllThreatClassesHaveRawValues() {
        for threatClass in ThreatClass.allCases {
            XCTAssertFalse(threatClass.rawValue.isEmpty, "\(threatClass) should have a non-empty raw value")
        }
    }

    func testThreatClassCount() {
        // Verify the expected number of threat classes
        XCTAssertEqual(
            ThreatClass.allCases.count,
            36,
            "Should have 36 threat classes matching the canonical schema"
        )
    }

    func testThreatClassCodable() throws {
        for threatClass in ThreatClass.allCases {
            let data = try JSONEncoder().encode(threatClass)
            let decoded = try JSONDecoder().decode(ThreatClass.self, from: data)
            XCTAssertEqual(
                threatClass,
                decoded,
                "\(threatClass) should survive encode/decode cycle"
            )
        }
    }

    func testThreatClassCategoryExistence() {
        // App Integrity
        XCTAssertNotNil(ThreatClass(rawValue: "fridaDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "xposedDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "debuggerAttached"))
        XCTAssertNotNil(ThreatClass(rawValue: "appSignatureMismatch"))
        XCTAssertNotNil(ThreatClass(rawValue: "emulatorDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "binaryTampered"))

        // Overlay / Screen
        XCTAssertNotNil(ThreatClass(rawValue: "overlayDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "accessibilityAbuse"))
        XCTAssertNotNil(ThreatClass(rawValue: "tapjacking"))
        XCTAssertNotNil(ThreatClass(rawValue: "screenRecording"))
        XCTAssertNotNil(ThreatClass(rawValue: "customKeyboard"))

        // Remote Access
        XCTAssertNotNil(ThreatClass(rawValue: "knownRatInstalled"))
        XCTAssertNotNil(ThreatClass(rawValue: "accessibilityRat"))
        XCTAssertNotNil(ThreatClass(rawValue: "c2Traffic"))
        XCTAssertNotNil(ThreatClass(rawValue: "processInjection"))
        XCTAssertNotNil(ThreatClass(rawValue: "remoteDesktopActive"))

        // Device Posture
        XCTAssertNotNil(ThreatClass(rawValue: "rootDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "jailbreakDetected"))
        XCTAssertNotNil(ThreatClass(rawValue: "osOutdated"))
        XCTAssertNotNil(ThreatClass(rawValue: "noScreenLock"))

        // Attestation / Crypto
        XCTAssertNotNil(ThreatClass(rawValue: "appAttestFail"))
        XCTAssertNotNil(ThreatClass(rawValue: "certPinFailure"))
        XCTAssertNotNil(ThreatClass(rawValue: "cleartextTraffic"))

        // Authentication
        XCTAssertNotNil(ThreatClass(rawValue: "authFailure"))
        XCTAssertNotNil(ThreatClass(rawValue: "biometricSpoof"))
        XCTAssertNotNil(ThreatClass(rawValue: "behaviouralAnomaly"))
    }

    // MARK: - Schema Version

    func testSchemaVersionIs2() {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        XCTAssertEqual(event.schemaVersion, 2, "Schema version should be 2")
    }

    // MARK: - Platform

    func testPlatformIsIOS() {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        XCTAssertEqual(event.osPlatform, "ios", "Platform should be 'ios'")
    }

    // MARK: - SDK Version

    func testSDKVersionNotEmpty() {
        XCTAssertFalse(
            ThreatEvent.currentSDKVersion.isEmpty,
            "SDK version should not be empty"
        )
    }

    func testEventContainsSDKVersion() {
        let event = ThreatEvent(
            appId: "com.test.app",
            deviceHash: "d",
            sessionHash: "s",
            module: .appShield,
            threatClass: .fridaDetected,
            severity: .critical,
            actionTaken: .kill,
            riskScore: 10
        )

        XCTAssertEqual(event.sdkVersion, ThreatEvent.currentSDKVersion)
    }
}
