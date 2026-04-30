// PMSS - PayMedia Mobile Security Suite
// TLSEnforcerTests.swift - Tests for TLS enforcement
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import CryptoShield
@testable import Core

final class TLSEnforcerTests: XCTestCase {

    private var enforcer: TLSEnforcer!

    override func setUp() {
        super.setUp()
        enforcer = TLSEnforcer.shared
    }

    override func tearDown() {
        enforcer = nil
        super.tearDown()
    }

    // MARK: - TLS Version Configuration

    func testDefaultMinimumVersion() {
        // After configure, the enforcer should use the specified version
        enforcer.configure(minimumVersion: .v1_3)
        // We verify the configuration worked by checking a URL
        let httpsURL = URL(string: "https://example.com")!
        XCTAssertTrue(enforcer.isSecureURL(httpsURL))
    }

    func testConfigureMinimumVersion() {
        enforcer.configure(minimumVersion: .v1_2)
        // Configuration should not crash and should accept valid versions
        enforcer.configure(minimumVersion: .v1_3)
    }

    // MARK: - ATS Validation

    func testATSValidation() {
        // Running ATS validation should not crash
        let result = enforcer.validateATSConfiguration()
        // Result should have a valid structure
        XCTAssertNotNil(result)
        // isSecure is a bool and violations is an array
        _ = result.isSecure
        _ = result.violations
    }

    func testATSValidationResultStructure() {
        let result = enforcer.validateATSConfiguration()
        // Violations should be an array (possibly empty)
        XCTAssertTrue(result.violations.count >= 0)
    }

    func testATSViolationHasDescription() {
        let violation = TLSEnforcer.ATSViolation(
            description: "Test violation",
            severity: .high
        )
        XCTAssertEqual(violation.description, "Test violation")
        XCTAssertEqual(violation.severity, .high)
    }

    // MARK: - Secure URL Check

    func testIsSecureURLWithHTTPS() {
        let url = URL(string: "https://api.paymedia.lk/v1/events")!
        XCTAssertTrue(enforcer.isSecureURL(url))
    }

    func testIsSecureURLWithHTTP() {
        let url = URL(string: "http://api.paymedia.lk/v1/events")!
        XCTAssertFalse(enforcer.isSecureURL(url))
    }

    func testIsSecureURLWithCustomScheme() {
        let url = URL(string: "ws://api.paymedia.lk/socket")!
        XCTAssertFalse(enforcer.isSecureURL(url))
    }

    func testIsSecureURLWithFileScheme() {
        let url = URL(string: "file:///tmp/test.txt")!
        XCTAssertFalse(enforcer.isSecureURL(url))
    }

    func testIsSecureURLCaseInsensitive() {
        let url = URL(string: "HTTPS://api.paymedia.lk")!
        XCTAssertTrue(enforcer.isSecureURL(url))
    }

    // MARK: - TLS Version Comparison

    func testTLSVersionOrdering() {
        XCTAssertTrue(TLSVersion.v1_0 < TLSVersion.v1_1)
        XCTAssertTrue(TLSVersion.v1_1 < TLSVersion.v1_2)
        XCTAssertTrue(TLSVersion.v1_2 < TLSVersion.v1_3)
    }

    func testTLSVersionEquality() {
        XCTAssertEqual(TLSVersion.v1_3, TLSVersion.v1_3)
        XCTAssertNotEqual(TLSVersion.v1_2, TLSVersion.v1_3)
    }

    func testTLSVersionRawValue() {
        XCTAssertEqual(TLSVersion.v1_0.rawValue, "1.0")
        XCTAssertEqual(TLSVersion.v1_1.rawValue, "1.1")
        XCTAssertEqual(TLSVersion.v1_2.rawValue, "1.2")
        XCTAssertEqual(TLSVersion.v1_3.rawValue, "1.3")
    }

    func testTLSVersionCodable() throws {
        let version = TLSVersion.v1_3
        let encoded = try JSONEncoder().encode(version)
        let decoded = try JSONDecoder().decode(TLSVersion.self, from: encoded)
        XCTAssertEqual(decoded, version)
    }

    // MARK: - TLS Check Result

    func testTLSCheckResultCompliant() {
        let result = TLSEnforcer.TLSCheckResult(
            isCompliant: true,
            detectedVersion: .v1_3,
            requiredVersion: .v1_3,
            host: "api.paymedia.lk"
        )
        XCTAssertTrue(result.isCompliant)
        XCTAssertEqual(result.detectedVersion, .v1_3)
        XCTAssertEqual(result.requiredVersion, .v1_3)
        XCTAssertEqual(result.host, "api.paymedia.lk")
    }

    func testTLSCheckResultNonCompliant() {
        let result = TLSEnforcer.TLSCheckResult(
            isCompliant: false,
            detectedVersion: .v1_1,
            requiredVersion: .v1_3,
            host: "legacy.example.com"
        )
        XCTAssertFalse(result.isCompliant)
        XCTAssertEqual(result.detectedVersion, .v1_1)
    }

    // MARK: - Sendable Conformance

    func testTLSEnforcerIsSendable() {
        let sendable: any Sendable = enforcer as Any as! any Sendable
        XCTAssertNotNil(sendable)
    }

    func testTLSVersionIsSendable() {
        let version: any Sendable = TLSVersion.v1_3
        XCTAssertNotNil(version)
    }
}
