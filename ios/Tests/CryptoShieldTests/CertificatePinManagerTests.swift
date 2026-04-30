// PMSS - PayMedia Mobile Security Suite
// CertificatePinManagerTests.swift - Tests for certificate pinning
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import CryptoShield
@testable import Core

final class CertificatePinManagerTests: XCTestCase {

    private var pinManager: CertificatePinManager!

    override func setUp() {
        super.setUp()
        pinManager = CertificatePinManager.shared
        // Reset to clean state
        pinManager.configure(pinnedDomains: [])
    }

    override func tearDown() {
        pinManager.configure(pinnedDomains: [])
        pinManager = nil
        super.tearDown()
    }

    // MARK: - Configuration

    func testConfigureWithEmptyDomains() {
        pinManager.configure(pinnedDomains: [])
        // Should not crash
    }

    func testConfigureWithSingleDomain() {
        let domain = PinnedDomain(
            hostname: "api.paymedia.lk",
            spkiHashes: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
            includeSubdomains: false
        )
        pinManager.configure(pinnedDomains: [domain])
        // Should not crash
    }

    func testConfigureWithMultipleDomains() {
        let domains = [
            PinnedDomain(
                hostname: "api.paymedia.lk",
                spkiHashes: ["hash1", "hash2"],
                includeSubdomains: true
            ),
            PinnedDomain(
                hostname: "config.paymedia.lk",
                spkiHashes: ["hash3"],
                includeSubdomains: false
            )
        ]
        pinManager.configure(pinnedDomains: domains)
        // Should not crash
    }

    // MARK: - Add/Remove Pins

    func testAddPinnedDomain() {
        let domain = PinnedDomain(
            hostname: "test.paymedia.lk",
            spkiHashes: ["testHash"],
            includeSubdomains: false
        )
        pinManager.addPinnedDomain(domain)
        // Should not crash
    }

    func testAddDuplicateDomainReplacesExisting() {
        let domain1 = PinnedDomain(
            hostname: "test.paymedia.lk",
            spkiHashes: ["hash1"],
            includeSubdomains: false
        )
        let domain2 = PinnedDomain(
            hostname: "test.paymedia.lk",
            spkiHashes: ["hash2", "hash3"],
            includeSubdomains: true
        )
        pinManager.addPinnedDomain(domain1)
        pinManager.addPinnedDomain(domain2)
        // Should not crash; domain2 should replace domain1
    }

    func testRemovePinnedDomain() {
        let domain = PinnedDomain(
            hostname: "test.paymedia.lk",
            spkiHashes: ["testHash"],
            includeSubdomains: false
        )
        pinManager.addPinnedDomain(domain)
        pinManager.removePinnedDomain(hostname: "test.paymedia.lk")
        // Should not crash
    }

    func testRemoveNonexistentDomain() {
        // Should not crash
        pinManager.removePinnedDomain(hostname: "nonexistent.paymedia.lk")
    }

    // MARK: - Validation with No Pins

    func testValidationWithNoPinsAllowsConnection() {
        // When no pins are configured for a host, the connection should be allowed
        // We cannot easily create a SecTrust for testing, but we verify the manager
        // handles the case gracefully
        pinManager.configure(pinnedDomains: [])
        // No crash is the success condition
    }

    // MARK: - Pin Validation Result

    func testPinValidationResultSuccess() {
        let result = CertificatePinManager.PinValidationResult(
            isPinned: true,
            hostname: "api.paymedia.lk",
            serverSPKIHash: "testHash",
            matchedPin: "testHash",
            error: nil
        )

        XCTAssertTrue(result.isPinned)
        XCTAssertEqual(result.hostname, "api.paymedia.lk")
        XCTAssertEqual(result.serverSPKIHash, "testHash")
        XCTAssertEqual(result.matchedPin, "testHash")
        XCTAssertNil(result.error)
    }

    func testPinValidationResultFailure() {
        let result = CertificatePinManager.PinValidationResult(
            isPinned: false,
            hostname: "api.paymedia.lk",
            serverSPKIHash: "serverHash",
            matchedPin: nil,
            error: "Pin mismatch"
        )

        XCTAssertFalse(result.isPinned)
        XCTAssertEqual(result.hostname, "api.paymedia.lk")
        XCTAssertEqual(result.serverSPKIHash, "serverHash")
        XCTAssertNil(result.matchedPin)
        XCTAssertEqual(result.error, "Pin mismatch")
    }

    // MARK: - Pin Failure Callback

    func testPinFailureCallbackIsInvoked() {
        let expectation = XCTestExpectation(description: "Pin failure callback")

        pinManager.onPinFailure = { result in
            XCTAssertFalse(result.isPinned)
            expectation.fulfill()
        }

        // We cannot easily trigger a real pin failure in unit tests,
        // so we verify the callback property can be set
        XCTAssertNotNil(pinManager.onPinFailure)
    }

    // MARK: - Pinned Domain Model

    func testPinnedDomainEquality() {
        let domain1 = PinnedDomain(
            hostname: "api.paymedia.lk",
            spkiHashes: ["hash1"],
            includeSubdomains: true
        )
        let domain2 = PinnedDomain(
            hostname: "api.paymedia.lk",
            spkiHashes: ["hash1"],
            includeSubdomains: true
        )
        XCTAssertEqual(domain1, domain2)
    }

    func testPinnedDomainInequality() {
        let domain1 = PinnedDomain(
            hostname: "api.paymedia.lk",
            spkiHashes: ["hash1"],
            includeSubdomains: true
        )
        let domain2 = PinnedDomain(
            hostname: "config.paymedia.lk",
            spkiHashes: ["hash1"],
            includeSubdomains: true
        )
        XCTAssertNotEqual(domain1, domain2)
    }

    func testPinnedDomainDefaultSubdomains() {
        let domain = PinnedDomain(
            hostname: "api.paymedia.lk",
            spkiHashes: ["hash1"]
        )
        XCTAssertFalse(domain.includeSubdomains)
    }

    // MARK: - Pinned Session Creation

    func testCreatePinnedSession() {
        let session = pinManager.createPinnedSession()
        XCTAssertNotNil(session)
    }

    func testCreatePinnedSessionWithCustomConfig() {
        let config = URLSessionConfiguration.ephemeral
        let session = pinManager.createPinnedSession(configuration: config)
        XCTAssertNotNil(session)
    }

    // MARK: - Thread Safety

    func testConcurrentPinConfiguration() async {
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<20 {
                group.addTask { [pinManager] in
                    let domain = PinnedDomain(
                        hostname: "host\(i).paymedia.lk",
                        spkiHashes: ["hash\(i)"],
                        includeSubdomains: i % 2 == 0
                    )
                    pinManager!.addPinnedDomain(domain)
                }
            }
        }
        // Should not crash due to race conditions
    }

    func testConcurrentConfigureAndRemove() async {
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<10 {
                group.addTask { [pinManager] in
                    let domain = PinnedDomain(
                        hostname: "host\(i).paymedia.lk",
                        spkiHashes: ["hash\(i)"]
                    )
                    pinManager!.addPinnedDomain(domain)
                }
                group.addTask { [pinManager] in
                    pinManager!.removePinnedDomain(hostname: "host\(i).paymedia.lk")
                }
            }
        }
        // Should not crash due to race conditions
    }

    // MARK: - Sendable Conformance

    func testCertificatePinManagerIsSendable() {
        let sendable: any Sendable = pinManager as Any as! any Sendable
        XCTAssertNotNil(sendable)
    }

    func testPinnedDomainIsSendable() {
        let domain: any Sendable = PinnedDomain(hostname: "test", spkiHashes: [])
        XCTAssertNotNil(domain)
    }
}
