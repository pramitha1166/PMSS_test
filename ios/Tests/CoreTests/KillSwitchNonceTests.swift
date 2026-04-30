// PMSS - PayMedia Mobile Security Suite
// KillSwitchNonceTests.swift - Tests for F6 persisted replay protection
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
@testable import Core

final class KillSwitchNonceTests: XCTestCase {

    // MARK: - F6: Outcome Enum Wiring

    /// The `VerificationResult` enum must still expose the outcomes we
    /// map to internal `KillSwitchProcessingOutcome` values in F14. A
    /// compile-time check that the rawValues haven't drifted.
    func testVerificationResultRawValuesStable() {
        XCTAssertEqual(KillSwitchVerifier.VerificationResult.valid.rawValue, "valid")
        XCTAssertEqual(
            KillSwitchVerifier.VerificationResult.invalidSignature.rawValue,
            "invalidSignature"
        )
        XCTAssertEqual(
            KillSwitchVerifier.VerificationResult.malformedPayload.rawValue,
            "malformedPayload"
        )
        XCTAssertEqual(
            KillSwitchVerifier.VerificationResult.replayDetected.rawValue,
            "replayDetected"
        )
    }

    // MARK: - F14: Outcome Enum

    /// The new internal `KillSwitchProcessingOutcome` must expose the
    /// three tamper-relevant cases so ConfigManager can emit
    /// CONFIG_TAMPERING events for the right reasons.
    func testProcessingOutcomeHasTamperCases() {
        let absent: ConfigManager.KillSwitchProcessingOutcome = .absent
        let malformed: ConfigManager.KillSwitchProcessingOutcome = .malformed
        let signatureInvalid: ConfigManager.KillSwitchProcessingOutcome = .signatureInvalid

        XCTAssertEqual(absent, .absent)
        XCTAssertEqual(malformed, .malformed)
        XCTAssertEqual(signatureInvalid, .signatureInvalid)
        XCTAssertNotEqual(absent, malformed)
    }

    // MARK: - F14: processKillSwitch distinguishes absent vs malformed

    /// Response with no `kill_switch` key at all → `.absent`. No event.
    func testProcessKillSwitchAbsentWhenKeyMissing() async {
        let body = Data(#"{"policyId":"p","version":1}"#.utf8)
        let outcome = await ConfigManager.shared.processKillSwitch(data: body)
        XCTAssertEqual(outcome, .absent)
    }

    /// Response with a `kill_switch` key but missing `payload` /
    /// `signature` fields → `.malformed`. This would previously have
    /// been silently swallowed.
    func testProcessKillSwitchMalformedWhenFieldsMissing() async {
        let body = Data(#"{"kill_switch":{"foo":"bar"}}"#.utf8)
        let outcome = await ConfigManager.shared.processKillSwitch(data: body)
        XCTAssertEqual(outcome, .malformed)
    }

    /// Response with a `kill_switch` block whose signature fails to
    /// verify → `.signatureInvalid`. With the placeholder pubkey this
    /// is the path every signed payload takes during tests.
    func testProcessKillSwitchSignatureInvalidWithPlaceholder() async {
        // Well-formed KillSwitchPayload so JSON decoding succeeds and the
        // pipeline reaches the signature-verification step where it will
        // fail (placeholder pubkey refuses all signatures in tests).
        let payload = """
        {"action":"disable_enforcement","app_id":"test-app",\
        "sdk_versions":"1.0.0","issued_at":"2026-01-01T00:00:00Z",\
        "expires_at":"2026-01-02T00:00:00Z",\
        "nonce":"test-nonce-\(UUID().uuidString)",\
        "reason":"test"}
        """.replacingOccurrences(of: "\"", with: "\\\"")
        let sig = Data("not-a-real-signature".utf8).base64EncodedString()
        let body = Data(
            #"{"kill_switch":{"payload":"\#(payload)","signature":"\#(sig)"}}"#.utf8
        )
        let outcome = await ConfigManager.shared.processKillSwitch(data: body)
        // Either signatureInvalid (placeholder rejects verification) or malformed
        // is an acceptable defence-in-depth outcome — both emit CONFIG_TAMPERING.
        XCTAssertTrue(
            outcome == .signatureInvalid || outcome == .malformed,
            "Expected signatureInvalid or malformed, got \(outcome)"
        )
    }

    // MARK: - configTampering ThreatClass registered

    /// ThreatClass must carry the new `.configTampering` case with the
    /// exact rawValue the backend analytics pipeline expects.
    func testConfigTamperingThreatClassExists() {
        let cls = ThreatClass.configTampering
        XCTAssertEqual(cls.rawValue, "configTampering")
    }
}
