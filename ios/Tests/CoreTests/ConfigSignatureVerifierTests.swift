// PMSS - PayMedia Mobile Security Suite
// ConfigSignatureVerifierTests.swift - Tests for F1/F3 fail-closed behaviour
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
import CryptoKit
@testable import Core

final class ConfigSignatureVerifierTests: XCTestCase {

    // MARK: - F3: Config Signature Verifier

    /// With the placeholder still present (check-in state of the repo),
    /// every verification must fail closed.
    func testVerifyFailsClosedWhenPlaceholderPresent() {
        let payload = Data("anything".utf8)
        let fakeSig = Data("sig".utf8).base64EncodedString()

        // The embedded constant is the placeholder by default.
        XCTAssertEqual(
            ConfigSignatureVerifier.embeddedPublicKeyBase64,
            "REPLACE_WITH_ACTUAL_CONFIG_PUBLIC_KEY",
            "Check-in default must be the placeholder — per-tenant pipeline substitutes"
        )

        XCTAssertFalse(
            ConfigSignatureVerifier.verify(payload: payload, signatureBase64: fakeSig),
            "Verification must fail closed while the public key is the placeholder"
        )
    }

    /// Invalid Base64 in the signature must be rejected, not crash.
    func testVerifyRejectsMalformedBase64() {
        let payload = Data("body".utf8)
        XCTAssertFalse(
            ConfigSignatureVerifier.verify(payload: payload, signatureBase64: "!!!not-base64!!!"),
            "Malformed Base64 signature must be rejected"
        )
    }

    // MARK: - F1: Kill Switch Placeholder Name

    /// The iOS kill-switch placeholder constant must match the Android
    /// EMBEDDED_PUBLIC_KEY_BASE64 value character-for-character so that
    /// any repo-wide grep catches both sides during per-tenant build.
    func testKillSwitchPlaceholderMatchesAndroidNaming() {
        XCTAssertEqual(
            KillSwitchVerifier.embeddedPublicKeyBase64,
            "REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY"
        )
    }

    /// With the placeholder present, any signed kill switch must be
    /// rejected with `.invalidSignature` — never accepted.
    func testKillSwitchFailsClosedOnPlaceholder() async {
        let signed = SignedKillSwitch(
            payload: "{}",
            signature: Data("fake".utf8).base64EncodedString()
        )

        let result = await KillSwitchVerifier.shared.verify(
            signed,
            currentAppId: "com.test.app",
            currentSdkVersion: "1.0.0"
        )
        XCTAssertEqual(result, .invalidSignature)
    }
}
