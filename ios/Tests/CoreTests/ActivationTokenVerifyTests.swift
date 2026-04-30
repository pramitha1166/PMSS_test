// PMSS - PayMedia Mobile Security Suite
// ActivationTokenVerifyTests.swift - Tests for F4 RS256 JWT verification
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
import Security
@testable import Core

/// Tests for the F4 port: client-side RS256 JWT signature verification before
/// trusting activation-token claims.
final class ActivationTokenVerifyTests: XCTestCase {

    // MARK: - Test RSA Keypair

    /// RSA keypair created once per test run. The public key is base64-encoded
    /// (PKCS#1 external representation) and assigned to
    /// `PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64` in `setUp`.
    private static var privateKey: SecKey = {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            fatalError("failed to create test RSA key: \(error!.takeRetainedValue())")
        }
        return key
    }()

    private static let publicKeyBase64: String = {
        guard let pub = SecKeyCopyPublicKey(privateKey) else {
            fatalError("SecKeyCopyPublicKey failed")
        }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
            fatalError("SecKeyCopyExternalRepresentation failed")
        }
        return data.base64EncodedString()
    }()

    private var savedEmbeddedKey: String = ""

    override func setUp() {
        super.setUp()
        savedEmbeddedKey = PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64
        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = Self.publicKeyBase64
    }

    override func tearDown() {
        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = savedEmbeddedKey
        super.tearDown()
    }

    // MARK: - Helpers

    private func base64UrlEncode(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func signRS256(input: Data) -> Data {
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            Self.privateKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            input as CFData,
            &error
        ) as Data? else {
            fatalError("RS256 sign failed: \(error!.takeRetainedValue())")
        }
        return sig
    }

    /// Builds a properly RS256-signed JWT with the given header+payload.
    private func makeSignedToken(
        header: [String: Any] = ["alg": "RS256", "typ": "JWT"],
        payload: [String: Any]
    ) -> String {
        let headerJson = try! JSONSerialization.data(withJSONObject: header)
        let payloadJson = try! JSONSerialization.data(withJSONObject: payload)
        let headerB64 = base64UrlEncode(headerJson)
        let payloadB64 = base64UrlEncode(payloadJson)
        let signingInput = "\(headerB64).\(payloadB64)".data(using: .utf8)!
        let sig = signRS256(input: signingInput)
        return "\(headerB64).\(payloadB64).\(base64UrlEncode(sig))"
    }

    private func validPayload() -> [String: Any] {
        return [
            "iss": "pmss.paymedia.lk",
            "sub": "test-env-id",
            "exp": Int(Date().timeIntervalSince1970) + 3600,
            "iat": Int(Date().timeIntervalSince1970),
            "pmss": [
                "org_id": "test-org-id",
                "org_slug": "testbank",
                "app_id": "test-app-id",
                "environment": "production",
                "modules": ["APPSHIELD", "DEVICESHIELD"],
                "config_url": "https://api.paymedia.lk",
                "mad_quota": 500_000
            ]
        ]
    }

    // MARK: - Valid signed token

    func testValidSignedTokenPopulatesClaims() throws {
        let token = makeSignedToken(payload: validPayload())
        let config = try PMSSConfig(activationToken: token)

        XCTAssertEqual(config.appId, "test-app-id")
        XCTAssertEqual(config.orgId, "test-org-id")
        XCTAssertEqual(config.orgSlug, "testbank")
        XCTAssertEqual(config.environment, .production)
        XCTAssertEqual(config.configURL, URL(string: "https://api.paymedia.lk"))
        XCTAssertEqual(config.madQuota, 500_000)
    }

    // MARK: - alg=none forgery

    func testAlgNoneRejected() {
        // Build a token with alg=none and NO signature — must be rejected.
        let header: [String: Any] = ["alg": "none", "typ": "JWT"]
        let headerJson = try! JSONSerialization.data(withJSONObject: header)
        let payloadJson = try! JSONSerialization.data(withJSONObject: validPayload())
        let token = "\(base64UrlEncode(headerJson)).\(base64UrlEncode(payloadJson))."

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("none") || detail.contains("RS256"))
        }
    }

    func testSymmetricAlgRejected() {
        let header: [String: Any] = ["alg": "HS256", "typ": "JWT"]
        let headerJson = try! JSONSerialization.data(withJSONObject: header)
        let payloadJson = try! JSONSerialization.data(withJSONObject: validPayload())
        let token = "\(base64UrlEncode(headerJson)).\(base64UrlEncode(payloadJson)).deadbeef"

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
        }
    }

    // MARK: - Wrong issuer

    func testWrongIssuerRejected() {
        var payload = validPayload()
        payload["iss"] = "evil.example.com"
        let token = makeSignedToken(payload: payload)

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("issuer"))
        }
    }

    // MARK: - Expired

    func testExpiredTokenRejected() {
        var payload = validPayload()
        payload["exp"] = Int(Date().timeIntervalSince1970) - 60
        let token = makeSignedToken(payload: payload)

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("expired"))
        }
    }

    // MARK: - Config URL allow-list

    func testDisallowedConfigURLRejected() {
        var payload = validPayload()
        var pmss = payload["pmss"] as! [String: Any]
        pmss["config_url"] = "https://evil.example.com"
        payload["pmss"] = pmss
        let token = makeSignedToken(payload: payload)

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("allow-list"))
        }
    }

    func testHTTPConfigURLRejectedInProductionEnv() {
        var payload = validPayload()
        var pmss = payload["pmss"] as! [String: Any]
        pmss["config_url"] = "http://127.0.0.1:8080"
        pmss["environment"] = "production"
        payload["pmss"] = pmss
        let token = makeSignedToken(payload: payload)

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
        }
    }

    func testSubdomainOfPaymediaAllowed() throws {
        var payload = validPayload()
        var pmss = payload["pmss"] as! [String: Any]
        pmss["config_url"] = "https://deep.sub.paymedia.lk"
        payload["pmss"] = pmss
        let token = makeSignedToken(payload: payload)

        let config = try PMSSConfig(activationToken: token)
        XCTAssertEqual(config.configURL, URL(string: "https://deep.sub.paymedia.lk"))
    }

    // MARK: - Forged signature

    func testForgedSignatureRejected() {
        let payload = validPayload()
        let headerJson = try! JSONSerialization.data(withJSONObject: ["alg": "RS256", "typ": "JWT"])
        let payloadJson = try! JSONSerialization.data(withJSONObject: payload)
        // Random bytes pretending to be a signature.
        let fakeSig = Data(repeating: 0x41, count: 256)
        let token = "\(base64UrlEncode(headerJson)).\(base64UrlEncode(payloadJson))." +
                    base64UrlEncode(fakeSig)

        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("signature"))
        }
    }

    // MARK: - Placeholder embedded key

    func testPlaceholderPublicKeyRejectsInit() {
        // Restore placeholder for this test.
        PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = "REPLACE_WITH_ACTUAL_AUTH_PUBLIC_KEY"
        defer { PMSSConfig.EMBEDDED_AUTH_PUBLIC_KEY_BASE64 = Self.publicKeyBase64 }

        let token = makeSignedToken(payload: validPayload())
        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.invalidActivationToken(let detail) = error else {
                XCTFail("expected invalidActivationToken, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("placeholder"))
        }
    }
}
