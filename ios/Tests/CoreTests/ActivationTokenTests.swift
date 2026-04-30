// PMSS - PayMedia Mobile Security Suite
// ActivationTokenTests.swift - Tests for JWT activation token parsing
// Copyright (c) 2025 PayMedia. All rights reserved.

import XCTest
import Security
@testable import Core

final class ActivationTokenTests: XCTestCase {

    // MARK: - Test RSA Keypair (shared across tests for F4-compliant signing)

    private static var privateKey: SecKey = {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            fatalError("RSA gen failed: \(err!.takeRetainedValue())")
        }
        return key
    }()

    private static let publicKeyBase64: String = {
        let pub = SecKeyCopyPublicKey(privateKey)!
        var err: Unmanaged<CFError>?
        return (SecKeyCopyExternalRepresentation(pub, &err) as Data?)!.base64EncodedString()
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
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Builds a properly RS256-signed JWT. The payload is injected directly; if
    /// required top-level claims (iss/exp) are missing, sensible defaults are
    /// added so these tests (which focus on `pmss.*` validation) keep passing.
    private func makeToken(payload: [String: Any]) -> String {
        var full = payload
        if full["iss"] == nil { full["iss"] = "pmss.paymedia.lk" }
        if full["exp"] == nil { full["exp"] = Int(Date().timeIntervalSince1970) + 3600 }

        let header = ["alg": "RS256", "typ": "JWT"]
        let headerJson = try! JSONSerialization.data(withJSONObject: header)
        let payloadJson = try! JSONSerialization.data(withJSONObject: full)
        let headerB64 = base64UrlEncode(headerJson)
        let payloadB64 = base64UrlEncode(payloadJson)
        let signingInput = "\(headerB64).\(payloadB64)".data(using: .utf8)!

        var err: Unmanaged<CFError>?
        let sig = SecKeyCreateSignature(
            Self.privateKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            signingInput as CFData,
            &err
        )! as Data
        return "\(headerB64).\(payloadB64).\(base64UrlEncode(sig))"
    }

    // MARK: - Valid Token

    func testValidTokenExtractsAllFields() throws {
        let payload: [String: Any] = [
            "iss": "pmss.paymedia.lk",
            "sub": "test-env-id",
            "exp": Int(Date().timeIntervalSince1970) + 86400,
            "iat": Int(Date().timeIntervalSince1970),
            "pmss": [
                "org_id": "test-org-id",
                "org_slug": "testbank",
                "app_id": "test-app-id",
                "bundle_id": "lk.test.app",
                "platform": "ios",
                "environment": "prod",
                "modules": ["APPSHIELD", "DEVICESHIELD"],
                "config_url": "https://api.pmss.paymedia.lk",
                "mad_quota": 500000
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)

        XCTAssertEqual(config.appId, "test-app-id")
        XCTAssertEqual(config.orgId, "test-org-id")
        XCTAssertEqual(config.orgSlug, "testbank")
        XCTAssertEqual(config.environment, .production)
        XCTAssertEqual(config.configURL, URL(string: "https://api.pmss.paymedia.lk"))
        XCTAssertEqual(config.madQuota, 500000)
        XCTAssertEqual(config.activationToken, token)

        // Modules should contain exactly appShield and deviceShield
        XCTAssertEqual(config.modules.count, 2)
        XCTAssertTrue(config.modules.contains(.appShield))
        XCTAssertTrue(config.modules.contains(.deviceShield))
    }

    func testValidTokenWithStagingEnvironment() throws {
        let payload: [String: Any] = [
            "iss": "pmss.paymedia.lk",
            "sub": "test-env-id",
            "exp": Int(Date().timeIntervalSince1970) + 86400,
            "iat": Int(Date().timeIntervalSince1970),
            "pmss": [
                "org_id": "org-staging",
                "org_slug": "stagingbank",
                "app_id": "staging-app",
                "environment": "staging",
                "modules": ["CRYPTOSHIELD"],
                "config_url": "https://staging.pmss.paymedia.lk"
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)

        XCTAssertEqual(config.environment, .staging)
        XCTAssertEqual(config.modules.count, 1)
        XCTAssertTrue(config.modules.contains(.cryptoShield))
    }

    func testValidTokenWithDevEnvironment() throws {
        let payload: [String: Any] = [
            "iss": "pmss.paymedia.lk",
            "sub": "test-env-id",
            "exp": Int(Date().timeIntervalSince1970) + 86400,
            "iat": Int(Date().timeIntervalSince1970),
            "pmss": [
                "org_id": "org-dev",
                "org_slug": "devbank",
                "app_id": "dev-app",
                "environment": "dev"
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)

        XCTAssertEqual(config.environment, .dev)
        // No modules specified => defaults to all
        XCTAssertEqual(config.modules, PMSSModuleType.all)
    }

    // MARK: - Malformed Token

    func testMalformedTokenNotThreeParts() {
        // Only two parts
        XCTAssertThrowsError(try PMSSConfig(activationToken: "part1.part2")) { error in
            guard case PMSSConfigError.invalidTokenFormat(let detail) = error else {
                XCTFail("Expected invalidTokenFormat, got \(error)")
                return
            }
            XCTAssertTrue(detail.contains("3"), "Error should mention expected 3 parts")
        }

        // Only one part
        XCTAssertThrowsError(try PMSSConfig(activationToken: "singlepart")) { error in
            guard case PMSSConfigError.invalidTokenFormat = error else {
                XCTFail("Expected invalidTokenFormat, got \(error)")
                return
            }
        }

        // Four parts
        XCTAssertThrowsError(try PMSSConfig(activationToken: "a.b.c.d")) { error in
            guard case PMSSConfigError.invalidTokenFormat = error else {
                XCTFail("Expected invalidTokenFormat, got \(error)")
                return
            }
        }
    }

    func testEmptyTokenThrowsInvalidFormat() {
        XCTAssertThrowsError(try PMSSConfig(activationToken: "")) { error in
            guard case PMSSConfigError.invalidTokenFormat = error else {
                XCTFail("Expected invalidTokenFormat, got \(error)")
                return
            }
        }
    }

    // MARK: - Missing Claims

    func testMissingPmssClaimThrows() {
        // Payload with no "pmss" key
        let payload: [String: Any] = [
            "iss": "pmss.paymedia.lk",
            "sub": "test"
        ]

        let token = makeToken(payload: payload)
        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.missingClaim(let claim) = error else {
                XCTFail("Expected missingClaim, got \(error)")
                return
            }
            XCTAssertEqual(claim, "pmss")
        }
    }

    func testMissingOrgIdThrows() {
        let payload: [String: Any] = [
            "pmss": [
                "org_slug": "bank",
                "app_id": "app"
            ]
        ]

        let token = makeToken(payload: payload)
        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.missingClaim(let claim) = error else {
                XCTFail("Expected missingClaim, got \(error)")
                return
            }
            XCTAssertEqual(claim, "pmss.org_id")
        }
    }

    func testMissingOrgSlugThrows() {
        let payload: [String: Any] = [
            "pmss": [
                "org_id": "org",
                "app_id": "app"
            ]
        ]

        let token = makeToken(payload: payload)
        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.missingClaim(let claim) = error else {
                XCTFail("Expected missingClaim, got \(error)")
                return
            }
            XCTAssertEqual(claim, "pmss.org_slug")
        }
    }

    func testMissingAppIdThrows() {
        let payload: [String: Any] = [
            "pmss": [
                "org_id": "org",
                "org_slug": "bank"
                // app_id missing
            ]
        ]

        let token = makeToken(payload: payload)
        XCTAssertThrowsError(try PMSSConfig(activationToken: token)) { error in
            guard case PMSSConfigError.missingClaim(let claim) = error else {
                XCTFail("Expected missingClaim, got \(error)")
                return
            }
            XCTAssertEqual(claim, "pmss.app_id")
        }
    }

    // MARK: - Optional Fields

    func testOptionalConfigURLMissing() throws {
        let payload: [String: Any] = [
            "pmss": [
                "org_id": "org",
                "org_slug": "bank",
                "app_id": "app"
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)
        XCTAssertNil(config.configURL)
    }

    func testOptionalMadQuotaDefaults() throws {
        let payload: [String: Any] = [
            "pmss": [
                "org_id": "org",
                "org_slug": "bank",
                "app_id": "app"
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)
        XCTAssertEqual(config.madQuota, 0)
    }

    func testUnknownEnvironmentDefaultsToProduction() throws {
        let payload: [String: Any] = [
            "pmss": [
                "org_id": "org",
                "org_slug": "bank",
                "app_id": "app",
                "environment": "unknown_env"
            ]
        ]

        let token = makeToken(payload: payload)
        let config = try PMSSConfig(activationToken: token)
        XCTAssertEqual(config.environment, .production)
    }
}
