// PMSS - PayMedia Mobile Security Suite
// SecureEnclaveChecker.swift - Hardware security element verification
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import Core

/// Verifies Secure Enclave availability and functionality for trust scoring.
///
/// The Secure Enclave provides hardware-backed key storage and cryptographic
/// operations. Its availability is a strong signal of device integrity.
///
/// ## Scoring
///
/// | Condition                          | Score |
/// |------------------------------------|-------|
/// | Secure Enclave available & working | 100   |
/// | Software-only crypto               |  50   |
///
/// ## Detection Method
///
/// Attempts to create an elliptic curve key pair backed by the Secure Enclave.
/// If the key is successfully created, the Secure Enclave is available and functional.
///
/// ## Thread Safety
///
/// Thread-safe. Keys created for testing are deleted after verification.
public final class SecureEnclaveChecker: Sendable {

    // MARK: - Constants

    /// Tag used for the test key in the Keychain.
    private static let testKeyTag = "lk.paymedia.pmss.deviceshield.se.test"

    // MARK: - Initialization

    /// Creates a new Secure Enclave checker.
    public init() {}

    // MARK: - Check

    /// Verifies Secure Enclave availability and produces a trust score.
    ///
    /// Creates a test EC P-256 key pair with Secure Enclave backing.
    /// The key is deleted immediately after the test.
    ///
    /// - Returns: A ``SecureEnclaveResult`` with the assessment.
    public func check() -> SecureEnclaveResult {
        // Clean up any leftover test key from a previous run
        deleteTestKey()

        let isAvailable = testSecureEnclaveKeyCreation()

        // Clean up the test key
        deleteTestKey()

        let score: Int
        let details: String

        if isAvailable {
            score = 100
            details = "Secure Enclave is available and functional"
        } else {
            score = 50
            details = "Secure Enclave is unavailable; software-only crypto"
        }

        PMSSLogger.shared.debug(
            "Secure Enclave check: available=\(isAvailable) -> score \(score)",
            module: "DeviceShield"
        )

        return SecureEnclaveResult(
            score: score,
            isAvailable: isAvailable,
            details: details
        )
    }

    // MARK: - Private

    /// Attempts to create a Secure Enclave-backed key to verify SE availability.
    private func testSecureEnclaveKeyCreation() -> Bool {
        // Build access control requiring Secure Enclave and private key usage
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            nil
        ) else {
            PMSSLogger.shared.debug(
                "Failed to create access control for SE test",
                module: "DeviceShield"
            )
            return false
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Self.testKeyTag.data(using: .utf8)!,
                kSecAttrAccessControl as String: accessControl
            ] as [String: Any]
        ]

        var error: Unmanaged<CFError>?
        let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error)

        if let privateKey = privateKey {
            // Verify the key can perform a crypto operation
            let testData = "PMSS-SE-Test".data(using: .utf8)!

            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                return false
            }

            // Attempt to encrypt then decrypt (sign then verify) as a functional test
            var signError: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                privateKey,
                .ecdsaSignatureMessageX962SHA256,
                testData as CFData,
                &signError
            ) else {
                return false
            }

            let verified = SecKeyVerifySignature(
                publicKey,
                .ecdsaSignatureMessageX962SHA256,
                testData as CFData,
                signature,
                nil
            )

            return verified
        }

        if let error = error {
            let nsError = error.takeRetainedValue() as Error as NSError
            PMSSLogger.shared.debug(
                "Secure Enclave key creation failed: \(nsError.localizedDescription) (code: \(nsError.code))",
                module: "DeviceShield"
            )
        }

        return false
    }

    /// Deletes the test key from the Keychain.
    private func deleteTestKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.testKeyTag.data(using: .utf8)!,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]

        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - Secure Enclave Result

/// The result of a Secure Enclave availability verification.
public struct SecureEnclaveResult: Sendable {

    /// Trust score for the hardware security signal (0-100).
    public let score: Int

    /// Whether the Secure Enclave is available and functional.
    public let isAvailable: Bool

    /// Human-readable description of the assessment.
    public let details: String
}
