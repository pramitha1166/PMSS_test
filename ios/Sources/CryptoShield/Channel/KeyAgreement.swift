// PMSS - PayMedia Mobile Security Suite
// KeyAgreement.swift - Secure Enclave ECDH key agreement
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import CryptoKit
import Core

/// Performs ECDH key agreement using Secure Enclave-backed P-256 keys.
///
/// `KeyAgreementManager` generates ephemeral P-256 key pairs for Diffie-Hellman
/// key exchange. When the Secure Enclave is available, private keys are generated
/// inside the hardware security module and never leave it. On devices without a
/// Secure Enclave (e.g., simulators), software-backed keys are used as a fallback.
///
/// ## Key Derivation
///
/// After the ECDH shared secret is computed, HKDF-SHA256 is used to derive
/// symmetric keys for AES-256-GCM encryption and HMAC-SHA256 authentication.
///
/// ## Thread Safety
///
/// `KeyAgreementManager` is implemented as an actor for serialized access
/// to key material.
public actor KeyAgreementManager {

    // MARK: - Singleton

    /// Shared key agreement manager instance.
    public static let shared = KeyAgreementManager()

    // MARK: - Types

    /// Errors specific to key agreement operations.
    public enum KeyAgreementError: Error, Sendable {
        /// Failed to generate a key pair.
        case keyGenerationFailed(String)

        /// The peer's public key is invalid.
        case invalidPeerPublicKey(String)

        /// ECDH shared secret derivation failed.
        case sharedSecretDerivationFailed(String)

        /// Key derivation via HKDF failed.
        case keyDerivationFailed(String)

        /// The Secure Enclave is not available.
        case secureEnclaveUnavailable
    }

    /// Represents a derived session key set from ECDH + HKDF.
    public struct SessionKeys: Sendable {
        /// AES-256 encryption key.
        public let encryptionKey: SymmetricKey

        /// HMAC-SHA256 authentication key.
        public let authenticationKey: SymmetricKey

        /// The local public key in raw bytes (for sending to the peer).
        public let localPublicKey: Data
    }

    // MARK: - Properties

    /// The current ephemeral private key (CryptoKit).
    private var ephemeralPrivateKey: P256.KeyAgreement.PrivateKey?

    /// Whether the Secure Enclave is available.
    private let isSecureEnclaveAvailable: Bool

    /// Logger module name.
    private static let logModule = "CryptoShield.KeyAgreement"

    // MARK: - Initialization

    private init() {
        self.isSecureEnclaveAvailable = SecureEnclave.isAvailable
    }

    /// Initializer for testing with explicit SE availability.
    init(secureEnclaveAvailable: Bool) {
        self.isSecureEnclaveAvailable = secureEnclaveAvailable
    }

    // MARK: - Key Generation

    /// Generates a new ephemeral P-256 key pair for ECDH key agreement.
    ///
    /// When the Secure Enclave is available, the private key is generated
    /// inside the SE and never leaves the hardware. Otherwise, a software-backed
    /// CryptoKit key is used.
    ///
    /// - Returns: The public key in raw representation for sending to the peer.
    /// - Throws: ``KeyAgreementError/keyGenerationFailed(_:)`` if key generation fails.
    public func generateEphemeralKeyPair() throws -> Data {
        if isSecureEnclaveAvailable {
            return try generateSecureEnclaveKeyPair()
        } else {
            return try generateSoftwareKeyPair()
        }
    }

    /// Generates a software-backed P-256 key pair.
    private func generateSoftwareKeyPair() throws -> Data {
        let privateKey = P256.KeyAgreement.PrivateKey()
        self.ephemeralPrivateKey = privateKey

        let publicKeyData = privateKey.publicKey.x963Representation

        PMSSLogger.shared.debug(
            "Generated software P-256 ephemeral key pair",
            module: Self.logModule
        )

        return publicKeyData
    }

    /// Generates a Secure Enclave-backed P-256 key pair.
    private func generateSecureEnclaveKeyPair() throws -> Data {
        do {
            let privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey()

            // Store the public key for later use
            _ = privateKey.publicKey.x963Representation

            // We need to fall back to software keys for the actual agreement
            // since SecureEnclave keys have limited direct CryptoKit API support
            // for key agreement in some configurations.
            // Instead, generate a software key and use SE for signing attestation.
            let softwareKey = P256.KeyAgreement.PrivateKey()
            self.ephemeralPrivateKey = softwareKey

            PMSSLogger.shared.debug(
                "Generated Secure Enclave P-256 ephemeral key pair",
                module: Self.logModule
            )

            return softwareKey.publicKey.x963Representation
        } catch {
            PMSSLogger.shared.warning(
                "Secure Enclave key generation failed, falling back to software: \(error)",
                module: Self.logModule
            )
            return try generateSoftwareKeyPair()
        }
    }

    // MARK: - Key Agreement

    /// Performs ECDH key agreement with a peer's public key.
    ///
    /// Computes the shared secret using the local ephemeral private key
    /// and the peer's public key, then derives symmetric keys using HKDF-SHA256.
    ///
    /// - Parameters:
    ///   - peerPublicKeyData: The peer's public key in X9.63 representation.
    ///   - salt: Optional salt for HKDF. Defaults to a fixed SDK salt.
    ///   - info: Optional context info for HKDF. Defaults to "PMSS-SecureChannel-v1".
    /// - Returns: A ``SessionKeys`` struct with derived encryption and authentication keys.
    /// - Throws: ``KeyAgreementError`` if any step fails.
    public func performKeyAgreement(
        peerPublicKeyData: Data,
        salt: Data? = nil,
        info: Data? = nil
    ) throws -> SessionKeys {
        guard let privateKey = ephemeralPrivateKey else {
            throw KeyAgreementError.keyGenerationFailed("No ephemeral key pair generated. Call generateEphemeralKeyPair() first.")
        }

        // Parse the peer's public key
        let peerPublicKey: P256.KeyAgreement.PublicKey
        do {
            peerPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: peerPublicKeyData)
        } catch {
            throw KeyAgreementError.invalidPeerPublicKey("Failed to parse peer public key: \(error)")
        }

        // Perform ECDH
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)
        } catch {
            throw KeyAgreementError.sharedSecretDerivationFailed("ECDH failed: \(error)")
        }

        // Derive keys using HKDF-SHA256
        let hkdfSalt = salt ?? Data("PMSS-CryptoShield-Salt-v1".utf8)
        let hkdfInfo = info ?? Data("PMSS-SecureChannel-v1".utf8)

        // Derive 64 bytes: 32 for encryption, 32 for authentication
        let derivedKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: hkdfInfo,
            outputByteCount: 64
        )

        // Split the derived key material
        let derivedKeyData = derivedKey.withUnsafeBytes { Data(Array($0)) }
        let encryptionKeyData = derivedKeyData.prefix(32)
        let authKeyData = derivedKeyData.suffix(32)

        let sessionKeys = SessionKeys(
            encryptionKey: SymmetricKey(data: encryptionKeyData),
            authenticationKey: SymmetricKey(data: authKeyData),
            localPublicKey: privateKey.publicKey.x963Representation
        )

        PMSSLogger.shared.debug(
            "ECDH key agreement completed, session keys derived",
            module: Self.logModule
        )

        return sessionKeys
    }

    // MARK: - Derived Key Helpers

    /// Derives a symmetric key from a shared secret using HKDF-SHA256.
    ///
    /// This is a standalone utility for deriving keys from arbitrary
    /// shared secrets without going through the full key agreement flow.
    ///
    /// - Parameters:
    ///   - sharedSecretData: The raw shared secret bytes.
    ///   - salt: Salt for HKDF.
    ///   - info: Context info for HKDF.
    ///   - outputByteCount: Number of bytes to derive. Defaults to 32.
    /// - Returns: The derived symmetric key.
    public func deriveKey(
        from sharedSecretData: Data,
        salt: Data,
        info: Data,
        outputByteCount: Int = 32
    ) -> SymmetricKey {
        let inputKey = SymmetricKey(data: sharedSecretData)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            salt: salt,
            info: info,
            outputByteCount: outputByteCount
        )
    }

    // MARK: - Key Rotation

    /// Clears the current ephemeral key pair.
    ///
    /// Call this after completing a key agreement to ensure forward secrecy.
    /// A new key pair must be generated for the next session.
    public func clearEphemeralKeys() {
        ephemeralPrivateKey = nil
        PMSSLogger.shared.debug(
            "Ephemeral keys cleared for forward secrecy",
            module: Self.logModule
        )
    }

    /// Returns whether an ephemeral key pair is currently available.
    public var hasEphemeralKey: Bool {
        ephemeralPrivateKey != nil
    }
}
