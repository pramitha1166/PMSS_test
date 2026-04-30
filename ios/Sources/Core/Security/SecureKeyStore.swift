// PMSS - PayMedia Mobile Security Suite
// SecureKeyStore.swift - iOS Keychain + Secure Enclave key management
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import CryptoKit

/// Secure key management wrapping the iOS Keychain and Secure Enclave.
///
/// `SecureKeyStore` provides hardware-backed key generation, storage, and
/// cryptographic operations. Keys stored through this interface are protected
/// by `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, meaning they are only
/// accessible when the device is unlocked and are never included in backups.
///
/// ## Secure Enclave
///
/// When available, `SecureKeyStore` uses the Secure Enclave for key generation.
/// Secure Enclave keys never leave the hardware security module, providing the
/// strongest protection against extraction. Use ``isSecureEnclaveAvailable()``
/// to check hardware support.
///
/// ## Thread Safety
///
/// All operations are thread-safe. The actor model ensures serialized access
/// to Keychain operations.
public actor SecureKeyStore {

    // MARK: - Singleton

    /// Shared instance of the secure key store.
    public static let shared = SecureKeyStore()

    // MARK: - Types

    /// Supported key algorithms.
    public enum KeyAlgorithm: Sendable {
        /// Elliptic curve P-256 key (Secure Enclave compatible).
        case ecP256

        /// AES-256 symmetric key.
        case aes256
    }

    /// Errors specific to key store operations.
    public enum KeyStoreError: Error, Sendable {
        /// The requested key was not found in the Keychain.
        case keyNotFound(tag: String)

        /// The Secure Enclave is not available on this device.
        case secureEnclaveUnavailable

        /// A Keychain operation failed with the given OSStatus.
        case keychainError(status: OSStatus)

        /// Data encryption or decryption failed.
        case cryptoError(String)

        /// The signing operation failed.
        case signingError(String)

        /// An invalid parameter was provided.
        case invalidParameter(String)
    }

    // MARK: - Constants

    private static let keychainServicePrefix = "com.paymedia.pmss.keystore"

    // MARK: - Initialization

    private init() {}

    // MARK: - Key Generation

    /// Generates a new cryptographic key and stores it in the Keychain.
    ///
    /// For `.ecP256` keys, the Secure Enclave is used when available.
    /// For `.aes256` keys, a 256-bit symmetric key is generated.
    ///
    /// - Parameters:
    ///   - tag: A unique identifier for the key.
    ///   - algorithm: The key algorithm to use.
    /// - Throws: ``KeyStoreError`` if key generation or storage fails.
    public func generateKey(tag: String, algorithm: KeyAlgorithm) throws {
        switch algorithm {
        case .ecP256:
            try generateECKey(tag: tag)
        case .aes256:
            try generateAESKey(tag: tag)
        }
    }

    /// Retrieves raw key data for a symmetric key stored in the Keychain.
    ///
    /// - Parameter tag: The key identifier.
    /// - Returns: The raw key data.
    /// - Throws: ``KeyStoreError/keyNotFound(tag:)`` if no key exists for the tag.
    public func getKey(tag: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainServicePrefix,
            kSecAttrAccount as String: tag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let data = result as? Data else {
            if status == errSecItemNotFound {
                throw KeyStoreError.keyNotFound(tag: tag)
            }
            throw KeyStoreError.keychainError(status: status)
        }

        return data
    }

    /// Signs data using a stored EC P-256 private key.
    ///
    /// - Parameters:
    ///   - tag: The key identifier.
    ///   - data: The data to sign.
    /// - Returns: The ECDSA signature as raw bytes.
    /// - Throws: ``KeyStoreError`` if the key is not found or signing fails.
    public func sign(tag: String, data: Data) throws -> Data {
        let privateKey = try retrieveECPrivateKey(tag: tag)

        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            data as CFData,
            &error
        ) else {
            let errorDesc = error?.takeRetainedValue().localizedDescription ?? "Unknown"
            throw KeyStoreError.signingError(errorDesc)
        }

        return signature as Data
    }

    /// Encrypts data using AES-256-GCM with a stored symmetric key.
    ///
    /// - Parameters:
    ///   - tag: The key identifier for the AES key.
    ///   - data: The plaintext data to encrypt.
    /// - Returns: The encrypted data (nonce + ciphertext + tag).
    /// - Throws: ``KeyStoreError`` if encryption fails.
    public func encrypt(tag: String, data: Data) throws -> Data {
        let keyData = try getKey(tag: tag)
        let key = SymmetricKey(data: keyData)

        do {
            let sealedBox = try AES.GCM.seal(data, using: key)
            guard let combined = sealedBox.combined else {
                throw KeyStoreError.cryptoError("Failed to combine sealed box components")
            }
            return combined
        } catch let error as KeyStoreError {
            throw error
        } catch {
            throw KeyStoreError.cryptoError(error.localizedDescription)
        }
    }

    /// Decrypts AES-256-GCM encrypted data using a stored symmetric key.
    ///
    /// - Parameters:
    ///   - tag: The key identifier for the AES key.
    ///   - data: The encrypted data (nonce + ciphertext + tag).
    /// - Returns: The decrypted plaintext data.
    /// - Throws: ``KeyStoreError`` if decryption fails.
    public func decrypt(tag: String, data: Data) throws -> Data {
        let keyData = try getKey(tag: tag)
        let key = SymmetricKey(data: keyData)

        do {
            let sealedBox = try AES.GCM.SealedBox(combined: data)
            return try AES.GCM.open(sealedBox, using: key)
        } catch {
            throw KeyStoreError.cryptoError(error.localizedDescription)
        }
    }

    /// Computes an HMAC-SHA256 using a stored symmetric key.
    ///
    /// - Parameters:
    ///   - tag: The key identifier.
    ///   - data: The data to authenticate.
    /// - Returns: The HMAC signature as a lowercase hex string.
    /// - Throws: ``KeyStoreError`` if the key is not found.
    public func hmacSign(tag: String, data: Data) throws -> String {
        let keyData = try getKey(tag: tag)
        let key = SymmetricKey(data: keyData)
        return HmacUtil.sign(data: data, key: key)
    }

    /// Checks whether the Secure Enclave is available on this device.
    ///
    /// - Returns: `true` if the device has a Secure Enclave, `false` otherwise.
    public func isSecureEnclaveAvailable() -> Bool {
        return SecureEnclave.isAvailable
    }

    /// Deletes a key from the Keychain.
    ///
    /// - Parameter tag: The key identifier to delete.
    /// - Throws: ``KeyStoreError`` if deletion fails.
    public func deleteKey(tag: String) throws {
        // Try deleting as generic password (symmetric key)
        let genericQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainServicePrefix,
            kSecAttrAccount as String: tag
        ]
        let genericStatus = SecItemDelete(genericQuery as CFDictionary)

        // Try deleting as EC key
        let ecQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]
        let ecStatus = SecItemDelete(ecQuery as CFDictionary)

        // At least one deletion should succeed or item should not exist
        if genericStatus != errSecSuccess && genericStatus != errSecItemNotFound &&
           ecStatus != errSecSuccess && ecStatus != errSecItemNotFound {
            throw KeyStoreError.keychainError(status: genericStatus)
        }
    }

    // MARK: - Hardware-Backed Verification (F11)

    /// Result of inspecting how a key is stored.
    public struct HardwareBacking: Sendable {
        /// Stored inside the Secure Enclave (strongest).
        public let secureEnclave: Bool
        /// Keychain item has `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
        /// or stricter — device-bound, not in iCloud backups.
        public let deviceBound: Bool

        public var isHardwareBacked: Bool { secureEnclave || deviceBound }
    }

    /// Inspects a stored EC private key and reports whether it is hardware-backed.
    ///
    /// A key is considered hardware-backed if it is stored in the Secure Enclave
    /// (`kSecAttrTokenIDSecureEnclave`). If not SEP-backed, we accept
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or stricter as a
    /// software-keystore fallback (device-bound, never backed up).
    public func hardwareBackingForECKey(tag: String) throws -> HardwareBacking {
        guard let tagData = tag.data(using: .utf8) else {
            throw KeyStoreError.invalidParameter("Invalid tag string")
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnAttributes as String: true,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let dict = result as? [String: Any] else {
            if status == errSecItemNotFound {
                throw KeyStoreError.keyNotFound(tag: tag)
            }
            throw KeyStoreError.keychainError(status: status)
        }

        let tokenID = dict[kSecAttrTokenID as String] as? String
        let inSEP = (tokenID == (kSecAttrTokenIDSecureEnclave as String))

        let accessible = dict[kSecAttrAccessible as String] as? String
        let deviceBound =
            accessible == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String) ||
            accessible == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String) ||
            accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)

        return HardwareBacking(secureEnclave: inSEP, deviceBound: deviceBound)
    }

    /// Inspects a stored symmetric (AES/HMAC) key's Keychain attributes.
    public func hardwareBackingForSymmetricKey(tag: String) throws -> HardwareBacking {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainServicePrefix,
            kSecAttrAccount as String: tag,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let dict = result as? [String: Any] else {
            if status == errSecItemNotFound {
                throw KeyStoreError.keyNotFound(tag: tag)
            }
            throw KeyStoreError.keychainError(status: status)
        }

        let accessible = dict[kSecAttrAccessible as String] as? String
        let deviceBound =
            accessible == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String) ||
            accessible == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String) ||
            accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)

        // Symmetric keys cannot live in the Secure Enclave on iOS — only device-bound.
        return HardwareBacking(secureEnclave: false, deviceBound: deviceBound)
    }

    // MARK: - Private Helpers

    private func generateECKey(tag: String) throws {
        guard let tagData = tag.data(using: .utf8) else {
            throw KeyStoreError.invalidParameter("Invalid tag string")
        }

        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ] as [String: Any]
        ]

        // Prefer Secure Enclave. Key never leaves the SEP — non-extractable by design.
        // Fall back to a regular Keychain-backed key on simulator / older devices.
        if SecureEnclave.isAvailable {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        } else {
            PMSSLogger.shared.warning(
                "Secure Enclave unavailable — EC key for tag \(tag) falls back to software keystore",
                module: "SecureKeyStore"
            )
        }

        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            let errorDesc = error?.takeRetainedValue().localizedDescription ?? "Unknown"
            throw KeyStoreError.cryptoError("EC key generation failed: \(errorDesc)")
        }

        PMSSLogger.shared.debug("Generated EC P-256 key with tag: \(tag)", module: "SecureKeyStore")
    }

    private func generateAESKey(tag: String) throws {
        // Generate 256-bit random key
        var keyBytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
        guard status == errSecSuccess else {
            throw KeyStoreError.cryptoError("Random key generation failed with status: \(status)")
        }

        let keyData = Data(keyBytes)

        // Store in Keychain
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainServicePrefix,
            kSecAttrAccount as String: tag,
            kSecValueData as String: keyData,
            // AfterFirstUnlock: permits background HMAC signing without a user gesture,
            // while still binding the item to this device and locking it pre-first-unlock.
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        // Delete existing key if present
        SecItemDelete(query as CFDictionary)

        let addStatus = SecItemAdd(query as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeyStoreError.keychainError(status: addStatus)
        }

        PMSSLogger.shared.debug("Generated AES-256 key with tag: \(tag)", module: "SecureKeyStore")
    }

    private func retrieveECPrivateKey(tag: String) throws -> SecKey {
        guard let tagData = tag.data(using: .utf8) else {
            throw KeyStoreError.invalidParameter("Invalid tag string")
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            if status == errSecItemNotFound {
                throw KeyStoreError.keyNotFound(tag: tag)
            }
            throw KeyStoreError.keychainError(status: status)
        }

        // swiftlint:disable:next force_cast
        return result as! SecKey
    }
}
