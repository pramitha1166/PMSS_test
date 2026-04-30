// PMSS - PayMedia Mobile Security Suite
// SecureStorage.swift - Keychain-backed encrypted key-value storage
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import CryptoKit
import Core

/// Keychain-backed secure storage with AES-256-GCM encryption.
///
/// `SecureStorage` provides encrypted key-value storage for sensitive data.
/// Values are encrypted with AES-256-GCM before being stored in the iOS Keychain,
/// providing two layers of protection:
///
/// 1. **Keychain encryption** - iOS encrypts Keychain items with the device passcode.
/// 2. **Application-layer encryption** - Values are encrypted with a per-app AES-256
///    key before Keychain storage.
///
/// ## Access Control
///
/// All items use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, meaning:
/// - Items are only accessible when the device is unlocked.
/// - Items are not included in device backups.
/// - Items do not sync to other devices via iCloud Keychain.
///
/// ## Thread Safety
///
/// `SecureStorage` is implemented as an actor for serialized Keychain access.
public actor SecureStorage {

    // MARK: - Singleton

    /// Shared secure storage instance.
    public static let shared = SecureStorage()

    // MARK: - Types

    /// Errors specific to secure storage operations.
    public enum SecureStorageError: Error, Sendable {
        /// The requested key was not found in storage.
        case keyNotFound(String)

        /// Encryption of the value failed.
        case encryptionFailed(String)

        /// Decryption of the stored value failed.
        case decryptionFailed(String)

        /// A Keychain operation failed.
        case keychainError(status: OSStatus)

        /// Encoding of the value failed.
        case encodingFailed(String)

        /// Decoding of the stored value failed.
        case decodingFailed(String)
    }

    // MARK: - Constants

    /// Keychain service identifier for secure storage.
    private static let keychainService = "com.paymedia.pmss.cryptoshield.storage"

    /// Keychain tag for the storage encryption key.
    private static let encryptionKeyTag = "com.paymedia.pmss.cryptoshield.storage.key"

    // MARK: - Properties

    /// Cached encryption key to avoid repeated Keychain lookups.
    private var cachedEncryptionKey: SymmetricKey?

    /// Logger module name.
    private static let logModule = "CryptoShield.SecureStorage"

    // MARK: - Initialization

    private init() {}

    // MARK: - String Operations

    /// Stores a string value securely.
    ///
    /// The string is converted to UTF-8 data, encrypted with AES-256-GCM,
    /// and stored in the Keychain.
    ///
    /// - Parameters:
    ///   - value: The string value to store.
    ///   - key: The storage key.
    /// - Throws: ``SecureStorageError`` if encryption or Keychain storage fails.
    public func put(string value: String, forKey key: String) throws {
        guard let data = value.data(using: .utf8) else {
            throw SecureStorageError.encodingFailed("Failed to encode string to UTF-8")
        }
        try put(data: data, forKey: key)
    }

    /// Retrieves a string value from storage.
    ///
    /// - Parameter key: The storage key.
    /// - Returns: The decrypted string value.
    /// - Throws: ``SecureStorageError`` if the key is not found or decryption fails.
    public func getString(forKey key: String) throws -> String {
        let data = try get(forKey: key)
        guard let string = String(data: data, encoding: .utf8) else {
            throw SecureStorageError.decodingFailed("Failed to decode UTF-8 string")
        }
        return string
    }

    /// Retrieves a string value, returning `nil` if the key does not exist.
    ///
    /// - Parameter key: The storage key.
    /// - Returns: The decrypted string value, or `nil`.
    public func getStringIfPresent(forKey key: String) -> String? {
        try? getString(forKey: key)
    }

    // MARK: - Data Operations

    /// Stores raw data securely.
    ///
    /// The data is encrypted with AES-256-GCM and stored in the Keychain.
    ///
    /// - Parameters:
    ///   - data: The data to store.
    ///   - key: The storage key.
    /// - Throws: ``SecureStorageError`` if encryption or Keychain storage fails.
    public func put(data: Data, forKey key: String) throws {
        let encryptionKey = try getOrCreateEncryptionKey()
        let encryptedData = try encryptValue(data, using: encryptionKey)

        // Delete existing item if present
        let deleteQuery = baseQuery(forKey: key)
        SecItemDelete(deleteQuery as CFDictionary)

        // Add new item
        var addQuery = baseQuery(forKey: key)
        addQuery[kSecValueData as String] = encryptedData
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        addQuery[kSecAttrSynchronizable as String] = kCFBooleanFalse

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SecureStorageError.keychainError(status: status)
        }

        PMSSLogger.shared.debug(
            "Stored \(data.count) bytes for key: \(key)",
            module: Self.logModule
        )
    }

    /// Retrieves raw data from storage.
    ///
    /// - Parameter key: The storage key.
    /// - Returns: The decrypted data.
    /// - Throws: ``SecureStorageError`` if the key is not found or decryption fails.
    public func get(forKey key: String) throws -> Data {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let encryptedData = result as? Data else {
            if status == errSecItemNotFound {
                throw SecureStorageError.keyNotFound(key)
            }
            throw SecureStorageError.keychainError(status: status)
        }

        let encryptionKey = try getOrCreateEncryptionKey()
        return try decryptValue(encryptedData, using: encryptionKey)
    }

    /// Retrieves raw data, returning `nil` if the key does not exist.
    ///
    /// - Parameter key: The storage key.
    /// - Returns: The decrypted data, or `nil`.
    public func getIfPresent(forKey key: String) -> Data? {
        try? get(forKey: key)
    }

    // MARK: - Codable Operations

    /// Stores a `Codable` value securely.
    ///
    /// The value is JSON-encoded, encrypted, and stored in the Keychain.
    ///
    /// - Parameters:
    ///   - value: The `Codable` value to store.
    ///   - key: The storage key.
    /// - Throws: ``SecureStorageError`` if encoding, encryption, or storage fails.
    public func put<T: Codable>(_ value: T, forKey key: String) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data: Data
        do {
            data = try encoder.encode(value)
        } catch {
            throw SecureStorageError.encodingFailed("JSON encoding failed: \(error)")
        }
        try put(data: data, forKey: key)
    }

    /// Retrieves a `Codable` value from storage.
    ///
    /// - Parameters:
    ///   - type: The type to decode.
    ///   - key: The storage key.
    /// - Returns: The decoded value.
    /// - Throws: ``SecureStorageError`` if the key is not found, decryption, or decoding fails.
    public func get<T: Codable>(_ type: T.Type, forKey key: String) throws -> T {
        let data = try get(forKey: key)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(type, from: data)
        } catch {
            throw SecureStorageError.decodingFailed("JSON decoding failed: \(error)")
        }
    }

    /// Retrieves a `Codable` value, returning `nil` if the key does not exist.
    ///
    /// - Parameters:
    ///   - type: The type to decode.
    ///   - key: The storage key.
    /// - Returns: The decoded value, or `nil`.
    public func getIfPresent<T: Codable>(_ type: T.Type, forKey key: String) -> T? {
        try? get(type, forKey: key)
    }

    // MARK: - Removal

    /// Removes a value from storage.
    ///
    /// - Parameter key: The storage key to remove.
    /// - Throws: ``SecureStorageError`` if the Keychain operation fails.
    public func remove(forKey key: String) throws {
        let query = baseQuery(forKey: key)
        let status = SecItemDelete(query as CFDictionary)

        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecureStorageError.keychainError(status: status)
        }

        PMSSLogger.shared.debug(
            "Removed value for key: \(key)",
            module: Self.logModule
        )
    }

    /// Removes all values from secure storage.
    ///
    /// This deletes all items stored by CryptoShield's secure storage,
    /// but does not affect other PMSS Keychain items.
    ///
    /// - Throws: ``SecureStorageError`` if the Keychain operation fails.
    public func clear() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService
        ]

        let status = SecItemDelete(query as CFDictionary)

        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecureStorageError.keychainError(status: status)
        }

        PMSSLogger.shared.info(
            "Secure storage cleared",
            module: Self.logModule
        )
    }

    /// Checks whether a value exists for the given key.
    ///
    /// - Parameter key: The storage key.
    /// - Returns: `true` if a value exists, `false` otherwise.
    public func contains(key: String) -> Bool {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = false

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    // MARK: - Private Helpers

    /// Creates the base Keychain query for a given key.
    private func baseQuery(forKey key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: key
        ]
    }

    /// Retrieves or creates the storage encryption key.
    private func getOrCreateEncryptionKey() throws -> SymmetricKey {
        if let cached = cachedEncryptionKey {
            return cached
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.encryptionKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecSuccess, let keyData = result as? Data {
            let key = SymmetricKey(data: keyData)
            cachedEncryptionKey = key
            return key
        }

        if status == errSecItemNotFound {
            // Generate a new encryption key
            var keyBytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes) == errSecSuccess else {
                throw SecureStorageError.encryptionFailed("Failed to generate random key")
            }

            let keyData = Data(keyBytes)

            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.paymedia.pmss.keystore",
                kSecAttrAccount as String: Self.encryptionKeyTag,
                kSecValueData as String: keyData,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any
            ]

            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw SecureStorageError.keychainError(status: addStatus)
            }

            let key = SymmetricKey(data: keyData)
            cachedEncryptionKey = key

            PMSSLogger.shared.debug(
                "Generated storage encryption key",
                module: Self.logModule
            )

            return key
        }

        throw SecureStorageError.keychainError(status: status)
    }

    /// Encrypts data with AES-256-GCM.
    private func encryptValue(_ data: Data, using key: SymmetricKey) throws -> Data {
        do {
            let sealedBox = try AES.GCM.seal(data, using: key)
            guard let combined = sealedBox.combined else {
                throw SecureStorageError.encryptionFailed("Failed to combine sealed box")
            }
            return combined
        } catch let error as SecureStorageError {
            throw error
        } catch {
            throw SecureStorageError.encryptionFailed("AES-GCM encryption failed: \(error)")
        }
    }

    /// Decrypts AES-256-GCM encrypted data.
    private func decryptValue(_ data: Data, using key: SymmetricKey) throws -> Data {
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: data)
            return try AES.GCM.open(sealedBox, using: key)
        } catch {
            throw SecureStorageError.decryptionFailed("AES-GCM decryption failed: \(error)")
        }
    }
}
