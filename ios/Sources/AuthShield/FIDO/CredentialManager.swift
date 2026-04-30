// PMSS - PayMedia Mobile Security Suite
// CredentialManager.swift - Local credential metadata management
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// Manages local metadata for FIDO2 credentials.
///
/// `CredentialManager` stores credential metadata (identifiers, relying party
/// bindings, usage timestamps) in the iOS Keychain. The actual cryptographic
/// keys remain in the Secure Enclave and are never exported.
///
/// ## Multi-Device Support
///
/// Each credential is scoped to a specific device via the Keychain's
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` protection class. Multi-device
/// enrollment creates separate credentials per device, linked by the same
/// `userId` on the server side.
///
/// ## Revocation
///
/// Credentials can be revoked locally via ``revoke(credentialId:)``. Revoked
/// credentials are retained in storage for audit purposes but are excluded
/// from authentication attempts.
///
/// ## Thread Safety
///
/// `CredentialManager` is an actor, ensuring serialized access to the
/// credential store.
public actor CredentialManager {

    // MARK: - Singleton

    /// Shared credential manager instance.
    public static let shared = CredentialManager()

    // MARK: - Constants

    /// Keychain service identifier for credential metadata.
    private static let keychainService = "com.paymedia.pmss.authshield.credentials"

    /// Keychain account key for the credential index.
    private static let indexAccount = "credential-index"

    // MARK: - Properties

    /// In-memory cache of credential metadata.
    private var credentialCache: [Data: CredentialMetadata] = [:]

    /// Whether the cache has been loaded from the Keychain.
    private var isCacheLoaded = false

    // MARK: - Initialization

    private init() {}

    // MARK: - Storage

    /// Stores credential metadata in the Keychain.
    ///
    /// If a credential with the same identifier already exists, it is overwritten.
    ///
    /// - Parameter metadata: The credential metadata to store.
    public func store(_ metadata: CredentialMetadata) {
        ensureCacheLoaded()
        credentialCache[metadata.credentialId] = metadata
        persistCache()

        PMSSLogger.shared.debug(
            "Stored credential: \(metadata.credentialId.prefix(8).hexEncodedString)",
            module: "AuthShield.CredentialManager"
        )
    }

    /// Retrieves credential metadata by identifier.
    ///
    /// - Parameter credentialId: The credential identifier to look up.
    /// - Returns: The credential metadata, or `nil` if not found.
    public func credential(forId credentialId: Data) -> CredentialMetadata? {
        ensureCacheLoaded()
        return credentialCache[credentialId]
    }

    /// Returns all credentials for a given relying party.
    ///
    /// Includes both active and revoked credentials. Filter on
    /// ``CredentialMetadata/isRevoked`` to exclude revoked entries.
    ///
    /// - Parameter relyingPartyId: The relying party identifier.
    /// - Returns: An array of matching credential metadata.
    public func credentials(forRelyingParty relyingPartyId: String) -> [CredentialMetadata] {
        ensureCacheLoaded()
        return credentialCache.values.filter { $0.relyingPartyId == relyingPartyId }
    }

    /// Returns all credentials for a given user.
    ///
    /// - Parameter userId: The user identifier.
    /// - Returns: An array of matching credential metadata.
    public func credentials(forUser userId: String) -> [CredentialMetadata] {
        ensureCacheLoaded()
        return credentialCache.values.filter { $0.userId == userId }
    }

    /// Returns all stored credentials.
    ///
    /// - Returns: An array of all credential metadata entries.
    public func allCredentials() -> [CredentialMetadata] {
        ensureCacheLoaded()
        return Array(credentialCache.values)
    }

    // MARK: - Updates

    /// Updates the last used timestamp for a credential.
    ///
    /// - Parameter credentialId: The credential identifier.
    public func updateLastUsed(credentialId: Data) {
        ensureCacheLoaded()
        guard var metadata = credentialCache[credentialId] else { return }
        metadata = CredentialMetadata(
            credentialId: metadata.credentialId,
            userId: metadata.userId,
            relyingPartyId: metadata.relyingPartyId,
            keyTag: metadata.keyTag,
            algorithm: metadata.algorithm,
            isDiscoverable: metadata.isDiscoverable,
            createdAt: metadata.createdAt,
            lastUsedAt: Date(),
            isRevoked: metadata.isRevoked
        )
        credentialCache[credentialId] = metadata
        persistCache()
    }

    // MARK: - Revocation

    /// Revokes a credential, marking it as unusable for future authentication.
    ///
    /// The credential metadata is retained for audit purposes. The underlying
    /// cryptographic key in the Secure Enclave is deleted.
    ///
    /// - Parameter credentialId: The credential identifier to revoke.
    /// - Returns: `true` if the credential was found and revoked, `false` otherwise.
    @discardableResult
    public func revoke(credentialId: Data) -> Bool {
        ensureCacheLoaded()
        guard var metadata = credentialCache[credentialId] else {
            PMSSLogger.shared.warning(
                "Cannot revoke: credential not found",
                module: "AuthShield.CredentialManager"
            )
            return false
        }

        metadata = CredentialMetadata(
            credentialId: metadata.credentialId,
            userId: metadata.userId,
            relyingPartyId: metadata.relyingPartyId,
            keyTag: metadata.keyTag,
            algorithm: metadata.algorithm,
            isDiscoverable: metadata.isDiscoverable,
            createdAt: metadata.createdAt,
            lastUsedAt: metadata.lastUsedAt,
            isRevoked: true
        )
        credentialCache[credentialId] = metadata
        persistCache()

        // Delete the underlying key
        Task {
            do {
                try await SecureKeyStore.shared.deleteKey(tag: metadata.keyTag)
                PMSSLogger.shared.info(
                    "Revoked credential and deleted key: \(credentialId.prefix(8).hexEncodedString)",
                    module: "AuthShield.CredentialManager"
                )
            } catch {
                PMSSLogger.shared.warning(
                    "Failed to delete key for revoked credential: \(error.localizedDescription)",
                    module: "AuthShield.CredentialManager"
                )
            }
        }

        return true
    }

    // MARK: - Deletion

    /// Removes a credential entirely from storage.
    ///
    /// Unlike ``revoke(credentialId:)``, this permanently deletes the metadata.
    /// The underlying cryptographic key is also deleted.
    ///
    /// - Parameter credentialId: The credential identifier to remove.
    /// - Returns: `true` if the credential was found and removed, `false` otherwise.
    @discardableResult
    public func remove(credentialId: Data) -> Bool {
        ensureCacheLoaded()
        guard let metadata = credentialCache.removeValue(forKey: credentialId) else {
            return false
        }

        persistCache()

        Task {
            do {
                try await SecureKeyStore.shared.deleteKey(tag: metadata.keyTag)
            } catch {
                PMSSLogger.shared.warning(
                    "Failed to delete key during credential removal: \(error.localizedDescription)",
                    module: "AuthShield.CredentialManager"
                )
            }
        }

        PMSSLogger.shared.info(
            "Removed credential: \(credentialId.prefix(8).hexEncodedString)",
            module: "AuthShield.CredentialManager"
        )

        return true
    }

    /// Removes all credentials for a given user.
    ///
    /// - Parameter userId: The user identifier.
    /// - Returns: The number of credentials removed.
    @discardableResult
    public func removeAll(forUser userId: String) -> Int {
        ensureCacheLoaded()
        let userCredentials = credentialCache.values.filter { $0.userId == userId }
        var count = 0
        for cred in userCredentials {
            if remove(credentialId: cred.credentialId) {
                count += 1
            }
        }
        return count
    }

    // MARK: - Persistence

    /// Loads the credential cache from Keychain if not already loaded.
    private func ensureCacheLoaded() {
        guard !isCacheLoaded else { return }
        loadCache()
        isCacheLoaded = true
    }

    /// Loads credential metadata from the Keychain.
    private func loadCache() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.indexAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let data = result as? Data else {
            credentialCache = [:]
            return
        }

        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let entries = try decoder.decode([CredentialMetadata].self, from: data)
            credentialCache = Dictionary(uniqueKeysWithValues: entries.map { ($0.credentialId, $0) })
        } catch {
            PMSSLogger.shared.error(
                "Failed to decode credential cache: \(error.localizedDescription)",
                module: "AuthShield.CredentialManager"
            )
            credentialCache = [:]
        }
    }

    /// Persists the credential cache to the Keychain.
    private func persistCache() {
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(Array(credentialCache.values))

            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.keychainService,
                kSecAttrAccount as String: Self.indexAccount
            ]

            // Delete existing entry
            SecItemDelete(query as CFDictionary)

            // Add updated entry
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

            let status = SecItemAdd(addQuery as CFDictionary, nil)
            if status != errSecSuccess {
                PMSSLogger.shared.error(
                    "Failed to persist credential cache: OSStatus \(status)",
                    module: "AuthShield.CredentialManager"
                )
            }
        } catch {
            PMSSLogger.shared.error(
                "Failed to encode credential cache: \(error.localizedDescription)",
                module: "AuthShield.CredentialManager"
            )
        }
    }
}

// MARK: - Credential Metadata

/// Metadata describing a stored FIDO2 credential.
///
/// Contains all information needed to identify and use a credential,
/// except for the private key itself which remains in the Secure Enclave.
public struct CredentialMetadata: Codable, Sendable, Equatable {
    /// The unique credential identifier.
    public let credentialId: Data

    /// The user identifier this credential belongs to.
    public let userId: String

    /// The relying party identifier this credential is scoped to.
    public let relyingPartyId: String

    /// The Keychain tag for the associated private key.
    public let keyTag: String

    /// The signing algorithm used by this credential.
    public let algorithm: CredentialAlgorithm

    /// Whether this is a discoverable (resident) credential.
    public let isDiscoverable: Bool

    /// When the credential was created.
    public let createdAt: Date

    /// When the credential was last used for authentication.
    public let lastUsedAt: Date?

    /// Whether the credential has been revoked.
    public let isRevoked: Bool
}

/// Supported credential signing algorithms.
public enum CredentialAlgorithm: String, Codable, Sendable {
    /// ECDSA with P-256 curve and SHA-256 (COSE algorithm -7).
    case es256 = "ES256"
}
