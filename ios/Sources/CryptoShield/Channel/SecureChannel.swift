// PMSS - PayMedia Mobile Security Suite
// SecureChannel.swift - Application-layer encrypted communication channel
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// Provides application-layer encryption for SDK-to-backend communication.
///
/// `SecureChannel` encrypts payloads above the TLS layer using:
/// - **ECDH key agreement** (P-256) for shared secret establishment
/// - **HKDF-SHA256** for session key derivation
/// - **AES-256-GCM** for authenticated encryption
/// - **HMAC-SHA256** for additional message authentication
/// - **Nonce + timestamp** for replay prevention
///
/// ## Forward Secrecy
///
/// Each session uses ephemeral ECDH keys. After key agreement, the
/// private key is discarded, ensuring that compromise of long-term
/// keys does not expose past session data.
///
/// ## Replay Prevention
///
/// Each encrypted message includes a unique nonce and a timestamp.
/// The receiver maintains a nonce cache and rejects messages with:
/// - A previously seen nonce (duplicate)
/// - A timestamp outside the configured window (default +/-30 seconds)
///
/// ## Thread Safety
///
/// `SecureChannel` is implemented as an actor for thread-safe access
/// to session keys and nonce caches.
public actor SecureChannel {

    // MARK: - Singleton

    /// Shared secure channel instance.
    public static let shared = SecureChannel()

    // MARK: - Types

    /// Errors specific to secure channel operations.
    public enum SecureChannelError: Error, Sendable {
        /// No session keys established. Call ``establish(peerPublicKey:)`` first.
        case noSessionKeys

        /// Encryption of the payload failed.
        case encryptionFailed(String)

        /// Decryption of the payload failed.
        case decryptionFailed(String)

        /// The message nonce was already seen (replay detected).
        case replayDetected(String)

        /// The message timestamp is outside the allowed window.
        case timestampExpired(String)

        /// HMAC verification of the message failed.
        case hmacVerificationFailed

        /// The encrypted message format is invalid.
        case invalidMessageFormat(String)
    }

    /// An encrypted message envelope ready for transmission.
    public struct EncryptedMessage: Codable, Sendable {
        /// Unique nonce for this message (Base64-encoded, 16 bytes).
        public let nonce: String

        /// ISO-8601 timestamp when the message was created.
        public let timestamp: String

        /// AES-256-GCM encrypted payload (Base64-encoded).
        public let ciphertext: String

        /// HMAC-SHA256 over (nonce + timestamp + ciphertext) (hex-encoded).
        public let hmac: String
    }

    // MARK: - Properties

    /// Current session encryption key.
    private var encryptionKey: SymmetricKey?

    /// Current session authentication key.
    private var authenticationKey: SymmetricKey?

    /// The local public key for this session.
    private var localPublicKey: Data?

    /// Nonce cache for replay prevention.
    private var nonceCache: Set<String> = []

    /// Ordered nonce entries for eviction.
    private var nonceCacheOrder: [String] = []

    /// Maximum nonce cache size.
    private var maxNonceCacheSize: Int = 10_000

    /// Replay window in seconds.
    private var replayWindowSeconds: TimeInterval = 30

    /// Whether a session is currently established.
    private var _isEstablished = false

    /// Key agreement manager.
    private let keyAgreement: KeyAgreementManager

    /// ISO-8601 date formatter.
    private static let dateFormatter: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    /// Logger module name.
    private static let logModule = "CryptoShield.SecureChannel"

    // MARK: - Initialization

    private init() {
        self.keyAgreement = KeyAgreementManager.shared
    }

    /// Initializer for testing with a custom key agreement manager.
    init(keyAgreement: KeyAgreementManager) {
        self.keyAgreement = keyAgreement
    }

    // MARK: - Configuration

    /// Configures replay prevention parameters.
    ///
    /// - Parameters:
    ///   - windowSeconds: The timestamp validity window in seconds.
    ///   - maxCacheSize: The maximum number of nonces to cache.
    public func configure(windowSeconds: TimeInterval, maxCacheSize: Int) {
        self.replayWindowSeconds = max(5, windowSeconds)
        self.maxNonceCacheSize = max(100, maxCacheSize)
    }

    // MARK: - Session Establishment

    /// Whether a secure session is currently established.
    public var isEstablished: Bool {
        _isEstablished
    }

    /// Establishes a secure channel session with a peer.
    ///
    /// Performs ECDH key agreement using the peer's public key, derives
    /// session keys, and prepares the channel for encryption/decryption.
    ///
    /// - Parameter peerPublicKey: The peer's P-256 public key in X9.63 representation.
    /// - Returns: The local public key to send to the peer.
    /// - Throws: ``SecureChannelError`` or ``KeyAgreementManager/KeyAgreementError`` if establishment fails.
    public func establish(peerPublicKey: Data) async throws -> Data {
        // Generate ephemeral key pair
        let _ = try await keyAgreement.generateEphemeralKeyPair()

        // Perform key agreement
        let sessionKeys = try await keyAgreement.performKeyAgreement(
            peerPublicKeyData: peerPublicKey
        )

        // Store session keys
        self.encryptionKey = sessionKeys.encryptionKey
        self.authenticationKey = sessionKeys.authenticationKey
        self.localPublicKey = sessionKeys.localPublicKey
        self._isEstablished = true

        // Clear nonce cache for the new session
        self.nonceCache.removeAll()
        self.nonceCacheOrder.removeAll()

        // Clear ephemeral keys for forward secrecy
        await keyAgreement.clearEphemeralKeys()

        PMSSLogger.shared.info(
            "Secure channel established",
            module: Self.logModule
        )

        return sessionKeys.localPublicKey
    }

    /// Establishes a session with pre-derived keys (for testing or key import).
    ///
    /// - Parameters:
    ///   - encryptionKey: The AES-256 encryption key.
    ///   - authenticationKey: The HMAC-SHA256 authentication key.
    public func establish(encryptionKey: SymmetricKey, authenticationKey: SymmetricKey) {
        self.encryptionKey = encryptionKey
        self.authenticationKey = authenticationKey
        self._isEstablished = true
        self.nonceCache.removeAll()
        self.nonceCacheOrder.removeAll()

        PMSSLogger.shared.info(
            "Secure channel established with pre-derived keys",
            module: Self.logModule
        )
    }

    // MARK: - Encryption

    /// Encrypts a plaintext payload into an ``EncryptedMessage``.
    ///
    /// The encryption process:
    /// 1. Generate a random 16-byte nonce.
    /// 2. Record the current timestamp.
    /// 3. Encrypt the payload with AES-256-GCM using the session encryption key.
    /// 4. Compute HMAC-SHA256 over (nonce + timestamp + ciphertext) using the
    ///    session authentication key.
    ///
    /// - Parameter plaintext: The data to encrypt.
    /// - Returns: An ``EncryptedMessage`` ready for transmission.
    /// - Throws: ``SecureChannelError/noSessionKeys`` if no session is established.
    public func encrypt(_ plaintext: Data) throws -> EncryptedMessage {
        guard let encKey = encryptionKey, let authKey = authenticationKey else {
            throw SecureChannelError.noSessionKeys
        }

        // Generate nonce
        var nonceBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes) == errSecSuccess else {
            throw SecureChannelError.encryptionFailed("Failed to generate random nonce")
        }
        let nonceData = Data(nonceBytes)
        let nonceString = nonceData.base64EncodedString()

        // Generate timestamp
        let timestamp = Self.dateFormatter.string(from: Date())

        // Encrypt with AES-256-GCM
        let sealedBox: AES.GCM.SealedBox
        do {
            // Use the first 12 bytes of the nonce for AES-GCM
            let gcmNonce = try AES.GCM.Nonce(data: nonceData.prefix(12))
            sealedBox = try AES.GCM.seal(plaintext, using: encKey, nonce: gcmNonce)
        } catch {
            throw SecureChannelError.encryptionFailed("AES-GCM encryption failed: \(error)")
        }

        guard let ciphertextData = sealedBox.combined else {
            throw SecureChannelError.encryptionFailed("Failed to combine sealed box")
        }
        let ciphertextString = ciphertextData.base64EncodedString()

        // Compute HMAC over (nonce || timestamp || ciphertext)
        var hmacInput = Data()
        hmacInput.append(Data(nonceString.utf8))
        hmacInput.append(Data(timestamp.utf8))
        hmacInput.append(Data(ciphertextString.utf8))

        let hmac = HMAC<SHA256>.authenticationCode(for: hmacInput, using: authKey)
        let hmacString = Data(hmac).map { String(format: "%02x", $0) }.joined()

        PMSSLogger.shared.debug(
            "Payload encrypted: \(plaintext.count) bytes -> \(ciphertextData.count) bytes",
            module: Self.logModule
        )

        return EncryptedMessage(
            nonce: nonceString,
            timestamp: timestamp,
            ciphertext: ciphertextString,
            hmac: hmacString
        )
    }

    // MARK: - Decryption

    /// Decrypts an ``EncryptedMessage`` back to plaintext.
    ///
    /// The decryption process:
    /// 1. Verify the timestamp is within the replay window.
    /// 2. Verify the nonce has not been seen before.
    /// 3. Verify the HMAC-SHA256 over (nonce + timestamp + ciphertext).
    /// 4. Decrypt the ciphertext with AES-256-GCM.
    /// 5. Add the nonce to the replay cache.
    ///
    /// - Parameter message: The encrypted message to decrypt.
    /// - Returns: The decrypted plaintext data.
    /// - Throws: ``SecureChannelError`` if any verification or decryption step fails.
    public func decrypt(_ message: EncryptedMessage) throws -> Data {
        guard let encKey = encryptionKey, let authKey = authenticationKey else {
            throw SecureChannelError.noSessionKeys
        }

        // Verify timestamp
        guard let messageDate = Self.dateFormatter.date(from: message.timestamp) else {
            throw SecureChannelError.timestampExpired("Invalid timestamp format: \(message.timestamp)")
        }

        let now = Date()
        let timeDiff = abs(now.timeIntervalSince(messageDate))
        guard timeDiff <= replayWindowSeconds else {
            throw SecureChannelError.timestampExpired(
                "Message timestamp outside window: \(timeDiff)s > \(replayWindowSeconds)s"
            )
        }

        // Verify nonce uniqueness (replay prevention)
        guard !nonceCache.contains(message.nonce) else {
            throw SecureChannelError.replayDetected("Nonce already seen: \(message.nonce.prefix(8))...")
        }

        // Verify HMAC
        var hmacInput = Data()
        hmacInput.append(Data(message.nonce.utf8))
        hmacInput.append(Data(message.timestamp.utf8))
        hmacInput.append(Data(message.ciphertext.utf8))

        let expectedHmac = HMAC<SHA256>.authenticationCode(for: hmacInput, using: authKey)
        let expectedHmacString = Data(expectedHmac).map { String(format: "%02x", $0) }.joined()

        guard constantTimeCompare(message.hmac, expectedHmacString) else {
            throw SecureChannelError.hmacVerificationFailed
        }

        // Decode ciphertext from Base64
        guard let ciphertextData = Data(base64Encoded: message.ciphertext) else {
            throw SecureChannelError.invalidMessageFormat("Invalid Base64 ciphertext")
        }

        // Decrypt with AES-256-GCM
        let plaintext: Data
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: ciphertextData)
            plaintext = try AES.GCM.open(sealedBox, using: encKey)
        } catch {
            throw SecureChannelError.decryptionFailed("AES-GCM decryption failed: \(error)")
        }

        // Add nonce to replay cache
        addNonceToCache(message.nonce)

        PMSSLogger.shared.debug(
            "Payload decrypted: \(ciphertextData.count) bytes -> \(plaintext.count) bytes",
            module: Self.logModule
        )

        return plaintext
    }

    // MARK: - Session Teardown

    /// Tears down the secure channel session.
    ///
    /// Clears all session keys and the nonce cache. A new session must
    /// be established before further encryption/decryption.
    public func teardown() {
        encryptionKey = nil
        authenticationKey = nil
        localPublicKey = nil
        _isEstablished = false
        nonceCache.removeAll()
        nonceCacheOrder.removeAll()

        PMSSLogger.shared.info(
            "Secure channel torn down",
            module: Self.logModule
        )
    }

    // MARK: - Private Helpers

    /// Adds a nonce to the replay cache with LRU eviction.
    private func addNonceToCache(_ nonce: String) {
        nonceCache.insert(nonce)
        nonceCacheOrder.append(nonce)

        // Evict oldest entries if cache is full
        while nonceCache.count > maxNonceCacheSize {
            let oldest = nonceCacheOrder.removeFirst()
            nonceCache.remove(oldest)
        }
    }

    /// Performs constant-time string comparison to prevent timing attacks.
    private func constantTimeCompare(_ a: String, _ b: String) -> Bool {
        let aBytes = Array(a.utf8)
        let bBytes = Array(b.utf8)

        guard aBytes.count == bBytes.count else {
            return false
        }

        var result: UInt8 = 0
        for i in 0..<aBytes.count {
            result |= aBytes[i] ^ bBytes[i]
        }

        return result == 0
    }
}
