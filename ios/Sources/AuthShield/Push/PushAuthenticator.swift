// PMSS - PayMedia Mobile Security Suite
// PushAuthenticator.swift - Push-based authentication handler
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// Push-based authentication handler.
///
/// `PushAuthenticator` manages the lifecycle of push authentication challenges:
///
/// 1. **Receive** - A push notification delivers a challenge via APNs.
/// 2. **Display** - The transaction details are shown to the user (WYSIWYS).
/// 3. **Approve/Deny** - The user taps approve or deny.
/// 4. **Sign** - On approval, the response is signed with a Secure Enclave key.
/// 5. **Submit** - The signed response is sent back to the server.
///
/// Challenges have a configurable expiry (default 2 minutes). Expired
/// challenges are automatically rejected.
///
/// ## Thread Safety
///
/// `PushAuthenticator` is an actor, ensuring serialized access to
/// pending challenges and internal state.
public actor PushAuthenticator {

    // MARK: - Types

    /// A pending push authentication challenge.
    public struct PushChallenge: Sendable {
        /// Unique identifier for this challenge.
        public let challengeId: String

        /// The raw challenge data from the server.
        public let challengeData: Data

        /// Human-readable transaction details to display.
        public let transactionSummary: String?

        /// When the challenge was received.
        public let receivedAt: Date

        /// When the challenge expires.
        public let expiresAt: Date

        /// The relying party that issued the challenge.
        public let relyingPartyId: String

        /// Whether the challenge has expired.
        public var isExpired: Bool {
            Date() > expiresAt
        }
    }

    /// The outcome of processing a push challenge.
    public enum PushResponse: Sendable {
        /// The user approved the challenge.
        case approved(signature: Data, challengeId: String)
        /// The user denied the challenge.
        case denied(challengeId: String)
        /// The challenge expired before the user responded.
        case expired(challengeId: String)
        /// An error occurred while processing the challenge.
        case error(reason: String)
    }

    /// Errors specific to push authentication.
    public enum PushError: Error, Sendable {
        /// No pending challenge with the given identifier.
        case challengeNotFound(String)
        /// The challenge has expired.
        case challengeExpired(String)
        /// The signing key is not available.
        case signingKeyUnavailable
        /// The APNs device token has not been registered.
        case deviceTokenNotRegistered
    }

    // MARK: - Constants

    /// Keychain tag for the push authentication signing key.
    private static let signingKeyTag = "com.paymedia.pmss.authshield.push.signing"

    /// Logger module name.
    private static let logModule = "AuthShield.Push"

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    /// Currently pending challenges, keyed by challenge ID.
    private var pendingChallenges: [String: PushChallenge] = [:]

    /// The APNs device token, if registered.
    private var deviceToken: Data?

    /// Expiry cleanup task.
    private var cleanupTask: Task<Void, Never>?

    // MARK: - Initialization

    /// Creates a push authenticator with the given configuration.
    ///
    /// - Parameter config: AuthShield configuration containing push settings.
    public init(config: AuthShieldConfig) {
        self.config = config
    }

    // MARK: - Device Token

    /// Registers the APNs device token for push authentication.
    ///
    /// This should be called from
    /// `application(_:didRegisterForRemoteNotificationsWithDeviceToken:)`.
    ///
    /// - Parameter token: The APNs device token.
    public func registerDeviceToken(_ token: Data) {
        deviceToken = token
        PMSSLogger.shared.info(
            "Push device token registered (\(token.count) bytes)",
            module: Self.logModule
        )
    }

    /// Returns the registered device token, if available.
    ///
    /// - Returns: The APNs device token, or `nil` if not registered.
    public func getDeviceToken() -> Data? {
        return deviceToken
    }

    // MARK: - Challenge Management

    /// Enqueues a push authentication challenge received via APNs.
    ///
    /// The challenge is stored with its expiry time and can be retrieved
    /// for user approval via ``pendingChallenge(id:)``.
    ///
    /// - Parameter challenge: The push challenge to enqueue.
    public func enqueueChallenge(_ challenge: PushChallenge) {
        guard !challenge.isExpired else {
            PMSSLogger.shared.warning(
                "Received already-expired challenge: \(challenge.challengeId)",
                module: Self.logModule
            )
            return
        }

        pendingChallenges[challenge.challengeId] = challenge

        PMSSLogger.shared.info(
            "Enqueued push challenge: \(challenge.challengeId), expires in \(Int(challenge.expiresAt.timeIntervalSinceNow))s",
            module: Self.logModule
        )

        startCleanupIfNeeded()
    }

    /// Retrieves a pending challenge by identifier.
    ///
    /// - Parameter id: The challenge identifier.
    /// - Returns: The pending challenge, or `nil` if not found or expired.
    public func pendingChallenge(id: String) -> PushChallenge? {
        guard let challenge = pendingChallenges[id] else {
            return nil
        }

        if challenge.isExpired {
            pendingChallenges.removeValue(forKey: id)
            return nil
        }

        return challenge
    }

    /// Returns all currently pending (non-expired) challenges.
    ///
    /// - Returns: An array of pending challenges, ordered by received time.
    public func allPendingChallenges() -> [PushChallenge] {
        cleanupExpired()
        return pendingChallenges.values
            .sorted { $0.receivedAt < $1.receivedAt }
    }

    // MARK: - Approval / Denial

    /// Approves a pending push challenge and signs the response.
    ///
    /// Signs the challenge data with the Secure Enclave-backed signing key
    /// and returns the signed response for submission to the server.
    ///
    /// - Parameter challengeId: The challenge identifier to approve.
    /// - Returns: A ``PushResponse`` with the signed approval.
    /// - Throws: ``PushError`` if the challenge is not found, expired, or
    ///   the signing key is unavailable.
    public func approve(challengeId: String) async throws -> PushResponse {
        guard let challenge = pendingChallenges[challengeId] else {
            throw PushError.challengeNotFound(challengeId)
        }

        guard !challenge.isExpired else {
            pendingChallenges.removeValue(forKey: challengeId)
            throw PushError.challengeExpired(challengeId)
        }

        do {
            // Ensure signing key exists
            try await ensureSigningKey()

            // Sign the challenge data
            let signature = try await SecureKeyStore.shared.sign(
                tag: Self.signingKeyTag,
                data: challenge.challengeData
            )

            pendingChallenges.removeValue(forKey: challengeId)

            PMSSLogger.shared.info(
                "Push challenge approved: \(challengeId)",
                module: Self.logModule
            )

            return .approved(signature: signature, challengeId: challengeId)
        } catch {
            PMSSLogger.shared.error(
                "Failed to sign push challenge: \(error.localizedDescription)",
                module: Self.logModule
            )
            return .error(reason: error.localizedDescription)
        }
    }

    /// Denies a pending push challenge.
    ///
    /// Removes the challenge from the pending list without signing.
    ///
    /// - Parameter challengeId: The challenge identifier to deny.
    /// - Returns: A ``PushResponse`` indicating denial.
    public func deny(challengeId: String) -> PushResponse {
        guard pendingChallenges.removeValue(forKey: challengeId) != nil else {
            return .error(reason: "Challenge not found: \(challengeId)")
        }

        PMSSLogger.shared.info(
            "Push challenge denied: \(challengeId)",
            module: Self.logModule
        )

        return .denied(challengeId: challengeId)
    }

    // MARK: - Key Management

    /// Ensures the push signing key exists in the Secure Enclave.
    ///
    /// Generates a new EC P-256 key if one does not already exist.
    private func ensureSigningKey() async throws {
        do {
            _ = try await SecureKeyStore.shared.sign(
                tag: Self.signingKeyTag,
                data: Data([0x00])
            )
        } catch SecureKeyStore.KeyStoreError.keyNotFound {
            try await SecureKeyStore.shared.generateKey(
                tag: Self.signingKeyTag,
                algorithm: .ecP256
            )
            PMSSLogger.shared.info(
                "Generated push signing key",
                module: Self.logModule
            )
        }
    }

    // MARK: - Cleanup

    /// Removes expired challenges from the pending list.
    private func cleanupExpired() {
        let expired = pendingChallenges.filter { $0.value.isExpired }
        for (id, _) in expired {
            pendingChallenges.removeValue(forKey: id)
            PMSSLogger.shared.debug(
                "Cleaned up expired challenge: \(id)",
                module: Self.logModule
            )
        }
    }

    /// Starts the periodic cleanup task if not already running.
    private func startCleanupIfNeeded() {
        guard cleanupTask == nil else { return }
        cleanupTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 30_000_000_000) // 30 seconds
                guard !Task.isCancelled else { break }
                await self?.cleanupExpired()

                // Stop if no more pending challenges
                if let self = self, await self.pendingChallenges.isEmpty {
                    break
                }
            }
            await self?.stopCleanup()
        }
    }

    /// Stops the cleanup task.
    private func stopCleanup() {
        cleanupTask = nil
    }

    /// Cancels the cleanup task and clears all pending challenges.
    ///
    /// Called during module shutdown.
    public func shutdown() {
        cleanupTask?.cancel()
        cleanupTask = nil
        pendingChallenges.removeAll()
    }
}
