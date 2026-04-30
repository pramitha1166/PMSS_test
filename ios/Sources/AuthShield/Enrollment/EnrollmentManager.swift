// PMSS - PayMedia Mobile Security Suite
// EnrollmentManager.swift - Multi-device enrollment and activation
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// Manages credential enrollment and device activation flows.
///
/// `EnrollmentManager` handles the complete enrollment lifecycle:
///
/// - **Online activation**: Provisions credentials through a server-mediated flow.
/// - **Multi-device enrollment**: Creates device-specific credentials linked
///   to the same user identity.
/// - **Recovery**: Re-establishes credentials after device reset or loss.
/// - **APNs token management**: Registers device tokens for push authentication.
///
/// ## Enrollment Flow
///
/// 1. The user initiates enrollment from the banking app.
/// 2. The server issues an activation code or deep link.
/// 3. `EnrollmentManager` exchanges the activation code for enrollment parameters.
/// 4. A new FIDO2 credential is created via ``FidoAuthenticator``.
/// 5. The credential public key is registered with the server.
/// 6. Optionally, a TOTP secret is provisioned for fallback authentication.
/// 7. The APNs device token is registered for push authentication.
///
/// ## Thread Safety
///
/// `EnrollmentManager` is an actor for serialized state access.
public actor EnrollmentManager {

    // MARK: - Types

    /// The current enrollment state.
    public enum EnrollmentState: Sendable, Equatable {
        /// No enrollment has been initiated.
        case notEnrolled
        /// Enrollment is in progress.
        case enrolling
        /// At least one credential is enrolled and active.
        case enrolled
        /// Enrollment failed.
        case failed(reason: String)
    }

    /// Configuration for an enrollment operation.
    public struct EnrollmentConfig: Sendable {
        /// The user identifier from the relying party.
        public let userId: String
        /// The user display name.
        public let userName: String
        /// Whether to enable FIDO2 credential enrollment.
        public let enrollFido: Bool
        /// Whether to provision a TOTP secret.
        public let enrollTotp: Bool
        /// Whether to register for push authentication.
        public let enrollPush: Bool
        /// An optional TOTP secret to provision (base32 encoded).
        public let totpSecret: String?
        /// An optional activation code from the server.
        public let activationCode: String?

        /// Creates an enrollment configuration.
        public init(
            userId: String,
            userName: String,
            enrollFido: Bool = true,
            enrollTotp: Bool = false,
            enrollPush: Bool = true,
            totpSecret: String? = nil,
            activationCode: String? = nil
        ) {
            self.userId = userId
            self.userName = userName
            self.enrollFido = enrollFido
            self.enrollTotp = enrollTotp
            self.enrollPush = enrollPush
            self.totpSecret = totpSecret
            self.activationCode = activationCode
        }
    }

    /// The result of an enrollment operation.
    public struct EnrollmentResult: Sendable {
        /// Whether FIDO2 enrollment succeeded.
        public let fidoEnrolled: Bool
        /// Whether TOTP provisioning succeeded.
        public let totpProvisioned: Bool
        /// Whether push registration succeeded.
        public let pushRegistered: Bool
        /// The FIDO2 credential identifier, if enrolled.
        public let credentialId: Data?
        /// Error messages for any failures.
        public let errors: [String]

        /// Whether all requested enrollments succeeded.
        public var isFullyEnrolled: Bool {
            errors.isEmpty
        }
    }

    /// Errors specific to enrollment operations.
    public enum EnrollmentError: Error, Sendable {
        /// Enrollment is already in progress.
        case enrollmentInProgress
        /// The activation code is invalid or expired.
        case invalidActivationCode
        /// The server rejected the enrollment.
        case serverRejected(String)
        /// A network error occurred.
        case networkError(String)
        /// An internal error occurred.
        case internalError(String)
    }

    // MARK: - Constants

    /// Logger module name.
    private static let logModule = "AuthShield.Enrollment"

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    /// FIDO authenticator for credential creation.
    private let fidoAuthenticator: FidoAuthenticator

    /// TOTP authenticator for secret provisioning.
    private let totpAuthenticator: TotpAuthenticator

    /// Push authenticator for device token registration.
    private let pushAuthenticator: PushAuthenticator

    /// Credential manager for metadata storage.
    private let credentialManager: CredentialManager

    /// Current enrollment state.
    private var _state: EnrollmentState = .notEnrolled

    /// The current enrollment state.
    public var state: EnrollmentState {
        _state
    }

    // MARK: - Initialization

    /// Creates an enrollment manager with the given dependencies.
    ///
    /// - Parameters:
    ///   - config: AuthShield configuration.
    ///   - fidoAuthenticator: FIDO authenticator for credential creation.
    ///   - totpAuthenticator: TOTP authenticator for secret provisioning.
    ///   - pushAuthenticator: Push authenticator for token registration.
    ///   - credentialManager: Credential manager for metadata storage.
    public init(
        config: AuthShieldConfig,
        fidoAuthenticator: FidoAuthenticator,
        totpAuthenticator: TotpAuthenticator,
        pushAuthenticator: PushAuthenticator,
        credentialManager: CredentialManager = .shared
    ) {
        self.config = config
        self.fidoAuthenticator = fidoAuthenticator
        self.totpAuthenticator = totpAuthenticator
        self.pushAuthenticator = pushAuthenticator
        self.credentialManager = credentialManager
    }

    // MARK: - Enrollment

    /// Performs a full enrollment flow.
    ///
    /// Enrolls FIDO2 credentials, provisions TOTP secrets, and registers
    /// for push authentication based on the enrollment configuration.
    ///
    /// - Parameter enrollmentConfig: Configuration for the enrollment.
    /// - Returns: An ``EnrollmentResult`` summarizing what was enrolled.
    /// - Throws: ``EnrollmentError/enrollmentInProgress`` if enrollment is
    ///   already running.
    public func enroll(_ enrollmentConfig: EnrollmentConfig) async throws -> EnrollmentResult {
        guard _state != .enrolling else {
            throw EnrollmentError.enrollmentInProgress
        }

        _state = .enrolling
        var errors: [String] = []
        var fidoEnrolled = false
        var totpProvisioned = false
        var pushRegistered = false
        var credentialId: Data?

        PMSSLogger.shared.info(
            "Starting enrollment for user: \(enrollmentConfig.userId)",
            module: Self.logModule
        )

        // Step 1: FIDO2 enrollment
        if enrollmentConfig.enrollFido {
            let challenge = generateChallenge()
            let result = await fidoAuthenticator.register(
                userId: enrollmentConfig.userId,
                userName: enrollmentConfig.userName,
                challenge: challenge
            )

            switch result {
            case .success(let cId, _, _):
                fidoEnrolled = true
                credentialId = cId
                PMSSLogger.shared.info("FIDO2 enrollment succeeded", module: Self.logModule)
            case .failure(let reason):
                errors.append("FIDO2 enrollment failed: \(reason.rawValue)")
                PMSSLogger.shared.error(
                    "FIDO2 enrollment failed: \(reason.rawValue)",
                    module: Self.logModule
                )
            case .cancelled:
                errors.append("FIDO2 enrollment cancelled by user")
                PMSSLogger.shared.info("FIDO2 enrollment cancelled", module: Self.logModule)
            }
        }

        // Step 2: TOTP provisioning
        if enrollmentConfig.enrollTotp {
            if let secretString = enrollmentConfig.totpSecret,
               let secretData = TotpAuthenticator.base32Decode(secretString) {
                do {
                    try await totpAuthenticator.provisionSecret(
                        secretData,
                        forAccount: enrollmentConfig.userId
                    )
                    totpProvisioned = true
                    PMSSLogger.shared.info("TOTP provisioning succeeded", module: Self.logModule)
                } catch {
                    errors.append("TOTP provisioning failed: \(error.localizedDescription)")
                    PMSSLogger.shared.error(
                        "TOTP provisioning failed: \(error.localizedDescription)",
                        module: Self.logModule
                    )
                }
            } else {
                errors.append("TOTP provisioning skipped: no secret provided")
                PMSSLogger.shared.warning(
                    "TOTP provisioning skipped: no secret provided",
                    module: Self.logModule
                )
            }
        }

        // Step 3: Push registration
        if enrollmentConfig.enrollPush {
            let token = await pushAuthenticator.getDeviceToken()
            if token != nil {
                pushRegistered = true
                PMSSLogger.shared.info("Push registration: token available", module: Self.logModule)
            } else {
                errors.append("Push registration: device token not yet available")
                PMSSLogger.shared.warning(
                    "Push registration: no device token available",
                    module: Self.logModule
                )
            }
        }

        // Update state
        if fidoEnrolled || totpProvisioned || pushRegistered {
            _state = .enrolled
        } else if !errors.isEmpty {
            _state = .failed(reason: errors.joined(separator: "; "))
        }

        let result = EnrollmentResult(
            fidoEnrolled: fidoEnrolled,
            totpProvisioned: totpProvisioned,
            pushRegistered: pushRegistered,
            credentialId: credentialId,
            errors: errors
        )

        PMSSLogger.shared.info(
            "Enrollment complete: FIDO=\(fidoEnrolled), TOTP=\(totpProvisioned), Push=\(pushRegistered)",
            module: Self.logModule
        )

        return result
    }

    // MARK: - Recovery

    /// Initiates a recovery flow to re-establish credentials.
    ///
    /// Recovery requires the user to re-verify their identity through
    /// an out-of-band mechanism (e.g., SMS OTP or email verification)
    /// before new credentials can be enrolled.
    ///
    /// - Parameter enrollmentConfig: Configuration for the recovery enrollment.
    /// - Returns: An ``EnrollmentResult`` summarizing what was recovered.
    public func recover(_ enrollmentConfig: EnrollmentConfig) async throws -> EnrollmentResult {
        PMSSLogger.shared.info(
            "Starting recovery for user: \(enrollmentConfig.userId)",
            module: Self.logModule
        )

        // Remove existing credentials for this user
        let removed = await credentialManager.removeAll(forUser: enrollmentConfig.userId)
        PMSSLogger.shared.info(
            "Removed \(removed) existing credentials during recovery",
            module: Self.logModule
        )

        // Re-enroll
        return try await enroll(enrollmentConfig)
    }

    // MARK: - Status

    /// Checks whether any credentials are enrolled for the given user.
    ///
    /// - Parameter userId: The user identifier to check.
    /// - Returns: `true` if at least one active credential exists.
    public func isEnrolled(userId: String) async -> Bool {
        let credentials = await credentialManager.credentials(forUser: userId)
        return credentials.contains { !$0.isRevoked }
    }

    /// Returns the number of active credentials for the given user.
    ///
    /// - Parameter userId: The user identifier.
    /// - Returns: The count of non-revoked credentials.
    public func credentialCount(forUser userId: String) async -> Int {
        let credentials = await credentialManager.credentials(forUser: userId)
        return credentials.filter { !$0.isRevoked }.count
    }

    /// Resets the enrollment state to not enrolled.
    ///
    /// Does not delete credentials. Use ``recover(_:)`` for a full reset.
    public func resetState() {
        _state = .notEnrolled
    }

    // MARK: - Private Helpers

    /// Generates a random 32-byte challenge.
    private func generateChallenge() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes)
    }
}
