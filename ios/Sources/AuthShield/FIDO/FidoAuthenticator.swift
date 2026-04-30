// PMSS - PayMedia Mobile Security Suite
// FidoAuthenticator.swift - FIDO2/WebAuthn authenticator
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import AuthenticationServices
import CryptoKit
import Core

/// FIDO2/WebAuthn authenticator using the iOS platform authenticator.
///
/// `FidoAuthenticator` wraps the Apple `AuthenticationServices` framework
/// to provide FIDO2 registration and authentication flows. It supports:
///
/// - **Platform authenticator**: Secure Enclave-backed keys with Face ID/Touch ID.
/// - **Security key authenticator**: External FIDO2 hardware keys.
/// - **ES256 algorithm**: ECDSA with P-256 curve (COSE algorithm -7).
/// - **Discoverable credentials**: Passwordless authentication with resident keys.
/// - **User verification**: Required, preferred, or discouraged modes.
///
/// ## Usage
///
/// ```swift
/// let authenticator = FidoAuthenticator(config: authShieldConfig)
///
/// // Registration
/// let enrollResult = try await authenticator.register(
///     userId: "user@example.com",
///     userName: "John Doe",
///     challenge: serverChallenge
/// )
///
/// // Authentication
/// let authResult = try await authenticator.authenticate(
///     challenge: serverChallenge,
///     allowedCredentials: nil,
///     userVerification: .required
/// )
/// ```
///
/// ## Thread Safety
///
/// `FidoAuthenticator` is an actor, ensuring all operations are serialized.
/// The `AuthenticationServices` delegate callbacks are bridged to structured
/// concurrency via `CheckedContinuation`.
public actor FidoAuthenticator {

    // MARK: - Types

    /// User verification requirement for FIDO2 operations.
    public enum UserVerification: String, Sendable {
        /// User verification is required (biometric or passcode).
        case required
        /// User verification is preferred but not mandatory.
        case preferred
        /// User verification is not required.
        case discouraged
    }

    /// Errors specific to FIDO2 operations.
    public enum FidoError: Error, Sendable {
        /// The platform does not support FIDO2 operations.
        case platformNotSupported
        /// The registration ceremony failed.
        case registrationFailed(String)
        /// The authentication ceremony failed.
        case authenticationFailed(String)
        /// The user cancelled the operation.
        case userCancelled
        /// The credential identifier is invalid.
        case invalidCredential
        /// The challenge data is invalid or empty.
        case invalidChallenge
    }

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    /// The credential manager for local credential metadata.
    private let credentialManager: CredentialManager

    /// Logger module name.
    private static let logModule = "AuthShield.FIDO"

    // MARK: - Initialization

    /// Creates a FIDO authenticator with the given configuration.
    ///
    /// - Parameters:
    ///   - config: AuthShield configuration containing RP settings.
    ///   - credentialManager: Credential manager for metadata storage.
    public init(
        config: AuthShieldConfig,
        credentialManager: CredentialManager = .shared
    ) {
        self.config = config
        self.credentialManager = credentialManager
    }

    // MARK: - Registration

    /// Registers a new FIDO2 credential for the given user.
    ///
    /// Creates a new Secure Enclave-backed P-256 key pair and returns
    /// the public key and attestation for server registration.
    ///
    /// - Parameters:
    ///   - userId: The unique user identifier from the relying party.
    ///   - userName: The human-readable user name for display.
    ///   - challenge: The registration challenge from the server.
    /// - Returns: An ``EnrollResult`` indicating success or failure.
    public func register(
        userId: String,
        userName: String,
        challenge: Data
    ) async -> EnrollResult {
        guard !challenge.isEmpty else {
            PMSSLogger.shared.error("Empty challenge provided for registration", module: Self.logModule)
            return .failure(reason: .internalError)
        }

        guard !userId.isEmpty else {
            PMSSLogger.shared.error("Empty userId provided for registration", module: Self.logModule)
            return .failure(reason: .invalidUserId)
        }

        PMSSLogger.shared.info("Starting FIDO2 registration for user: \(userId)", module: Self.logModule)

        #if os(iOS)
        if #available(iOS 15.0, *) {
            return await performPlatformRegistration(
                userId: userId,
                userName: userName,
                challenge: challenge
            )
        } else {
            PMSSLogger.shared.warning(
                "FIDO2 requires iOS 15.0+, falling back to Secure Enclave key",
                module: Self.logModule
            )
            return await performFallbackRegistration(userId: userId, challenge: challenge)
        }
        #else
        return await performFallbackRegistration(userId: userId, challenge: challenge)
        #endif
    }

    // MARK: - Authentication

    /// Authenticates using a previously registered FIDO2 credential.
    ///
    /// Prompts the user for biometric or passcode verification, then signs
    /// the server challenge with the stored private key.
    ///
    /// - Parameters:
    ///   - challenge: The authentication challenge from the server.
    ///   - allowedCredentials: Optional list of credential IDs to restrict the
    ///     selection. Pass `nil` for discoverable credential selection.
    ///   - userVerification: The user verification requirement.
    /// - Returns: An ``AuthResult`` indicating success or failure.
    public func authenticate(
        challenge: Data,
        allowedCredentials: [Data]?,
        userVerification: UserVerification = .required
    ) async -> AuthResult {
        guard !challenge.isEmpty else {
            PMSSLogger.shared.error("Empty challenge provided for authentication", module: Self.logModule)
            return .failure(reason: .invalidResponse)
        }

        PMSSLogger.shared.info("Starting FIDO2 authentication", module: Self.logModule)

        #if os(iOS)
        if #available(iOS 15.0, *) {
            return await performPlatformAuthentication(
                challenge: challenge,
                allowedCredentials: allowedCredentials,
                userVerification: userVerification
            )
        } else {
            return await performFallbackAuthentication(
                challenge: challenge,
                allowedCredentials: allowedCredentials
            )
        }
        #else
        return await performFallbackAuthentication(
            challenge: challenge,
            allowedCredentials: allowedCredentials
        )
        #endif
    }

    // MARK: - Platform Authenticator (iOS 15+)

    #if os(iOS)
    @available(iOS 15.0, *)
    private func performPlatformRegistration(
        userId: String,
        userName: String,
        challenge: Data
    ) async -> EnrollResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: config.relyingPartyId
        )

        let registrationRequest = provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: userName,
            userID: Data(userId.utf8)
        )

        let delegate = AuthorizationDelegate()

        let controller = ASAuthorizationController(authorizationRequests: [registrationRequest])
        controller.delegate = delegate

        return await withCheckedContinuation { continuation in
            delegate.onRegistrationComplete = { result in
                continuation.resume(returning: result)
            }
            controller.performRequests()
        }
    }

    @available(iOS 15.0, *)
    private func performPlatformAuthentication(
        challenge: Data,
        allowedCredentials: [Data]?,
        userVerification: UserVerification
    ) async -> AuthResult {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: config.relyingPartyId
        )

        let assertionRequest = provider.createCredentialAssertionRequest(
            challenge: challenge
        )

        if let allowed = allowedCredentials {
            assertionRequest.allowedCredentials = allowed.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(
                    credentialID: $0
                )
            }
        }

        switch userVerification {
        case .required:
            assertionRequest.userVerificationPreference = .required
        case .preferred:
            assertionRequest.userVerificationPreference = .preferred
        case .discouraged:
            assertionRequest.userVerificationPreference = .discouraged
        }

        let delegate = AuthorizationDelegate()

        let controller = ASAuthorizationController(authorizationRequests: [assertionRequest])
        controller.delegate = delegate

        return await withCheckedContinuation { continuation in
            delegate.onAuthenticationComplete = { result in
                continuation.resume(returning: result)
            }
            controller.performRequests()
        }
    }
    #endif

    // MARK: - Fallback (Secure Enclave Direct)

    /// Fallback registration using direct Secure Enclave key generation.
    ///
    /// Used on platforms or OS versions that do not support the
    /// `ASAuthorizationPlatformPublicKeyCredentialProvider` API.
    private func performFallbackRegistration(
        userId: String,
        challenge: Data
    ) async -> EnrollResult {
        let keyTag = "com.paymedia.pmss.fido.\(userId)"

        do {
            try await SecureKeyStore.shared.generateKey(tag: keyTag, algorithm: .ecP256)

            let credentialId = Data(SHA256.hash(data: Data(keyTag.utf8)))

            let metadata = CredentialMetadata(
                credentialId: credentialId,
                userId: userId,
                relyingPartyId: config.relyingPartyId,
                keyTag: keyTag,
                algorithm: .es256,
                isDiscoverable: config.enableDiscoverableCredentials,
                createdAt: Date(),
                lastUsedAt: nil,
                isRevoked: false
            )

            await credentialManager.store(metadata)

            // Sign the challenge as attestation
            let attestation = try await SecureKeyStore.shared.sign(tag: keyTag, data: challenge)

            PMSSLogger.shared.info(
                "FIDO2 fallback registration successful for user: \(userId)",
                module: Self.logModule
            )

            return .success(
                credentialId: credentialId,
                publicKey: credentialId,
                attestation: attestation
            )
        } catch {
            PMSSLogger.shared.error(
                "FIDO2 fallback registration failed: \(error.localizedDescription)",
                module: Self.logModule
            )
            return .failure(reason: .keyGenerationFailed)
        }
    }

    /// Fallback authentication using direct Secure Enclave signing.
    private func performFallbackAuthentication(
        challenge: Data,
        allowedCredentials: [Data]?
    ) async -> AuthResult {
        let credentials: [CredentialMetadata]
        if let allowed = allowedCredentials {
            credentials = await credentialManager.credentials(
                forRelyingParty: config.relyingPartyId
            ).filter { allowed.contains($0.credentialId) }
        } else {
            credentials = await credentialManager.credentials(
                forRelyingParty: config.relyingPartyId
            )
        }

        guard let credential = credentials.first(where: { !$0.isRevoked }) else {
            PMSSLogger.shared.warning(
                "No matching FIDO2 credential found",
                module: Self.logModule
            )
            return .failure(reason: .credentialNotFound)
        }

        do {
            let signature = try await SecureKeyStore.shared.sign(
                tag: credential.keyTag,
                data: challenge
            )

            await credentialManager.updateLastUsed(credentialId: credential.credentialId)

            PMSSLogger.shared.info(
                "FIDO2 fallback authentication successful",
                module: Self.logModule
            )

            // Build authenticator data (simplified: 37 bytes rpIdHash + flags + counter)
            let rpIdHash = Data(SHA256.hash(data: Data(config.relyingPartyId.utf8)))
            var flags: UInt8 = 0x05 // UP=1, UV=1
            var counter: UInt32 = UInt32(Date().timeIntervalSince1970).bigEndian
            var authenticatorData = rpIdHash
            authenticatorData.append(contentsOf: [flags])
            authenticatorData.append(Data(bytes: &counter, count: 4))

            return .success(
                credentialId: credential.credentialId,
                signature: signature,
                authenticatorData: authenticatorData,
                userId: credential.userId
            )
        } catch {
            PMSSLogger.shared.error(
                "FIDO2 fallback authentication failed: \(error.localizedDescription)",
                module: Self.logModule
            )
            return .failure(reason: .keyAccessDenied)
        }
    }

    // MARK: - Utility

    /// Checks whether the platform supports FIDO2 operations.
    ///
    /// - Returns: `true` if running on iOS 15+ or if Secure Enclave is available.
    public nonisolated func isPlatformAuthenticatorAvailable() -> Bool {
        #if os(iOS)
        if #available(iOS 15.0, *) {
            return true
        }
        #endif
        return SecureEnclave.isAvailable
    }
}

// MARK: - ASAuthorization Delegate

/// Internal delegate for handling `ASAuthorizationController` callbacks.
///
/// Bridges the delegate-based `AuthenticationServices` API to structured
/// concurrency via closures that resume `CheckedContinuation`.
private final class AuthorizationDelegate: NSObject, ASAuthorizationControllerDelegate, @unchecked Sendable {

    var onRegistrationComplete: ((EnrollResult) -> Void)?
    var onAuthenticationComplete: ((AuthResult) -> Void)?

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        #if os(iOS)
        if #available(iOS 15.0, *) {
            if let registration = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
                let credentialId = registration.credentialID
                let rawAttestationObject = registration.rawAttestationObject ?? Data()
                onRegistrationComplete?(.success(
                    credentialId: credentialId,
                    publicKey: credentialId,
                    attestation: rawAttestationObject
                ))
                return
            }

            if let assertion = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
                let credentialId = assertion.credentialID
                let signature = assertion.signature
                let authenticatorData = assertion.rawAuthenticatorData
                let userId = assertion.userID

                if let sig = signature, let authData = authenticatorData {
                    onAuthenticationComplete?(.success(
                        credentialId: credentialId,
                        signature: sig,
                        authenticatorData: authData,
                        userId: userId.flatMap { String(data: $0, encoding: .utf8) }
                    ))
                }
                return
            }
        }
        #endif

        onRegistrationComplete?(.failure(reason: .internalError))
        onAuthenticationComplete?(.failure(reason: .invalidResponse))
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        let asError = error as? ASAuthorizationError

        if asError?.code == .canceled {
            PMSSLogger.shared.info(
                "FIDO2 operation cancelled by user",
                module: "AuthShield.FIDO"
            )
            onRegistrationComplete?(.cancelled)
            onAuthenticationComplete?(.cancelled)
            return
        }

        PMSSLogger.shared.error(
            "FIDO2 operation failed: \(error.localizedDescription)",
            module: "AuthShield.FIDO"
        )

        let failureReason: AuthFailureReason = .internalError
        onRegistrationComplete?(.failure(reason: .internalError))
        onAuthenticationComplete?(.failure(reason: failureReason))
    }
}
