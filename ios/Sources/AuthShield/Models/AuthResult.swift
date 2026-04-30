// PMSS - PayMedia Mobile Security Suite
// AuthResult.swift - Authentication result model
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// The outcome of an authentication attempt.
///
/// Returned by all authentication methods in ``PMSSAuth`` to indicate
/// whether the operation succeeded, failed, or was cancelled by the user.
///
/// ```swift
/// let result = try await PMSSAuth.authenticate(challenge: data, uvRequired: true)
/// switch result {
/// case .success(let credential):
///     // Forward credential to server
/// case .failure(let reason):
///     // Handle failure
/// case .cancelled:
///     // User dismissed the prompt
/// }
/// ```
public enum AuthResult: Sendable {
    /// Authentication succeeded.
    ///
    /// - Parameters:
    ///   - credentialId: The credential identifier used for authentication.
    ///   - signature: The cryptographic signature over the challenge.
    ///   - authenticatorData: Raw authenticator data for server verification.
    ///   - userId: The user identifier associated with the credential, if available.
    case success(
        credentialId: Data,
        signature: Data,
        authenticatorData: Data,
        userId: String?
    )

    /// Authentication failed with a reason.
    ///
    /// - Parameter reason: A description of the failure cause.
    case failure(reason: AuthFailureReason)

    /// The user cancelled the authentication prompt.
    case cancelled

    /// Whether the result indicates a successful authentication.
    public var isSuccess: Bool {
        if case .success = self { return true }
        return false
    }
}

/// Reasons why an authentication attempt may fail.
public enum AuthFailureReason: String, Codable, Sendable {
    /// No matching credential was found for the request.
    case credentialNotFound

    /// User verification (biometric/passcode) failed.
    case userVerificationFailed

    /// The challenge has expired and is no longer valid.
    case challengeExpired

    /// The authenticator returned an invalid response.
    case invalidResponse

    /// The TOTP/HOTP code was incorrect.
    case invalidCode

    /// The signing key could not be accessed.
    case keyAccessDenied

    /// A hardware security module is required but unavailable.
    case secureEnclaveUnavailable

    /// The operation timed out.
    case timeout

    /// A network error prevented the operation from completing.
    case networkError

    /// The server rejected the authentication attempt.
    case serverRejected

    /// An internal error occurred within the AuthShield module.
    case internalError
}
