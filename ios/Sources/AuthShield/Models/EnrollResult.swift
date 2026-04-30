// PMSS - PayMedia Mobile Security Suite
// EnrollResult.swift - Enrollment result model
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// The outcome of a credential enrollment operation.
///
/// Returned by ``PMSSAuth/enrollFido(userId:)`` and other enrollment methods
/// to indicate whether the new credential was successfully created and
/// registered with the server.
///
/// ```swift
/// let result = try await PMSSAuth.enrollFido(userId: "user@example.com")
/// switch result {
/// case .success(let credentialId, let publicKey):
///     // Store credential reference
/// case .failure(let reason):
///     // Handle enrollment failure
/// case .cancelled:
///     // User dismissed the enrollment prompt
/// }
/// ```
public enum EnrollResult: Sendable {
    /// Enrollment succeeded.
    ///
    /// - Parameters:
    ///   - credentialId: The unique identifier for the newly created credential.
    ///   - publicKey: The public key bytes to register with the relying party.
    ///   - attestation: Optional attestation object for server verification.
    case success(
        credentialId: Data,
        publicKey: Data,
        attestation: Data?
    )

    /// Enrollment failed with a reason.
    ///
    /// - Parameter reason: A description of the failure cause.
    case failure(reason: EnrollFailureReason)

    /// The user cancelled the enrollment prompt.
    case cancelled

    /// Whether the result indicates a successful enrollment.
    public var isSuccess: Bool {
        if case .success = self { return true }
        return false
    }
}

/// Reasons why a credential enrollment may fail.
public enum EnrollFailureReason: String, Codable, Sendable {
    /// A credential already exists for this user on this device.
    case credentialAlreadyExists

    /// The user identifier is invalid or empty.
    case invalidUserId

    /// The Secure Enclave is not available for key generation.
    case secureEnclaveUnavailable

    /// Key generation failed.
    case keyGenerationFailed

    /// The server rejected the enrollment request.
    case serverRejected

    /// A network error prevented the enrollment from completing.
    case networkError

    /// The attestation could not be generated.
    case attestationFailed

    /// The user did not pass the required verification step.
    case userVerificationFailed

    /// An internal error occurred during enrollment.
    case internalError
}
