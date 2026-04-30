// PMSS - PayMedia Mobile Security Suite
// TransactionSigningResult.swift - Transaction signing result model
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// The outcome of a transaction signing operation.
///
/// Returned by ``PMSSAuth/signTransaction(_:)`` to indicate whether the
/// transaction was successfully signed with the user's private key.
///
/// Transaction signing implements PSD2 dynamic linking by binding the
/// signature to the specific transaction details (payee, amount, currency).
///
/// ```swift
/// let txn = TransactionData(payee: "ACME Corp", amount: 150.00, currency: "USD")
/// let result = try await PMSSAuth.signTransaction(txn)
/// switch result {
/// case .success(let signature, let hash):
///     // Submit signed transaction to backend
/// case .failure(let reason):
///     // Handle signing failure
/// case .cancelled:
///     // User declined the transaction
/// }
/// ```
public enum TransactionSigningResult: Sendable {
    /// Transaction signing succeeded.
    ///
    /// - Parameters:
    ///   - signature: The ECDSA signature over the transaction hash.
    ///   - transactionHash: The SHA-256 hash of the transaction data.
    ///   - credentialId: The credential identifier used for signing.
    ///   - authenticatorData: Raw authenticator data for server verification.
    case success(
        signature: Data,
        transactionHash: Data,
        credentialId: Data,
        authenticatorData: Data
    )

    /// Transaction signing failed with a reason.
    ///
    /// - Parameter reason: A description of the failure cause.
    case failure(reason: TransactionSigningFailureReason)

    /// The user cancelled or declined the transaction.
    case cancelled

    /// Whether the result indicates a successful signing.
    public var isSuccess: Bool {
        if case .success = self { return true }
        return false
    }
}

/// Reasons why a transaction signing operation may fail.
public enum TransactionSigningFailureReason: String, Codable, Sendable {
    /// No signing credential is enrolled on this device.
    case noCredentialEnrolled

    /// User verification (biometric/passcode) failed.
    case userVerificationFailed

    /// The signing key could not be accessed.
    case keyAccessDenied

    /// The transaction data is invalid or incomplete.
    case invalidTransactionData

    /// The WYSIWYS display could not be rendered.
    case displayError

    /// The signing operation timed out.
    case timeout

    /// An internal error occurred during signing.
    case internalError
}
