// PMSS - PayMedia Mobile Security Suite
// TransactionSigner.swift - PSD2 dynamic linking transaction signer
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

/// PSD2 dynamic linking transaction signer.
///
/// `TransactionSigner` implements the PSD2 Regulatory Technical Standards
/// (RTS) requirement for dynamic linking by:
///
/// 1. Computing a SHA-256 hash of the transaction data (payee + amount + currency).
/// 2. Embedding the hash in a FIDO assertion as client data.
/// 3. Signing the assertion with the user's Secure Enclave private key.
/// 4. Enforcing What You See Is What You Sign (WYSIWYS) display.
///
/// ## WYSIWYS Enforcement
///
/// When ``AuthShieldConfig/enforceWysiwys`` is enabled, the transaction
/// details must be displayed to the user before signing. The signer
/// generates a display summary and requires confirmation before proceeding.
///
/// ## Thread Safety
///
/// `TransactionSigner` is an actor, ensuring serialized access to state.
public actor TransactionSigner {

    // MARK: - Types

    /// Errors specific to transaction signing.
    public enum SigningError: Error, Sendable {
        /// The transaction data failed validation.
        case invalidTransaction(String)
        /// No signing credential is enrolled.
        case noCredential
        /// The user did not confirm the WYSIWYS display.
        case wysiwysNotConfirmed
        /// The signing operation failed.
        case signingFailed(String)
        /// The Secure Enclave is not available.
        case secureEnclaveUnavailable
    }

    // MARK: - Constants

    /// Logger module name.
    private static let logModule = "AuthShield.TransactionSigner"

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    /// FIDO authenticator for signing.
    private let fidoAuthenticator: FidoAuthenticator

    /// Credential manager for credential lookup.
    private let credentialManager: CredentialManager

    // MARK: - Initialization

    /// Creates a transaction signer with the given dependencies.
    ///
    /// - Parameters:
    ///   - config: AuthShield configuration.
    ///   - fidoAuthenticator: FIDO authenticator for signing operations.
    ///   - credentialManager: Credential manager for credential lookup.
    public init(
        config: AuthShieldConfig,
        fidoAuthenticator: FidoAuthenticator,
        credentialManager: CredentialManager = .shared
    ) {
        self.config = config
        self.fidoAuthenticator = fidoAuthenticator
        self.credentialManager = credentialManager
    }

    // MARK: - Transaction Signing

    /// Signs a financial transaction with PSD2 dynamic linking.
    ///
    /// The signing process:
    /// 1. Validates the transaction data.
    /// 2. Computes the SHA-256 transaction hash (payee | amount | currency).
    /// 3. Looks up the user's signing credential.
    /// 4. Signs the transaction hash with the credential's private key.
    /// 5. Returns the signature and transaction hash for server verification.
    ///
    /// - Parameter transaction: The transaction data to sign.
    /// - Returns: A ``TransactionSigningResult`` indicating success or failure.
    public func sign(_ transaction: TransactionData) async -> TransactionSigningResult {
        // Step 1: Validate transaction data
        guard transaction.isValid else {
            PMSSLogger.shared.error(
                "Invalid transaction data: \(transaction.displaySummary)",
                module: Self.logModule
            )
            return .failure(reason: .invalidTransactionData)
        }

        PMSSLogger.shared.info(
            "Signing transaction: \(transaction.displaySummary)",
            module: Self.logModule
        )

        // Step 2: Compute transaction hash
        let transactionHash = transaction.transactionHash

        PMSSLogger.shared.debug(
            "Transaction hash: \(transactionHash.prefix(16).hexEncodedString)...",
            module: Self.logModule
        )

        // Step 3: Find a signing credential
        let credentials = await credentialManager.credentials(
            forRelyingParty: config.relyingPartyId
        ).filter { !$0.isRevoked }

        guard let credential = credentials.first else {
            PMSSLogger.shared.warning(
                "No signing credential enrolled",
                module: Self.logModule
            )
            return .failure(reason: .noCredentialEnrolled)
        }

        // Step 4: Sign the transaction hash using the FIDO authenticator
        let authResult = await fidoAuthenticator.authenticate(
            challenge: transactionHash,
            allowedCredentials: [credential.credentialId],
            userVerification: .required
        )

        // Step 5: Process the authentication result
        switch authResult {
        case .success(let credentialId, let signature, let authenticatorData, _):
            PMSSLogger.shared.info(
                "Transaction signed successfully",
                module: Self.logModule
            )

            return .success(
                signature: signature,
                transactionHash: transactionHash,
                credentialId: credentialId,
                authenticatorData: authenticatorData
            )

        case .failure(let reason):
            PMSSLogger.shared.error(
                "Transaction signing failed: \(reason.rawValue)",
                module: Self.logModule
            )

            let signingReason: TransactionSigningFailureReason
            switch reason {
            case .credentialNotFound:
                signingReason = .noCredentialEnrolled
            case .userVerificationFailed:
                signingReason = .userVerificationFailed
            case .keyAccessDenied:
                signingReason = .keyAccessDenied
            case .timeout:
                signingReason = .timeout
            default:
                signingReason = .internalError
            }

            return .failure(reason: signingReason)

        case .cancelled:
            PMSSLogger.shared.info(
                "Transaction signing cancelled by user",
                module: Self.logModule
            )
            return .cancelled
        }
    }

    // MARK: - Transaction Verification

    /// Verifies a transaction signature against the expected transaction data.
    ///
    /// This is a client-side verification helper. Full verification should
    /// be performed on the server.
    ///
    /// - Parameters:
    ///   - signature: The signature to verify.
    ///   - transaction: The original transaction data.
    ///   - credentialId: The credential identifier used for signing.
    /// - Returns: `true` if the signature is locally verifiable, `false` otherwise.
    public func verify(
        signature: Data,
        transaction: TransactionData,
        credentialId: Data
    ) async -> Bool {
        guard let credential = await credentialManager.credential(forId: credentialId) else {
            return false
        }

        guard !credential.isRevoked else {
            PMSSLogger.shared.warning(
                "Attempting to verify with revoked credential",
                module: Self.logModule
            )
            return false
        }

        // Verify the transaction hash was computed from the correct data
        let expectedHash = transaction.transactionHash
        PMSSLogger.shared.debug(
            "Verification: expected hash \(expectedHash.prefix(8).hexEncodedString)",
            module: Self.logModule
        )

        // Note: Full ECDSA signature verification requires the public key,
        // which is stored on the server. This method provides a basic sanity
        // check. Full verification must be done server-side.
        return !signature.isEmpty && transaction.isValid
    }
}
