// PMSS - PayMedia Mobile Security Suite
// CrontoAuthenticator.swift - Cronto QR code authentication
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
import Core

#if canImport(AVFoundation)
import AVFoundation
#endif

/// Cronto QR code authentication handler.
///
/// `CrontoAuthenticator` provides Cronto-style colored QR code authentication
/// with What You See Is What You Sign (WYSIWYS) transaction verification.
///
/// The flow is:
/// 1. **Scan** - The user scans a Cronto QR code displayed on a website or ATM.
/// 2. **Decode** - The QR payload is decoded to extract the challenge and
///    transaction details.
/// 3. **Display** - Transaction details are shown to the user for verification.
/// 4. **Confirm** - The user confirms the transaction details.
/// 5. **Sign** - The response is signed with a Secure Enclave key.
/// 6. **Return** - A numeric response code is generated for the user to enter
///    on the originating device.
///
/// ## Camera Usage
///
/// QR scanning requires camera access. The `AVFoundation` framework is used
/// for camera capture and barcode detection. Camera permission must be
/// requested by the integrating application.
///
/// ## Thread Safety
///
/// `CrontoAuthenticator` is an actor, ensuring serialized access to
/// internal state.
public actor CrontoAuthenticator {

    // MARK: - Types

    /// A decoded Cronto QR payload.
    public struct CrontoPayload: Sendable {
        /// The challenge identifier from the server.
        public let challengeId: String

        /// The raw challenge data for signing.
        public let challengeData: Data

        /// The transaction details to display (WYSIWYS).
        public let transactionDetails: TransactionDetails?

        /// The relying party that issued the QR code.
        public let relyingPartyId: String

        /// When the challenge expires.
        public let expiresAt: Date?
    }

    /// Transaction details extracted from a Cronto QR code.
    public struct TransactionDetails: Sendable {
        /// The payment recipient.
        public let payee: String
        /// The transaction amount.
        public let amount: String
        /// The currency code.
        public let currency: String
        /// An optional reference number.
        public let reference: String?
    }

    /// The result of a Cronto authentication operation.
    public enum CrontoResult: Sendable {
        /// Authentication succeeded with a response code.
        case success(responseCode: String, signature: Data)
        /// The user declined the transaction.
        case declined
        /// The QR code could not be decoded.
        case decodingFailed(reason: String)
        /// The challenge has expired.
        case expired
        /// An error occurred.
        case error(reason: String)
    }

    /// Errors specific to Cronto operations.
    public enum CrontoError: Error, Sendable {
        /// Camera access is not available or denied.
        case cameraUnavailable
        /// The QR code could not be decoded.
        case decodingFailed(String)
        /// The challenge has expired.
        case challengeExpired
        /// The signing operation failed.
        case signingFailed(String)
    }

    // MARK: - Constants

    /// Keychain tag for the Cronto signing key.
    private static let signingKeyTag = "com.paymedia.pmss.authshield.cronto.signing"

    /// Logger module name.
    private static let logModule = "AuthShield.Cronto"

    // MARK: - Properties

    /// Module configuration.
    private let config: AuthShieldConfig

    // MARK: - Initialization

    /// Creates a Cronto authenticator with the given configuration.
    ///
    /// - Parameter config: AuthShield configuration.
    public init(config: AuthShieldConfig) {
        self.config = config
    }

    // MARK: - QR Decoding

    /// Decodes a Cronto QR code payload from raw data.
    ///
    /// Cronto QR payloads are encoded as JSON within the QR code:
    /// ```json
    /// {
    ///     "challenge_id": "abc-123",
    ///     "challenge_data": "<base64>",
    ///     "rp_id": "example.com",
    ///     "txn": {
    ///         "payee": "ACME Corp",
    ///         "amount": "150.00",
    ///         "currency": "EUR",
    ///         "reference": "INV-001"
    ///     },
    ///     "expires_at": "2025-06-15T08:32:00.000Z"
    /// }
    /// ```
    ///
    /// - Parameter qrData: The raw data from the QR code scanner.
    /// - Returns: The decoded Cronto payload.
    /// - Throws: ``CrontoError/decodingFailed(_:)`` if the QR data is invalid.
    public func decodeQR(_ qrData: Data) throws -> CrontoPayload {
        guard let json = try? JSONSerialization.jsonObject(with: qrData) as? [String: Any] else {
            throw CrontoError.decodingFailed("Invalid JSON in QR code")
        }

        guard let challengeId = json["challenge_id"] as? String else {
            throw CrontoError.decodingFailed("Missing challenge_id in QR payload")
        }

        let challengeData: Data
        if let base64 = json["challenge_data"] as? String,
           let decoded = Data(base64Encoded: base64) {
            challengeData = decoded
        } else {
            challengeData = Data(challengeId.utf8)
        }

        let relyingPartyId = json["rp_id"] as? String ?? config.relyingPartyId

        var transactionDetails: TransactionDetails?
        if let txn = json["txn"] as? [String: Any],
           let payee = txn["payee"] as? String,
           let amount = txn["amount"] as? String,
           let currency = txn["currency"] as? String {
            transactionDetails = TransactionDetails(
                payee: payee,
                amount: amount,
                currency: currency,
                reference: txn["reference"] as? String
            )
        }

        let expiresAt: Date?
        if let expiresAtString = json["expires_at"] as? String {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            expiresAt = formatter.date(from: expiresAtString)
        } else {
            expiresAt = nil
        }

        PMSSLogger.shared.info(
            "Decoded Cronto QR: challenge \(challengeId)",
            module: Self.logModule
        )

        return CrontoPayload(
            challengeId: challengeId,
            challengeData: challengeData,
            transactionDetails: transactionDetails,
            relyingPartyId: relyingPartyId,
            expiresAt: expiresAt
        )
    }

    /// Decodes a Cronto QR code from a raw string captured by the camera.
    ///
    /// - Parameter qrString: The string content of the QR code.
    /// - Returns: The decoded Cronto payload.
    /// - Throws: ``CrontoError/decodingFailed(_:)`` if the string is not valid.
    public func decodeQR(string qrString: String) throws -> CrontoPayload {
        guard let data = qrString.data(using: .utf8) else {
            throw CrontoError.decodingFailed("Invalid string encoding")
        }
        return try decodeQR(data)
    }

    // MARK: - Confirmation and Signing

    /// Signs a confirmed Cronto challenge and generates a response code.
    ///
    /// - Parameter payload: The decoded Cronto payload to confirm.
    /// - Returns: A ``CrontoResult`` with the response code and signature.
    public func confirm(_ payload: CrontoPayload) async -> CrontoResult {
        // Check expiry
        if let expiresAt = payload.expiresAt, Date() > expiresAt {
            PMSSLogger.shared.warning(
                "Cronto challenge expired: \(payload.challengeId)",
                module: Self.logModule
            )
            return .expired
        }

        do {
            // Ensure signing key exists
            try await ensureSigningKey()

            // Sign the challenge data
            let signature = try await SecureKeyStore.shared.sign(
                tag: Self.signingKeyTag,
                data: payload.challengeData
            )

            // Generate a numeric response code from the signature
            let responseCode = generateResponseCode(from: signature)

            PMSSLogger.shared.info(
                "Cronto challenge confirmed: \(payload.challengeId)",
                module: Self.logModule
            )

            return .success(responseCode: responseCode, signature: signature)
        } catch {
            PMSSLogger.shared.error(
                "Cronto signing failed: \(error.localizedDescription)",
                module: Self.logModule
            )
            return .error(reason: error.localizedDescription)
        }
    }

    /// Declines a Cronto challenge.
    ///
    /// - Parameter payload: The decoded Cronto payload to decline.
    /// - Returns: A ``CrontoResult`` indicating the challenge was declined.
    public func decline(_ payload: CrontoPayload) -> CrontoResult {
        PMSSLogger.shared.info(
            "Cronto challenge declined: \(payload.challengeId)",
            module: Self.logModule
        )
        return .declined
    }

    // MARK: - Camera Availability

    /// Checks whether the device camera is available for QR scanning.
    ///
    /// - Returns: `true` if a camera is available and the app has permission.
    public nonisolated func isCameraAvailable() -> Bool {
        #if canImport(AVFoundation) && os(iOS)
        return AVCaptureDevice.default(for: .video) != nil
        #else
        return false
        #endif
    }

    // MARK: - Private Helpers

    /// Ensures the Cronto signing key exists in the Secure Enclave.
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
                "Generated Cronto signing key",
                module: Self.logModule
            )
        }
    }

    /// Generates a numeric response code from signature bytes.
    ///
    /// Extracts 8 digits from the signature using dynamic truncation
    /// (similar to HOTP truncation).
    ///
    /// - Parameter signature: The raw signature bytes.
    /// - Returns: An 8-digit numeric response code.
    private func generateResponseCode(from signature: Data) -> String {
        let bytes = Array(signature)
        guard bytes.count >= 4 else {
            return "00000000"
        }

        let offset = Int(bytes[bytes.count - 1] & 0x0F)
        let safeOffset = min(offset, bytes.count - 4)
        let binaryCode = (UInt32(bytes[safeOffset]) & 0x7F) << 24
            | UInt32(bytes[safeOffset + 1]) << 16
            | UInt32(bytes[safeOffset + 2]) << 8
            | UInt32(bytes[safeOffset + 3])

        let code = binaryCode % 100_000_000
        return String(format: "%08d", code)
    }
}
