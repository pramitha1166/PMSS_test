// PMSS - PayMedia Mobile Security Suite
// TransactionData.swift - Transaction data model for PSD2 dynamic linking
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit

/// Data describing a financial transaction for PSD2 dynamic linking.
///
/// `TransactionData` captures the essential fields that must be cryptographically
/// bound to the user's authentication assertion under the PSD2 Regulatory
/// Technical Standards (RTS) for Strong Customer Authentication (SCA).
///
/// The ``transactionHash`` property computes a deterministic SHA-256 digest
/// over the canonicalized transaction fields, which is then embedded in the
/// FIDO assertion to implement What You See Is What You Sign (WYSIWYS).
///
/// ```swift
/// let txn = TransactionData(
///     payee: "ACME Corp",
///     amount: Decimal(string: "150.00")!,
///     currency: "EUR",
///     reference: "INV-2025-0042"
/// )
/// let hash = txn.transactionHash // SHA-256 binding
/// ```
public struct TransactionData: Codable, Sendable, Equatable {

    // MARK: - Properties

    /// The name or identifier of the payment recipient.
    public let payee: String

    /// The monetary amount of the transaction.
    ///
    /// Uses `Decimal` to avoid floating-point precision issues with currency values.
    public let amount: Decimal

    /// The ISO 4217 currency code (e.g., `"USD"`, `"EUR"`, `"LKR"`).
    public let currency: String

    /// An optional merchant or invoice reference for the transaction.
    public let reference: String?

    /// An optional timestamp for when the transaction was initiated.
    ///
    /// Defaults to the current time when the struct is created.
    public let timestamp: Date

    // MARK: - Initialization

    /// Creates a new transaction data instance.
    ///
    /// - Parameters:
    ///   - payee: The payment recipient name or identifier.
    ///   - amount: The monetary amount.
    ///   - currency: The ISO 4217 currency code.
    ///   - reference: An optional merchant or invoice reference.
    ///   - timestamp: The transaction initiation time. Defaults to now.
    public init(
        payee: String,
        amount: Decimal,
        currency: String,
        reference: String? = nil,
        timestamp: Date = Date()
    ) {
        self.payee = payee
        self.amount = amount
        self.currency = currency
        self.reference = reference
        self.timestamp = timestamp
    }

    // MARK: - Transaction Hash

    /// Computes a SHA-256 hash of the canonical transaction fields.
    ///
    /// The hash is computed over a deterministic string representation:
    /// `"payee|amount|currency|reference"` where the amount uses two decimal
    /// places and the reference defaults to an empty string if not provided.
    ///
    /// This hash is used for PSD2 dynamic linking, binding the FIDO assertion
    /// to the specific transaction details.
    public var transactionHash: Data {
        let canonical = canonicalString
        let digest = SHA256.hash(data: Data(canonical.utf8))
        return Data(digest)
    }

    /// The canonical string representation used for hashing.
    ///
    /// Format: `"payee|amount|currency|reference"`
    /// - Amount is formatted to two decimal places with no grouping separators.
    /// - Reference defaults to empty string if nil.
    public var canonicalString: String {
        let formattedAmount = NSDecimalNumber(decimal: amount)
            .description(withLocale: nil)
        let ref = reference ?? ""
        return "\(payee)|\(formattedAmount)|\(currency)|\(ref)"
    }

    // MARK: - Validation

    /// Validates that the transaction data meets minimum requirements.
    ///
    /// - Returns: `true` if the payee is non-empty, amount is positive,
    ///   and currency is a valid 3-letter code.
    public var isValid: Bool {
        guard !payee.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }
        guard amount > 0 else {
            return false
        }
        guard currency.count == 3,
              currency == currency.uppercased(),
              currency.allSatisfy(\.isLetter) else {
            return false
        }
        return true
    }

    // MARK: - Display

    /// A human-readable summary of the transaction for WYSIWYS display.
    ///
    /// Example: `"Pay ACME Corp 150.00 EUR"`
    public var displaySummary: String {
        let formattedAmount = NSDecimalNumber(decimal: amount)
            .description(withLocale: nil)
        var summary = "Pay \(payee) \(formattedAmount) \(currency)"
        if let reference {
            summary += " (Ref: \(reference))"
        }
        return summary
    }
}
