/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.transaction

import java.math.BigDecimal
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Immutable data class representing the transaction details to be signed
 * for PSD2-compliant dynamic linking.
 *
 * The fields are hashed into a canonical form that is cryptographically
 * bound to the user's FIDO2 assertion, ensuring What-You-See-Is-What-You-Sign
 * (WYSIWYS) guarantees.
 *
 * ## Canonical Format
 *
 * The signable payload is constructed by concatenating the fields in
 * a deterministic order, separated by pipe characters:
 *
 * ```
 * payee|amount.toPlainString()|currency|reference
 * ```
 *
 * The SHA-256 hash of this payload is used as the FIDO2 challenge
 * extension, binding the assertion to the specific transaction.
 *
 * @property payee The name or identifier of the payment recipient.
 * @property amount The transaction amount as a [BigDecimal] for precision.
 * @property currency The ISO 4217 currency code (e.g., "LKR", "USD").
 * @property reference A unique transaction reference identifier.
 */
data class TransactionData(
    val payee: String,
    val amount: BigDecimal,
    val currency: String,
    val reference: String
) {

    init {
        require(payee.isNotBlank()) { "Payee must not be blank" }
        require(amount > BigDecimal.ZERO) { "Amount must be positive, was: $amount" }
        require(currency.length == 3) {
            "Currency must be an ISO 4217 3-letter code, was: $currency"
        }
        require(reference.isNotBlank()) { "Reference must not be blank" }
    }

    /**
     * Produces the canonical payload string for hashing and signing.
     *
     * The format is deterministic and uses pipe separators to avoid
     * ambiguity between field values:
     *
     * ```
     * payee|amount|currency|reference
     * ```
     *
     * [BigDecimal.toPlainString] is used for the amount to ensure no
     * scientific notation and consistent string representation.
     *
     * @return The canonical payload string.
     */
    fun toSignablePayload(): String {
        return buildString {
            append(payee)
            append(FIELD_SEPARATOR)
            append(amount.toPlainString())
            append(FIELD_SEPARATOR)
            append(currency.uppercase())
            append(FIELD_SEPARATOR)
            append(reference)
        }
    }

    /**
     * Computes the SHA-256 hash of the canonical transaction payload.
     *
     * This hash is included in the FIDO2 assertion challenge to
     * cryptographically bind the authentication to the transaction
     * (PSD2 dynamic linking).
     *
     * @return The SHA-256 hash as a byte array (32 bytes).
     */
    fun computeHash(): ByteArray {
        val payload = toSignablePayload().toByteArray(StandardCharsets.UTF_8)
        val digest = MessageDigest.getInstance(HASH_ALGORITHM)
        return digest.digest(payload)
    }

    /**
     * Returns a display-safe summary of the transaction for WYSIWYS UI.
     *
     * @return A formatted string suitable for user confirmation dialogs.
     */
    fun toDisplaySummary(): String {
        return "Pay $currency ${amount.toPlainString()} to $payee (Ref: $reference)"
    }

    companion object {
        /** Separator between fields in the canonical payload. */
        private const val FIELD_SEPARATOR = "|"

        /** Hash algorithm for transaction payload. */
        private const val HASH_ALGORITHM = "SHA-256"
    }
}
