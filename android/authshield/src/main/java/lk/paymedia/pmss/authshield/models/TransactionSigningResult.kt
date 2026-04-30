/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.models

/**
 * Sealed class representing the outcome of a transaction signing operation.
 *
 * Transaction signing produces a PSD2-compliant dynamic linking proof
 * that cryptographically binds the authentication to specific transaction
 * details (payee, amount, currency).
 *
 * ## Usage
 *
 * ```kotlin
 * val result = PMSSAuth.signTransaction(activity, transactionData)
 * when (result) {
 *     is TransactionSigningResult.Success -> {
 *         submitToBackend(result.signature, result.transactionHash)
 *     }
 *     is TransactionSigningResult.Failure -> {
 *         showError(result.message)
 *     }
 * }
 * ```
 */
sealed class TransactionSigningResult {

    /**
     * Transaction signing completed successfully.
     *
     * The [signature] cryptographically binds the [transactionHash] to
     * the user's authentication credential, fulfilling PSD2 dynamic
     * linking requirements.
     *
     * @property signature The cryptographic signature over the transaction data.
     * @property transactionHash SHA-256 hash of the canonical transaction payload.
     * @property credentialId The credential used for signing.
     * @property authenticatorData The FIDO2 authenticator data, if FIDO was used.
     */
    data class Success(
        val signature: ByteArray,
        val transactionHash: ByteArray,
        val credentialId: ByteArray,
        val authenticatorData: ByteArray? = null
    ) : TransactionSigningResult() {

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Success) return false
            return signature.contentEquals(other.signature) &&
                transactionHash.contentEquals(other.transactionHash) &&
                credentialId.contentEquals(other.credentialId) &&
                (authenticatorData?.contentEquals(other.authenticatorData)
                    ?: (other.authenticatorData == null))
        }

        override fun hashCode(): Int {
            var result = signature.contentHashCode()
            result = 31 * result + transactionHash.contentHashCode()
            result = 31 * result + credentialId.contentHashCode()
            result = 31 * result + (authenticatorData?.contentHashCode() ?: 0)
            return result
        }
    }

    /**
     * Transaction signing failed.
     *
     * @property reason The categorised failure reason.
     * @property message A human-readable error message for debugging.
     * @property cause The underlying exception, if available.
     */
    data class Failure(
        val reason: TransactionSigningFailureReason,
        val message: String,
        val cause: Throwable? = null
    ) : TransactionSigningResult()
}

/**
 * Categorised reasons for transaction signing failure.
 */
enum class TransactionSigningFailureReason {

    /** The user cancelled the transaction signing prompt. */
    USER_CANCELLED,

    /** No suitable credential is available for signing. */
    CREDENTIAL_NOT_FOUND,

    /** User verification (biometric/PIN) failed. */
    USER_VERIFICATION_FAILED,

    /** The transaction data is invalid or incomplete. */
    INVALID_TRANSACTION_DATA,

    /** The device security posture is insufficient for signing. */
    DEVICE_NOT_SECURE,

    /** An internal SDK error occurred. */
    INTERNAL_ERROR
}
