/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.models

/**
 * Sealed class representing the outcome of an authentication operation.
 *
 * Authentication operations include FIDO2 assertion, TOTP verification,
 * push approval, and Cronto confirmation. Each method returns an
 * [AuthResult] through its callback or suspend function.
 *
 * ## Usage
 *
 * ```kotlin
 * PMSSAuth.authenticate(activity, challenge, uvRequired = true) { result ->
 *     when (result) {
 *         is AuthResult.Success -> handleSuccess(result.assertion)
 *         is AuthResult.Failure -> handleFailure(result.reason, result.message)
 *     }
 * }
 * ```
 */
sealed class AuthResult {

    /**
     * Authentication completed successfully.
     *
     * @property credentialId The credential identifier used for authentication.
     * @property assertion The signed assertion bytes (FIDO2 authenticatorData + signature).
     * @property userId The user handle associated with the credential, if available.
     * @property signCount The signature counter value, used for clone detection.
     */
    data class Success(
        val credentialId: ByteArray,
        val assertion: ByteArray,
        val userId: ByteArray? = null,
        val signCount: Long = 0L
    ) : AuthResult() {

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Success) return false
            return credentialId.contentEquals(other.credentialId) &&
                assertion.contentEquals(other.assertion) &&
                (userId?.contentEquals(other.userId) ?: (other.userId == null)) &&
                signCount == other.signCount
        }

        override fun hashCode(): Int {
            var result = credentialId.contentHashCode()
            result = 31 * result + assertion.contentHashCode()
            result = 31 * result + (userId?.contentHashCode() ?: 0)
            result = 31 * result + signCount.hashCode()
            return result
        }
    }

    /**
     * Authentication failed.
     *
     * @property reason The categorised failure reason.
     * @property message A human-readable error message for debugging.
     * @property cause The underlying exception, if available.
     */
    data class Failure(
        val reason: FailureReason,
        val message: String,
        val cause: Throwable? = null
    ) : AuthResult()
}

/**
 * Categorised reasons for authentication failure.
 *
 * These map to specific scenarios that integrators can handle
 * programmatically (e.g., prompting re-enrollment on
 * [CREDENTIAL_NOT_FOUND], or showing a retry dialog on
 * [USER_CANCELLED]).
 */
enum class FailureReason {

    /** The user cancelled the authentication prompt. */
    USER_CANCELLED,

    /** No matching credential was found for the given challenge. */
    CREDENTIAL_NOT_FOUND,

    /** The TOTP/HOTP code was invalid or expired. */
    INVALID_CODE,

    /** The push challenge expired before the user responded. */
    CHALLENGE_EXPIRED,

    /** User verification (biometric/PIN) failed. */
    USER_VERIFICATION_FAILED,

    /** The authenticator is not available (e.g., no biometric sensor). */
    AUTHENTICATOR_UNAVAILABLE,

    /** A network error prevented communication with the backend. */
    NETWORK_ERROR,

    /** The server rejected the authentication response. */
    SERVER_REJECTED,

    /** A replay attack was detected (challenge already used). */
    REPLAY_DETECTED,

    /** The device security posture is insufficient for authentication. */
    DEVICE_NOT_SECURE,

    /** An internal SDK error occurred. */
    INTERNAL_ERROR
}
