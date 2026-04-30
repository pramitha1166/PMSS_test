/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.models

/**
 * Sealed class representing the outcome of a credential enrollment operation.
 *
 * Enrollment operations include FIDO2 credential creation, TOTP secret
 * provisioning, and push token registration. Each enrollment method
 * returns an [EnrollResult] through its callback or suspend function.
 *
 * ## Usage
 *
 * ```kotlin
 * PMSSAuth.enrollFido(activity, userId) { result ->
 *     when (result) {
 *         is EnrollResult.Success -> {
 *             sendAttestationToServer(result.credentialId, result.attestation)
 *         }
 *         is EnrollResult.Failure -> {
 *             showError(result.message)
 *         }
 *     }
 * }
 * ```
 */
sealed class EnrollResult {

    /**
     * Enrollment completed successfully.
     *
     * @property credentialId The newly created credential identifier.
     * @property attestation The attestation object (FIDO2 attestationObject bytes).
     *   For non-FIDO enrollments this contains the method-specific registration data.
     * @property publicKeyDer The public key in DER format, for server-side storage.
     */
    data class Success(
        val credentialId: ByteArray,
        val attestation: ByteArray,
        val publicKeyDer: ByteArray? = null
    ) : EnrollResult() {

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Success) return false
            return credentialId.contentEquals(other.credentialId) &&
                attestation.contentEquals(other.attestation) &&
                (publicKeyDer?.contentEquals(other.publicKeyDer) ?: (other.publicKeyDer == null))
        }

        override fun hashCode(): Int {
            var result = credentialId.contentHashCode()
            result = 31 * result + attestation.contentHashCode()
            result = 31 * result + (publicKeyDer?.contentHashCode() ?: 0)
            return result
        }
    }

    /**
     * Enrollment failed.
     *
     * @property reason The categorised failure reason.
     * @property message A human-readable error message for debugging.
     * @property cause The underlying exception, if available.
     */
    data class Failure(
        val reason: EnrollFailureReason,
        val message: String,
        val cause: Throwable? = null
    ) : EnrollResult()
}

/**
 * Categorised reasons for enrollment failure.
 */
enum class EnrollFailureReason {

    /** The user cancelled the enrollment prompt. */
    USER_CANCELLED,

    /** A credential already exists for this user/device combination. */
    CREDENTIAL_ALREADY_EXISTS,

    /** The platform authenticator is not available on this device. */
    AUTHENTICATOR_UNAVAILABLE,

    /** User verification (biometric/PIN) failed during enrollment. */
    USER_VERIFICATION_FAILED,

    /** The server rejected the enrollment request (e.g., invalid enrolment code). */
    SERVER_REJECTED,

    /** A network error prevented communication with the backend. */
    NETWORK_ERROR,

    /** The device security posture is insufficient for enrollment. */
    DEVICE_NOT_SECURE,

    /** An internal SDK error occurred. */
    INTERNAL_ERROR
}
