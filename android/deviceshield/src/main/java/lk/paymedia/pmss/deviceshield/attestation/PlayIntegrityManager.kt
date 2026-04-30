/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.attestation

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import kotlinx.coroutines.suspendCancellableCoroutine
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.SecureRandom
import java.util.Base64
import kotlin.coroutines.resume

/**
 * Verdict classifications returned by Google Play Integrity API.
 */
enum class IntegrityVerdict {
    /** Device passes strong integrity checks (genuine, non-rooted, verified bootloader). */
    MEETS_STRONG_INTEGRITY,

    /** Device passes standard integrity checks (genuine device, may have unlocked bootloader). */
    MEETS_DEVICE_INTEGRITY,

    /** Device passes basic integrity (may be rooted but is a real device). */
    MEETS_BASIC_INTEGRITY,

    /** Device failed all integrity checks. */
    FAILED,

    /** Integrity check could not be completed (network, configuration, or API error). */
    UNKNOWN
}

/**
 * Result of a Play Integrity API attestation request.
 *
 * @property verdict The classified integrity verdict.
 * @property integrityToken The raw integrity token for server-side
 *   verification, or `null` if the request failed.
 * @property nonce The nonce used in the request for replay protection.
 * @property errorMessage Human-readable error message if the request failed.
 * @property timestampMs The time the attestation was performed.
 */
data class PlayIntegrityResult(
    val verdict: IntegrityVerdict,
    val integrityToken: String?,
    val nonce: String,
    val errorMessage: String?,
    val timestampMs: Long
)

/**
 * Manages Google Play Integrity API integration for server-side device
 * attestation.
 *
 * ## Flow
 *
 * 1. The client generates a cryptographically random nonce.
 * 2. The nonce is included in an [IntegrityTokenRequest] to Google Play.
 * 3. Google Play returns a signed integrity token.
 * 4. The token is sent to the PMSS backend for server-side verification
 *    (decryption + verdict parsing happens server-side).
 * 5. The server responds with the parsed verdict which is then applied
 *    to the device trust assessment.
 *
 * ## Important Notes
 *
 * - The integrity token is encrypted and can only be decrypted by the
 *   server using the Google Play console keys.
 * - The nonce prevents replay attacks and should be validated server-side.
 * - Rate limits apply to Play Integrity API calls (typically 10,000/day).
 * - This manager performs the client-side portion only. Server-side
 *   verification must be implemented in the PMSS backend.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any coroutine context. The
 * [requestIntegrityToken] method is a suspend function that bridges
 * the Google Play Services Task API to Kotlin coroutines.
 *
 * @param cloudProjectNumber The Google Cloud project number for Integrity API.
 *   If `null`, the token request will not include a cloud project number
 *   and will use the default project linked in the Play Console.
 */
class PlayIntegrityManager(
    private val cloudProjectNumber: Long? = null
) {

    private val secureRandom = SecureRandom()

    /**
     * Requests an integrity token from Google Play Integrity API.
     *
     * This is the client-side portion of the attestation flow. The
     * returned token must be sent to the PMSS backend for server-side
     * decryption and verification.
     *
     * @param context The application [Context].
     * @return A [PlayIntegrityResult] containing the token and nonce,
     *   or an error result if the request failed.
     */
    suspend fun requestIntegrityToken(context: Context): PlayIntegrityResult {
        val nonce = generateNonce()
        val timestampMs = System.currentTimeMillis()

        return try {
            val integrityManager = IntegrityManagerFactory.create(context)

            val requestBuilder = IntegrityTokenRequest.builder()
                .setNonce(nonce)

            if (cloudProjectNumber != null) {
                requestBuilder.setCloudProjectNumber(cloudProjectNumber)
            }

            val token = suspendCancellableCoroutine { continuation ->
                val task = integrityManager.requestIntegrityToken(requestBuilder.build())
                task.addOnSuccessListener { response ->
                    continuation.resume(response.token())
                }
                task.addOnFailureListener { exception ->
                    PMSSLogger.e(TAG, "Play Integrity token request failed", exception)
                    continuation.resume(null)
                }
                continuation.invokeOnCancellation {
                    PMSSLogger.d(TAG, "Play Integrity token request cancelled")
                }
            }

            if (token != null) {
                PMSSLogger.i(TAG, "Play Integrity token obtained successfully")
                PlayIntegrityResult(
                    verdict = IntegrityVerdict.UNKNOWN, // Verdict determined server-side
                    integrityToken = token,
                    nonce = nonce,
                    errorMessage = null,
                    timestampMs = timestampMs
                )
            } else {
                PlayIntegrityResult(
                    verdict = IntegrityVerdict.UNKNOWN,
                    integrityToken = null,
                    nonce = nonce,
                    errorMessage = "Token request returned null",
                    timestampMs = timestampMs
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Play Integrity API error", e)
            PlayIntegrityResult(
                verdict = IntegrityVerdict.UNKNOWN,
                integrityToken = null,
                nonce = nonce,
                errorMessage = e.message ?: "Unknown error",
                timestampMs = timestampMs
            )
        }
    }

    /**
     * Generates a cryptographically random nonce for the integrity
     * token request. The nonce is Base64-URL-encoded.
     *
     * @return A Base64-URL-encoded random nonce string.
     */
    private fun generateNonce(): String {
        val nonceBytes = ByteArray(NONCE_LENGTH_BYTES)
        secureRandom.nextBytes(nonceBytes)
        return Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(nonceBytes)
    }

    companion object {
        private const val TAG = "PlayIntegrityManager"

        /** Length of the random nonce in bytes (32 bytes = 256 bits). */
        private const val NONCE_LENGTH_BYTES = 32
    }
}
