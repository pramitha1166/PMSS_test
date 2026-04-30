/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.cronto

import android.content.Context
import android.util.Base64
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import lk.paymedia.pmss.authshield.AuthShieldConfig
import lk.paymedia.pmss.authshield.models.AuthResult
import lk.paymedia.pmss.authshield.models.FailureReason
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import org.json.JSONObject

/**
 * Cronto-style QR code authenticator for transaction verification.
 *
 * Supports scanning graphical cryptogram QR codes that encode
 * transaction data, displaying the decoded transaction for user
 * confirmation (WYSIWYS), and signing the confirmation with a
 * device-bound key.
 *
 * ## Flow
 *
 * 1. The server generates a Cronto QR image containing encrypted
 *    transaction data.
 * 2. The user scans the QR code using CameraX.
 * 3. The authenticator decodes the QR content and extracts the
 *    transaction details.
 * 4. Transaction details are displayed for user confirmation.
 * 5. On approval, the authenticator signs the transaction data
 *    with a device-bound key.
 *
 * ## QR Payload Format
 *
 * The QR code encodes a JSON object:
 * ```json
 * {
 *   "cid": "challenge-id",
 *   "txn": "Pay USD 100.00 to John Doe",
 *   "ch": "base64-server-challenge",
 *   "ts": 1720000000
 * }
 * ```
 *
 * ## CameraX Integration
 *
 * The actual camera preview and frame analysis is managed by the host
 * application using CameraX. This authenticator provides the QR
 * decoding and transaction signing logic. Raw camera frames or
 * bitmap images can be passed to [decodeQrImage] for processing.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. QR decoding is CPU-intensive
 * and should be performed off the main thread.
 *
 * @see AuthShieldConfig for configuration.
 */
class CrontoAuthenticator {

    private lateinit var config: AuthShieldConfig
    private lateinit var secureKeyStore: SecureKeyStore
    private lateinit var appContext: Context

    @Volatile
    private var initialized = false

    private val _lastDecodedTransaction = MutableStateFlow<CrontoTransaction?>(null)

    /**
     * The most recently decoded Cronto transaction, or `null` if none
     * has been scanned.
     */
    val lastDecodedTransaction: StateFlow<CrontoTransaction?> = _lastDecodedTransaction.asStateFlow()

    /**
     * Initializes the Cronto authenticator.
     *
     * @param context Application [Context].
     * @param config [AuthShieldConfig] with Cronto settings.
     * @param secureKeyStore [SecureKeyStore] for signing.
     */
    fun initialize(context: Context, config: AuthShieldConfig, secureKeyStore: SecureKeyStore) {
        this.appContext = context.applicationContext
        this.config = config
        this.secureKeyStore = secureKeyStore
        initialized = true
        PMSSLogger.d(TAG, "CrontoAuthenticator initialized")
    }

    /**
     * Decodes a QR code from raw pixel data.
     *
     * Processes the image using ZXing to extract the QR content, then
     * parses the Cronto transaction payload.
     *
     * @param pixels The pixel data (ARGB_8888 format).
     * @param width The image width in pixels.
     * @param height The image height in pixels.
     * @return The decoded [CrontoTransaction], or `null` if decoding failed.
     */
    fun decodeQrImage(pixels: IntArray, width: Int, height: Int): CrontoTransaction? {
        checkInitialized()

        return try {
            val source = RGBLuminanceSource(width, height, pixels)
            val bitmap = BinaryBitmap(HybridBinarizer(source))

            val hints = mapOf(
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.POSSIBLE_FORMATS to listOf(
                    com.google.zxing.BarcodeFormat.QR_CODE
                )
            )

            val reader = MultiFormatReader()
            val result = reader.decode(bitmap, hints)
            val rawText = result.text

            if (rawText.isNullOrBlank()) {
                PMSSLogger.d(TAG, "QR decoded but content is empty")
                return null
            }

            parseCrontoPayload(rawText)
        } catch (e: com.google.zxing.NotFoundException) {
            // No QR code found in the image -- this is expected during scanning
            null
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "QR decoding error", e)
            null
        }
    }

    /**
     * Decodes a QR code from a raw text string.
     *
     * Used when the QR content has already been extracted (e.g., by
     * a third-party camera library).
     *
     * @param qrContent The raw QR code content string.
     * @return The decoded [CrontoTransaction], or `null` if parsing failed.
     */
    fun decodeQrContent(qrContent: String): CrontoTransaction? {
        checkInitialized()
        return parseCrontoPayload(qrContent)
    }

    /**
     * Confirms and signs a decoded Cronto transaction.
     *
     * The user has reviewed the WYSIWYS display and approved the
     * transaction. The authenticator signs the challenge with a
     * device-bound HMAC key.
     *
     * @param transaction The [CrontoTransaction] to confirm.
     * @return [AuthResult.Success] with the signed response,
     *   or [AuthResult.Failure] if signing fails.
     */
    fun confirmTransaction(transaction: CrontoTransaction): AuthResult {
        checkInitialized()

        if (transaction.isExpired()) {
            return AuthResult.Failure(
                reason = FailureReason.CHALLENGE_EXPIRED,
                message = "Cronto transaction has expired"
            )
        }

        return try {
            val signablePayload = buildString {
                append(transaction.challengeId)
                append(transaction.serverChallenge)
                append(transaction.transactionSummary)
                append(transaction.timestamp)
                append(CONFIRMATION_CODE)
            }.toByteArray(Charsets.UTF_8)

            val signature = secureKeyStore.hmacSign(KEY_ALIAS_CRONTO, signablePayload)
            val signatureHex = signature.joinToString("") { "%02x".format(it) }

            val responseBytes = buildString {
                append(transaction.challengeId)
                append(":")
                append(CONFIRMATION_CODE)
                append(":")
                append(signatureHex)
            }.toByteArray(Charsets.UTF_8)

            _lastDecodedTransaction.value = null

            PMSSLogger.i(TAG, "Cronto transaction confirmed: ${transaction.challengeId}")

            AuthResult.Success(
                credentialId = transaction.challengeId.toByteArray(Charsets.UTF_8),
                assertion = responseBytes
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to sign Cronto confirmation", e)
            AuthResult.Failure(
                reason = FailureReason.INTERNAL_ERROR,
                message = "Failed to sign confirmation: ${e.message}",
                cause = e
            )
        }
    }

    /**
     * Rejects a decoded Cronto transaction.
     *
     * Clears the decoded transaction and returns a denial result.
     *
     * @param transaction The [CrontoTransaction] to reject.
     * @return [AuthResult.Failure] indicating user denial.
     */
    fun rejectTransaction(transaction: CrontoTransaction): AuthResult {
        _lastDecodedTransaction.value = null
        PMSSLogger.i(TAG, "Cronto transaction rejected: ${transaction.challengeId}")

        return AuthResult.Failure(
            reason = FailureReason.USER_CANCELLED,
            message = "Cronto transaction rejected by user"
        )
    }

    /**
     * Clears the last decoded transaction state.
     */
    fun clearDecodedTransaction() {
        _lastDecodedTransaction.value = null
    }

    /**
     * Parses a JSON payload from a Cronto QR code.
     *
     * Expected format:
     * ```json
     * {
     *   "cid": "challenge-id",
     *   "txn": "transaction-summary",
     *   "ch": "base64-challenge",
     *   "ts": 1720000000
     * }
     * ```
     */
    private fun parseCrontoPayload(rawText: String): CrontoTransaction? {
        return try {
            val json = JSONObject(rawText)

            val challengeId = json.optString("cid", "")
            val transactionSummary = json.optString("txn", "")
            val serverChallenge = json.optString("ch", "")
            val timestamp = json.optLong("ts", 0L)

            if (challengeId.isBlank() || serverChallenge.isBlank()) {
                PMSSLogger.w(TAG, "Invalid Cronto payload: missing required fields")
                return null
            }

            val transaction = CrontoTransaction(
                challengeId = challengeId,
                transactionSummary = transactionSummary,
                serverChallenge = serverChallenge,
                timestamp = timestamp,
                expiresAt = timestamp + (config.pushChallengeExpiryMs / 1000),
                rawPayload = rawText
            )

            _lastDecodedTransaction.value = transaction
            PMSSLogger.i(TAG, "Cronto QR decoded: $challengeId")
            transaction
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to parse Cronto payload", e)
            null
        }
    }

    private fun checkInitialized() {
        check(initialized) {
            "CrontoAuthenticator not initialized. Call initialize() first."
        }
    }

    companion object {
        private const val TAG = "CrontoAuthenticator"
        private const val KEY_ALIAS_CRONTO = "pmss_cronto_signing_key"
        private const val CONFIRMATION_CODE = "CONFIRMED"
    }
}

/**
 * Represents a decoded Cronto transaction from a QR code.
 *
 * @property challengeId Unique identifier for this challenge.
 * @property transactionSummary Human-readable transaction summary for WYSIWYS display.
 * @property serverChallenge The server-provided cryptographic challenge.
 * @property timestamp When the challenge was created (epoch seconds).
 * @property expiresAt When the challenge expires (epoch seconds).
 * @property rawPayload The raw JSON payload from the QR code.
 */
data class CrontoTransaction(
    val challengeId: String,
    val transactionSummary: String,
    val serverChallenge: String,
    val timestamp: Long,
    val expiresAt: Long,
    val rawPayload: String = ""
) {

    /**
     * Checks whether this transaction has expired.
     *
     * @return `true` if the current time is past the expiry.
     */
    fun isExpired(): Boolean {
        return System.currentTimeMillis() / 1000 > expiresAt
    }
}
