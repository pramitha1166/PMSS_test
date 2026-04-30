/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.push

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import lk.paymedia.pmss.authshield.AuthShieldConfig
import lk.paymedia.pmss.authshield.models.AuthResult
import lk.paymedia.pmss.authshield.models.FailureReason
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * Push notification-based authenticator using Firebase Cloud Messaging.
 *
 * Receives authentication challenges via FCM push notifications, presents
 * an approval dialog showing transaction details, and signs the approval
 * with a device-bound key.
 *
 * ## Challenge Flow
 *
 * 1. Server sends a push notification with a PMSS auth challenge payload.
 * 2. [PushNotificationService] receives the payload and forwards it to
 *    this authenticator.
 * 3. The authenticator emits the challenge via [pendingChallenges] flow.
 * 4. The host app displays the challenge details to the user.
 * 5. If approved, [approveChallenge] signs and returns the response.
 * 6. If denied, [denyChallenge] sends a denial response.
 *
 * ## Challenge Expiry
 *
 * Challenges expire after [AuthShieldConfig.pushChallengeExpiryMs]
 * (default: 2 minutes). Expired challenges are automatically removed
 * and cannot be approved.
 *
 * ## Device-Bound Signing
 *
 * Approval responses are signed with an HMAC-SHA256 key stored in the
 * Android Keystore, ensuring the response originated from this device.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Challenges are stored in a
 * [ConcurrentHashMap] and state is communicated via Kotlin flows.
 *
 * @see PushNotificationService for FCM integration.
 * @see AuthShieldConfig for push configuration settings.
 */
class PushAuthenticator {

    private lateinit var config: AuthShieldConfig
    private lateinit var secureKeyStore: SecureKeyStore
    private lateinit var appContext: Context

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val activeChallenges = ConcurrentHashMap<String, PushChallenge>()

    private val _pendingChallenges = MutableSharedFlow<PushChallenge>(replay = 1)
    private val _registeredToken = MutableStateFlow<String?>(null)

    @Volatile
    private var initialized = false

    /**
     * Flow of incoming push authentication challenges.
     *
     * The host app should collect this flow to display challenge
     * approval dialogs to the user.
     */
    val pendingChallenges: SharedFlow<PushChallenge> = _pendingChallenges.asSharedFlow()

    /**
     * The currently registered FCM token, or `null` if not yet registered.
     */
    val registeredToken: StateFlow<String?> = _registeredToken.asStateFlow()

    /**
     * Initializes the push authenticator.
     *
     * @param context Application [Context].
     * @param config [AuthShieldConfig] with push settings.
     * @param secureKeyStore [SecureKeyStore] for signing.
     */
    fun initialize(context: Context, config: AuthShieldConfig, secureKeyStore: SecureKeyStore) {
        this.appContext = context.applicationContext
        this.config = config
        this.secureKeyStore = secureKeyStore
        initialized = true
        PMSSLogger.d(TAG, "PushAuthenticator initialized")
    }

    /**
     * Called by [PushNotificationService] when a PMSS push challenge is received.
     *
     * Parses the challenge payload, starts an expiry timer, and emits
     * the challenge to [pendingChallenges].
     *
     * @param challengeId Unique identifier for this challenge.
     * @param payload The challenge data from the push notification.
     */
    fun onChallengeReceived(challengeId: String, payload: Map<String, String>) {
        checkInitialized()

        val challenge = PushChallenge(
            challengeId = challengeId,
            transactionSummary = payload[KEY_TRANSACTION_SUMMARY] ?: "",
            serverChallenge = payload[KEY_SERVER_CHALLENGE] ?: "",
            timestamp = System.currentTimeMillis(),
            expiresAt = System.currentTimeMillis() + config.pushChallengeExpiryMs,
            metadata = payload
        )

        activeChallenges[challengeId] = challenge

        // Schedule expiry cleanup
        scope.launch {
            delay(config.pushChallengeExpiryMs)
            val expired = activeChallenges.remove(challengeId)
            if (expired != null && expired.status == ChallengeStatus.PENDING) {
                PMSSLogger.d(TAG, "Push challenge expired: $challengeId")
            }
        }

        // Emit to observers
        scope.launch {
            _pendingChallenges.emit(challenge)
        }

        PMSSLogger.i(TAG, "Push challenge received: $challengeId")
    }

    /**
     * Approves a pending push challenge.
     *
     * Signs the challenge with the device-bound key and returns the
     * signed response. The challenge is marked as approved and removed
     * from the active set.
     *
     * @param challengeId The challenge identifier to approve.
     * @return [AuthResult.Success] with the signed response,
     *   or [AuthResult.Failure] if the challenge is expired or not found.
     */
    fun approveChallenge(challengeId: String): AuthResult {
        checkInitialized()

        val challenge = activeChallenges.remove(challengeId)
            ?: return AuthResult.Failure(
                reason = FailureReason.CREDENTIAL_NOT_FOUND,
                message = "Challenge not found: $challengeId"
            )

        if (System.currentTimeMillis() > challenge.expiresAt) {
            return AuthResult.Failure(
                reason = FailureReason.CHALLENGE_EXPIRED,
                message = "Push challenge has expired"
            )
        }

        return try {
            // Build signable payload
            val payload = buildSignablePayload(challenge)
            val signature = secureKeyStore.hmacSign(KEY_ALIAS_PUSH, payload)
            val signatureHex = signature.joinToString("") { "%02x".format(it) }

            val responseBytes = buildString {
                append(challengeId)
                append(":")
                append(APPROVAL_CODE)
                append(":")
                append(signatureHex)
            }.toByteArray(Charsets.UTF_8)

            PMSSLogger.i(TAG, "Push challenge approved: $challengeId")

            AuthResult.Success(
                credentialId = challengeId.toByteArray(Charsets.UTF_8),
                assertion = responseBytes
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to sign push approval", e)
            AuthResult.Failure(
                reason = FailureReason.INTERNAL_ERROR,
                message = "Failed to sign approval: ${e.message}",
                cause = e
            )
        }
    }

    /**
     * Denies a pending push challenge.
     *
     * The challenge is marked as denied and removed from the active set.
     * A denial response is returned for server notification.
     *
     * @param challengeId The challenge identifier to deny.
     * @return [AuthResult.Failure] with [FailureReason.USER_CANCELLED],
     *   or a different failure if the challenge is not found.
     */
    fun denyChallenge(challengeId: String): AuthResult {
        checkInitialized()

        val challenge = activeChallenges.remove(challengeId)
            ?: return AuthResult.Failure(
                reason = FailureReason.CREDENTIAL_NOT_FOUND,
                message = "Challenge not found: $challengeId"
            )

        PMSSLogger.i(TAG, "Push challenge denied: $challengeId")

        return AuthResult.Failure(
            reason = FailureReason.USER_CANCELLED,
            message = "Push challenge denied by user"
        )
    }

    /**
     * Updates the FCM registration token.
     *
     * Called by [PushNotificationService] when the token is refreshed.
     * The new token should be sent to the backend for push routing.
     *
     * @param token The new FCM registration token.
     */
    fun updateToken(token: String) {
        checkInitialized()
        _registeredToken.value = token
        PMSSLogger.i(TAG, "FCM token updated")
    }

    /**
     * Returns the current FCM registration token.
     */
    fun getToken(): String? = _registeredToken.value

    /**
     * Returns the number of pending (unanswered) challenges.
     */
    fun pendingCount(): Int = activeChallenges.count { (_, v) ->
        v.status == ChallengeStatus.PENDING && System.currentTimeMillis() <= v.expiresAt
    }

    /**
     * Clears all pending challenges. Used during logout or session reset.
     */
    fun clearPendingChallenges() {
        activeChallenges.clear()
        PMSSLogger.d(TAG, "All pending challenges cleared")
    }

    /**
     * Builds the signable payload for a push challenge response.
     */
    private fun buildSignablePayload(challenge: PushChallenge): ByteArray {
        val payload = buildString {
            append(challenge.challengeId)
            append(challenge.serverChallenge)
            append(challenge.timestamp)
            append(APPROVAL_CODE)
        }
        return payload.toByteArray(Charsets.UTF_8)
    }

    private fun checkInitialized() {
        check(initialized) {
            "PushAuthenticator not initialized. Call initialize() first."
        }
    }

    companion object {
        private const val TAG = "PushAuthenticator"
        private const val KEY_ALIAS_PUSH = "pmss_push_signing_key"
        private const val KEY_TRANSACTION_SUMMARY = "transaction_summary"
        private const val KEY_SERVER_CHALLENGE = "server_challenge"
        private const val APPROVAL_CODE = "APPROVED"
    }
}

/**
 * Represents a push authentication challenge received via FCM.
 *
 * @property challengeId Unique identifier for this challenge.
 * @property transactionSummary Human-readable transaction summary for display.
 * @property serverChallenge The server-provided cryptographic challenge.
 * @property timestamp When the challenge was received (epoch millis).
 * @property expiresAt When the challenge expires (epoch millis).
 * @property metadata Additional key-value data from the push payload.
 * @property status Current status of this challenge.
 */
data class PushChallenge(
    val challengeId: String,
    val transactionSummary: String,
    val serverChallenge: String,
    val timestamp: Long,
    val expiresAt: Long,
    val metadata: Map<String, String> = emptyMap(),
    val status: ChallengeStatus = ChallengeStatus.PENDING
)

/**
 * Status of a push authentication challenge.
 */
enum class ChallengeStatus {
    /** Challenge is awaiting user action. */
    PENDING,
    /** Challenge was approved by the user. */
    APPROVED,
    /** Challenge was denied by the user. */
    DENIED,
    /** Challenge expired without a response. */
    EXPIRED
}
