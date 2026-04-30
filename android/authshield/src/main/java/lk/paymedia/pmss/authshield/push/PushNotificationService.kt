/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.push

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Firebase Cloud Messaging service for PMSS push authentication.
 *
 * This service handles incoming FCM messages that contain PMSS
 * authentication challenge payloads. Non-PMSS messages are ignored
 * to avoid interfering with other FCM consumers in the host app.
 *
 * ## Message Identification
 *
 * PMSS push messages are identified by the presence of the
 * `pmss_action` key in the data payload with the value
 * `auth_challenge`.
 *
 * ## Expected Payload Format
 *
 * ```json
 * {
 *   "data": {
 *     "pmss_action": "auth_challenge",
 *     "challenge_id": "uuid-v4",
 *     "server_challenge": "base64-encoded-challenge",
 *     "transaction_summary": "Pay USD 100.00 to John Doe",
 *     "expires_at": "1720000000000"
 *   }
 * }
 * ```
 *
 * ## Token Refresh
 *
 * When the FCM registration token is refreshed, the new token is
 * forwarded to the [PushAuthenticator] for server-side registration.
 *
 * ## Manifest Registration
 *
 * The host app must register this service in its `AndroidManifest.xml`:
 *
 * ```xml
 * <service
 *     android:name="lk.paymedia.pmss.authshield.push.PushNotificationService"
 *     android:exported="false">
 *     <intent-filter>
 *         <action android:name="com.google.firebase.MESSAGING_EVENT" />
 *     </intent-filter>
 * </service>
 * ```
 *
 * @see PushAuthenticator for challenge processing and approval.
 */
class PushNotificationService : FirebaseMessagingService() {

    /**
     * Called when a new FCM message is received.
     *
     * Filters for PMSS authentication challenge payloads and forwards
     * them to the [PushAuthenticator]. Non-PMSS messages are silently
     * ignored.
     *
     * @param message The received [RemoteMessage].
     */
    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)

        val data = message.data
        if (data.isEmpty()) {
            PMSSLogger.d(TAG, "Received FCM message with no data payload, ignoring")
            return
        }

        val action = data[KEY_PMSS_ACTION]
        if (action != ACTION_AUTH_CHALLENGE) {
            PMSSLogger.d(TAG, "Received non-PMSS FCM message (action=$action), ignoring")
            return
        }

        val challengeId = data[KEY_CHALLENGE_ID]
        if (challengeId.isNullOrBlank()) {
            PMSSLogger.w(TAG, "Received PMSS push with missing challenge_id")
            return
        }

        PMSSLogger.i(TAG, "Received PMSS auth challenge: $challengeId")

        val authenticator = pushAuthenticatorRef
        if (authenticator == null) {
            PMSSLogger.w(TAG, "PushAuthenticator not registered, cannot process challenge")
            return
        }

        authenticator.onChallengeReceived(challengeId, data)
    }

    /**
     * Called when the FCM registration token is refreshed.
     *
     * Forwards the new token to [PushAuthenticator] for server
     * registration. The server uses this token to route push
     * authentication challenges to this device.
     *
     * @param token The new FCM registration token.
     */
    override fun onNewToken(token: String) {
        super.onNewToken(token)

        PMSSLogger.i(TAG, "FCM token refreshed")

        val authenticator = pushAuthenticatorRef
        if (authenticator != null) {
            authenticator.updateToken(token)
        } else {
            PMSSLogger.w(TAG, "PushAuthenticator not registered, cannot update token")
            pendingToken = token
        }
    }

    companion object {
        private const val TAG = "PushNotificationService"

        /** Data key identifying PMSS actions. */
        private const val KEY_PMSS_ACTION = "pmss_action"

        /** Action value for authentication challenges. */
        private const val ACTION_AUTH_CHALLENGE = "auth_challenge"

        /** Data key for the challenge identifier. */
        private const val KEY_CHALLENGE_ID = "challenge_id"

        /**
         * Reference to the active [PushAuthenticator] instance.
         *
         * Set by [AuthShieldModule] during initialization. The service
         * uses this reference to forward incoming challenges.
         */
        @Volatile
        internal var pushAuthenticatorRef: PushAuthenticator? = null

        /**
         * Holds a pending FCM token received before the authenticator
         * was initialized. The token is delivered when the authenticator
         * is registered.
         */
        @Volatile
        internal var pendingToken: String? = null

        /**
         * Registers the [PushAuthenticator] with this service.
         *
         * If a pending token exists from a token refresh that occurred
         * before initialization, it is immediately delivered.
         *
         * @param authenticator The [PushAuthenticator] to register.
         */
        fun registerAuthenticator(authenticator: PushAuthenticator) {
            pushAuthenticatorRef = authenticator

            pendingToken?.let { token ->
                authenticator.updateToken(token)
                pendingToken = null
            }

            PMSSLogger.d(TAG, "PushAuthenticator registered with notification service")
        }

        /**
         * Unregisters the [PushAuthenticator] from this service.
         */
        fun unregisterAuthenticator() {
            pushAuthenticatorRef = null
            PMSSLogger.d(TAG, "PushAuthenticator unregistered from notification service")
        }
    }
}
