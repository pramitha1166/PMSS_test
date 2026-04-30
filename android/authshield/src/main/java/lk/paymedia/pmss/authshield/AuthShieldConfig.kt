/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield

/**
 * Configuration specific to the AuthShield module.
 *
 * Controls which authentication methods are enabled, FIDO2 relying
 * party settings, push notification endpoints, and timeout values.
 *
 * ## Usage
 *
 * ```kotlin
 * val config = AuthShieldConfig(
 *     serverUrl = "https://auth.paymedia.lk",
 *     fidoRpId = "auth.paymedia.lk",
 *     fidoRpName = "PayMedia",
 *     enableFido = true,
 *     enableTotp = true,
 *     enablePush = true,
 *     enableCronto = true
 * )
 * ```
 *
 * @property serverUrl Base URL for the AuthShield backend service.
 * @property fidoRpId The FIDO2 Relying Party ID (typically the domain name).
 * @property fidoRpName The FIDO2 Relying Party human-readable name.
 * @property fidoOrigin The origin URL for WebAuthn (e.g., "https://auth.paymedia.lk").
 * @property enableFido Whether FIDO2/WebAuthn authentication is enabled.
 * @property enableTotp Whether TOTP/HOTP authentication is enabled.
 * @property enablePush Whether push notification authentication is enabled.
 * @property enableCronto Whether Cronto QR authentication is enabled.
 * @property enableBiometric Whether biometric verification is enabled for auth operations.
 * @property pushChallengeExpiryMs Timeout in milliseconds for push challenges (default: 120 000 ms).
 * @property totpPeriodSeconds Time period for TOTP code generation (default: 30 seconds).
 * @property totpDigits Number of digits in the TOTP code (default: 6).
 * @property totpAlgorithm HMAC algorithm for TOTP (default: "HmacSHA1").
 * @property totpTolerance Number of time steps to tolerate in either direction (default: 1).
 * @property preferPlatformAuthenticator Whether to prefer platform (built-in) authenticator
 *   over roaming (USB/NFC/BLE) authenticator in FIDO2 flows.
 * @property requireUserVerification Whether user verification (biometric/PIN) is always required
 *   for FIDO2 operations, regardless of the server's request.
 */
data class AuthShieldConfig(
    val serverUrl: String = DEFAULT_SERVER_URL,
    val fidoRpId: String = DEFAULT_RP_ID,
    val fidoRpName: String = DEFAULT_RP_NAME,
    val fidoOrigin: String = "",
    val enableFido: Boolean = true,
    val enableTotp: Boolean = true,
    val enablePush: Boolean = true,
    val enableCronto: Boolean = true,
    val enableBiometric: Boolean = true,
    val pushChallengeExpiryMs: Long = DEFAULT_PUSH_EXPIRY_MS,
    val totpPeriodSeconds: Int = DEFAULT_TOTP_PERIOD,
    val totpDigits: Int = DEFAULT_TOTP_DIGITS,
    val totpAlgorithm: String = DEFAULT_TOTP_ALGORITHM,
    val totpTolerance: Int = DEFAULT_TOTP_TOLERANCE,
    val preferPlatformAuthenticator: Boolean = true,
    val requireUserVerification: Boolean = true
) {

    init {
        require(pushChallengeExpiryMs in MIN_PUSH_EXPIRY_MS..MAX_PUSH_EXPIRY_MS) {
            "pushChallengeExpiryMs must be between $MIN_PUSH_EXPIRY_MS and " +
                "$MAX_PUSH_EXPIRY_MS, was: $pushChallengeExpiryMs"
        }
        require(totpPeriodSeconds in 15..60) {
            "totpPeriodSeconds must be between 15 and 60, was: $totpPeriodSeconds"
        }
        require(totpDigits in 6..8) {
            "totpDigits must be between 6 and 8, was: $totpDigits"
        }
        require(totpTolerance in 0..3) {
            "totpTolerance must be between 0 and 3, was: $totpTolerance"
        }
        require(totpAlgorithm in SUPPORTED_TOTP_ALGORITHMS) {
            "totpAlgorithm must be one of $SUPPORTED_TOTP_ALGORITHMS, was: $totpAlgorithm"
        }
    }

    companion object {
        /** Default AuthShield server URL. */
        const val DEFAULT_SERVER_URL = "https://auth.paymedia.lk/api/v1"

        /** Default FIDO2 Relying Party ID. */
        const val DEFAULT_RP_ID = "paymedia.lk"

        /** Default FIDO2 Relying Party name. */
        const val DEFAULT_RP_NAME = "PayMedia"

        /** Default push challenge expiry (2 minutes). */
        const val DEFAULT_PUSH_EXPIRY_MS = 120_000L

        /** Minimum push challenge expiry (30 seconds). */
        const val MIN_PUSH_EXPIRY_MS = 30_000L

        /** Maximum push challenge expiry (5 minutes). */
        const val MAX_PUSH_EXPIRY_MS = 300_000L

        /** Default TOTP period in seconds. */
        const val DEFAULT_TOTP_PERIOD = 30

        /** Default TOTP digit count. */
        const val DEFAULT_TOTP_DIGITS = 6

        /** Default TOTP algorithm. */
        const val DEFAULT_TOTP_ALGORITHM = "HmacSHA1"

        /** Default TOTP tolerance (steps in either direction). */
        const val DEFAULT_TOTP_TOLERANCE = 1

        /** Supported TOTP HMAC algorithms. */
        val SUPPORTED_TOTP_ALGORITHMS = setOf("HmacSHA1", "HmacSHA256", "HmacSHA512")
    }
}
