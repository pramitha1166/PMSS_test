/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.cryptoshield

/**
 * Configuration specific to the CryptoShield module.
 *
 * Controls TLS enforcement behaviour, certificate pinning parameters,
 * cipher suite selection, storage encryption settings, and memory
 * protection options.
 *
 * ## Usage
 *
 * ```kotlin
 * val config = CryptoShieldConfig(
 *     minTlsVersion = CryptoShieldConfig.TlsVersion.TLS_1_3,
 *     allowTls12Fallback = false,
 *     pinConfigs = listOf(
 *         CryptoShieldConfig.PinConfig(
 *             hostname = "api.paymedia.lk",
 *             primaryPin = "sha256/AAAA...",
 *             backupPin = "sha256/BBBB..."
 *         )
 *     )
 * )
 * ```
 *
 * @property minTlsVersion The minimum TLS version to enforce. Defaults to TLS 1.3.
 * @property allowTls12Fallback Whether to permit TLS 1.2 fallback with restricted
 *   cipher suites. Requires explicit opt-in. Defaults to `false`.
 * @property allowedCipherSuites Ordered list of allowed TLS 1.3 cipher suites.
 *   Defaults to [DEFAULT_TLS13_CIPHER_SUITES].
 * @property tls12CipherSuites Ordered list of allowed TLS 1.2 cipher suites used
 *   when [allowTls12Fallback] is `true`. Defaults to [DEFAULT_TLS12_CIPHER_SUITES].
 * @property pinConfigs List of hostname-to-pin mappings for certificate pinning.
 * @property pinRotationCheckIntervalMs Interval between pin rotation checks in
 *   milliseconds. Defaults to 24 hours.
 * @property pinExpiryWarningDays Number of days before pin expiry to begin
 *   fetching replacement pins. Defaults to 30 days.
 * @property enableSecureStorage Whether to enable EncryptedSharedPreferences
 *   wrapper. Defaults to `true`.
 * @property enableSecureDatabase Whether to enable SQLCipher-backed database.
 *   Defaults to `true`.
 * @property enableMemoryProtection Whether to enable sensitive memory management.
 *   Defaults to `true`.
 * @property clipboardClearDelayMs Delay in milliseconds before clearing sensitive
 *   clipboard content. Defaults to 60 000 ms (60 seconds).
 * @property enableNetworkSecurityConfigValidation Whether to validate the Android
 *   Network Security Config at runtime. Defaults to `true`.
 * @property enableCleartextTrafficDetection Whether to detect and report
 *   cleartext HTTP traffic. Defaults to `true`.
 * @property replayWindowMs Maximum allowed timestamp delta for replay attack
 *   prevention in SecureChannel. Defaults to 30 000 ms (30 seconds).
 * @property databaseName Name for the SQLCipher-encrypted database file.
 */
data class CryptoShieldConfig(
    val minTlsVersion: TlsVersion = TlsVersion.TLS_1_3,
    val allowTls12Fallback: Boolean = false,
    val allowedCipherSuites: List<String> = DEFAULT_TLS13_CIPHER_SUITES,
    val tls12CipherSuites: List<String> = DEFAULT_TLS12_CIPHER_SUITES,
    val pinConfigs: List<PinConfig> = emptyList(),
    val pinRotationCheckIntervalMs: Long = DEFAULT_PIN_ROTATION_CHECK_INTERVAL_MS,
    val pinExpiryWarningDays: Int = DEFAULT_PIN_EXPIRY_WARNING_DAYS,
    val enableSecureStorage: Boolean = true,
    val enableSecureDatabase: Boolean = true,
    val enableMemoryProtection: Boolean = true,
    val clipboardClearDelayMs: Long = DEFAULT_CLIPBOARD_CLEAR_DELAY_MS,
    val enableNetworkSecurityConfigValidation: Boolean = true,
    val enableCleartextTrafficDetection: Boolean = true,
    val replayWindowMs: Long = DEFAULT_REPLAY_WINDOW_MS,
    val databaseName: String = DEFAULT_DATABASE_NAME
) {

    init {
        require(pinRotationCheckIntervalMs >= MIN_PIN_ROTATION_CHECK_INTERVAL_MS) {
            "pinRotationCheckIntervalMs must be at least $MIN_PIN_ROTATION_CHECK_INTERVAL_MS ms, " +
                "was: $pinRotationCheckIntervalMs"
        }
        require(pinExpiryWarningDays in 1..MAX_PIN_EXPIRY_WARNING_DAYS) {
            "pinExpiryWarningDays must be between 1 and $MAX_PIN_EXPIRY_WARNING_DAYS, " +
                "was: $pinExpiryWarningDays"
        }
        require(clipboardClearDelayMs >= MIN_CLIPBOARD_CLEAR_DELAY_MS) {
            "clipboardClearDelayMs must be at least $MIN_CLIPBOARD_CLEAR_DELAY_MS ms, " +
                "was: $clipboardClearDelayMs"
        }
        require(replayWindowMs in MIN_REPLAY_WINDOW_MS..MAX_REPLAY_WINDOW_MS) {
            "replayWindowMs must be between $MIN_REPLAY_WINDOW_MS and $MAX_REPLAY_WINDOW_MS ms, " +
                "was: $replayWindowMs"
        }
    }

    /**
     * Supported TLS versions for enforcement.
     *
     * @property protocolName The JSSE protocol name string.
     */
    enum class TlsVersion(val protocolName: String) {
        /** TLS 1.2 -- allowed only with explicit fallback opt-in. */
        TLS_1_2("TLSv1.2"),

        /** TLS 1.3 -- the default and recommended minimum. */
        TLS_1_3("TLSv1.3")
    }

    /**
     * Certificate pin configuration for a specific hostname.
     *
     * Each pin is an SPKI (Subject Public Key Info) SHA-256 hash in
     * the format `sha256/BASE64_HASH`.
     *
     * @property hostname The hostname to pin (e.g., `api.paymedia.lk`).
     *   Supports wildcard patterns (e.g., `*.paymedia.lk`).
     * @property primaryPin The primary SPKI SHA-256 pin.
     * @property backupPin The backup SPKI SHA-256 pin for rotation resilience.
     * @property expiryTimestampMs Optional pin expiry timestamp in milliseconds
     *   since epoch. When set, the module will begin fetching replacements
     *   [pinExpiryWarningDays] before this timestamp.
     */
    data class PinConfig(
        val hostname: String,
        val primaryPin: String,
        val backupPin: String,
        val expiryTimestampMs: Long = 0L
    ) {
        init {
            require(hostname.isNotBlank()) {
                "PinConfig.hostname must not be blank"
            }
            require(primaryPin.startsWith(PIN_PREFIX)) {
                "PinConfig.primaryPin must start with '$PIN_PREFIX', was: $primaryPin"
            }
            require(backupPin.startsWith(PIN_PREFIX)) {
                "PinConfig.backupPin must start with '$PIN_PREFIX', was: $backupPin"
            }
        }

        companion object {
            /** Required prefix for SPKI pin values. */
            const val PIN_PREFIX = "sha256/"
        }
    }

    companion object {
        /** Default TLS 1.3 cipher suites (strongest first). */
        val DEFAULT_TLS13_CIPHER_SUITES: List<String> = listOf(
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256"
        )

        /** Default TLS 1.2 cipher suites (restricted to ECDHE + AES-GCM). */
        val DEFAULT_TLS12_CIPHER_SUITES: List<String> = listOf(
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        )

        /** Default interval between pin rotation checks (24 hours). */
        const val DEFAULT_PIN_ROTATION_CHECK_INTERVAL_MS = 86_400_000L

        /** Minimum allowed pin rotation check interval (1 hour). */
        const val MIN_PIN_ROTATION_CHECK_INTERVAL_MS = 3_600_000L

        /** Default days before pin expiry to start fetching new pins. */
        const val DEFAULT_PIN_EXPIRY_WARNING_DAYS = 30

        /** Maximum pin expiry warning days. */
        const val MAX_PIN_EXPIRY_WARNING_DAYS = 90

        /** Default clipboard clear delay (60 seconds). */
        const val DEFAULT_CLIPBOARD_CLEAR_DELAY_MS = 60_000L

        /** Minimum allowed clipboard clear delay (5 seconds). */
        const val MIN_CLIPBOARD_CLEAR_DELAY_MS = 5_000L

        /** Default replay attack window (30 seconds). */
        const val DEFAULT_REPLAY_WINDOW_MS = 30_000L

        /** Minimum replay window (5 seconds). */
        const val MIN_REPLAY_WINDOW_MS = 5_000L

        /** Maximum replay window (120 seconds). */
        const val MAX_REPLAY_WINDOW_MS = 120_000L

        /** Default encrypted database name. */
        const val DEFAULT_DATABASE_NAME = "pmss_secure.db"
    }
}
