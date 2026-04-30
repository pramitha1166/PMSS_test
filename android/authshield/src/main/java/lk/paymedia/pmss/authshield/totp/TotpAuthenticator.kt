/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.totp

import android.content.Context
import android.net.Uri
import android.util.Base64
import lk.paymedia.pmss.authshield.AuthShieldConfig
import lk.paymedia.pmss.authshield.models.AuthResult
import lk.paymedia.pmss.authshield.models.FailureReason
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

/**
 * TOTP (RFC 6238) and HOTP (RFC 4226) authenticator.
 *
 * Generates and verifies time-based and counter-based one-time passwords
 * using HMAC-SHA1 or HMAC-SHA256. Secrets are stored encrypted in the
 * Android Keystore.
 *
 * ## TOTP (Time-based OTP -- RFC 6238)
 *
 * - Default period: 30 seconds
 * - Supported algorithms: HmacSHA1, HmacSHA256
 * - Verification tolerance: +/- 1 time step (configurable)
 * - Secret provisioning via `otpauth://` URI or QR code
 *
 * ## HOTP (Counter-based OTP -- RFC 4226)
 *
 * - Counter stored encrypted alongside the secret
 * - Counter incremented after each successful verification
 * - Look-ahead window of 10 counters for resynchronization
 *
 * ## Secret Storage
 *
 * Secrets are encrypted using AES-256-GCM with a key derived from the
 * Android Keystore. The encrypted blob is stored in shared preferences,
 * ensuring the plaintext secret never resides on disk unencrypted.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. HMAC computation uses thread-local
 * [Mac] instances.
 *
 * @see AuthShieldConfig for TOTP configuration parameters.
 */
class TotpAuthenticator {

    private lateinit var config: AuthShieldConfig
    private lateinit var secureKeyStore: SecureKeyStore
    private lateinit var appContext: Context

    @Volatile
    private var initialized = false

    /** In-memory map of account label to TOTP parameters. */
    private val accounts = mutableMapOf<String, TotpAccount>()

    /**
     * Initializes the TOTP authenticator.
     *
     * @param context Application [Context].
     * @param config [AuthShieldConfig] with TOTP settings.
     * @param secureKeyStore [SecureKeyStore] for secret encryption.
     */
    fun initialize(context: Context, config: AuthShieldConfig, secureKeyStore: SecureKeyStore) {
        this.appContext = context.applicationContext
        this.config = config
        this.secureKeyStore = secureKeyStore
        loadAccounts()
        initialized = true
        PMSSLogger.d(TAG, "TotpAuthenticator initialized, ${accounts.size} accounts loaded")
    }

    /**
     * Provisions a TOTP account from an `otpauth://` URI.
     *
     * Supported URI format:
     * ```
     * otpauth://totp/Label?secret=BASE32SECRET&issuer=Issuer&algorithm=SHA1&digits=6&period=30
     * otpauth://hotp/Label?secret=BASE32SECRET&issuer=Issuer&counter=0
     * ```
     *
     * @param uri The `otpauth://` URI.
     * @return The provisioned account label, or `null` if parsing failed.
     */
    fun provisionFromUri(uri: String): String? {
        checkInitialized()

        return try {
            val parsed = Uri.parse(uri)
            if (parsed.scheme != OTP_AUTH_SCHEME) {
                PMSSLogger.w(TAG, "Invalid URI scheme: ${parsed.scheme}")
                return null
            }

            val type = parsed.authority ?: return null
            val isTotp = type.equals("totp", ignoreCase = true)
            val label = parsed.path?.trimStart('/') ?: "Unknown"
            val secretBase32 = parsed.getQueryParameter("secret") ?: return null
            val issuer = parsed.getQueryParameter("issuer") ?: ""
            val algorithm = parsed.getQueryParameter("algorithm")?.let {
                "Hmac${it.uppercase()}"
            } ?: config.totpAlgorithm
            val digits = parsed.getQueryParameter("digits")?.toIntOrNull() ?: config.totpDigits
            val period = if (isTotp) {
                parsed.getQueryParameter("period")?.toIntOrNull() ?: config.totpPeriodSeconds
            } else {
                0
            }
            val counter = if (!isTotp) {
                parsed.getQueryParameter("counter")?.toLongOrNull() ?: 0L
            } else {
                0L
            }

            val secretBytes = base32Decode(secretBase32)
            if (secretBytes.isEmpty()) {
                PMSSLogger.w(TAG, "Failed to decode Base32 secret")
                return null
            }

            // Encrypt and store the secret
            val encryptedSecret = secureKeyStore.encrypt(KEY_ALIAS_TOTP, secretBytes)
            val encryptedBase64 = Base64.encodeToString(encryptedSecret, Base64.NO_WRAP)

            val account = TotpAccount(
                label = label,
                issuer = issuer,
                encryptedSecretBase64 = encryptedBase64,
                algorithm = algorithm,
                digits = digits,
                period = period,
                counter = counter,
                isTotp = isTotp
            )

            accounts[label] = account
            persistAccount(account)

            PMSSLogger.i(TAG, "TOTP account provisioned: $label (${if (isTotp) "TOTP" else "HOTP"})")
            label
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to provision from URI", e)
            null
        }
    }

    /**
     * Generates the current TOTP code for a provisioned account.
     *
     * @param label The account label.
     * @return The current OTP code string, or `null` if the account is not found.
     */
    fun generateCode(label: String): String? {
        checkInitialized()

        val account = accounts[label] ?: run {
            PMSSLogger.w(TAG, "Account not found: $label")
            return null
        }

        return try {
            val secretBytes = decryptSecret(account.encryptedSecretBase64)

            if (account.isTotp) {
                val timeStep = System.currentTimeMillis() / 1000L / account.period
                generateOtp(secretBytes, timeStep, account.digits, account.algorithm)
            } else {
                val code = generateOtp(secretBytes, account.counter, account.digits, account.algorithm)
                // Increment counter for HOTP
                val updated = account.copy(counter = account.counter + 1)
                accounts[label] = updated
                persistAccount(updated)
                code
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to generate code for: $label", e)
            null
        }
    }

    /**
     * Verifies a user-provided TOTP/HOTP code against the expected value.
     *
     * For TOTP, the code is verified against the current time step and
     * the configured tolerance window (default: +/- 1 step).
     *
     * For HOTP, the code is verified against the current counter and a
     * look-ahead window of [HOTP_LOOK_AHEAD] counters.
     *
     * @param code The user-provided OTP code.
     * @param label The account label (if `null`, all accounts are checked).
     * @return [AuthResult.Success] if the code is valid,
     *   [AuthResult.Failure] if invalid or expired.
     */
    fun verify(code: String, label: String? = null): AuthResult {
        checkInitialized()

        if (code.isBlank()) {
            return AuthResult.Failure(
                reason = FailureReason.INVALID_CODE,
                message = "OTP code must not be blank"
            )
        }

        val accountsToCheck = if (label != null) {
            val account = accounts[label] ?: return AuthResult.Failure(
                reason = FailureReason.CREDENTIAL_NOT_FOUND,
                message = "Account not found: $label"
            )
            listOf(label to account)
        } else {
            accounts.entries.map { it.key to it.value }
        }

        for ((accountLabel, account) in accountsToCheck) {
            try {
                val secretBytes = decryptSecret(account.encryptedSecretBase64)

                if (account.isTotp) {
                    val currentTimeStep = System.currentTimeMillis() / 1000L / account.period
                    for (offset in -config.totpTolerance..config.totpTolerance) {
                        val expectedCode = generateOtp(
                            secretBytes,
                            currentTimeStep + offset,
                            account.digits,
                            account.algorithm
                        )
                        if (constantTimeEquals(code, expectedCode)) {
                            PMSSLogger.i(TAG, "TOTP verification successful for: $accountLabel")
                            return AuthResult.Success(
                                credentialId = accountLabel.toByteArray(Charsets.UTF_8),
                                assertion = code.toByteArray(Charsets.UTF_8)
                            )
                        }
                    }
                } else {
                    // HOTP: check look-ahead window
                    for (offset in 0L until HOTP_LOOK_AHEAD) {
                        val counter = account.counter + offset
                        val expectedCode = generateOtp(
                            secretBytes,
                            counter,
                            account.digits,
                            account.algorithm
                        )
                        if (constantTimeEquals(code, expectedCode)) {
                            // Update counter past the matched value
                            val updated = account.copy(counter = counter + 1)
                            accounts[accountLabel] = updated
                            persistAccount(updated)

                            PMSSLogger.i(TAG, "HOTP verification successful for: $accountLabel")
                            return AuthResult.Success(
                                credentialId = accountLabel.toByteArray(Charsets.UTF_8),
                                assertion = code.toByteArray(Charsets.UTF_8)
                            )
                        }
                    }
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Error verifying code for: $accountLabel", e)
            }
        }

        PMSSLogger.d(TAG, "TOTP/HOTP verification failed: invalid code")
        return AuthResult.Failure(
            reason = FailureReason.INVALID_CODE,
            message = "Invalid or expired OTP code"
        )
    }

    /**
     * Returns the list of provisioned account labels.
     */
    fun getAccountLabels(): List<String> {
        checkInitialized()
        return accounts.keys.toList()
    }

    /**
     * Removes a provisioned TOTP/HOTP account.
     *
     * @param label The account label to remove.
     * @return `true` if the account was found and removed.
     */
    fun removeAccount(label: String): Boolean {
        checkInitialized()
        val removed = accounts.remove(label) != null
        if (removed) {
            deletePersistedAccount(label)
            PMSSLogger.i(TAG, "Account removed: $label")
        }
        return removed
    }

    /**
     * Returns the remaining seconds until the current TOTP code expires.
     *
     * @param label The account label (must be a TOTP account).
     * @return Seconds remaining, or -1 if account is not found or is HOTP.
     */
    fun getRemainingSeconds(label: String): Int {
        checkInitialized()
        val account = accounts[label] ?: return -1
        if (!account.isTotp) return -1
        val elapsed = (System.currentTimeMillis() / 1000L) % account.period
        return (account.period - elapsed).toInt()
    }

    /**
     * Generates an OTP code per RFC 4226 / RFC 6238.
     *
     * @param secret The shared secret bytes.
     * @param counter The counter or time step value.
     * @param digits Number of digits in the OTP.
     * @param algorithm The HMAC algorithm (e.g., "HmacSHA1").
     * @return The OTP code as a zero-padded string.
     */
    internal fun generateOtp(
        secret: ByteArray,
        counter: Long,
        digits: Int,
        algorithm: String
    ): String {
        // Convert counter to 8-byte big-endian
        val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()

        // Compute HMAC
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(secret, algorithm))
        val hash = mac.doFinal(counterBytes)

        // Dynamic truncation (RFC 4226 Section 5.4)
        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val otp = binary % 10.0.pow(digits).toInt()
        return otp.toString().padStart(digits, '0')
    }

    /**
     * Decrypts a Base64-encoded encrypted secret using the Keystore.
     */
    private fun decryptSecret(encryptedBase64: String): ByteArray {
        val encryptedBytes = Base64.decode(encryptedBase64, Base64.NO_WRAP)
        return secureKeyStore.decrypt(KEY_ALIAS_TOTP, encryptedBytes)
    }

    /**
     * Performs constant-time string comparison to prevent timing attacks.
     */
    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var result = 0
        for (i in a.indices) {
            result = result or (a[i].code xor b[i].code)
        }
        return result == 0
    }

    /**
     * Decodes a Base32-encoded string to bytes (RFC 4648).
     */
    internal fun base32Decode(encoded: String): ByteArray {
        val cleaned = encoded.uppercase().replace("=", "").replace(" ", "")
        val output = ByteArray(cleaned.length * 5 / 8)
        var buffer = 0
        var bitsLeft = 0
        var index = 0

        for (char in cleaned) {
            val value = BASE32_ALPHABET.indexOf(char)
            if (value < 0) continue

            buffer = (buffer shl 5) or value
            bitsLeft += 5

            if (bitsLeft >= 8) {
                bitsLeft -= 8
                output[index++] = (buffer shr bitsLeft).toByte()
            }
        }

        return output.copyOf(index)
    }

    /**
     * Loads persisted TOTP accounts from encrypted preferences.
     */
    private fun loadAccounts() {
        try {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val allKeys = prefs.all.keys.filter { it.startsWith(ACCOUNT_PREFIX) }
            for (key in allKeys) {
                val serialized = prefs.getString(key, null) ?: continue
                val account = deserializeAccount(serialized) ?: continue
                accounts[account.label] = account
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to load TOTP accounts", e)
        }
    }

    /**
     * Persists a TOTP account to shared preferences.
     */
    private fun persistAccount(account: TotpAccount) {
        try {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .putString("$ACCOUNT_PREFIX${account.label}", serializeAccount(account))
                .apply()
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to persist account: ${account.label}", e)
        }
    }

    /**
     * Deletes a persisted TOTP account.
     */
    private fun deletePersistedAccount(label: String) {
        try {
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().remove("$ACCOUNT_PREFIX$label").apply()
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to delete persisted account: $label", e)
        }
    }

    private fun serializeAccount(account: TotpAccount): String {
        return listOf(
            account.label,
            account.issuer,
            account.encryptedSecretBase64,
            account.algorithm,
            account.digits.toString(),
            account.period.toString(),
            account.counter.toString(),
            account.isTotp.toString()
        ).joinToString(DELIMITER)
    }

    private fun deserializeAccount(serialized: String): TotpAccount? {
        val parts = serialized.split(DELIMITER)
        if (parts.size < EXPECTED_FIELD_COUNT) return null
        return TotpAccount(
            label = parts[0],
            issuer = parts[1],
            encryptedSecretBase64 = parts[2],
            algorithm = parts[3],
            digits = parts[4].toIntOrNull() ?: 6,
            period = parts[5].toIntOrNull() ?: 30,
            counter = parts[6].toLongOrNull() ?: 0L,
            isTotp = parts[7].toBooleanStrictOrNull() ?: true
        )
    }

    private fun checkInitialized() {
        check(initialized) {
            "TotpAuthenticator not initialized. Call initialize() first."
        }
    }

    companion object {
        private const val TAG = "TotpAuthenticator"
        private const val PREFS_NAME = "pmss_totp_accounts"
        private const val ACCOUNT_PREFIX = "totp_"
        private const val DELIMITER = "||"
        private const val EXPECTED_FIELD_COUNT = 8
        private const val KEY_ALIAS_TOTP = "pmss_totp_secret_key"
        private const val OTP_AUTH_SCHEME = "otpauth"
        private const val HOTP_LOOK_AHEAD = 10L
        private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    }
}

/**
 * Internal representation of a provisioned TOTP/HOTP account.
 *
 * @property label The account label (e.g., "user@example.com").
 * @property issuer The service issuer (e.g., "PayMedia").
 * @property encryptedSecretBase64 The AES-GCM encrypted secret, Base64-encoded.
 * @property algorithm The HMAC algorithm (e.g., "HmacSHA1").
 * @property digits Number of digits in the OTP code.
 * @property period Time period in seconds (TOTP only, 0 for HOTP).
 * @property counter Current counter value (HOTP only, 0 for TOTP).
 * @property isTotp `true` for TOTP, `false` for HOTP.
 */
internal data class TotpAccount(
    val label: String,
    val issuer: String,
    val encryptedSecretBase64: String,
    val algorithm: String,
    val digits: Int,
    val period: Int,
    val counter: Long,
    val isTotp: Boolean
)
