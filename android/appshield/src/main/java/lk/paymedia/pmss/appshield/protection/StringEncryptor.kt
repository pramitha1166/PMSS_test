/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.protection

import android.content.Context
import lk.paymedia.pmss.appshield.detection.RepackagingDetector
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Runtime string decryption utility for protecting sensitive string
 * constants from static analysis.
 *
 * Sensitive strings (API endpoints, detection signatures, error messages)
 * can be encrypted at build time and decrypted at runtime using this
 * utility. The decryption key is derived from the app's signing
 * certificate hash, binding the decryption to the legitimate app binary.
 *
 * ## Key Derivation
 *
 * The AES-128 key is derived as follows:
 * 1. Compute SHA-256 of the APK signing certificate.
 * 2. Take the first 16 bytes of the hash as the AES key.
 *
 * This means encrypted strings can only be decrypted by the app
 * signed with the correct certificate, providing an additional
 * layer of anti-tampering protection.
 *
 * ## Encryption Format
 *
 * Encrypted strings are expected in the format:
 * `Base64(IV || ciphertext)`
 *
 * Where:
 * - `IV` is 16 bytes (AES block size)
 * - `ciphertext` is the AES-CBC/PKCS5Padding encrypted plaintext
 *
 * ## Thread Safety
 *
 * This class is thread-safe after initialization. The [initialize]
 * method must be called before any decryption operations.
 *
 * ## Usage
 *
 * ```kotlin
 * // During app startup
 * StringEncryptor.initialize(applicationContext)
 *
 * // At runtime
 * val apiUrl = StringEncryptor.decrypt(BuildConfig.ENCRYPTED_API_URL)
 * ```
 */
object StringEncryptor {

    private const val TAG = "StringEncryptor"

    /** AES transformation for CBC mode with PKCS5 padding. */
    private const val AES_TRANSFORMATION = "AES/CBC/PKCS5Padding"

    /** AES algorithm identifier. */
    private const val AES_ALGORITHM = "AES"

    /** AES key length in bytes (128 bits). */
    private const val AES_KEY_LENGTH = 16

    /** AES initialization vector length in bytes. */
    private const val AES_IV_LENGTH = 16

    /** SHA-256 algorithm identifier. */
    private const val HASH_ALGORITHM = "SHA-256"

    @Volatile
    private var keySpec: SecretKeySpec? = null

    @Volatile
    private var initialized = false

    /**
     * Initializes the encryptor by deriving the AES key from the
     * app's signing certificate.
     *
     * Must be called once before any [decrypt] calls. Subsequent
     * calls are no-ops.
     *
     * @param context The application [Context].
     * @throws IllegalStateException if key derivation fails.
     */
    fun initialize(context: Context) {
        if (initialized) return

        synchronized(this) {
            if (initialized) return

            val certHash = RepackagingDetector.getSigningCertHash(context)
            if (certHash.isBlank()) {
                PMSSLogger.e(TAG, "Cannot derive encryption key: signing certificate unavailable")
                throw IllegalStateException(
                    "StringEncryptor initialization failed: signing certificate unavailable"
                )
            }

            val keyBytes = deriveKeyFromCertHash(certHash)
            keySpec = SecretKeySpec(keyBytes, AES_ALGORITHM)
            initialized = true

            PMSSLogger.d(TAG, "StringEncryptor initialized")
        }
    }

    /**
     * Decrypts an AES-128-CBC encrypted string.
     *
     * The input must be a Base64-encoded byte array containing the
     * 16-byte IV followed by the ciphertext.
     *
     * @param encryptedBase64 Base64-encoded `IV || ciphertext`.
     * @return The decrypted plaintext string.
     * @throws IllegalStateException if [initialize] has not been called.
     * @throws IllegalArgumentException if the input format is invalid.
     */
    fun decrypt(encryptedBase64: String): String {
        check(initialized) {
            "StringEncryptor has not been initialized. Call initialize(context) first."
        }

        val key = requireNotNull(keySpec) {
            "Encryption key is null despite initialization."
        }

        val encryptedBytes = android.util.Base64.decode(
            encryptedBase64,
            android.util.Base64.NO_WRAP
        )

        require(encryptedBytes.size > AES_IV_LENGTH) {
            "Encrypted data is too short: expected at least ${AES_IV_LENGTH + 1} bytes, " +
                "got ${encryptedBytes.size}"
        }

        val iv = encryptedBytes.copyOfRange(0, AES_IV_LENGTH)
        val ciphertext = encryptedBytes.copyOfRange(AES_IV_LENGTH, encryptedBytes.size)

        return try {
            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, IvParameterSpec(iv))
            val plainBytes = cipher.doFinal(ciphertext)
            String(plainBytes, Charsets.UTF_8)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "String decryption failed", e)
            throw IllegalArgumentException("Failed to decrypt string: ${e.message}", e)
        }
    }

    /**
     * Encrypts a plaintext string using AES-128-CBC.
     *
     * Generates a random IV and prepends it to the ciphertext. The
     * result is Base64-encoded.
     *
     * This method is intended for build-time tooling and testing.
     * In production, strings should be encrypted offline and embedded
     * as constants.
     *
     * @param plaintext The string to encrypt.
     * @return Base64-encoded `IV || ciphertext`.
     * @throws IllegalStateException if [initialize] has not been called.
     */
    fun encrypt(plaintext: String): String {
        check(initialized) {
            "StringEncryptor has not been initialized. Call initialize(context) first."
        }

        val key = requireNotNull(keySpec) {
            "Encryption key is null despite initialization."
        }

        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)

        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

        val combined = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)

        return android.util.Base64.encodeToString(combined, android.util.Base64.NO_WRAP)
    }

    /**
     * Checks whether the encryptor has been initialized.
     *
     * @return `true` if [initialize] has been called successfully.
     */
    fun isInitialized(): Boolean = initialized

    /**
     * Resets the encryptor state. Intended for testing only.
     */
    internal fun reset() {
        synchronized(this) {
            keySpec = null
            initialized = false
        }
    }

    /**
     * Derives a 16-byte AES key from the certificate hash.
     *
     * Takes the SHA-256 of the certificate hash string and uses the
     * first 16 bytes as the AES-128 key.
     *
     * @param certHash Hex-encoded SHA-256 hash of the signing certificate.
     * @return 16-byte array suitable for AES-128.
     */
    private fun deriveKeyFromCertHash(certHash: String): ByteArray {
        val digest = MessageDigest.getInstance(HASH_ALGORITHM)
        val hashBytes = digest.digest(certHash.toByteArray(Charsets.UTF_8))
        return hashBytes.copyOfRange(0, AES_KEY_LENGTH)
    }
}
