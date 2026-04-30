/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Secure wrapper around the Android Keystore System.
 *
 * Provides hardware-backed (StrongBox / TEE) key generation, storage, and
 * cryptographic operations. All keys are bound to the device and cannot be
 * exported.
 *
 * ## Supported Operations
 *
 * - **AES-256-GCM** encryption and decryption for local data protection.
 * - **HMAC-SHA256** signing for event payload integrity.
 * - Hardware-backing detection (StrongBox availability).
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. The underlying [KeyStore] instance is
 * loaded lazily and access is synchronized where necessary.
 *
 * @see [DeviceFingerprint] for device identification.
 * @see [lk.paymedia.pmss.core.util.HmacUtil] for raw HMAC operations.
 */
class SecureKeyStore {

    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply {
            load(null)
        }
    }

    /**
     * Generates a new AES-256 key in the Android Keystore.
     *
     * The key is configured for GCM encryption with no padding. If
     * StrongBox is available (API 28+), the key will be hardware-backed
     * in the secure element.
     *
     * @param alias Unique alias for the key.
     * @return The generated [SecretKey].
     * @throws SecurityException if key generation fails.
     */
    @Throws(SecurityException::class)
    fun generateEncryptionKey(alias: String): SecretKey {
        return try {
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )

            val specBuilder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(AES_KEY_SIZE)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                specBuilder.setIsStrongBoxBacked(isStrongBoxAvailable())
            }

            keyGenerator.init(specBuilder.build())
            keyGenerator.generateKey().also {
                PMSSLogger.d(TAG, "Encryption key generated: $alias")
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to generate encryption key: $alias", e)
            throw SecurityException("Failed to generate encryption key: ${e.message}", e)
        }
    }

    /**
     * Generates a new HMAC-SHA256 key in the Android Keystore.
     *
     * @param alias Unique alias for the key.
     * @return The generated [SecretKey].
     * @throws SecurityException if key generation fails.
     */
    @Throws(SecurityException::class)
    fun generateHmacKey(alias: String): SecretKey {
        return try {
            // Attempt StrongBox-backed key generation first. The returned
            // SecretKey is an opaque Keystore reference — callers MUST NOT
            // invoke `.encoded` on it; the raw key bytes never leave the
            // secure hardware. All HMAC operations dispatch through
            // `Mac.getInstance("HmacSHA256").init(secretKey)`, which the
            // AndroidKeystore provider routes into StrongBox / TEE.
            //
            // Note: we deliberately do NOT set `setUserAuthenticationRequired(true)`
            // here because the SDK signs events from background threads without a
            // user gesture. A follow-up enhancement will introduce a separate
            // per-transaction signing key that requires biometric auth for
            // high-value operations.
            // TODO(pmss-auth): add per-transaction user-auth-gated signing key.
            tryGenerateHmacKey(alias, useStrongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            PMSSLogger.w(TAG, "StrongBox unavailable for HMAC key; falling back to TEE", e)
            try {
                tryGenerateHmacKey(alias, useStrongBox = false)
            } catch (fallbackError: Exception) {
                PMSSLogger.e(TAG, "Failed to generate HMAC key (TEE fallback): $alias", fallbackError)
                throw SecurityException(
                    "Failed to generate HMAC key: ${fallbackError.message}",
                    fallbackError
                )
            }
        } catch (e: Exception) {
            // Some OEMs throw a generic ProviderException instead of the
            // documented StrongBoxUnavailableException. Detect via cause /
            // message and retry without StrongBox.
            if (isStrongBoxUnavailable(e)) {
                PMSSLogger.w(TAG, "StrongBox unavailable (non-standard error); falling back to TEE", e)
                try {
                    return tryGenerateHmacKey(alias, useStrongBox = false)
                } catch (fallbackError: Exception) {
                    PMSSLogger.e(TAG, "Failed to generate HMAC key (TEE fallback): $alias", fallbackError)
                    throw SecurityException(
                        "Failed to generate HMAC key: ${fallbackError.message}",
                        fallbackError
                    )
                }
            }
            PMSSLogger.e(TAG, "Failed to generate HMAC key: $alias", e)
            throw SecurityException("Failed to generate HMAC key: ${e.message}", e)
        }
    }

    /**
     * Builds a [KeyGenParameterSpec] for an HMAC-SHA256 signing key and
     * generates it in the AndroidKeystore. Callable with StrongBox on/off.
     */
    private fun tryGenerateHmacKey(alias: String, useStrongBox: Boolean): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            ANDROID_KEYSTORE
        )

        val specBuilder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN
        )
            .setKeySize(HMAC_KEY_SIZE)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            specBuilder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(specBuilder.build())
        return keyGenerator.generateKey().also {
            PMSSLogger.d(
                TAG,
                "HMAC key generated: $alias (strongBox=$useStrongBox)"
            )
        }
    }

    private fun isStrongBoxUnavailable(e: Throwable): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            if (cur is StrongBoxUnavailableException) return true
            val msg = cur.message?.lowercase().orEmpty()
            if (msg.contains("strongbox")) return true
            cur = cur.cause
        }
        return false
    }

    /**
     * Retrieves a key from the Android Keystore by alias.
     *
     * @param alias The key alias.
     * @return The [SecretKey], or `null` if no key exists with the given alias.
     */
    fun getKey(alias: String): SecretKey? {
        return try {
            val entry = keyStore.getEntry(alias, null)
            (entry as? KeyStore.SecretKeyEntry)?.secretKey
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to retrieve key: $alias", e)
            null
        }
    }

    /**
     * Retrieves an existing key or generates a new encryption key.
     *
     * @param alias The key alias.
     * @return The [SecretKey].
     * @throws SecurityException if key retrieval and generation both fail.
     */
    @Throws(SecurityException::class)
    fun getOrCreateEncryptionKey(alias: String): SecretKey {
        return getKey(alias) ?: generateEncryptionKey(alias)
    }

    /**
     * Retrieves an existing key or generates a new HMAC key.
     *
     * @param alias The key alias.
     * @return The [SecretKey].
     * @throws SecurityException if key retrieval and generation both fail.
     */
    @Throws(SecurityException::class)
    fun getOrCreateHmacKey(alias: String): SecretKey {
        return getKey(alias) ?: generateHmacKey(alias)
    }

    /**
     * Encrypts data using AES-256-GCM with the specified key.
     *
     * The returned byte array contains the 12-byte IV prepended to the
     * ciphertext. The IV is generated randomly by the Keystore.
     *
     * @param alias The key alias for the encryption key.
     * @param data The plaintext data to encrypt.
     * @return Byte array containing `[IV (12 bytes) | ciphertext]`.
     * @throws SecurityException if encryption fails.
     */
    @Throws(SecurityException::class)
    fun encrypt(alias: String, data: ByteArray): ByteArray {
        return try {
            val key = getOrCreateEncryptionKey(alias)
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)

            val iv = cipher.iv
            val encrypted = cipher.doFinal(data)

            // Prepend IV to ciphertext
            ByteArray(iv.size + encrypted.size).also { result ->
                System.arraycopy(iv, 0, result, 0, iv.size)
                System.arraycopy(encrypted, 0, result, iv.size, encrypted.size)
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Encryption failed for alias: $alias", e)
            throw SecurityException("Encryption failed: ${e.message}", e)
        }
    }

    /**
     * Decrypts data previously encrypted with [encrypt].
     *
     * Expects the input to contain the 12-byte IV prepended to the ciphertext.
     *
     * @param alias The key alias for the decryption key.
     * @param data Byte array containing `[IV (12 bytes) | ciphertext]`.
     * @return The decrypted plaintext data.
     * @throws SecurityException if decryption fails.
     */
    @Throws(SecurityException::class)
    fun decrypt(alias: String, data: ByteArray): ByteArray {
        return try {
            require(data.size > GCM_IV_LENGTH) {
                "Encrypted data is too short to contain IV and ciphertext"
            }

            val key = getKey(alias)
                ?: throw SecurityException("No key found for alias: $alias")

            val iv = data.copyOfRange(0, GCM_IV_LENGTH)
            val ciphertext = data.copyOfRange(GCM_IV_LENGTH, data.size)

            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            cipher.doFinal(ciphertext)
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Decryption failed for alias: $alias", e)
            throw SecurityException("Decryption failed: ${e.message}", e)
        }
    }

    /**
     * Computes an HMAC-SHA256 signature using a Keystore-backed key.
     *
     * @param alias The key alias for the HMAC key.
     * @param data The data to sign.
     * @return The HMAC-SHA256 signature as a byte array.
     * @throws SecurityException if signing fails.
     */
    @Throws(SecurityException::class)
    fun hmacSign(alias: String, data: ByteArray): ByteArray {
        return try {
            val key = getOrCreateHmacKey(alias)
            val mac = Mac.getInstance(HMAC_SHA256_ALGORITHM)
            mac.init(key)
            mac.doFinal(data)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "HMAC signing failed for alias: $alias", e)
            throw SecurityException("HMAC signing failed: ${e.message}", e)
        }
    }

    /**
     * Returns `true` if the given Keystore-held [SecretKey] resides in secure
     * hardware (StrongBox or TEE).
     *
     * Used at SDK init to fail-fast on devices where the Keystore silently
     * falls back to software-only storage (e.g. stripped custom ROMs). A
     * software-backed HMAC key would defeat the `.encoded`-free guarantee
     * because the key material would live in process memory.
     */
    fun isKeyHardwareBacked(key: SecretKey): Boolean {
        return try {
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to inspect KeyInfo for hardware backing", e)
            false
        }
    }

    /**
     * Checks whether the specified key is hardware-backed (StrongBox or TEE).
     *
     * @param alias The key alias to check.
     * @return `true` if the key is hardware-backed, `false` otherwise.
     */
    fun isHardwareBacked(alias: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val key = keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
                val info = key?.secretKey?.let {
                    val factory = javax.crypto.SecretKeyFactory.getInstance(
                        it.algorithm,
                        ANDROID_KEYSTORE
                    )
                    factory.getKeySpec(
                        it,
                        android.security.keystore.KeyInfo::class.java
                    ) as android.security.keystore.KeyInfo
                }
                info?.securityLevel == android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    info?.securityLevel == android.security.keystore.KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val key = keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
                val info = key?.secretKey?.let {
                    val factory = javax.crypto.SecretKeyFactory.getInstance(
                        it.algorithm,
                        ANDROID_KEYSTORE
                    )
                    factory.getKeySpec(
                        it,
                        android.security.keystore.KeyInfo::class.java
                    ) as android.security.keystore.KeyInfo
                }
                @Suppress("DEPRECATION")
                info?.isInsideSecureHardware == true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check hardware backing for: $alias", e)
            false
        }
    }

    /**
     * Checks whether StrongBox Keymaster is available on this device.
     *
     * StrongBox requires API 28+ and a dedicated secure element. This
     * method uses a heuristic based on attempting to generate a
     * StrongBox-backed key and is cached after the first call.
     *
     * @return `true` if StrongBox is available (API 28+).
     */
    @Volatile
    private var strongBoxChecked = false

    @Volatile
    private var strongBoxAvailable = false

    fun isStrongBoxAvailable(): Boolean {
        if (strongBoxChecked) return strongBoxAvailable

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            strongBoxChecked = true
            strongBoxAvailable = false
            return false
        }

        return try {
            val testAlias = "pmss_strongbox_probe"
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )
            val spec = KeyGenParameterSpec.Builder(
                testAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(128)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setIsStrongBoxBacked(true)
                .build()

            keyGenerator.init(spec)
            keyGenerator.generateKey()

            // Clean up probe key
            keyStore.deleteEntry(testAlias)

            strongBoxAvailable = true
            strongBoxChecked = true
            true
        } catch (e: Exception) {
            strongBoxAvailable = false
            strongBoxChecked = true
            false
        }
    }

    /**
     * Deletes a key from the Android Keystore.
     *
     * @param alias The key alias to delete.
     * @return `true` if the key was deleted successfully.
     */
    fun deleteKey(alias: String): Boolean {
        return try {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
                PMSSLogger.d(TAG, "Key deleted: $alias")
                true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to delete key: $alias", e)
            false
        }
    }

    /**
     * Checks whether a key exists in the Keystore.
     *
     * @param alias The key alias.
     * @return `true` if the key exists.
     */
    fun containsKey(alias: String): Boolean {
        return try {
            keyStore.containsAlias(alias)
        } catch (e: Exception) {
            false
        }
    }

    companion object {
        private const val TAG = "SecureKeyStore"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val HMAC_SHA256_ALGORITHM = "HmacSHA256"
        private const val AES_KEY_SIZE = 256
        private const val HMAC_KEY_SIZE = 256
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_LENGTH_BITS = 128

        /** Alias for the PMSS event signing HMAC key. */
        const val KEY_ALIAS_EVENT_HMAC = "pmss_event_hmac"

        /** Alias for the PMSS local storage encryption key. */
        const val KEY_ALIAS_STORAGE_AES = "pmss_storage_aes"
    }
}
