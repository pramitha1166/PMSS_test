/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.cryptoshield.storage

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Provides encrypted key-value storage backed by [EncryptedSharedPreferences]
 * from the AndroidX Security Crypto library.
 *
 * ## Encryption
 *
 * - **Keys**: Encrypted with AES-256-SIV (deterministic AEAD).
 * - **Values**: Encrypted with AES-256-GCM (randomised AEAD).
 * - **Master Key**: An AES-256-GCM key stored in Android Keystore, bound to
 *   the device and non-extractable.
 *
 * ## Supported Types
 *
 * The storage supports the following value types:
 * - [String]
 * - [Int]
 * - [Long]
 * - [Float]
 * - [Boolean]
 * - [ByteArray] (stored as Base64-encoded string)
 * - [Set]<[String]>
 *
 * ## Thread Safety
 *
 * All operations are thread-safe, inheriting the thread-safety guarantees
 * of the underlying [SharedPreferences] implementation.
 *
 * @param context The application [Context].
 * @param fileName The preferences file name. Defaults to [DEFAULT_FILE_NAME].
 */
class SecureStorage(
    context: Context,
    fileName: String = DEFAULT_FILE_NAME
) {

    private val encryptedPrefs: SharedPreferences

    init {
        val masterKey = createMasterKey(context)
        encryptedPrefs = EncryptedSharedPreferences.create(
            context,
            fileName,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
        PMSSLogger.d(TAG, "SecureStorage initialized: $fileName")
    }

    // ── String operations ────────────────────────────────────────────────

    /**
     * Stores a string value.
     *
     * @param key The storage key.
     * @param value The string value to store.
     */
    fun putString(key: String, value: String) {
        encryptedPrefs.edit().putString(key, value).apply()
    }

    /**
     * Retrieves a string value.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored string, or [defaultValue] if not found.
     */
    fun getString(key: String, defaultValue: String? = null): String? {
        return encryptedPrefs.getString(key, defaultValue)
    }

    // ── Int operations ───────────────────────────────────────────────────

    /**
     * Stores an integer value.
     *
     * @param key The storage key.
     * @param value The integer value to store.
     */
    fun putInt(key: String, value: Int) {
        encryptedPrefs.edit().putInt(key, value).apply()
    }

    /**
     * Retrieves an integer value.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored integer, or [defaultValue] if not found.
     */
    fun getInt(key: String, defaultValue: Int = 0): Int {
        return encryptedPrefs.getInt(key, defaultValue)
    }

    // ── Long operations ──────────────────────────────────────────────────

    /**
     * Stores a long value.
     *
     * @param key The storage key.
     * @param value The long value to store.
     */
    fun putLong(key: String, value: Long) {
        encryptedPrefs.edit().putLong(key, value).apply()
    }

    /**
     * Retrieves a long value.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored long, or [defaultValue] if not found.
     */
    fun getLong(key: String, defaultValue: Long = 0L): Long {
        return encryptedPrefs.getLong(key, defaultValue)
    }

    // ── Float operations ─────────────────────────────────────────────────

    /**
     * Stores a float value.
     *
     * @param key The storage key.
     * @param value The float value to store.
     */
    fun putFloat(key: String, value: Float) {
        encryptedPrefs.edit().putFloat(key, value).apply()
    }

    /**
     * Retrieves a float value.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored float, or [defaultValue] if not found.
     */
    fun getFloat(key: String, defaultValue: Float = 0f): Float {
        return encryptedPrefs.getFloat(key, defaultValue)
    }

    // ── Boolean operations ───────────────────────────────────────────────

    /**
     * Stores a boolean value.
     *
     * @param key The storage key.
     * @param value The boolean value to store.
     */
    fun putBoolean(key: String, value: Boolean) {
        encryptedPrefs.edit().putBoolean(key, value).apply()
    }

    /**
     * Retrieves a boolean value.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored boolean, or [defaultValue] if not found.
     */
    fun getBoolean(key: String, defaultValue: Boolean = false): Boolean {
        return encryptedPrefs.getBoolean(key, defaultValue)
    }

    // ── ByteArray operations ─────────────────────────────────────────────

    /**
     * Stores a byte array as a Base64-encoded string.
     *
     * @param key The storage key.
     * @param value The byte array to store.
     */
    fun putByteArray(key: String, value: ByteArray) {
        val encoded = android.util.Base64.encodeToString(value, android.util.Base64.NO_WRAP)
        encryptedPrefs.edit().putString(key, encoded).apply()
    }

    /**
     * Retrieves a byte array previously stored with [putByteArray].
     *
     * @param key The storage key.
     * @return The stored byte array, or `null` if not found.
     */
    fun getByteArray(key: String): ByteArray? {
        val encoded = encryptedPrefs.getString(key, null) ?: return null
        return try {
            android.util.Base64.decode(encoded, android.util.Base64.NO_WRAP)
        } catch (e: IllegalArgumentException) {
            PMSSLogger.w(TAG, "Failed to decode Base64 value for key: $key")
            null
        }
    }

    // ── StringSet operations ─────────────────────────────────────────────

    /**
     * Stores a set of strings.
     *
     * @param key The storage key.
     * @param value The string set to store.
     */
    fun putStringSet(key: String, value: Set<String>) {
        encryptedPrefs.edit().putStringSet(key, value).apply()
    }

    /**
     * Retrieves a set of strings.
     *
     * @param key The storage key.
     * @param defaultValue The value to return if the key does not exist.
     * @return The stored string set, or [defaultValue] if not found.
     */
    fun getStringSet(key: String, defaultValue: Set<String>? = null): Set<String>? {
        return encryptedPrefs.getStringSet(key, defaultValue)
    }

    // ── General operations ───────────────────────────────────────────────

    /**
     * Removes a value from storage.
     *
     * @param key The key to remove.
     */
    fun remove(key: String) {
        encryptedPrefs.edit().remove(key).apply()
    }

    /**
     * Removes all values from storage.
     */
    fun clear() {
        encryptedPrefs.edit().clear().apply()
        PMSSLogger.d(TAG, "SecureStorage cleared")
    }

    /**
     * Checks whether a key exists in storage.
     *
     * @param key The key to check.
     * @return `true` if the key exists.
     */
    fun contains(key: String): Boolean {
        return encryptedPrefs.contains(key)
    }

    /**
     * Returns all keys currently stored.
     *
     * @return A set of storage keys.
     */
    fun keys(): Set<String> {
        return encryptedPrefs.all.keys
    }

    /**
     * Returns the number of key-value pairs stored.
     *
     * @return The count of stored entries.
     */
    fun size(): Int {
        return encryptedPrefs.all.size
    }

    /**
     * Registers a listener for storage change events.
     *
     * @param listener The [SharedPreferences.OnSharedPreferenceChangeListener].
     */
    fun registerChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) {
        encryptedPrefs.registerOnSharedPreferenceChangeListener(listener)
    }

    /**
     * Unregisters a previously registered change listener.
     *
     * @param listener The listener to unregister.
     */
    fun unregisterChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) {
        encryptedPrefs.unregisterOnSharedPreferenceChangeListener(listener)
    }

    /**
     * Creates the [MasterKey] used for encrypting the shared preferences.
     *
     * The master key is an AES-256-GCM key stored in Android Keystore.
     * On API 28+ devices with StrongBox, the key is hardware-backed.
     */
    private fun createMasterKey(context: Context): MasterKey {
        val specBuilder = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(MASTER_KEY_SIZE)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            specBuilder.setIsStrongBoxBacked(true)
        }

        return try {
            MasterKey.Builder(context, MASTER_KEY_ALIAS)
                .setKeyGenParameterSpec(specBuilder.build())
                .build()
        } catch (e: Exception) {
            // Fallback without StrongBox if not available
            PMSSLogger.w(TAG, "StrongBox not available, falling back to TEE-backed key")
            MasterKey.Builder(context, MASTER_KEY_ALIAS)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
        }
    }

    companion object {
        private const val TAG = "SecureStorage"

        /** Default preferences file name. */
        const val DEFAULT_FILE_NAME = "pmss_secure_prefs"

        /** Android Keystore alias for the master key. */
        private const val MASTER_KEY_ALIAS = "pmss_secure_storage_master_key"

        /** Master key size in bits. */
        private const val MASTER_KEY_SIZE = 256
    }
}
