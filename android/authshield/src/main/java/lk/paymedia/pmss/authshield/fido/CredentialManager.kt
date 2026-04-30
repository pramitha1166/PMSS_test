/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.fido

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.ConcurrentHashMap

/**
 * Manages local FIDO credential metadata storage.
 *
 * Stores credential identifiers, public keys, and sign counters in
 * encrypted shared preferences backed by the Android Keystore. Each
 * device maintains independent credentials, enabling multi-device
 * support.
 *
 * ## Storage Format
 *
 * Credentials are keyed by their Base64-encoded credential ID. Each
 * credential record contains:
 * - `publicKey`: Base64-encoded public key bytes
 * - `signCount`: Current signature counter (for clone detection)
 * - `userId`: Base64-encoded user handle
 * - `rpId`: Relying Party ID
 * - `createdAt`: ISO-8601 creation timestamp
 * - `revoked`: Whether the credential has been revoked
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. An in-memory cache backed by
 * [ConcurrentHashMap] is used for fast lookups, with encrypted
 * preferences as the persistent store.
 *
 * @see FidoAuthenticator for FIDO2/WebAuthn operations.
 */
class CredentialManager {

    private lateinit var prefs: SharedPreferences
    private val credentialCache = ConcurrentHashMap<String, CredentialRecord>()

    @Volatile
    private var initialized = false

    /**
     * Initializes the credential manager with encrypted storage.
     *
     * Must be called once during module initialization. Creates the
     * encrypted preferences file if it does not exist.
     *
     * @param context The application [Context].
     */
    fun initialize(context: Context) {
        if (initialized) return

        try {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()

            prefs = EncryptedSharedPreferences.create(
                context,
                PREFS_FILE_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )

            loadCredentialsFromDisk()
            initialized = true
            PMSSLogger.d(TAG, "CredentialManager initialized, ${credentialCache.size} credentials loaded")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to initialize CredentialManager", e)
            throw SecurityException("Failed to initialize secure credential storage", e)
        }
    }

    /**
     * Stores a new credential record.
     *
     * @param record The [CredentialRecord] to store.
     * @throws IllegalStateException if the manager is not initialized.
     */
    fun store(record: CredentialRecord) {
        checkInitialized()

        val key = record.credentialIdBase64
        credentialCache[key] = record
        persistToDisk(record)
        PMSSLogger.d(TAG, "Credential stored: ${key.take(8)}...")
    }

    /**
     * Retrieves a credential record by its Base64-encoded credential ID.
     *
     * @param credentialIdBase64 The Base64-encoded credential ID.
     * @return The [CredentialRecord], or `null` if not found or revoked.
     */
    fun get(credentialIdBase64: String): CredentialRecord? {
        checkInitialized()

        val record = credentialCache[credentialIdBase64]
        if (record?.revoked == true) {
            PMSSLogger.d(TAG, "Credential is revoked: ${credentialIdBase64.take(8)}...")
            return null
        }
        return record
    }

    /**
     * Retrieves all non-revoked credentials for a given Relying Party.
     *
     * @param rpId The Relying Party ID to filter by.
     * @return List of matching [CredentialRecord]s.
     */
    fun getByRpId(rpId: String): List<CredentialRecord> {
        checkInitialized()
        return credentialCache.values
            .filter { it.rpId == rpId && !it.revoked }
            .toList()
    }

    /**
     * Retrieves all non-revoked credentials for a given user.
     *
     * @param userIdBase64 The Base64-encoded user handle to filter by.
     * @return List of matching [CredentialRecord]s.
     */
    fun getByUserId(userIdBase64: String): List<CredentialRecord> {
        checkInitialized()
        return credentialCache.values
            .filter { it.userIdBase64 == userIdBase64 && !it.revoked }
            .toList()
    }

    /**
     * Updates the sign counter for a credential after successful authentication.
     *
     * The sign counter is used for clone detection: if the server receives
     * a sign count lower than expected, it may indicate the credential
     * has been cloned.
     *
     * @param credentialIdBase64 The Base64-encoded credential ID.
     * @param newSignCount The new sign counter value.
     */
    fun updateSignCount(credentialIdBase64: String, newSignCount: Long) {
        checkInitialized()

        val record = credentialCache[credentialIdBase64] ?: return
        val updated = record.copy(signCount = newSignCount)
        credentialCache[credentialIdBase64] = updated
        persistToDisk(updated)
        PMSSLogger.d(TAG, "Sign count updated for ${credentialIdBase64.take(8)}...: $newSignCount")
    }

    /**
     * Revokes a credential, marking it as no longer usable.
     *
     * Revoked credentials are retained in storage for audit purposes
     * but are excluded from lookups.
     *
     * @param credentialIdBase64 The Base64-encoded credential ID to revoke.
     * @return `true` if the credential was found and revoked.
     */
    fun revoke(credentialIdBase64: String): Boolean {
        checkInitialized()

        val record = credentialCache[credentialIdBase64] ?: return false
        val revoked = record.copy(revoked = true)
        credentialCache[credentialIdBase64] = revoked
        persistToDisk(revoked)
        PMSSLogger.i(TAG, "Credential revoked: ${credentialIdBase64.take(8)}...")
        return true
    }

    /**
     * Permanently deletes a credential from storage.
     *
     * @param credentialIdBase64 The Base64-encoded credential ID to delete.
     * @return `true` if the credential was found and deleted.
     */
    fun delete(credentialIdBase64: String): Boolean {
        checkInitialized()

        val removed = credentialCache.remove(credentialIdBase64) != null
        if (removed) {
            prefs.edit().remove("$KEY_PREFIX$credentialIdBase64").apply()
            PMSSLogger.d(TAG, "Credential deleted: ${credentialIdBase64.take(8)}...")
        }
        return removed
    }

    /**
     * Returns the total number of non-revoked credentials.
     */
    fun count(): Int {
        checkInitialized()
        return credentialCache.values.count { !it.revoked }
    }

    /**
     * Clears all stored credentials.
     *
     * This is a destructive operation used for testing or device wipe.
     */
    fun clear() {
        checkInitialized()
        credentialCache.clear()
        prefs.edit().clear().apply()
        PMSSLogger.i(TAG, "All credentials cleared")
    }

    /**
     * Loads all credential records from encrypted shared preferences
     * into the in-memory cache.
     */
    private fun loadCredentialsFromDisk() {
        val allEntries = prefs.all
        for ((key, value) in allEntries) {
            if (!key.startsWith(KEY_PREFIX)) continue
            try {
                val serialized = value as? String ?: continue
                val record = deserializeRecord(serialized)
                if (record != null) {
                    credentialCache[record.credentialIdBase64] = record
                }
            } catch (e: Exception) {
                PMSSLogger.w(TAG, "Failed to load credential: $key", e)
            }
        }
    }

    /**
     * Persists a credential record to encrypted shared preferences.
     */
    private fun persistToDisk(record: CredentialRecord) {
        val serialized = serializeRecord(record)
        prefs.edit()
            .putString("$KEY_PREFIX${record.credentialIdBase64}", serialized)
            .apply()
    }

    /**
     * Serializes a [CredentialRecord] to a pipe-delimited string.
     */
    private fun serializeRecord(record: CredentialRecord): String {
        return buildString {
            append(record.credentialIdBase64)
            append(DELIMITER)
            append(record.publicKeyBase64)
            append(DELIMITER)
            append(record.signCount)
            append(DELIMITER)
            append(record.userIdBase64)
            append(DELIMITER)
            append(record.rpId)
            append(DELIMITER)
            append(record.createdAt)
            append(DELIMITER)
            append(record.revoked)
        }
    }

    /**
     * Deserializes a pipe-delimited string to a [CredentialRecord].
     */
    private fun deserializeRecord(serialized: String): CredentialRecord? {
        val parts = serialized.split(DELIMITER)
        if (parts.size < EXPECTED_FIELD_COUNT) {
            PMSSLogger.w(TAG, "Invalid credential record format: expected $EXPECTED_FIELD_COUNT fields")
            return null
        }
        return CredentialRecord(
            credentialIdBase64 = parts[0],
            publicKeyBase64 = parts[1],
            signCount = parts[2].toLongOrNull() ?: 0L,
            userIdBase64 = parts[3],
            rpId = parts[4],
            createdAt = parts[5],
            revoked = parts[6].toBooleanStrictOrNull() ?: false
        )
    }

    private fun checkInitialized() {
        check(initialized) {
            "CredentialManager not initialized. Call initialize(context) first."
        }
    }

    companion object {
        private const val TAG = "CredentialManager"
        private const val PREFS_FILE_NAME = "pmss_fido_credentials"
        private const val KEY_PREFIX = "cred_"
        private const val DELIMITER = "||"
        private const val EXPECTED_FIELD_COUNT = 7
    }
}

/**
 * Represents the metadata for a single FIDO credential stored locally.
 *
 * The actual private key material resides in the Android Keystore and
 * is never directly accessible. This record stores the public metadata
 * needed for credential selection and sign-count validation.
 *
 * @property credentialIdBase64 Base64-encoded credential ID.
 * @property publicKeyBase64 Base64-encoded public key (COSE key format).
 * @property signCount Current signature counter for clone detection.
 * @property userIdBase64 Base64-encoded user handle.
 * @property rpId Relying Party ID the credential is bound to.
 * @property createdAt ISO-8601 timestamp of credential creation.
 * @property revoked Whether the credential has been revoked.
 */
data class CredentialRecord(
    val credentialIdBase64: String,
    val publicKeyBase64: String,
    val signCount: Long = 0L,
    val userIdBase64: String = "",
    val rpId: String = "",
    val createdAt: String = "",
    val revoked: Boolean = false
)
