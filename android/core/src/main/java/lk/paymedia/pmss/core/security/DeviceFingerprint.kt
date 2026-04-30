/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.MessageDigest

/**
 * Generates a stable, pseudonymous device fingerprint for identifying
 * the device in threat events and session tracking.
 *
 * The fingerprint is a SHA-256 hash of multiple device identifiers,
 * salted with an application-specific value. The hash is stable across
 * app restarts and updates, but is not a unique hardware identifier.
 *
 * ## Privacy
 *
 * The fingerprint is a one-way hash and cannot be reversed to recover
 * the original identifiers. It is used solely for security event
 * correlation and is not shared with third parties.
 *
 * ## Stability
 *
 * The fingerprint remains constant unless the user performs a factory
 * reset or clears application data (which resets Android ID).
 */
object DeviceFingerprint {

    private const val TAG = "DeviceFingerprint"
    private const val HASH_ALGORITHM = "SHA-256"

    /**
     * Application-specific salt to ensure fingerprints are unique
     * to this SDK and cannot be correlated with other applications.
     */
    private const val PMSS_SALT = "pmss:device:fingerprint:v1"

    @Volatile
    private var cachedFingerprint: String? = null

    /**
     * Generates or returns the cached device fingerprint hash.
     *
     * The fingerprint is composed of:
     * - Android ID (scoped to app signing key since Android 8.0)
     * - Build fingerprint (OS build identifier)
     * - Hardware details (manufacturer, model, board)
     * - Application-specific salt
     *
     * @param context The application [Context].
     * @return A lowercase hex SHA-256 hash string representing the device.
     */
    @SuppressLint("HardwareIds")
    fun generate(context: Context): String {
        cachedFingerprint?.let { return it }

        return synchronized(this) {
            cachedFingerprint?.let { return it }

            val components = buildString {
                // Android ID - unique per app signing key per user per device
                val androidId = Settings.Secure.getString(
                    context.contentResolver,
                    Settings.Secure.ANDROID_ID
                ).orEmpty()
                append(androidId)
                append("|")

                // Build fingerprint - identifies the OS build
                append(Build.FINGERPRINT)
                append("|")

                // Hardware identifiers
                append(Build.MANUFACTURER)
                append("|")
                append(Build.MODEL)
                append("|")
                append(Build.BOARD)
                append("|")
                append(Build.HARDWARE)
                append("|")

                // Application-specific salt
                append(PMSS_SALT)
            }

            val hash = sha256Hex(components)
            cachedFingerprint = hash
            PMSSLogger.d(TAG, "Device fingerprint generated")
            hash
        }
    }

    /**
     * Generates a session hash from the device fingerprint and a
     * session-unique component (typically a timestamp or nonce).
     *
     * @param context The application [Context].
     * @param sessionComponent A unique per-session value.
     * @return A lowercase hex SHA-256 hash string for the session.
     */
    fun generateSessionHash(context: Context, sessionComponent: String): String {
        val deviceHash = generate(context)
        val sessionInput = "$deviceHash|$sessionComponent|$PMSS_SALT"
        return sha256Hex(sessionInput)
    }

    /**
     * Clears the cached fingerprint. Primarily used for testing.
     * The next call to [generate] will recompute the fingerprint.
     */
    internal fun clearCache() {
        cachedFingerprint = null
    }

    /**
     * Computes the SHA-256 hash of the input string and returns
     * it as a lowercase hexadecimal string.
     */
    private fun sha256Hex(input: String): String {
        return try {
            val digest = MessageDigest.getInstance(HASH_ALGORITHM)
            val hashBytes = digest.digest(input.toByteArray(Charsets.UTF_8))
            hashBytes.joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "SHA-256 hashing failed", e)
            // Fallback: use hashCode which is less secure but ensures the SDK
            // does not crash due to a missing algorithm
            input.hashCode().toUInt().toString(16).padStart(64, '0')
        }
    }
}
