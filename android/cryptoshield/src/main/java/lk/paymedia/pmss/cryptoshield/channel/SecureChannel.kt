/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.cryptoshield.channel

import lk.paymedia.pmss.core.util.PMSSLogger
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Application-layer encryption channel on top of TLS for highest-sensitivity
 * data flows (e.g., payment authorisation, credential exchange).
 *
 * ## Protocol
 *
 * 1. **Key Exchange**: ECDH key agreement via [KeyAgreement] produces an
 *    ephemeral session key (AES-256).
 * 2. **Encryption**: Payloads are encrypted with AES-256-GCM using a unique
 *    nonce per message.
 * 3. **Authentication**: Each message is authenticated with HMAC-SHA256 over
 *    `(nonce || ciphertext || timestamp)`.
 * 4. **Replay Prevention**: Each message includes a server-synchronised
 *    timestamp. Messages outside the replay window (default +/- 30 seconds)
 *    are rejected.
 *
 * ## Message Format
 *
 * ```
 * [nonce (12 bytes)] [timestamp (8 bytes)] [ciphertext (variable)] [HMAC (32 bytes)]
 * ```
 *
 * ## Forward Secrecy
 *
 * Because [KeyAgreement] generates an ephemeral key pair per session, past
 * session keys cannot be recovered even if the device's long-term keys are
 * compromised.
 *
 * ## Thread Safety
 *
 * This class is not thread-safe. Encrypt and decrypt operations should not
 * be invoked concurrently. Use separate [SecureChannel] instances for
 * concurrent channels, or provide external synchronisation.
 *
 * @param sessionKey The AES-256 session key derived from [KeyAgreement].
 * @param replayWindowMs The maximum allowed timestamp delta in milliseconds
 *   for replay attack prevention. Defaults to 30 000 ms.
 */
class SecureChannel(
    private val sessionKey: SecretKey,
    private val replayWindowMs: Long = DEFAULT_REPLAY_WINDOW_MS
) {

    private val secureRandom = SecureRandom()
    private val hmacKey: SecretKey

    /**
     * Tracks nonces that have been seen within the current replay window
     * to prevent nonce reuse attacks.
     */
    private val seenNonces = LinkedHashMap<ByteArrayKey, Long>(
        NONCE_CACHE_INITIAL_CAPACITY,
        NONCE_CACHE_LOAD_FACTOR,
        true // access order for LRU eviction
    )

    init {
        // Derive a separate HMAC key from the session key material
        // using a simple HMAC-based key separation
        val mac = Mac.getInstance(HMAC_SHA256_ALGORITHM)
        mac.init(SecretKeySpec(sessionKey.encoded, HMAC_SHA256_ALGORITHM))
        val hmacKeyBytes = mac.doFinal(HMAC_KEY_DERIVATION_LABEL)
        hmacKey = SecretKeySpec(hmacKeyBytes, HMAC_SHA256_ALGORITHM)
    }

    /**
     * Encrypts a plaintext payload for transmission over the secure channel.
     *
     * The output includes the nonce, timestamp, AES-256-GCM ciphertext, and
     * an HMAC-SHA256 authentication tag.
     *
     * @param plaintext The data to encrypt.
     * @return The encrypted message bytes, formatted as
     *   `[nonce (12)] [timestamp (8)] [ciphertext] [HMAC (32)]`.
     * @throws SecurityException if encryption fails.
     */
    @Throws(SecurityException::class)
    fun encrypt(plaintext: ByteArray): ByteArray {
        return try {
            // Generate unique nonce
            val nonce = ByteArray(GCM_NONCE_LENGTH)
            secureRandom.nextBytes(nonce)

            // Current timestamp
            val timestamp = System.currentTimeMillis()
            val timestampBytes = ByteBuffer.allocate(TIMESTAMP_LENGTH).putLong(timestamp).array()

            // Encrypt with AES-256-GCM
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val gcmSpec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce)
            cipher.init(Cipher.ENCRYPT_MODE, sessionKey, gcmSpec)

            // Use timestamp as AAD (additional authenticated data)
            cipher.updateAAD(timestampBytes)
            val ciphertext = cipher.doFinal(plaintext)

            // Compute HMAC over (nonce || ciphertext || timestamp)
            val hmacInput = nonce + ciphertext + timestampBytes
            val hmac = computeHmac(hmacInput)

            // Assemble message: nonce || timestamp || ciphertext || hmac
            val message = ByteArray(
                GCM_NONCE_LENGTH + TIMESTAMP_LENGTH + ciphertext.size + HMAC_LENGTH
            )
            var offset = 0
            System.arraycopy(nonce, 0, message, offset, GCM_NONCE_LENGTH)
            offset += GCM_NONCE_LENGTH
            System.arraycopy(timestampBytes, 0, message, offset, TIMESTAMP_LENGTH)
            offset += TIMESTAMP_LENGTH
            System.arraycopy(ciphertext, 0, message, offset, ciphertext.size)
            offset += ciphertext.size
            System.arraycopy(hmac, 0, message, offset, HMAC_LENGTH)

            PMSSLogger.d(TAG, "Payload encrypted (${plaintext.size} -> ${message.size} bytes)")
            message
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Encryption failed", e)
            throw SecurityException("SecureChannel encryption failed: ${e.message}", e)
        }
    }

    /**
     * Decrypts and verifies a message received over the secure channel.
     *
     * Performs the following validations:
     * 1. HMAC-SHA256 integrity check.
     * 2. Nonce uniqueness check (replay prevention).
     * 3. Timestamp freshness check (within [replayWindowMs]).
     * 4. AES-256-GCM decryption and authentication.
     *
     * @param message The encrypted message bytes.
     * @param serverTimestampMs The server's current timestamp for replay
     *   window validation. If `null`, the local system time is used.
     * @return The decrypted plaintext bytes.
     * @throws SecurityException if any validation step fails.
     */
    @Throws(SecurityException::class)
    fun decrypt(message: ByteArray, serverTimestampMs: Long? = null): ByteArray {
        val minimumSize = GCM_NONCE_LENGTH + TIMESTAMP_LENGTH + GCM_TAG_LENGTH_BYTES + HMAC_LENGTH
        require(message.size >= minimumSize) {
            "Message too short: ${message.size} bytes, minimum is $minimumSize"
        }

        return try {
            // Parse message components
            var offset = 0
            val nonce = message.copyOfRange(offset, offset + GCM_NONCE_LENGTH)
            offset += GCM_NONCE_LENGTH

            val timestampBytes = message.copyOfRange(offset, offset + TIMESTAMP_LENGTH)
            offset += TIMESTAMP_LENGTH

            val ciphertextEnd = message.size - HMAC_LENGTH
            val ciphertext = message.copyOfRange(offset, ciphertextEnd)

            val receivedHmac = message.copyOfRange(ciphertextEnd, message.size)

            // 1. Verify HMAC
            val hmacInput = nonce + ciphertext + timestampBytes
            val computedHmac = computeHmac(hmacInput)
            if (!constantTimeEquals(computedHmac, receivedHmac)) {
                PMSSLogger.e(TAG, "HMAC verification failed")
                throw SecurityException("SecureChannel: HMAC verification failed -- message tampered")
            }

            // 2. Check nonce uniqueness (replay prevention)
            val nonceKey = ByteArrayKey(nonce)
            synchronized(seenNonces) {
                if (seenNonces.containsKey(nonceKey)) {
                    PMSSLogger.e(TAG, "Duplicate nonce detected -- replay attack")
                    throw SecurityException("SecureChannel: duplicate nonce detected -- possible replay attack")
                }
                evictExpiredNonces()
                seenNonces[nonceKey] = System.currentTimeMillis()
            }

            // 3. Validate timestamp freshness
            val messageTimestamp = ByteBuffer.wrap(timestampBytes).long
            val referenceTime = serverTimestampMs ?: System.currentTimeMillis()
            val timeDelta = kotlin.math.abs(referenceTime - messageTimestamp)
            if (timeDelta > replayWindowMs) {
                PMSSLogger.e(TAG, "Message timestamp outside replay window: delta=${timeDelta}ms")
                throw SecurityException(
                    "SecureChannel: message timestamp outside replay window " +
                        "(delta=${timeDelta}ms, max=${replayWindowMs}ms)"
                )
            }

            // 4. Decrypt with AES-256-GCM
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val gcmSpec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce)
            cipher.init(Cipher.DECRYPT_MODE, sessionKey, gcmSpec)
            cipher.updateAAD(timestampBytes)
            val plaintext = cipher.doFinal(ciphertext)

            PMSSLogger.d(TAG, "Payload decrypted (${message.size} -> ${plaintext.size} bytes)")
            plaintext
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Decryption failed", e)
            throw SecurityException("SecureChannel decryption failed: ${e.message}", e)
        }
    }

    /**
     * Returns the number of nonces currently tracked for replay prevention.
     */
    fun trackedNonceCount(): Int {
        return synchronized(seenNonces) { seenNonces.size }
    }

    /**
     * Clears all tracked nonces. Should be called when the session ends.
     */
    fun clearNonces() {
        synchronized(seenNonces) {
            seenNonces.clear()
        }
        PMSSLogger.d(TAG, "Nonce cache cleared")
    }

    /**
     * Computes HMAC-SHA256 over the given data.
     */
    private fun computeHmac(data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_SHA256_ALGORITHM)
        mac.init(hmacKey)
        return mac.doFinal(data)
    }

    /**
     * Performs constant-time comparison of two byte arrays.
     */
    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var result = 0
        for (i in a.indices) {
            result = result or (a[i].toInt() xor b[i].toInt())
        }
        return result == 0
    }

    /**
     * Evicts nonces older than `2 * replayWindowMs` from the cache.
     * Must be called within a synchronized block on [seenNonces].
     */
    private fun evictExpiredNonces() {
        val cutoff = System.currentTimeMillis() - (2 * replayWindowMs)
        val iterator = seenNonces.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (entry.value < cutoff) {
                iterator.remove()
            } else {
                // Entries are in insertion order; once we hit a non-expired
                // one, all subsequent entries are newer
                break
            }
        }
    }

    /**
     * Wrapper for byte arrays that supports equality and hashing by content,
     * used as keys in the nonce cache.
     */
    private data class ByteArrayKey(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ByteArrayKey) return false
            return bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    companion object {
        private const val TAG = "SecureChannel"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val HMAC_SHA256_ALGORITHM = "HmacSHA256"
        private const val GCM_NONCE_LENGTH = 12
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8
        private const val TIMESTAMP_LENGTH = 8 // Long = 8 bytes
        private const val HMAC_LENGTH = 32 // SHA-256 output

        /** Default replay window: 30 seconds. */
        const val DEFAULT_REPLAY_WINDOW_MS = 30_000L

        /** Initial capacity for the nonce LRU cache. */
        private const val NONCE_CACHE_INITIAL_CAPACITY = 64

        /** Load factor for the nonce LRU cache. */
        private const val NONCE_CACHE_LOAD_FACTOR = 0.75f

        /** Label for deriving the HMAC key from the session key. */
        private val HMAC_KEY_DERIVATION_LABEL = "pmss:hmac:key:v1".toByteArray(Charsets.UTF_8)
    }
}
