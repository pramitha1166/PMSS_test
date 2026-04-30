/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

import java.security.InvalidKeyException
import java.security.NoSuchAlgorithmException
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * Utility object for HMAC-SHA256 operations.
 *
 * Used for:
 * - Signing [ThreatEvent] payloads before transmission.
 * - Verifying configuration payload signatures received from the config service.
 *
 * All operations are thread-safe as each invocation creates its own [Mac] instance.
 */
object HmacUtil {

    private const val TAG = "HmacUtil"
    private const val ALGORITHM = "HmacSHA256"

    /**
     * Computes an HMAC-SHA256 signature over the given data using the provided key bytes.
     *
     * @param key The raw key bytes for the HMAC operation.
     * @param data The data bytes to sign.
     * @return The HMAC-SHA256 signature as a byte array.
     * @throws SecurityException if the HMAC algorithm is unavailable or the key is invalid.
     */
    @Throws(SecurityException::class)
    fun sign(key: ByteArray, data: ByteArray): ByteArray {
        return try {
            val secretKey: SecretKey = SecretKeySpec(key, ALGORITHM)
            val mac = Mac.getInstance(ALGORITHM)
            mac.init(secretKey)
            mac.doFinal(data)
        } catch (e: NoSuchAlgorithmException) {
            PMSSLogger.e(TAG, "HMAC-SHA256 algorithm not available", e)
            throw SecurityException("HMAC-SHA256 algorithm not available", e)
        } catch (e: InvalidKeyException) {
            PMSSLogger.e(TAG, "Invalid key for HMAC-SHA256", e)
            throw SecurityException("Invalid key for HMAC-SHA256", e)
        }
    }

    /**
     * Computes an HMAC-SHA256 signature using a [SecretKey] (e.g., from Android Keystore).
     *
     * @param secretKey The [SecretKey] used for HMAC computation.
     * @param data The data bytes to sign.
     * @return The HMAC-SHA256 signature as a byte array.
     * @throws SecurityException if the HMAC operation fails.
     */
    @Throws(SecurityException::class)
    fun sign(secretKey: SecretKey, data: ByteArray): ByteArray {
        return try {
            val mac = Mac.getInstance(ALGORITHM)
            mac.init(secretKey)
            mac.doFinal(data)
        } catch (e: NoSuchAlgorithmException) {
            PMSSLogger.e(TAG, "HMAC-SHA256 algorithm not available", e)
            throw SecurityException("HMAC-SHA256 algorithm not available", e)
        } catch (e: InvalidKeyException) {
            PMSSLogger.e(TAG, "Invalid key for HMAC-SHA256", e)
            throw SecurityException("Invalid key for HMAC-SHA256", e)
        }
    }

    /**
     * Computes an HMAC-SHA256 signature and returns the result as a lowercase
     * hexadecimal string.
     *
     * @param key The raw key bytes for the HMAC operation.
     * @param data The data bytes to sign.
     * @return The HMAC-SHA256 signature as a hex string.
     * @throws SecurityException if the HMAC operation fails.
     */
    @Throws(SecurityException::class)
    fun signHex(key: ByteArray, data: ByteArray): String {
        return sign(key, data).toHexString()
    }

    /**
     * Verifies that a given HMAC-SHA256 signature matches the expected signature
     * for the provided data and key. Uses constant-time comparison to prevent
     * timing attacks.
     *
     * @param key The raw key bytes for the HMAC operation.
     * @param data The data bytes that were signed.
     * @param expectedSignature The expected HMAC-SHA256 signature bytes.
     * @return `true` if the computed signature matches the expected signature.
     */
    fun verify(key: ByteArray, data: ByteArray, expectedSignature: ByteArray): Boolean {
        val computedSignature = sign(key, data)
        return constantTimeEquals(computedSignature, expectedSignature)
    }

    /**
     * Verifies an HMAC-SHA256 signature using a [SecretKey] (e.g., from
     * Android Keystore). Mirrors [sign] (SecretKey, …) so keystore-backed
     * keys whose raw bytes are not extractable can still participate in
     * verification. Uses constant-time comparison via
     * [java.security.MessageDigest.isEqual] to prevent timing attacks.
     *
     * @param key The [SecretKey] used for HMAC computation.
     * @param data The data bytes that were signed.
     * @param expectedSignature The expected HMAC-SHA256 signature bytes.
     * @return `true` if the computed signature matches the expected signature.
     */
    fun verify(key: SecretKey, data: ByteArray, expectedSignature: ByteArray): Boolean {
        return try {
            val mac = Mac.getInstance(ALGORITHM)
            mac.init(key)
            val computedSignature = mac.doFinal(data)
            java.security.MessageDigest.isEqual(computedSignature, expectedSignature)
        } catch (e: NoSuchAlgorithmException) {
            PMSSLogger.e(TAG, "HMAC-SHA256 algorithm not available", e)
            false
        } catch (e: InvalidKeyException) {
            PMSSLogger.e(TAG, "Invalid key for HMAC-SHA256", e)
            false
        }
    }

    /**
     * Verifies an HMAC-SHA256 signature given as a hex string.
     *
     * @param key The raw key bytes for the HMAC operation.
     * @param data The data bytes that were signed.
     * @param expectedHex The expected HMAC-SHA256 signature as a hex string.
     * @return `true` if the computed signature matches the expected signature.
     */
    fun verifyHex(key: ByteArray, data: ByteArray, expectedHex: String): Boolean {
        val expectedBytes = expectedHex.hexToByteArray()
        return verify(key, data, expectedBytes)
    }

    /**
     * Performs constant-time comparison of two byte arrays to prevent
     * timing side-channel attacks.
     *
     * @param a First byte array.
     * @param b Second byte array.
     * @return `true` if both arrays are identical.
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
     * Extension function to convert a byte array to a lowercase hex string.
     */
    private fun ByteArray.toHexString(): String {
        return joinToString("") { "%02x".format(it) }
    }

    /**
     * Extension function to convert a hex string to a byte array.
     */
    private fun String.hexToByteArray(): ByteArray {
        check(length % 2 == 0) { "Hex string must have an even length" }
        return chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}
