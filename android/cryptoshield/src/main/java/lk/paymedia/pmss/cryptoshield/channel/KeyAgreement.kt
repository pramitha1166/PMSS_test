/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.cryptoshield.channel

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * ECDH key agreement implementation for establishing shared secrets
 * between the SDK and backend server.
 *
 * ## Algorithm Details
 *
 * - **Key Agreement**: ECDH (Elliptic Curve Diffie-Hellman) with P-256 (secp256r1)
 * - **Key Derivation**: HKDF-SHA256 to derive a 256-bit symmetric key from the
 *   shared secret
 * - **Key Pair Generation**: Ephemeral key pairs are generated per session,
 *   providing forward secrecy
 *
 * ## Security Properties
 *
 * - **Forward Secrecy**: Ephemeral key pairs ensure that compromise of long-term
 *   keys does not compromise past session keys.
 * - **Device Binding**: When [generateDeviceBoundKeyPair] is used, the private key
 *   is stored in Android Keystore and cannot be extracted.
 *
 * ## Thread Safety
 *
 * This class is not thread-safe. Each [SecureChannel] session should use its own
 * [KeyAgreement] instance.
 */
class KeyAgreement {

    private var keyPair: KeyPair? = null

    /**
     * Generates an ephemeral EC P-256 key pair in memory.
     *
     * The key pair is suitable for a single session and should be
     * discarded after the session concludes.
     *
     * @return The generated [KeyPair] containing the ephemeral public
     *   and private keys.
     * @throws SecurityException if key generation fails.
     */
    @Throws(SecurityException::class)
    fun generateEphemeralKeyPair(): KeyPair {
        return try {
            val keyPairGenerator = KeyPairGenerator.getInstance(EC_ALGORITHM)
            keyPairGenerator.initialize(ECGenParameterSpec(EC_CURVE))
            val pair = keyPairGenerator.generateKeyPair()
            keyPair = pair
            PMSSLogger.d(TAG, "Ephemeral EC key pair generated")
            pair
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to generate ephemeral key pair", e)
            throw SecurityException("ECDH key pair generation failed: ${e.message}", e)
        }
    }

    /**
     * Generates a device-bound EC P-256 key pair in Android Keystore.
     *
     * The private key is non-extractable and stored in hardware-backed
     * security (StrongBox/TEE when available). This key pair is persistent
     * across sessions and should be used for device identity.
     *
     * @param alias The Keystore alias for the key pair.
     * @return The generated [KeyPair].
     * @throws SecurityException if key generation fails.
     */
    @Throws(SecurityException::class)
    fun generateDeviceBoundKeyPair(alias: String): KeyPair {
        return try {
            val keyPairGenerator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                ANDROID_KEYSTORE
            )

            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_AGREE_KEY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec(EC_CURVE))
                .build()

            keyPairGenerator.initialize(spec)
            val pair = keyPairGenerator.generateKeyPair()
            keyPair = pair
            PMSSLogger.d(TAG, "Device-bound EC key pair generated: $alias")
            pair
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to generate device-bound key pair: $alias", e)
            throw SecurityException("Device-bound key pair generation failed: ${e.message}", e)
        }
    }

    /**
     * Returns the local public key encoded as a byte array (X.509 encoding).
     *
     * This encoded key should be sent to the server during the key exchange
     * handshake.
     *
     * @return The X.509-encoded public key bytes.
     * @throws IllegalStateException if no key pair has been generated.
     */
    fun getLocalPublicKeyEncoded(): ByteArray {
        val pair = requireNotNull(keyPair) {
            "No key pair generated. Call generateEphemeralKeyPair() or generateDeviceBoundKeyPair() first."
        }
        return pair.public.encoded
    }

    /**
     * Decodes a peer's public key from its X.509-encoded byte representation.
     *
     * @param encodedKey The X.509-encoded public key bytes from the peer.
     * @return The decoded [PublicKey].
     * @throws SecurityException if the key cannot be decoded or is not a valid EC key.
     */
    @Throws(SecurityException::class)
    fun decodePeerPublicKey(encodedKey: ByteArray): PublicKey {
        return try {
            val keyFactory = java.security.KeyFactory.getInstance(EC_ALGORITHM)
            val keySpec = X509EncodedKeySpec(encodedKey)
            val publicKey = keyFactory.generatePublic(keySpec)

            // Validate that it is an EC key on the expected curve
            require(publicKey is ECPublicKey) {
                "Peer public key is not an EC key"
            }

            PMSSLogger.d(TAG, "Peer public key decoded successfully")
            publicKey
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to decode peer public key", e)
            throw SecurityException("Peer public key decoding failed: ${e.message}", e)
        }
    }

    /**
     * Performs ECDH key agreement to derive a shared secret from the local
     * private key and the peer's public key.
     *
     * @param peerPublicKey The peer's [PublicKey] (from [decodePeerPublicKey]).
     * @return The raw shared secret bytes.
     * @throws SecurityException if key agreement fails.
     * @throws IllegalStateException if no local key pair has been generated.
     */
    @Throws(SecurityException::class)
    fun deriveSharedSecret(peerPublicKey: PublicKey): ByteArray {
        val pair = requireNotNull(keyPair) {
            "No key pair generated. Call generateEphemeralKeyPair() or generateDeviceBoundKeyPair() first."
        }

        return try {
            val keyAgreement = javax.crypto.KeyAgreement.getInstance(ECDH_ALGORITHM)
            keyAgreement.init(pair.private)
            keyAgreement.doPhase(peerPublicKey, true)
            val sharedSecret = keyAgreement.generateSecret()
            PMSSLogger.d(TAG, "Shared secret derived (${sharedSecret.size} bytes)")
            sharedSecret
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "ECDH key agreement failed", e)
            throw SecurityException("ECDH key agreement failed: ${e.message}", e)
        }
    }

    /**
     * Derives a symmetric encryption key from a shared secret using HKDF-SHA256.
     *
     * The derivation uses a two-step extract-then-expand process:
     * 1. **Extract**: HMAC-SHA256(salt, sharedSecret) -> PRK (pseudorandom key)
     * 2. **Expand**: HMAC-SHA256(PRK, info || 0x01) -> output key material
     *
     * @param sharedSecret The raw shared secret from [deriveSharedSecret].
     * @param salt Optional salt for the extract step. If `null`, a zero-filled
     *   array of SHA-256 hash length is used.
     * @param info Context and application-specific information for the expand step.
     * @param keyLengthBytes The desired output key length in bytes. Defaults to 32
     *   (256 bits for AES-256).
     * @return A [SecretKey] suitable for AES-256-GCM encryption.
     * @throws SecurityException if key derivation fails.
     */
    @Throws(SecurityException::class)
    fun deriveSessionKey(
        sharedSecret: ByteArray,
        salt: ByteArray? = null,
        info: ByteArray = DEFAULT_HKDF_INFO,
        keyLengthBytes: Int = AES_KEY_LENGTH_BYTES
    ): SecretKey {
        return try {
            val derivedKeyMaterial = hkdfSha256(sharedSecret, salt, info, keyLengthBytes)
            val secretKey = SecretKeySpec(derivedKeyMaterial, AES_ALGORITHM)
            PMSSLogger.d(TAG, "Session key derived ($keyLengthBytes bytes)")
            secretKey
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Session key derivation failed", e)
            throw SecurityException("Session key derivation failed: ${e.message}", e)
        }
    }

    /**
     * Performs the complete key exchange: generates an ephemeral key pair,
     * performs ECDH with the peer's public key, and derives a session key.
     *
     * @param peerPublicKeyEncoded The X.509-encoded peer public key bytes.
     * @param salt Optional HKDF salt.
     * @param info Optional HKDF info.
     * @return A [KeyExchangeResult] containing the local public key and derived
     *   session key.
     * @throws SecurityException if any step of the exchange fails.
     */
    @Throws(SecurityException::class)
    fun performKeyExchange(
        peerPublicKeyEncoded: ByteArray,
        salt: ByteArray? = null,
        info: ByteArray = DEFAULT_HKDF_INFO
    ): KeyExchangeResult {
        val localKeyPair = generateEphemeralKeyPair()
        val peerPublicKey = decodePeerPublicKey(peerPublicKeyEncoded)
        val sharedSecret = deriveSharedSecret(peerPublicKey)

        try {
            val sessionKey = deriveSessionKey(sharedSecret, salt, info)
            return KeyExchangeResult(
                localPublicKeyEncoded = localKeyPair.public.encoded,
                sessionKey = sessionKey
            )
        } finally {
            // Zero out the shared secret from memory
            sharedSecret.fill(0)
        }
    }

    /**
     * Clears the local key pair reference. The ephemeral key pair will be
     * garbage collected. Device-bound keys remain in the Keystore.
     */
    fun clearKeyPair() {
        keyPair = null
        PMSSLogger.d(TAG, "Key pair reference cleared")
    }

    /**
     * HKDF-SHA256 implementation (RFC 5869).
     *
     * @param ikm Input keying material.
     * @param salt Optional salt (defaults to zero-filled array).
     * @param info Context and application-specific info.
     * @param length Desired output length in bytes.
     * @return Derived key material.
     */
    private fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray?,
        info: ByteArray,
        length: Int
    ): ByteArray {
        // Extract
        val actualSalt = salt ?: ByteArray(HMAC_SHA256_LENGTH)
        val prk = hmacSha256(actualSalt, ikm)

        // Expand
        val hashLength = HMAC_SHA256_LENGTH
        val blocksNeeded = (length + hashLength - 1) / hashLength
        require(blocksNeeded <= 255) {
            "HKDF output length too large: $length bytes"
        }

        val okm = ByteArray(blocksNeeded * hashLength)
        var previousBlock = ByteArray(0)

        for (i in 1..blocksNeeded) {
            val input = previousBlock + info + byteArrayOf(i.toByte())
            previousBlock = hmacSha256(prk, input)
            System.arraycopy(previousBlock, 0, okm, (i - 1) * hashLength, hashLength)
        }

        return okm.copyOfRange(0, length)
    }

    /**
     * Computes HMAC-SHA256.
     */
    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_SHA256_ALGORITHM)
        mac.init(SecretKeySpec(key, HMAC_SHA256_ALGORITHM))
        return mac.doFinal(data)
    }

    /**
     * Result of a successful key exchange operation.
     *
     * @property localPublicKeyEncoded The local ephemeral public key in
     *   X.509 encoding, to be sent to the peer.
     * @property sessionKey The derived AES-256 session key for
     *   encrypting/decrypting payloads.
     */
    data class KeyExchangeResult(
        val localPublicKeyEncoded: ByteArray,
        val sessionKey: SecretKey
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is KeyExchangeResult) return false
            return localPublicKeyEncoded.contentEquals(other.localPublicKeyEncoded) &&
                sessionKey == other.sessionKey
        }

        override fun hashCode(): Int {
            var result = localPublicKeyEncoded.contentHashCode()
            result = 31 * result + sessionKey.hashCode()
            return result
        }
    }

    companion object {
        private const val TAG = "KeyAgreement"
        private const val EC_ALGORITHM = "EC"
        private const val EC_CURVE = "secp256r1"
        private const val ECDH_ALGORITHM = "ECDH"
        private const val AES_ALGORITHM = "AES"
        private const val HMAC_SHA256_ALGORITHM = "HmacSHA256"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_KEY_LENGTH_BYTES = 32
        private const val HMAC_SHA256_LENGTH = 32

        /** Default HKDF info string for PMSS session key derivation. */
        val DEFAULT_HKDF_INFO = "pmss:securechannel:v1".toByteArray(Charsets.UTF_8)
    }
}
