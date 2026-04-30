package lk.paymedia.pmss.common.security;

import lk.paymedia.pmss.common.exception.InvalidSignatureException;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

/**
 * Utility class for verifying digital signatures on payloads.
 * Used to verify config payload signatures using asymmetric cryptography.
 */
public final class SignatureVerifier {

    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";

    private SignatureVerifier() {
        // Utility class, prevent instantiation
    }

    /**
     * Verifies the digital signature of a payload using the provided public key.
     *
     * @param payload   the original payload bytes
     * @param signature the signature bytes to verify
     * @param key       the public key for verification
     * @return true if the signature is valid, false otherwise
     * @throws InvalidSignatureException if signature verification encounters an error
     */
    public static boolean verifyPayloadSignature(byte[] payload, byte[] signature, PublicKey key) {
        if (payload == null || signature == null || key == null) {
            throw new InvalidSignatureException("Payload, signature, and key must not be null");
        }

        try {
            Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initVerify(key);
            sig.update(payload);
            return sig.verify(signature);
        } catch (NoSuchAlgorithmException e) {
            throw new InvalidSignatureException("Signature algorithm not available: " + SIGNATURE_ALGORITHM, e);
        } catch (InvalidKeyException e) {
            throw new InvalidSignatureException("Invalid public key for signature verification", e);
        } catch (SignatureException e) {
            throw new InvalidSignatureException("Signature verification failed", e);
        }
    }

    /**
     * Verifies a payload signature using a specified algorithm.
     *
     * @param payload   the original payload bytes
     * @param signature the signature bytes to verify
     * @param key       the public key for verification
     * @param algorithm the signature algorithm to use (e.g., "SHA256withECDSA")
     * @return true if the signature is valid, false otherwise
     * @throws InvalidSignatureException if signature verification encounters an error
     */
    public static boolean verifyPayloadSignature(byte[] payload, byte[] signature, PublicKey key, String algorithm) {
        if (payload == null || signature == null || key == null || algorithm == null) {
            throw new InvalidSignatureException("Payload, signature, key, and algorithm must not be null");
        }

        try {
            Signature sig = Signature.getInstance(algorithm);
            sig.initVerify(key);
            sig.update(payload);
            return sig.verify(signature);
        } catch (NoSuchAlgorithmException e) {
            throw new InvalidSignatureException("Signature algorithm not available: " + algorithm, e);
        } catch (InvalidKeyException e) {
            throw new InvalidSignatureException("Invalid public key for signature verification", e);
        } catch (SignatureException e) {
            throw new InvalidSignatureException("Signature verification failed", e);
        }
    }
}
