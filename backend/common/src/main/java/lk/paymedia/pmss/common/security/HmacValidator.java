package lk.paymedia.pmss.common.security;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.exception.InvalidSignatureException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Utility class for HMAC-SHA256 computation and validation of security events.
 * Uses constant-time comparison to prevent timing attacks.
 */
public final class HmacValidator {

    private static final String HMAC_ALGORITHM = "HmacSHA256";

    private HmacValidator() {
        // Utility class, prevent instantiation
    }

    /**
     * Validates the HMAC-SHA256 signature on a security event.
     *
     * @param event the security event to validate
     * @param key   the shared secret key
     * @return true if the HMAC matches, false otherwise
     * @throws InvalidSignatureException if HMAC computation fails due to algorithm or key issues
     */
    public static boolean validateEventHmac(SecurityEventDTO event, String key) {
        if (event == null || key == null || key.isBlank()) {
            return false;
        }

        String computedHmac = computeHmac(event.toHmacPayload(), key);
        return constantTimeEquals(computedHmac, event.hmacSha256());
    }

    /**
     * Computes an HMAC-SHA256 over the given data using the specified key.
     *
     * @param data the data to sign
     * @param key  the shared secret key
     * @return the hex-encoded HMAC-SHA256 value
     * @throws InvalidSignatureException if HMAC computation fails
     */
    public static String computeHmac(String data, String key) {
        if (data == null || key == null) {
            throw new InvalidSignatureException("Data and key must not be null for HMAC computation");
        }

        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            SecretKeySpec secretKeySpec = new SecretKeySpec(
                    key.getBytes(StandardCharsets.UTF_8),
                    HMAC_ALGORITHM
            );
            mac.init(secretKeySpec);
            byte[] hmacBytes = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hmacBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new InvalidSignatureException("HMAC-SHA256 algorithm not available", e);
        } catch (InvalidKeyException e) {
            throw new InvalidSignatureException("Invalid key for HMAC computation", e);
        }
    }

    /**
     * Constant-time string comparison to prevent timing attacks.
     */
    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }
}
