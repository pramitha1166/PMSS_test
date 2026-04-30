package lk.paymedia.pmss.auth.dto;

import java.util.List;

/**
 * Response containing FIDO2 authentication options (PublicKeyCredentialRequestOptions)
 * sent to the client to initiate a WebAuthn authentication ceremony.
 *
 * @param challengeId      server-side challenge identifier for correlation
 * @param challengeBase64  Base64URL-encoded challenge bytes
 * @param rpId             relying party identifier (domain)
 * @param timeoutMs        timeout in milliseconds for the ceremony
 * @param userVerification user verification requirement
 * @param allowCredentials list of credential IDs the user may authenticate with (Base64URL-encoded)
 */
public record FidoAuthenticationResponse(
        String challengeId,
        String challengeBase64,
        String rpId,
        long timeoutMs,
        String userVerification,
        List<AllowCredential> allowCredentials
) {

    /**
     * Represents a credential the user is allowed to authenticate with.
     *
     * @param type       the credential type (always "public-key")
     * @param id         Base64URL-encoded credential ID
     * @param transports list of transport hints (e.g. "internal", "usb", "ble", "nfc")
     */
    public record AllowCredential(String type, String id, List<String> transports) {
    }
}
