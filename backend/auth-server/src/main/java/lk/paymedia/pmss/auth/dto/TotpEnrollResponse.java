package lk.paymedia.pmss.auth.dto;

/**
 * Response returned after enrolling a user for TOTP authentication.
 * Contains the shared secret and provisioning URI for QR code display.
 *
 * @param secretBase32    Base32-encoded shared secret
 * @param provisioningUri otpauth:// URI for import into authenticator apps
 * @param algorithm       HMAC algorithm (SHA1, SHA256, SHA512)
 * @param digits          number of OTP digits (typically 6)
 * @param periodSeconds   TOTP time step in seconds (typically 30)
 * @param qrCodeBase64    Base64-encoded PNG image of the provisioning QR code
 */
public record TotpEnrollResponse(
        String secretBase32,
        String provisioningUri,
        String algorithm,
        int digits,
        int periodSeconds,
        String qrCodeBase64
) {
}
