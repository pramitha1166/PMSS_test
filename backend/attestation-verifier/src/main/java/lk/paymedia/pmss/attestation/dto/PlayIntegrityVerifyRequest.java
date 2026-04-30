package lk.paymedia.pmss.attestation.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for verifying a Google Play Integrity token.
 *
 * @param integrityToken the integrity token received from the Play Integrity API on the client
 * @param nonce          the nonce that was sent with the integrity request (for validation)
 * @param appId          the application identifier
 * @param deviceHash     SHA-256 hash of the device fingerprint
 */
public record PlayIntegrityVerifyRequest(

        @NotBlank(message = "integrityToken is required")
        String integrityToken,

        @NotBlank(message = "nonce is required")
        String nonce,

        @NotBlank(message = "appId is required")
        String appId,

        @NotBlank(message = "deviceHash is required")
        String deviceHash
) {
}
