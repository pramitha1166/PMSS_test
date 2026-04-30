package lk.paymedia.pmss.attestation.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for verifying an Apple App Attest assertion.
 *
 * @param assertion      Base64-encoded assertion data from the client
 * @param clientDataHash SHA-256 hash of the client data being asserted (Base64-encoded)
 * @param keyId          the key identifier used for the assertion
 */
public record AppAttestAssertRequest(

        @NotBlank(message = "assertion is required")
        String assertion,

        @NotBlank(message = "clientDataHash is required")
        String clientDataHash,

        @NotBlank(message = "keyId is required")
        String keyId
) {
}
