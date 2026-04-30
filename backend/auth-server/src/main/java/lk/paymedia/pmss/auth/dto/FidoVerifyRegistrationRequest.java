package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload sent by the client to verify a FIDO2 registration ceremony.
 * Contains the attestation response from the authenticator.
 *
 * @param challengeId          the server-side challenge ID from the options response
 * @param credentialId         Base64URL-encoded credential ID
 * @param attestationObject    Base64URL-encoded attestation object
 * @param clientDataJSON       Base64URL-encoded client data JSON
 * @param transports           comma-separated transport hints (e.g. "internal,usb")
 */
public record FidoVerifyRegistrationRequest(
        @NotBlank(message = "challengeId is required")
        String challengeId,

        @NotBlank(message = "credentialId is required")
        String credentialId,

        @NotBlank(message = "attestationObject is required")
        String attestationObject,

        @NotBlank(message = "clientDataJSON is required")
        String clientDataJSON,

        String transports
) {
}
