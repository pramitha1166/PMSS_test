package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request to initiate or complete a FIDO2 authentication ceremony.
 *
 * @param userId           the user identifier
 * @param appId            the application identifier
 * @param challengeId      the challenge ID (for verification step)
 * @param credentialId     Base64URL-encoded credential ID (for verification step)
 * @param authenticatorData Base64URL-encoded authenticator data (for verification step)
 * @param clientDataJSON   Base64URL-encoded client data JSON (for verification step)
 * @param signature        Base64URL-encoded assertion signature (for verification step)
 * @param userHandle       Base64URL-encoded user handle (for verification step)
 */
public record FidoAuthenticationRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        String challengeId,
        String credentialId,
        String authenticatorData,
        String clientDataJSON,
        String signature,
        String userHandle
) {
}
