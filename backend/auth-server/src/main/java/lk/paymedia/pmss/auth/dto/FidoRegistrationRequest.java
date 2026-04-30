package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request to initiate FIDO2 registration or to verify a registration response.
 *
 * @param userId       the user identifier
 * @param appId        the application identifier
 * @param displayName  human-readable display name for the user
 */
public record FidoRegistrationRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        String displayName
) {
}
