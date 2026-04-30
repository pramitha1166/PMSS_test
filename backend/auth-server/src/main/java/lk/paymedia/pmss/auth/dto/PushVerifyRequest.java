package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

/**
 * Request to verify a push authentication response from a user's device.
 *
 * @param challengeId the challenge identifier returned when the push was sent
 * @param approved    whether the user approved or denied the authentication
 * @param signature   cryptographic signature over the challenge (for non-repudiation)
 */
public record PushVerifyRequest(
        @NotBlank(message = "challengeId is required")
        String challengeId,

        @NotNull(message = "approved is required")
        Boolean approved,

        @NotBlank(message = "signature is required")
        String signature
) {
}
