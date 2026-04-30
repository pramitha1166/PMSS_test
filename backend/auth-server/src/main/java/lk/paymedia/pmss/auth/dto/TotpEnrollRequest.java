package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request to enroll a user for TOTP authentication.
 *
 * @param userId    the user identifier
 * @param appId     the application identifier
 * @param userEmail the user's email address (used in the provisioning URI)
 */
public record TotpEnrollRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        @NotBlank(message = "userEmail is required")
        String userEmail
) {
}
