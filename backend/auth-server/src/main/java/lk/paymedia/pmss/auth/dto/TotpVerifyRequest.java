package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request to verify a TOTP or HOTP code submitted by a user.
 *
 * @param userId  the user identifier
 * @param appId   the application identifier
 * @param code    the one-time password code to verify
 * @param counter the HOTP counter value (only required for HOTP verification)
 */
public record TotpVerifyRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        @NotBlank(message = "code is required")
        @Size(min = 6, max = 8, message = "code must be between 6 and 8 digits")
        String code,

        Long counter
) {
}
