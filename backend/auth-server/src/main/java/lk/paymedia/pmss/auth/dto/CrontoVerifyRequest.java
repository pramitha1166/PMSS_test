package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request to verify a Cronto response (decoded and signed by the client device).
 *
 * @param challengeId the challenge identifier returned when the Cronto QR was generated
 * @param response    the signed response from the client device
 */
public record CrontoVerifyRequest(
        @NotBlank(message = "challengeId is required")
        String challengeId,

        @NotBlank(message = "response is required")
        String response
) {
}
