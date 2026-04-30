package lk.paymedia.pmss.attestation.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for verifying an Apple DeviceCheck token.
 *
 * @param deviceToken   the device token obtained from DCDevice on the client
 * @param appId         the application identifier
 * @param transactionId a unique transaction identifier for idempotency
 */
public record DeviceCheckVerifyRequest(

        @NotBlank(message = "deviceToken is required")
        String deviceToken,

        @NotBlank(message = "appId is required")
        String appId,

        @NotBlank(message = "transactionId is required")
        String transactionId
) {
}
