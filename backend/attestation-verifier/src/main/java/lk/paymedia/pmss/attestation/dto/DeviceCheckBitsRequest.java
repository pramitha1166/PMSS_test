package lk.paymedia.pmss.attestation.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for updating the Apple DeviceCheck two-bit state.
 *
 * @param deviceToken the device token from DCDevice
 * @param bit0        fraud flag (true = flagged)
 * @param bit1        trusted flag (true = trusted)
 */
public record DeviceCheckBitsRequest(

        @NotBlank(message = "deviceToken is required")
        String deviceToken,

        boolean bit0,

        boolean bit1
) {
}
