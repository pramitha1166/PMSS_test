package lk.paymedia.pmss.auth.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

/**
 * Request to generate a Cronto QR code for transaction signing.
 *
 * @param userId          the user identifier
 * @param appId           the application identifier
 * @param transactionData the transaction details to be encoded in the QR code
 */
public record CrontoGenerateRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        @NotNull(message = "transactionData is required")
        @Valid
        TransactionData transactionData
) {
}
