package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request to send a push authentication challenge to a user's device.
 *
 * @param userId              the user identifier
 * @param appId               the application identifier
 * @param transactionDetails  human-readable description of the operation being authenticated
 * @param transactionHash     optional hash of the transaction data for binding
 */
public record PushChallengeRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "appId is required")
        String appId,

        @NotBlank(message = "transactionDetails is required")
        String transactionDetails,

        String transactionHash
) {
}
