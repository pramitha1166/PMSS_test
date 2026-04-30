package lk.paymedia.pmss.auth.dto;

import java.time.Instant;

/**
 * Response returned after sending a push authentication challenge.
 *
 * @param challengeId the challenge identifier for subsequent verification
 * @param status      current status of the challenge ("PENDING")
 * @param expiresAt   expiry timestamp for this challenge
 */
public record PushChallengeResponse(
        String challengeId,
        String status,
        Instant expiresAt
) {
}
