package lk.paymedia.pmss.auth.dto;

import java.time.Instant;

/**
 * Generic authentication result returned by all verification endpoints.
 *
 * @param success     whether the authentication was successful
 * @param challengeId the challenge ID that was verified
 * @param message     a human-readable result message
 * @param timestamp   the time at which verification was performed
 */
public record AuthResult(
        boolean success,
        String challengeId,
        String message,
        Instant timestamp
) {

    /**
     * Creates a successful authentication result.
     */
    public static AuthResult success(String challengeId, String message) {
        return new AuthResult(true, challengeId, message, Instant.now());
    }

    /**
     * Creates a failed authentication result.
     */
    public static AuthResult failure(String challengeId, String message) {
        return new AuthResult(false, challengeId, message, Instant.now());
    }
}
