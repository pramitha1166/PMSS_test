package lk.paymedia.pmss.auth.dto;

import java.time.Instant;

/**
 * Response returned after generating a Cronto QR code for transaction signing.
 *
 * @param challengeId     the challenge identifier for subsequent verification
 * @param qrCodeBase64    Base64-encoded PNG image of the Cronto QR code
 * @param transactionHash SHA-256 hash of the bound transaction data
 * @param expiresAt       expiry timestamp for this challenge
 */
public record CrontoGenerateResponse(
        String challengeId,
        String qrCodeBase64,
        String transactionHash,
        Instant expiresAt
) {
}
