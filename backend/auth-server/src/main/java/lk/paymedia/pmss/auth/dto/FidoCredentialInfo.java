package lk.paymedia.pmss.auth.dto;

import java.time.Instant;

/**
 * Summary of a registered FIDO credential, returned when listing user credentials.
 *
 * @param credentialIdBase64 Base64URL-encoded credential ID
 * @param attestationType    the attestation type (e.g. "none", "packed", "tpm")
 * @param transports         comma-separated transport hints
 * @param signCount          current signature counter value
 * @param createdAt          registration timestamp
 * @param lastUsedAt         last authentication timestamp (null if never used)
 * @param revoked            whether the credential has been revoked
 */
public record FidoCredentialInfo(
        String credentialIdBase64,
        String attestationType,
        String transports,
        long signCount,
        Instant createdAt,
        Instant lastUsedAt,
        boolean revoked
) {
}
