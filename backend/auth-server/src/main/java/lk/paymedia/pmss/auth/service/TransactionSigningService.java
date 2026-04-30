package lk.paymedia.pmss.auth.service;

import lk.paymedia.pmss.auth.dto.TransactionData;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Service for creating and verifying transaction signing challenges.
 * Implements dynamic linking by embedding a transaction hash in the FIDO challenge,
 * ensuring what-you-see-is-what-you-sign (WYSIWYS) semantics.
 */
@Service
public class TransactionSigningService {

    private static final Logger log = LoggerFactory.getLogger(TransactionSigningService.class);

    private static final int CHALLENGE_LENGTH = 32;
    private static final long CHALLENGE_EXPIRY_SECONDS = 300;

    private final AuthChallengeRepository challengeRepository;
    private final FidoService fidoService;
    private final SecureRandom secureRandom;

    public TransactionSigningService(
            AuthChallengeRepository challengeRepository,
            FidoService fidoService
    ) {
        this.challengeRepository = challengeRepository;
        this.fidoService = fidoService;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Creates a signing challenge that embeds a hash of the transaction data.
     * The challenge bytes include the transaction hash so that a FIDO assertion
     * over this challenge cryptographically binds the signature to the transaction.
     *
     * @param userId          the user identifier
     * @param appId           the application identifier
     * @param transactionData the transaction to sign
     * @return a signing challenge ID and the transaction hash
     */
    @Transactional
    public SigningChallenge createSigningChallenge(String userId, String appId, TransactionData transactionData) {
        log.debug("Creating transaction signing challenge for user: {}", userId);

        String transactionHash = computeTransactionHash(transactionData);

        // Build challenge bytes as: random_bytes || SHA-256(transactionData)
        byte[] randomPart = new byte[CHALLENGE_LENGTH];
        secureRandom.nextBytes(randomPart);
        byte[] hashBytes = hexToBytes(transactionHash);

        byte[] challengeBytes = new byte[randomPart.length + hashBytes.length];
        System.arraycopy(randomPart, 0, challengeBytes, 0, randomPart.length);
        System.arraycopy(hashBytes, 0, challengeBytes, randomPart.length, hashBytes.length);

        String challengeId = UUID.randomUUID().toString();

        AuthChallengeEntity entity = AuthChallengeEntity.builder()
                .challengeId(challengeId)
                .userId(userId)
                .appId(appId)
                .type(AuthChallengeEntity.ChallengeType.FIDO)
                .challenge(challengeBytes)
                .transactionHash(transactionHash)
                .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                .expiresAt(Instant.now().plusSeconds(CHALLENGE_EXPIRY_SECONDS))
                .build();
        challengeRepository.save(entity);

        log.info("Transaction signing challenge created for user: {} (challengeId: {})", userId, challengeId);

        return new SigningChallenge(
                challengeId,
                Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes),
                transactionHash
        );
    }

    /**
     * Verifies a signed transaction by validating the FIDO assertion and checking
     * that the signed challenge contains the correct transaction hash.
     *
     * @param challengeId         the signing challenge ID
     * @param credentialIdB64     Base64URL-encoded credential ID
     * @param authenticatorDataB64 Base64URL-encoded authenticator data
     * @param clientDataJsonB64   Base64URL-encoded client data JSON
     * @param signatureB64        Base64URL-encoded assertion signature
     * @return true if the assertion is valid and binds to the correct transaction
     */
    @Transactional
    public boolean verifySignedTransaction(
            String challengeId,
            String credentialIdB64,
            String authenticatorDataB64,
            String clientDataJsonB64,
            String signatureB64
    ) {
        log.debug("Verifying signed transaction for challenge: {}", challengeId);

        AuthChallengeEntity challengeEntity = challengeRepository
                .findByChallengeIdAndStatus(challengeId, AuthChallengeEntity.ChallengeStatus.PENDING)
                .orElseThrow(() -> new PMSSException("TX_SIGNING_CHALLENGE_NOT_FOUND",
                        "Signing challenge not found or already used: " + challengeId));

        if (challengeEntity.getExpiresAt().isBefore(Instant.now())) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.EXPIRED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("TX_SIGNING_CHALLENGE_EXPIRED",
                    "Transaction signing challenge has expired");
        }

        // Verify that the challenge contains the expected transaction hash (dynamic linking)
        byte[] challengeBytes = challengeEntity.getChallenge();
        if (challengeBytes.length < CHALLENGE_LENGTH + 32) {
            throw new PMSSException("TX_SIGNING_INVALID_CHALLENGE",
                    "Challenge does not contain a valid transaction hash binding");
        }

        byte[] embeddedHash = new byte[32];
        System.arraycopy(challengeBytes, CHALLENGE_LENGTH, embeddedHash, 0, 32);
        String embeddedHashHex = HexFormat.of().formatHex(embeddedHash);

        if (!embeddedHashHex.equals(challengeEntity.getTransactionHash())) {
            throw new PMSSException("TX_SIGNING_HASH_MISMATCH",
                    "Embedded transaction hash does not match stored hash");
        }

        // Delegate the actual FIDO assertion verification
        boolean verified = fidoService.verifyAuthentication(
                challengeId,
                credentialIdB64,
                authenticatorDataB64,
                clientDataJsonB64,
                signatureB64
        );

        if (verified) {
            log.info("Transaction signing verified for challenge: {}", challengeId);
        } else {
            log.warn("Transaction signing failed for challenge: {}", challengeId);
        }

        return verified;
    }

    private String computeTransactionHash(TransactionData data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            String combined = data.payee()
                    + data.amount().toPlainString()
                    + data.currency()
                    + (data.reference() != null ? data.reference() : "");
            byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("TX_SIGNING_HASH_ERROR",
                    "Failed to compute transaction hash: " + e.getMessage(), e);
        }
    }

    private byte[] hexToBytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    /**
     * Result of creating a transaction signing challenge.
     *
     * @param challengeId     the challenge identifier
     * @param challengeBase64 Base64URL-encoded challenge bytes (includes embedded tx hash)
     * @param transactionHash hex-encoded SHA-256 hash of the transaction data
     */
    public record SigningChallenge(
            String challengeId,
            String challengeBase64,
            String transactionHash
    ) {
    }
}
