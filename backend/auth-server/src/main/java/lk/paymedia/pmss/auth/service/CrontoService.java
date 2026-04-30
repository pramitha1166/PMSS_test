package lk.paymedia.pmss.auth.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.datamatrix.DataMatrixWriter;
import lk.paymedia.pmss.auth.dto.CrontoGenerateResponse;
import lk.paymedia.pmss.auth.dto.TransactionData;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Service implementing Cronto-style QR code generation and verification
 * for transaction signing. Encodes transaction details into a data matrix
 * QR code that binds the transaction hash to a cryptographic challenge.
 */
@Service
public class CrontoService {

    private static final Logger log = LoggerFactory.getLogger(CrontoService.class);

    private static final int NONCE_LENGTH = 16;

    private final AuthChallengeRepository challengeRepository;
    private final SecureRandom secureRandom;

    @Value("${pmss.auth.cronto.qr-size:300}")
    private int qrSize;

    @Value("${pmss.auth.cronto.challenge-expiry-seconds:300}")
    private int challengeExpirySeconds;

    @Value("${pmss.auth.hmac-key}")
    private String hmacKey;

    public CrontoService(AuthChallengeRepository challengeRepository) {
        this.challengeRepository = challengeRepository;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Generates a Cronto QR code for transaction signing.
     * The QR encodes a cryptogram binding the transaction details (payee, amount,
     * currency) to a nonce, producing a data matrix that the client device scans
     * and signs.
     *
     * @param userId          the user identifier
     * @param appId           the application identifier
     * @param transactionData the transaction details to bind
     * @return the Cronto response with QR code image and challenge metadata
     */
    @Transactional
    public CrontoGenerateResponse generateCrontoQR(String userId, String appId, TransactionData transactionData) {
        log.debug("Generating Cronto QR for user: {}", userId);

        // Generate nonce and compute transaction hash
        byte[] nonce = generateNonce();
        String nonceHex = HexFormat.of().formatHex(nonce);
        String transactionHash = computeTransactionHash(transactionData, nonceHex);

        byte[] challengeBytes = buildCryptogram(transactionData, transactionHash, nonceHex);
        String challengeId = UUID.randomUUID().toString();

        Instant expiresAt = Instant.now().plusSeconds(challengeExpirySeconds);

        // Persist the challenge
        AuthChallengeEntity challengeEntity = AuthChallengeEntity.builder()
                .challengeId(challengeId)
                .userId(userId)
                .appId(appId)
                .type(AuthChallengeEntity.ChallengeType.CRONTO)
                .challenge(challengeBytes)
                .transactionHash(transactionHash)
                .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                .expiresAt(expiresAt)
                .build();
        challengeRepository.save(challengeEntity);

        // Generate data matrix QR code
        String qrContent = Base64.getEncoder().encodeToString(challengeBytes);
        String qrCodeBase64 = generateDataMatrixBase64(qrContent);

        log.info("Cronto QR generated for user: {} (challengeId: {})", userId, challengeId);

        return new CrontoGenerateResponse(
                challengeId,
                qrCodeBase64,
                transactionHash,
                expiresAt
        );
    }

    /**
     * Verifies a Cronto response from the client device.
     * Validates that the response is a valid HMAC of the stored challenge bytes.
     *
     * @param challengeId the challenge identifier
     * @param response    the signed response from the client
     * @return true if the response is valid
     */
    @Transactional
    public boolean verifyCrontoResponse(String challengeId, String response) {
        log.debug("Verifying Cronto response for challenge: {}", challengeId);

        AuthChallengeEntity challengeEntity = challengeRepository
                .findByChallengeIdAndStatus(challengeId, AuthChallengeEntity.ChallengeStatus.PENDING)
                .orElseThrow(() -> new PMSSException("CRONTO_CHALLENGE_NOT_FOUND",
                        "Challenge not found or already resolved: " + challengeId));

        if (challengeEntity.getExpiresAt().isBefore(Instant.now())) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.EXPIRED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("CRONTO_CHALLENGE_EXPIRED", "Cronto challenge has expired");
        }

        // Verify the response is a valid HMAC of the challenge
        boolean valid = verifyHmac(challengeEntity.getChallenge(), response);

        if (valid) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.APPROVED);
            log.info("Cronto verification successful for challenge: {}", challengeId);
        } else {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.DENIED);
            log.warn("Cronto verification failed for challenge: {}", challengeId);
        }
        challengeRepository.save(challengeEntity);

        return valid;
    }

    /**
     * Computes a SHA-256 hash of the transaction data bound to a nonce.
     * This implements transaction data binding as specified: SHA-256(payee + amount + currency + nonce).
     *
     * @param data  the transaction data
     * @param nonce the nonce hex string
     * @return hex-encoded SHA-256 hash
     */
    String computeTransactionHash(TransactionData data, String nonce) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            String combined = data.payee() + data.amount().toPlainString() + data.currency() + nonce;
            byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("CRONTO_HASH_ERROR",
                    "Failed to compute transaction hash: " + e.getMessage(), e);
        }
    }

    private byte[] buildCryptogram(TransactionData data, String transactionHash, String nonce) {
        // Build a structured cryptogram containing the transaction details and hash
        String cryptogram = String.join("|",
                transactionHash,
                data.payee(),
                data.amount().toPlainString(),
                data.currency(),
                data.reference() != null ? data.reference() : "",
                nonce
        );
        return cryptogram.getBytes(StandardCharsets.UTF_8);
    }

    private String generateDataMatrixBase64(String content) {
        try {
            DataMatrixWriter writer = new DataMatrixWriter();
            BitMatrix bitMatrix = writer.encode(content, BarcodeFormat.DATA_MATRIX, qrSize, qrSize);

            ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(bitMatrix, "PNG", outputStream);
            return Base64.getEncoder().encodeToString(outputStream.toByteArray());
        } catch (IOException e) {
            throw new PMSSException("CRONTO_QR_ERROR",
                    "Failed to generate Cronto QR code: " + e.getMessage(), e);
        }
    }

    private byte[] generateNonce() {
        byte[] nonce = new byte[NONCE_LENGTH];
        secureRandom.nextBytes(nonce);
        return nonce;
    }

    private boolean verifyHmac(byte[] challenge, String providedHmac) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] expectedMac = mac.doFinal(challenge);
            String expectedHmac = HexFormat.of().formatHex(expectedMac);
            return MessageDigest.isEqual(
                    expectedHmac.getBytes(StandardCharsets.UTF_8),
                    providedHmac.getBytes(StandardCharsets.UTF_8)
            );
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new PMSSException("CRONTO_HMAC_ERROR",
                    "Failed to verify HMAC: " + e.getMessage(), e);
        }
    }
}
