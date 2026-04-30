package lk.paymedia.pmss.auth.service;

import com.google.firebase.FirebaseApp;
import com.google.firebase.messaging.FirebaseMessaging;
import com.google.firebase.messaging.Message;
import com.google.firebase.messaging.Notification;
import lk.paymedia.pmss.auth.dto.PushChallengeResponse;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.model.PushTokenEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.auth.repository.PushTokenRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Service implementing push-based authentication challenge lifecycle.
 * Sends challenges via Firebase Cloud Messaging and verifies signed responses.
 */
@Service
public class PushAuthService {

    private static final Logger log = LoggerFactory.getLogger(PushAuthService.class);

    private static final int CHALLENGE_LENGTH = 32;

    private final AuthChallengeRepository challengeRepository;
    private final PushTokenRepository pushTokenRepository;
    private final SecureRandom secureRandom;

    @Value("${pmss.auth.push.challenge-expiry-seconds:120}")
    private int challengeExpirySeconds;

    @Value("${pmss.auth.hmac-key}")
    private String hmacKey;

    public PushAuthService(
            AuthChallengeRepository challengeRepository,
            PushTokenRepository pushTokenRepository
    ) {
        this.challengeRepository = challengeRepository;
        this.pushTokenRepository = pushTokenRepository;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Creates a push authentication challenge and sends it to all registered devices for the user.
     *
     * @param userId             the user identifier
     * @param appId              the application identifier
     * @param transactionDetails human-readable description of the operation
     * @param transactionHash    optional hash for transaction binding
     * @return the challenge response with ID and expiry
     */
    @Transactional
    public PushChallengeResponse sendPushChallenge(
            String userId,
            String appId,
            String transactionDetails,
            String transactionHash
    ) {
        log.debug("Sending push challenge for user: {}", userId);

        List<PushTokenEntity> tokens = pushTokenRepository.findByUserId(userId);
        if (tokens.isEmpty()) {
            throw new PMSSException("PUSH_NO_DEVICE",
                    "No registered push devices found for user: " + userId);
        }

        byte[] challengeBytes = new byte[CHALLENGE_LENGTH];
        secureRandom.nextBytes(challengeBytes);
        String challengeId = UUID.randomUUID().toString();

        Instant expiresAt = Instant.now().plusSeconds(challengeExpirySeconds);

        // Persist the challenge
        AuthChallengeEntity challengeEntity = AuthChallengeEntity.builder()
                .challengeId(challengeId)
                .userId(userId)
                .appId(appId)
                .type(AuthChallengeEntity.ChallengeType.PUSH)
                .challenge(challengeBytes)
                .transactionHash(transactionHash)
                .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                .expiresAt(expiresAt)
                .build();
        challengeRepository.save(challengeEntity);

        // Send push notification to all registered devices
        sendFirebaseNotifications(tokens, challengeId, transactionDetails);

        log.info("Push challenge sent for user: {} (challengeId: {})", userId, challengeId);

        return new PushChallengeResponse(
                challengeId,
                AuthChallengeEntity.ChallengeStatus.PENDING.name(),
                expiresAt
        );
    }

    /**
     * Verifies a push authentication response from the user's device.
     *
     * @param challengeId the challenge identifier
     * @param approved    whether the user approved the authentication
     * @param signature   HMAC signature of the challenge for non-repudiation
     * @return true if the response is valid and the user approved
     */
    @Transactional
    public boolean verifyPushResponse(String challengeId, boolean approved, String signature) {
        log.debug("Verifying push response for challenge: {}", challengeId);

        AuthChallengeEntity challengeEntity = challengeRepository
                .findByChallengeIdAndStatus(challengeId, AuthChallengeEntity.ChallengeStatus.PENDING)
                .orElseThrow(() -> new PMSSException("PUSH_CHALLENGE_NOT_FOUND",
                        "Challenge not found or already resolved: " + challengeId));

        if (challengeEntity.getExpiresAt().isBefore(Instant.now())) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.EXPIRED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("PUSH_CHALLENGE_EXPIRED", "Push challenge has expired");
        }

        // Verify the signature over the challenge bytes
        if (!verifySignature(challengeEntity.getChallenge(), signature)) {
            log.warn("Invalid signature for push challenge: {}", challengeId);
            throw new PMSSException("PUSH_INVALID_SIGNATURE",
                    "Invalid signature for push challenge response");
        }

        if (approved) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.APPROVED);
            log.info("Push authentication approved for user: {}", challengeEntity.getUserId());
        } else {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.DENIED);
            log.info("Push authentication denied for user: {}", challengeEntity.getUserId());
        }
        challengeRepository.save(challengeEntity);

        return approved;
    }

    /**
     * Updates or registers a device push token for a user.
     *
     * @param userId   the user identifier
     * @param deviceId the device identifier
     * @param token    the FCM or APNs token
     * @param platform the push platform ("FCM" or "APNS")
     */
    @Transactional
    public void updateDeviceToken(String userId, String deviceId, String token, String platform) {
        log.debug("Updating push token for user: {}, device: {}", userId, deviceId);

        PushTokenEntity entity = pushTokenRepository
                .findByUserIdAndDeviceId(userId, deviceId)
                .orElseGet(() -> PushTokenEntity.builder()
                        .userId(userId)
                        .deviceId(deviceId)
                        .build());

        entity.setToken(token);
        entity.setPlatform(platform);
        pushTokenRepository.save(entity);

        log.info("Push token updated for user: {}, device: {}", userId, deviceId);
    }

    private void sendFirebaseNotifications(
            List<PushTokenEntity> tokens,
            String challengeId,
            String transactionDetails
    ) {
        if (!isFirebaseInitialized()) {
            log.warn("Firebase not initialized; skipping push delivery for challenge: {}", challengeId);
            return;
        }

        for (PushTokenEntity tokenEntity : tokens) {
            try {
                Message message = Message.builder()
                        .setToken(tokenEntity.getToken())
                        .setNotification(Notification.builder()
                                .setTitle("Authentication Request")
                                .setBody(transactionDetails)
                                .build())
                        .putData("challengeId", challengeId)
                        .putData("type", "PMSS_PUSH_AUTH")
                        .putData("transactionDetails", transactionDetails)
                        .build();

                FirebaseMessaging.getInstance().sendAsync(message);
                log.debug("Push notification queued for device: {}", tokenEntity.getDeviceId());
            } catch (Exception e) {
                log.error("Failed to send push notification to device: {}",
                        tokenEntity.getDeviceId(), e);
            }
        }
    }

    private boolean isFirebaseInitialized() {
        try {
            return !FirebaseApp.getApps().isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

    private boolean verifySignature(byte[] challenge, String signature) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] expectedMac = mac.doFinal(challenge);
            String expectedSignature = HexFormat.of().formatHex(expectedMac);
            return expectedSignature.equalsIgnoreCase(signature);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new PMSSException("PUSH_SIGNATURE_ERROR",
                    "Failed to compute signature: " + e.getMessage(), e);
        }
    }
}
