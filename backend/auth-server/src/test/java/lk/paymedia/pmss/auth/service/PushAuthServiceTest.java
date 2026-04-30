package lk.paymedia.pmss.auth.service;

import lk.paymedia.pmss.auth.dto.PushChallengeResponse;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.model.PushTokenEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.auth.repository.PushTokenRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for PushAuthService covering push challenge lifecycle.
 */
@ExtendWith(MockitoExtension.class)
class PushAuthServiceTest {

    private static final String TEST_USER_ID = "user-123";
    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_HMAC_KEY = "test-hmac-key";
    private static final String TEST_DEVICE_ID = "device-abc";

    @Mock
    private AuthChallengeRepository challengeRepository;

    @Mock
    private PushTokenRepository pushTokenRepository;

    private PushAuthService pushAuthService;

    @BeforeEach
    void setUp() {
        pushAuthService = new PushAuthService(challengeRepository, pushTokenRepository);
        ReflectionTestUtils.setField(pushAuthService, "challengeExpirySeconds", 120);
        ReflectionTestUtils.setField(pushAuthService, "hmacKey", TEST_HMAC_KEY);
    }

    @Nested
    @DisplayName("sendPushChallenge")
    class SendPushChallengeTests {

        @Test
        @DisplayName("should create and persist a push challenge")
        void shouldCreateAndPersistChallenge() {
            PushTokenEntity token = PushTokenEntity.builder()
                    .userId(TEST_USER_ID)
                    .deviceId(TEST_DEVICE_ID)
                    .token("fcm-token-123")
                    .platform("FCM")
                    .build();

            when(pushTokenRepository.findByUserId(TEST_USER_ID))
                    .thenReturn(List.of(token));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PushChallengeResponse response = pushAuthService.sendPushChallenge(
                    TEST_USER_ID, TEST_APP_ID, "Login request", null);

            assertNotNull(response);
            assertNotNull(response.challengeId());
            assertEquals("PENDING", response.status());
            assertNotNull(response.expiresAt());
            assertTrue(response.expiresAt().isAfter(Instant.now()));

            ArgumentCaptor<AuthChallengeEntity> captor = ArgumentCaptor.forClass(AuthChallengeEntity.class);
            verify(challengeRepository).save(captor.capture());

            AuthChallengeEntity saved = captor.getValue();
            assertEquals(TEST_USER_ID, saved.getUserId());
            assertEquals(TEST_APP_ID, saved.getAppId());
            assertEquals(AuthChallengeEntity.ChallengeType.PUSH, saved.getType());
            assertEquals(AuthChallengeEntity.ChallengeStatus.PENDING, saved.getStatus());
        }

        @Test
        @DisplayName("should throw when user has no registered devices")
        void shouldThrowWhenNoDevices() {
            when(pushTokenRepository.findByUserId(TEST_USER_ID))
                    .thenReturn(List.of());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    pushAuthService.sendPushChallenge(
                            TEST_USER_ID, TEST_APP_ID, "Login request", null));

            assertEquals("PUSH_NO_DEVICE", exception.getErrorCode());
        }

        @Test
        @DisplayName("should include transaction hash when provided")
        void shouldIncludeTransactionHash() {
            PushTokenEntity token = PushTokenEntity.builder()
                    .userId(TEST_USER_ID)
                    .deviceId(TEST_DEVICE_ID)
                    .token("fcm-token-123")
                    .platform("FCM")
                    .build();

            when(pushTokenRepository.findByUserId(TEST_USER_ID))
                    .thenReturn(List.of(token));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            pushAuthService.sendPushChallenge(
                    TEST_USER_ID, TEST_APP_ID, "Transfer $100", "abc123hash");

            ArgumentCaptor<AuthChallengeEntity> captor = ArgumentCaptor.forClass(AuthChallengeEntity.class);
            verify(challengeRepository).save(captor.capture());

            assertEquals("abc123hash", captor.getValue().getTransactionHash());
        }
    }

    @Nested
    @DisplayName("verifyPushResponse")
    class VerifyPushResponseTests {

        @Test
        @DisplayName("should approve when signature is valid and user approves")
        void shouldApproveWithValidSignature() throws Exception {
            byte[] challengeBytes = new byte[]{1, 2, 3, 4, 5};
            String validSignature = computeHmac(challengeBytes);

            AuthChallengeEntity challenge = AuthChallengeEntity.builder()
                    .challengeId("challenge-1")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.PUSH)
                    .challenge(challengeBytes)
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().plusSeconds(120))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "challenge-1", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(challenge));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            boolean result = pushAuthService.verifyPushResponse("challenge-1", true, validSignature);

            assertTrue(result);
            assertEquals(AuthChallengeEntity.ChallengeStatus.APPROVED, challenge.getStatus());
        }

        @Test
        @DisplayName("should deny when user denies")
        void shouldDenyWhenUserDenies() throws Exception {
            byte[] challengeBytes = new byte[]{1, 2, 3, 4, 5};
            String validSignature = computeHmac(challengeBytes);

            AuthChallengeEntity challenge = AuthChallengeEntity.builder()
                    .challengeId("challenge-2")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.PUSH)
                    .challenge(challengeBytes)
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().plusSeconds(120))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "challenge-2", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(challenge));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            boolean result = pushAuthService.verifyPushResponse("challenge-2", false, validSignature);

            assertFalse(result);
            assertEquals(AuthChallengeEntity.ChallengeStatus.DENIED, challenge.getStatus());
        }

        @Test
        @DisplayName("should throw when challenge not found")
        void shouldThrowWhenChallengeNotFound() {
            when(challengeRepository.findByChallengeIdAndStatus(
                    "missing-id", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.empty());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    pushAuthService.verifyPushResponse("missing-id", true, "sig"));

            assertEquals("PUSH_CHALLENGE_NOT_FOUND", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when challenge has expired")
        void shouldThrowWhenExpired() {
            AuthChallengeEntity expired = AuthChallengeEntity.builder()
                    .challengeId("expired-push")
                    .userId(TEST_USER_ID)
                    .challenge(new byte[32])
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().minusSeconds(60))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "expired-push", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(expired));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    pushAuthService.verifyPushResponse("expired-push", true, "sig"));

            assertEquals("PUSH_CHALLENGE_EXPIRED", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when signature is invalid")
        void shouldThrowWhenInvalidSignature() {
            byte[] challengeBytes = new byte[]{1, 2, 3};

            AuthChallengeEntity challenge = AuthChallengeEntity.builder()
                    .challengeId("challenge-bad-sig")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .challenge(challengeBytes)
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().plusSeconds(120))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "challenge-bad-sig", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(challenge));

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    pushAuthService.verifyPushResponse("challenge-bad-sig", true, "invalid-sig"));

            assertEquals("PUSH_INVALID_SIGNATURE", exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("updateDeviceToken")
    class UpdateDeviceTokenTests {

        @Test
        @DisplayName("should create a new token entry when none exists")
        void shouldCreateNewToken() {
            when(pushTokenRepository.findByUserIdAndDeviceId(TEST_USER_ID, TEST_DEVICE_ID))
                    .thenReturn(Optional.empty());
            when(pushTokenRepository.save(any(PushTokenEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            pushAuthService.updateDeviceToken(TEST_USER_ID, TEST_DEVICE_ID, "new-token", "FCM");

            ArgumentCaptor<PushTokenEntity> captor = ArgumentCaptor.forClass(PushTokenEntity.class);
            verify(pushTokenRepository).save(captor.capture());

            PushTokenEntity saved = captor.getValue();
            assertEquals(TEST_USER_ID, saved.getUserId());
            assertEquals(TEST_DEVICE_ID, saved.getDeviceId());
            assertEquals("new-token", saved.getToken());
            assertEquals("FCM", saved.getPlatform());
        }

        @Test
        @DisplayName("should update an existing token entry")
        void shouldUpdateExistingToken() {
            PushTokenEntity existing = PushTokenEntity.builder()
                    .userId(TEST_USER_ID)
                    .deviceId(TEST_DEVICE_ID)
                    .token("old-token")
                    .platform("FCM")
                    .build();

            when(pushTokenRepository.findByUserIdAndDeviceId(TEST_USER_ID, TEST_DEVICE_ID))
                    .thenReturn(Optional.of(existing));
            when(pushTokenRepository.save(any(PushTokenEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            pushAuthService.updateDeviceToken(TEST_USER_ID, TEST_DEVICE_ID, "updated-token", "APNS");

            assertEquals("updated-token", existing.getToken());
            assertEquals("APNS", existing.getPlatform());
            verify(pushTokenRepository).save(existing);
        }
    }

    private String computeHmac(byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(TEST_HMAC_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] result = mac.doFinal(data);
        return HexFormat.of().formatHex(result);
    }
}
