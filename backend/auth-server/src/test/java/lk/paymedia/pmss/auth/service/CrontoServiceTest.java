package lk.paymedia.pmss.auth.service;

import lk.paymedia.pmss.auth.dto.CrontoGenerateResponse;
import lk.paymedia.pmss.auth.dto.TransactionData;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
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
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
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
 * Unit tests for CrontoService covering QR generation and verification.
 */
@ExtendWith(MockitoExtension.class)
class CrontoServiceTest {

    private static final String TEST_USER_ID = "user-123";
    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_HMAC_KEY = "test-hmac-key";

    @Mock
    private AuthChallengeRepository challengeRepository;

    private CrontoService crontoService;

    @BeforeEach
    void setUp() {
        crontoService = new CrontoService(challengeRepository);
        ReflectionTestUtils.setField(crontoService, "qrSize", 300);
        ReflectionTestUtils.setField(crontoService, "challengeExpirySeconds", 300);
        ReflectionTestUtils.setField(crontoService, "hmacKey", TEST_HMAC_KEY);
    }

    @Nested
    @DisplayName("generateCrontoQR")
    class GenerateCrontoQRTests {

        @Test
        @DisplayName("should generate a Cronto QR with valid challenge metadata")
        void shouldGenerateQrWithValidMetadata() {
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            TransactionData txData = new TransactionData(
                    "John Doe", new BigDecimal("100.00"), "USD", "TX-001");

            CrontoGenerateResponse response = crontoService.generateCrontoQR(
                    TEST_USER_ID, TEST_APP_ID, txData);

            assertNotNull(response);
            assertNotNull(response.challengeId());
            assertNotNull(response.qrCodeBase64());
            assertNotNull(response.transactionHash());
            assertNotNull(response.expiresAt());
            assertTrue(response.expiresAt().isAfter(Instant.now()));

            // Verify QR code is a valid Base64 string
            assertFalse(response.qrCodeBase64().isEmpty());
            assertNotNull(java.util.Base64.getDecoder().decode(response.qrCodeBase64()));
        }

        @Test
        @DisplayName("should persist the challenge entity")
        void shouldPersistChallenge() {
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            TransactionData txData = new TransactionData(
                    "Jane Smith", new BigDecimal("250.50"), "EUR", "TX-002");

            crontoService.generateCrontoQR(TEST_USER_ID, TEST_APP_ID, txData);

            ArgumentCaptor<AuthChallengeEntity> captor = ArgumentCaptor.forClass(AuthChallengeEntity.class);
            verify(challengeRepository).save(captor.capture());

            AuthChallengeEntity saved = captor.getValue();
            assertEquals(TEST_USER_ID, saved.getUserId());
            assertEquals(TEST_APP_ID, saved.getAppId());
            assertEquals(AuthChallengeEntity.ChallengeType.CRONTO, saved.getType());
            assertEquals(AuthChallengeEntity.ChallengeStatus.PENDING, saved.getStatus());
            assertNotNull(saved.getTransactionHash());
            assertNotNull(saved.getChallenge());
        }

        @Test
        @DisplayName("should produce deterministic transaction hashes for same data and nonce")
        void shouldProduceDeterministicHashes() {
            TransactionData txData = new TransactionData(
                    "Test Payee", new BigDecimal("50.00"), "LKR", "REF-123");

            String hash1 = crontoService.computeTransactionHash(txData, "nonce1");
            String hash2 = crontoService.computeTransactionHash(txData, "nonce1");
            String hash3 = crontoService.computeTransactionHash(txData, "nonce2");

            assertEquals(hash1, hash2, "Same data and nonce should produce same hash");
            assertFalse(hash1.equals(hash3), "Different nonces should produce different hashes");
        }
    }

    @Nested
    @DisplayName("verifyCrontoResponse")
    class VerifyCrontoResponseTests {

        @Test
        @DisplayName("should verify a valid HMAC response")
        void shouldVerifyValidResponse() throws Exception {
            byte[] challengeBytes = "test-challenge-data".getBytes(StandardCharsets.UTF_8);
            String validHmac = computeHmac(challengeBytes);

            AuthChallengeEntity challenge = AuthChallengeEntity.builder()
                    .challengeId("cronto-1")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.CRONTO)
                    .challenge(challengeBytes)
                    .transactionHash("somehash")
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().plusSeconds(300))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "cronto-1", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(challenge));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            boolean result = crontoService.verifyCrontoResponse("cronto-1", validHmac);

            assertTrue(result);
            assertEquals(AuthChallengeEntity.ChallengeStatus.APPROVED, challenge.getStatus());
        }

        @Test
        @DisplayName("should reject an invalid HMAC response")
        void shouldRejectInvalidResponse() {
            byte[] challengeBytes = "test-challenge-data".getBytes(StandardCharsets.UTF_8);

            AuthChallengeEntity challenge = AuthChallengeEntity.builder()
                    .challengeId("cronto-2")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.CRONTO)
                    .challenge(challengeBytes)
                    .transactionHash("somehash")
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().plusSeconds(300))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "cronto-2", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(challenge));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            boolean result = crontoService.verifyCrontoResponse("cronto-2", "invalid-hmac");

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
                    crontoService.verifyCrontoResponse("missing-id", "response"));

            assertEquals("CRONTO_CHALLENGE_NOT_FOUND", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when challenge has expired")
        void shouldThrowWhenExpired() {
            AuthChallengeEntity expired = AuthChallengeEntity.builder()
                    .challengeId("cronto-expired")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .challenge(new byte[32])
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().minusSeconds(60))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "cronto-expired", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(expired));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    crontoService.verifyCrontoResponse("cronto-expired", "response"));

            assertEquals("CRONTO_CHALLENGE_EXPIRED", exception.getErrorCode());
            assertEquals(AuthChallengeEntity.ChallengeStatus.EXPIRED, expired.getStatus());
        }
    }

    @Nested
    @DisplayName("computeTransactionHash")
    class ComputeTransactionHashTests {

        @Test
        @DisplayName("should compute a valid SHA-256 hash")
        void shouldComputeValidHash() {
            TransactionData txData = new TransactionData(
                    "Test Payee", new BigDecimal("100.00"), "USD", "REF-001");

            String hash = crontoService.computeTransactionHash(txData, "testnonce");

            assertNotNull(hash);
            assertEquals(64, hash.length()); // SHA-256 produces 32 bytes = 64 hex chars
        }

        @Test
        @DisplayName("should produce different hashes for different transaction data")
        void shouldProduceDifferentHashes() {
            TransactionData tx1 = new TransactionData(
                    "Payee A", new BigDecimal("100.00"), "USD", null);
            TransactionData tx2 = new TransactionData(
                    "Payee B", new BigDecimal("200.00"), "EUR", null);

            String hash1 = crontoService.computeTransactionHash(tx1, "nonce");
            String hash2 = crontoService.computeTransactionHash(tx2, "nonce");

            assertFalse(hash1.equals(hash2));
        }
    }

    private String computeHmac(byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(TEST_HMAC_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] result = mac.doFinal(data);
        return HexFormat.of().formatHex(result);
    }
}
