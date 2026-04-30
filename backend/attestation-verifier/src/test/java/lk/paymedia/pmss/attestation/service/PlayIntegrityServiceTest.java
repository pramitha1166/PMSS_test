package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.attestation.config.GoogleApiConfig.GoogleProperties;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.AppIntegrity;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.DeviceIntegrity;
import lk.paymedia.pmss.attestation.model.PlayIntegrityVerdictEntity;
import lk.paymedia.pmss.attestation.repository.PlayIntegrityVerdictRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for PlayIntegrityService covering verdict parsing, nonce validation,
 * trust score calculation, and caching behavior.
 */
@ExtendWith(MockitoExtension.class)
class PlayIntegrityServiceTest {

    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_DEVICE_HASH = "abc123def456";
    private static final String TEST_NONCE = "test-nonce-12345";

    @Mock
    private PlayIntegrityVerdictRepository verdictRepository;

    @Mock
    private WebClient googleWebClient;

    private PlayIntegrityService playIntegrityService;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        GoogleProperties googleProperties = new GoogleProperties(
                "123456789",
                null,
                null,
                null,
                "https://playintegrity.googleapis.com/v1",
                60,
                5000,
                10000
        );
        playIntegrityService = new PlayIntegrityService(
                verdictRepository,
                googleWebClient,
                googleProperties,
                objectMapper
        );
    }

    @Nested
    @DisplayName("calculateTrustScoreImpact")
    class TrustScoreTests {

        @Test
        @DisplayName("should return maximum score for strong integrity with recognized app")
        void shouldReturnMaxScoreForStrongIntegrityWithRecognizedApp() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of("MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"),
                    true, true, true
            );
            AppIntegrity appIntegrity = new AppIntegrity(
                    "PLAY_RECOGNIZED", "com.example.app", List.of("SHA256"), "10"
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, appIntegrity);

            assertEquals(100, score);
        }

        @Test
        @DisplayName("should return high score for device integrity with recognized app")
        void shouldReturnHighScoreForDeviceIntegrity() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of("MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY"),
                    true, true, false
            );
            AppIntegrity appIntegrity = new AppIntegrity(
                    "PLAY_RECOGNIZED", "com.example.app", List.of("SHA256"), "10"
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, appIntegrity);

            assertEquals(80, score);
        }

        @Test
        @DisplayName("should return moderate score for basic integrity only")
        void shouldReturnModerateScoreForBasicIntegrity() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of("MEETS_BASIC_INTEGRITY"),
                    true, false, false
            );
            AppIntegrity appIntegrity = new AppIntegrity(
                    "PLAY_RECOGNIZED", "com.example.app", List.of("SHA256"), "10"
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, appIntegrity);

            assertEquals(45, score);
        }

        @Test
        @DisplayName("should return zero score for no integrity")
        void shouldReturnZeroForNoIntegrity() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of(),
                    false, false, false
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, null);

            assertEquals(0, score);
        }

        @Test
        @DisplayName("should reduce score for unrecognized app version")
        void shouldReduceScoreForUnrecognizedVersion() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of("MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"),
                    true, true, true
            );
            AppIntegrity appIntegrity = new AppIntegrity(
                    "UNRECOGNIZED_VERSION", "com.example.app", List.of(), "10"
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, appIntegrity);

            assertEquals(50, score);
        }

        @Test
        @DisplayName("should handle null app integrity")
        void shouldHandleNullAppIntegrity() {
            DeviceIntegrity deviceIntegrity = new DeviceIntegrity(
                    List.of("MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY"),
                    true, true, false
            );

            int score = playIntegrityService.calculateTrustScoreImpact(deviceIntegrity, null);

            assertEquals(30, score);
        }
    }

    @Nested
    @DisplayName("getVerdictsByDeviceHash")
    class GetVerdictsTests {

        @Test
        @DisplayName("should return verdicts for a device hash")
        void shouldReturnVerdictsForDevice() {
            PlayIntegrityVerdictEntity verdict = PlayIntegrityVerdictEntity.builder()
                    .id(UUID.randomUUID())
                    .deviceHash(TEST_DEVICE_HASH)
                    .appId(TEST_APP_ID)
                    .verdictJson("{}")
                    .deviceIntegrity("MEETS_DEVICE_INTEGRITY")
                    .verdictTimestamp(Instant.now())
                    .expiresAt(Instant.now().plusSeconds(3600))
                    .build();

            when(verdictRepository.findByDeviceHashOrderByVerdictTimestampDesc(TEST_DEVICE_HASH))
                    .thenReturn(List.of(verdict));

            List<PlayIntegrityVerdictEntity> results = playIntegrityService.getVerdictsByDeviceHash(TEST_DEVICE_HASH);

            assertNotNull(results);
            assertEquals(1, results.size());
            assertEquals(TEST_DEVICE_HASH, results.get(0).getDeviceHash());
            assertEquals("MEETS_DEVICE_INTEGRITY", results.get(0).getDeviceIntegrity());
        }

        @Test
        @DisplayName("should return empty list when no verdicts found")
        void shouldReturnEmptyListWhenNoVerdicts() {
            when(verdictRepository.findByDeviceHashOrderByVerdictTimestampDesc(TEST_DEVICE_HASH))
                    .thenReturn(List.of());

            List<PlayIntegrityVerdictEntity> results = playIntegrityService.getVerdictsByDeviceHash(TEST_DEVICE_HASH);

            assertNotNull(results);
            assertTrue(results.isEmpty());
        }
    }

    @Nested
    @DisplayName("verifyToken")
    class VerifyTokenTests {

        @Test
        @DisplayName("should throw when project number is not configured")
        void shouldThrowWhenProjectNumberNotConfigured() {
            GoogleProperties emptyProps = new GoogleProperties(
                    "", null, null, null,
                    "https://playintegrity.googleapis.com/v1",
                    60, 5000, 10000
            );
            PlayIntegrityService serviceWithEmptyConfig = new PlayIntegrityService(
                    verdictRepository, googleWebClient, emptyProps, objectMapper
            );

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    serviceWithEmptyConfig.verifyToken("token", "nonce", TEST_APP_ID, TEST_DEVICE_HASH));

            assertEquals("PLAY_INTEGRITY_CONFIG_ERROR", exception.getErrorCode());
        }

        @Test
        @DisplayName("should persist verdict entity on successful verification")
        void shouldPersistVerdictEntityOnSuccess() {
            // Build a mock verdict JSON with nonce
            String nonceHash;
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hash = digest.digest(TEST_NONCE.getBytes(StandardCharsets.UTF_8));
                nonceHash = Base64.getEncoder().encodeToString(hash);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }

            String verdictJson = """
                    {
                        "requestDetails": {"nonce": "%s"},
                        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
                        "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED", "packageName": "com.test"},
                        "accountDetails": {"appLicensingVerdict": "LICENSED"}
                    }
                    """.formatted(nonceHash);

            // Mock the WebClient call chain
            WebClient.RequestBodyUriSpec requestBodyUriSpec = mock(WebClient.RequestBodyUriSpec.class);
            WebClient.RequestBodySpec requestBodySpec = mock(WebClient.RequestBodySpec.class);
            WebClient.RequestHeadersSpec requestHeadersSpec = mock(WebClient.RequestHeadersSpec.class);
            WebClient.ResponseSpec responseSpec = mock(WebClient.ResponseSpec.class);

            when(googleWebClient.post()).thenReturn(requestBodyUriSpec);
            when(requestBodyUriSpec.uri(anyString(), anyString())).thenReturn(requestBodySpec);
            when(requestBodySpec.bodyValue(any())).thenReturn(requestHeadersSpec);
            when(requestHeadersSpec.retrieve()).thenReturn(responseSpec);
            when(responseSpec.bodyToMono(String.class)).thenReturn(Mono.just(verdictJson));
            when(verdictRepository.save(any(PlayIntegrityVerdictEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PlayIntegrityVerifyResponse response = playIntegrityService.verifyToken(
                    "test-integrity-token", TEST_NONCE, TEST_APP_ID, TEST_DEVICE_HASH);

            assertNotNull(response);
            assertEquals("MEETS_DEVICE_INTEGRITY", response.verdict());
            assertNotNull(response.deviceIntegrity());
            assertTrue(response.deviceIntegrity().meetsDeviceIntegrity());
            assertFalse(response.deviceIntegrity().meetsStrongIntegrity());

            ArgumentCaptor<PlayIntegrityVerdictEntity> captor =
                    ArgumentCaptor.forClass(PlayIntegrityVerdictEntity.class);
            verify(verdictRepository).save(captor.capture());
            PlayIntegrityVerdictEntity savedEntity = captor.getValue();
            assertEquals(TEST_DEVICE_HASH, savedEntity.getDeviceHash());
            assertEquals(TEST_APP_ID, savedEntity.getAppId());
            assertNotNull(savedEntity.getExpiresAt());
        }
    }
}
