package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.attestation.config.AppleApiConfig.AppleProperties;
import lk.paymedia.pmss.attestation.model.DeviceCheckStateEntity;
import lk.paymedia.pmss.attestation.repository.DeviceCheckStateRepository;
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

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for DeviceCheckService covering token validation,
 * bit management, and JWT generation.
 */
@ExtendWith(MockitoExtension.class)
class DeviceCheckServiceTest {

    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_DEVICE_TOKEN = "test-device-token-abc123";

    @Mock
    private DeviceCheckStateRepository stateRepository;

    @Mock
    private WebClient appleWebClient;

    private DeviceCheckService deviceCheckService;

    @BeforeEach
    void setUp() {
        AppleProperties appleProperties = new AppleProperties(
                "TEAM123.com.example.testapp",
                "TEAM123",
                "KEY123",
                "/path/to/authkey.p8",
                "production",
                "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem",
                "https://api.devicecheck.apple.com/v1",
                5000,
                10000
        );
        ObjectMapper objectMapper = new ObjectMapper();
        deviceCheckService = new DeviceCheckService(
                stateRepository, appleWebClient, appleProperties, objectMapper
        );
    }

    @Nested
    @DisplayName("computeDeviceHash")
    class ComputeDeviceHashTests {

        @Test
        @DisplayName("should compute consistent SHA-256 hash")
        void shouldComputeConsistentHash() {
            String hash1 = deviceCheckService.computeDeviceHash(TEST_DEVICE_TOKEN);
            String hash2 = deviceCheckService.computeDeviceHash(TEST_DEVICE_TOKEN);

            assertNotNull(hash1);
            assertFalse(hash1.isBlank());
            assertEquals(64, hash1.length()); // SHA-256 hex string is 64 chars
            assertEquals(hash1, hash2);
        }

        @Test
        @DisplayName("should produce different hashes for different tokens")
        void shouldProduceDifferentHashes() {
            String hash1 = deviceCheckService.computeDeviceHash("token-1");
            String hash2 = deviceCheckService.computeDeviceHash("token-2");

            assertNotEquals(hash1, hash2);
        }

        @Test
        @DisplayName("should produce hex-encoded hash")
        void shouldProduceHexEncodedHash() {
            String hash = deviceCheckService.computeDeviceHash(TEST_DEVICE_TOKEN);

            assertTrue(hash.matches("[0-9a-f]{64}"));
        }
    }

    @Nested
    @DisplayName("queryBits")
    class QueryBitsTests {

        @Test
        @DisplayName("should return current bit state")
        void shouldReturnCurrentBitState() {
            String deviceHash = deviceCheckService.computeDeviceHash(TEST_DEVICE_TOKEN);

            DeviceCheckStateEntity state = DeviceCheckStateEntity.builder()
                    .id(UUID.randomUUID())
                    .deviceHash(deviceHash)
                    .appId(TEST_APP_ID)
                    .bit0(true)
                    .bit1(false)
                    .lastUpdated(Instant.now())
                    .build();

            when(stateRepository.findByDeviceHashAndAppId(deviceHash, TEST_APP_ID))
                    .thenReturn(Optional.of(state));

            Map<String, Object> result = deviceCheckService.queryBits(TEST_DEVICE_TOKEN, TEST_APP_ID);

            assertNotNull(result);
            assertEquals(deviceHash, result.get("deviceHash"));
            assertEquals(true, result.get("bit0"));
            assertEquals(false, result.get("bit1"));
        }

        @Test
        @DisplayName("should throw when state not found")
        void shouldThrowWhenStateNotFound() {
            String deviceHash = deviceCheckService.computeDeviceHash(TEST_DEVICE_TOKEN);

            when(stateRepository.findByDeviceHashAndAppId(deviceHash, TEST_APP_ID))
                    .thenReturn(Optional.empty());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    deviceCheckService.queryBits(TEST_DEVICE_TOKEN, TEST_APP_ID));

            assertEquals("DEVICE_CHECK_STATE_NOT_FOUND", exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("generateAppleJwt")
    class GenerateAppleJwtTests {

        @Test
        @DisplayName("should throw when auth key path is not configured")
        void shouldThrowWhenAuthKeyNotConfigured() {
            AppleProperties noKeyProps = new AppleProperties(
                    "TEAM123.com.example.testapp",
                    "TEAM123",
                    "KEY123",
                    "",
                    "production",
                    null,
                    "https://api.devicecheck.apple.com/v1",
                    5000,
                    10000
            );
            DeviceCheckService serviceNoKey = new DeviceCheckService(
                    stateRepository, appleWebClient, noKeyProps, new ObjectMapper()
            );

            PMSSException exception = assertThrows(PMSSException.class,
                    serviceNoKey::generateAppleJwt);

            assertEquals("DEVICE_CHECK_CONFIG_ERROR", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when team ID is missing")
        void shouldThrowWhenTeamIdMissing() {
            AppleProperties noTeamProps = new AppleProperties(
                    "TEAM123.com.example.testapp",
                    "",
                    "KEY123",
                    "/path/to/key.p8",
                    "production",
                    null,
                    "https://api.devicecheck.apple.com/v1",
                    5000,
                    10000
            );
            DeviceCheckService serviceNoTeam = new DeviceCheckService(
                    stateRepository, appleWebClient, noTeamProps, new ObjectMapper()
            );

            PMSSException exception = assertThrows(PMSSException.class,
                    serviceNoTeam::generateAppleJwt);

            assertEquals("DEVICE_CHECK_CONFIG_ERROR", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when auth key file does not exist")
        void shouldThrowWhenKeyFileNotFound() {
            // The service configured in setUp has a non-existent path
            PMSSException exception = assertThrows(PMSSException.class,
                    () -> deviceCheckService.generateAppleJwt());

            assertEquals("DEVICE_CHECK_KEY_ERROR", exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("updateBits")
    class UpdateBitsTests {

        @Test
        @DisplayName("should throw when Apple API call fails during updateBits")
        void shouldThrowWhenAppleApiFails() {
            // generateAppleJwt will fail because auth key path doesn't exist
            PMSSException exception = assertThrows(PMSSException.class, () ->
                    deviceCheckService.updateBits(TEST_DEVICE_TOKEN, TEST_APP_ID, true, false));

            // Will fail at JWT generation step
            assertNotNull(exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("validateDeviceToken")
    class ValidateDeviceTokenTests {

        @Test
        @DisplayName("should throw when Apple API call fails during validation")
        void shouldThrowWhenAppleApiFails() {
            // generateAppleJwt will fail because auth key path doesn't exist
            PMSSException exception = assertThrows(PMSSException.class, () ->
                    deviceCheckService.validateDeviceToken(
                            TEST_DEVICE_TOKEN, TEST_APP_ID, "txn-123"));

            // Will fail at JWT generation step
            assertNotNull(exception.getErrorCode());
        }
    }
}
