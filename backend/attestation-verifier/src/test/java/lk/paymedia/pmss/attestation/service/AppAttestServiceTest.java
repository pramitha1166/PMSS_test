package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.attestation.config.AppleApiConfig.AppleProperties;
import lk.paymedia.pmss.attestation.model.AppAttestCredentialEntity;
import lk.paymedia.pmss.attestation.repository.AppAttestCredentialRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for AppAttestService covering attestation verification,
 * assertion verification, and credential management.
 */
@ExtendWith(MockitoExtension.class)
class AppAttestServiceTest {

    private static final String TEST_APP_ID = "TEAM123.com.example.testapp";
    private static final String TEST_DEVICE_HASH = "abc123def456";
    private static final String TEST_KEY_ID = "test-key-id-123";

    @Mock
    private AppAttestCredentialRepository credentialRepository;

    private AppAttestService appAttestService;

    @BeforeEach
    void setUp() {
        AppleProperties appleProperties = new AppleProperties(
                TEST_APP_ID,
                "TEAM123",
                "KEY123",
                "/path/to/authkey.p8",
                "production",
                "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem",
                "https://api.devicecheck.apple.com/v1",
                5000,
                10000
        );
        ObjectMapper jsonMapper = new ObjectMapper();
        appAttestService = new AppAttestService(credentialRepository, appleProperties, jsonMapper);
    }

    @Nested
    @DisplayName("verifyAttestation")
    class VerifyAttestationTests {

        @Test
        @DisplayName("should throw on invalid CBOR attestation object")
        void shouldThrowOnInvalidCbor() {
            String invalidCbor = java.util.Base64.getEncoder().encodeToString(
                    "not-valid-cbor".getBytes());
            String clientDataHash = java.util.Base64.getEncoder().encodeToString(new byte[32]);

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    appAttestService.verifyAttestation(
                            invalidCbor, TEST_KEY_ID, TEST_APP_ID,
                            TEST_DEVICE_HASH, clientDataHash));

            assertEquals("APP_ATTEST_CBOR_ERROR", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw on invalid base64 input")
        void shouldThrowOnInvalidBase64() {
            assertThrows(Exception.class, () ->
                    appAttestService.verifyAttestation(
                            "not-valid-base64!!!", TEST_KEY_ID, TEST_APP_ID,
                            TEST_DEVICE_HASH, "also-invalid"));
        }
    }

    @Nested
    @DisplayName("verifyAssertion")
    class VerifyAssertionTests {

        @Test
        @DisplayName("should throw when credential not found for keyId")
        void shouldThrowWhenCredentialNotFound() {
            when(credentialRepository.findByKeyId("unknown-key"))
                    .thenReturn(Optional.empty());

            String assertionB64 = java.util.Base64.getEncoder().encodeToString(new byte[10]);
            String clientDataHashB64 = java.util.Base64.getEncoder().encodeToString(new byte[32]);

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    appAttestService.verifyAssertion(assertionB64, clientDataHashB64, "unknown-key"));

            assertEquals("APP_ATTEST_CREDENTIAL_NOT_FOUND", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw on invalid CBOR assertion")
        void shouldThrowOnInvalidCborAssertion() {
            AppAttestCredentialEntity credential = AppAttestCredentialEntity.builder()
                    .id(UUID.randomUUID())
                    .deviceHash(TEST_DEVICE_HASH)
                    .appId(TEST_APP_ID)
                    .publicKey(new byte[65])
                    .signCount(5)
                    .keyId(TEST_KEY_ID)
                    .attestationTimestamp(Instant.now())
                    .build();

            when(credentialRepository.findByKeyId(TEST_KEY_ID))
                    .thenReturn(Optional.of(credential));

            String invalidAssertion = java.util.Base64.getEncoder().encodeToString(
                    "not-valid-cbor".getBytes());
            String clientDataHashB64 = java.util.Base64.getEncoder().encodeToString(new byte[32]);

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    appAttestService.verifyAssertion(invalidAssertion, clientDataHashB64, TEST_KEY_ID));

            // May throw CBOR decode error or assertion invalid error
            assertNotNull(exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("extractNonceFromExtension")
    class ExtractNonceTests {

        @Test
        @DisplayName("should throw when extension value is too short")
        void shouldThrowWhenExtensionTooShort() {
            byte[] shortExtension = new byte[]{0x04, 0x01, 0x00};

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    appAttestService.extractNonceFromExtension(shortExtension));

            assertEquals("APP_ATTEST_NONCE_PARSE_ERROR", exception.getErrorCode());
        }

        @Test
        @DisplayName("should extract nonce from well-formed extension")
        void shouldExtractNonceFromWellFormedExtension() {
            // Construct a minimal ASN.1 structure containing a 32-byte nonce
            byte[] nonce = new byte[32];
            for (int i = 0; i < 32; i++) {
                nonce[i] = (byte) i;
            }

            // Build: OCTET_STRING(SEQUENCE(CONTEXT[1](OCTET_STRING(nonce))))
            // Simplified: 04 LEN ... 04 20 <32 bytes>
            byte[] extension = new byte[38]; // 04 24 04 20 + 32 bytes
            extension[0] = 0x04; // OCTET STRING tag
            extension[1] = 0x24; // length 36
            extension[2] = 0x30; // SEQUENCE tag
            extension[3] = 0x22; // length 34
            extension[4] = 0x04; // OCTET STRING tag
            extension[5] = 0x20; // length 32
            System.arraycopy(nonce, 0, extension, 6, 32);

            byte[] extracted = appAttestService.extractNonceFromExtension(extension);

            assertNotNull(extracted);
            assertEquals(32, extracted.length);
            for (int i = 0; i < 32; i++) {
                assertEquals(nonce[i], extracted[i]);
            }
        }
    }

    @Nested
    @DisplayName("calculateAttestationTrustScore")
    class TrustScoreTests {

        @Test
        @DisplayName("should return high trust score for App Attest")
        void shouldReturnHighTrustScore() {
            int score = appAttestService.calculateAttestationTrustScore();
            assertEquals(80, score);
        }
    }
}
