package lk.paymedia.pmss.common.security;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import lk.paymedia.pmss.common.exception.InvalidSignatureException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for HmacValidator.
 */
class HmacValidatorTest {

    private static final String TEST_KEY = "test-secret-key-for-hmac-validation";
    private static final String DIFFERENT_KEY = "different-secret-key";

    @Nested
    @DisplayName("computeHmac")
    class ComputeHmacTests {

        @Test
        @DisplayName("should produce a consistent HMAC for the same input")
        void shouldProduceConsistentHmac() {
            String data = "test-data-payload";
            String hmac1 = HmacValidator.computeHmac(data, TEST_KEY);
            String hmac2 = HmacValidator.computeHmac(data, TEST_KEY);

            assertNotNull(hmac1);
            assertNotNull(hmac2);
            assertEquals(hmac1, hmac2, "HMAC should be deterministic for the same input");
        }

        @Test
        @DisplayName("should produce different HMACs for different data")
        void shouldProduceDifferentHmacsForDifferentData() {
            String hmac1 = HmacValidator.computeHmac("data-1", TEST_KEY);
            String hmac2 = HmacValidator.computeHmac("data-2", TEST_KEY);

            assertNotNull(hmac1);
            assertNotNull(hmac2);
            assertFalse(hmac1.equals(hmac2), "Different data should produce different HMACs");
        }

        @Test
        @DisplayName("should produce different HMACs for different keys")
        void shouldProduceDifferentHmacsForDifferentKeys() {
            String data = "same-data";
            String hmac1 = HmacValidator.computeHmac(data, TEST_KEY);
            String hmac2 = HmacValidator.computeHmac(data, DIFFERENT_KEY);

            assertNotNull(hmac1);
            assertNotNull(hmac2);
            assertFalse(hmac1.equals(hmac2), "Different keys should produce different HMACs");
        }

        @Test
        @DisplayName("should produce a 64-character hex string (SHA-256)")
        void shouldProduceCorrectLength() {
            String hmac = HmacValidator.computeHmac("test", TEST_KEY);
            assertNotNull(hmac);
            assertEquals(64, hmac.length(), "HMAC-SHA256 should produce a 64-character hex string");
        }

        @Test
        @DisplayName("should throw InvalidSignatureException for null data")
        void shouldThrowForNullData() {
            assertThrows(InvalidSignatureException.class,
                    () -> HmacValidator.computeHmac(null, TEST_KEY));
        }

        @Test
        @DisplayName("should throw InvalidSignatureException for null key")
        void shouldThrowForNullKey() {
            assertThrows(InvalidSignatureException.class,
                    () -> HmacValidator.computeHmac("data", null));
        }
    }

    @Nested
    @DisplayName("validateEventHmac")
    class ValidateEventHmacTests {

        @Test
        @DisplayName("should return true for a correctly signed event")
        void shouldReturnTrueForValidHmac() {
            SecurityEventDTO event = createTestEvent(TEST_KEY);
            assertTrue(HmacValidator.validateEventHmac(event, TEST_KEY));
        }

        @Test
        @DisplayName("should return false for an incorrectly signed event")
        void shouldReturnFalseForInvalidHmac() {
            SecurityEventDTO event = createTestEvent(TEST_KEY);
            assertFalse(HmacValidator.validateEventHmac(event, DIFFERENT_KEY));
        }

        @Test
        @DisplayName("should return false for a tampered event")
        void shouldReturnFalseForTamperedEvent() {
            SecurityEventDTO original = createTestEvent(TEST_KEY);

            // Create a tampered event with different appId but same HMAC
            SecurityEventDTO tampered = new SecurityEventDTO(
                    original.eventId(),
                    original.timestamp(),
                    original.schemaVersion(),
                    "tampered-app-id",
                    original.deviceHash(),
                    original.sessionHash(),
                    original.module(),
                    original.threatClass(),
                    original.severity(),
                    original.actionTaken(),
                    original.osPlatform(),
                    original.osVersion(),
                    original.sdkVersion(),
                    original.offenderPkg(),
                    original.riskScore(),
                    original.hmacSha256()
            );

            assertFalse(HmacValidator.validateEventHmac(tampered, TEST_KEY));
        }

        @Test
        @DisplayName("should return false for null event")
        void shouldReturnFalseForNullEvent() {
            assertFalse(HmacValidator.validateEventHmac(null, TEST_KEY));
        }

        @Test
        @DisplayName("should return false for null key")
        void shouldReturnFalseForNullKey() {
            SecurityEventDTO event = createTestEvent(TEST_KEY);
            assertFalse(HmacValidator.validateEventHmac(event, null));
        }

        @Test
        @DisplayName("should return false for blank key")
        void shouldReturnFalseForBlankKey() {
            SecurityEventDTO event = createTestEvent(TEST_KEY);
            assertFalse(HmacValidator.validateEventHmac(event, "   "));
        }

        @Test
        @DisplayName("should handle event with null offenderPkg")
        void shouldHandleNullOffenderPkg() {
            UUID eventId = UUID.randomUUID();
            Instant now = Instant.now();

            SecurityEventDTO eventWithoutOffender = new SecurityEventDTO(
                    eventId, now, 1, "test-app", "device-hash", "session-hash",
                    PMSSModule.APPSHIELD, "TAMPER_DETECTED", Severity.HIGH,
                    PMSSAction.BLOCK, "Android", "14", "1.0.0",
                    null, 85, ""
            );

            String payload = eventWithoutOffender.toHmacPayload();
            String hmac = HmacValidator.computeHmac(payload, TEST_KEY);

            SecurityEventDTO signedEvent = new SecurityEventDTO(
                    eventId, now, 1, "test-app", "device-hash", "session-hash",
                    PMSSModule.APPSHIELD, "TAMPER_DETECTED", Severity.HIGH,
                    PMSSAction.BLOCK, "Android", "14", "1.0.0",
                    null, 85, hmac
            );

            assertDoesNotThrow(() -> HmacValidator.validateEventHmac(signedEvent, TEST_KEY));
            assertTrue(HmacValidator.validateEventHmac(signedEvent, TEST_KEY));
        }
    }

    /**
     * Creates a test SecurityEventDTO with a valid HMAC signature.
     */
    private SecurityEventDTO createTestEvent(String key) {
        UUID eventId = UUID.randomUUID();
        Instant now = Instant.now();

        SecurityEventDTO unsigned = new SecurityEventDTO(
                eventId, now, 1, "com.example.app", "abc123", "sess456",
                PMSSModule.APPSHIELD, "TAMPER_DETECTED", Severity.HIGH,
                PMSSAction.BLOCK, "Android", "14", "1.0.0",
                "com.malware.app", 85, ""
        );

        String hmac = HmacValidator.computeHmac(unsigned.toHmacPayload(), key);

        return new SecurityEventDTO(
                eventId, now, 1, "com.example.app", "abc123", "sess456",
                PMSSModule.APPSHIELD, "TAMPER_DETECTED", Severity.HIGH,
                PMSSAction.BLOCK, "Android", "14", "1.0.0",
                "com.malware.app", 85, hmac
        );
    }
}
