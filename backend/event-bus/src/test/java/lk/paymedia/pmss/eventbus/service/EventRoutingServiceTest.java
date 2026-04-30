package lk.paymedia.pmss.eventbus.service;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for EventRoutingService.
 */
class EventRoutingServiceTest {

    private static final String THREAT_TOPIC = "pmss.events.threat";
    private static final String AUTH_TOPIC = "pmss.events.auth";
    private static final String ATTESTATION_TOPIC = "pmss.events.attestation";
    private static final String BEHAVIOURAL_TOPIC = "pmss.events.behavioural";

    private EventRoutingService eventRoutingService;

    @BeforeEach
    void setUp() {
        eventRoutingService = new EventRoutingService(
                THREAT_TOPIC, AUTH_TOPIC, ATTESTATION_TOPIC, BEHAVIOURAL_TOPIC
        );
    }

    @Nested
    @DisplayName("resolveTopicForModule")
    class ResolveTopicTests {

        @Test
        @DisplayName("should route APPSHIELD to threat topic")
        void shouldRouteAppShieldToThreat() {
            assertEquals(THREAT_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.APPSHIELD));
        }

        @Test
        @DisplayName("should route OVERLAYSHIELD to threat topic")
        void shouldRouteOverlayShieldToThreat() {
            assertEquals(THREAT_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.OVERLAYSHIELD));
        }

        @Test
        @DisplayName("should route RATSHIELD to threat topic")
        void shouldRouteRATShieldToThreat() {
            assertEquals(THREAT_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.RATSHIELD));
        }

        @Test
        @DisplayName("should route AUTHSHIELD to auth topic")
        void shouldRouteAuthShieldToAuth() {
            assertEquals(AUTH_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.AUTHSHIELD));
        }

        @Test
        @DisplayName("should route DEVICESHIELD to attestation topic")
        void shouldRouteDeviceShieldToAttestation() {
            assertEquals(ATTESTATION_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.DEVICESHIELD));
        }

        @Test
        @DisplayName("should route CRYPTOSHIELD to attestation topic")
        void shouldRouteCryptoShieldToAttestation() {
            assertEquals(ATTESTATION_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.CRYPTOSHIELD));
        }

        @Test
        @DisplayName("should route BIOMETRICSHIELD to behavioural topic")
        void shouldRouteBiometricShieldToBehavioural() {
            assertEquals(BEHAVIOURAL_TOPIC, eventRoutingService.resolveTopicForModule(PMSSModule.BIOMETRICSHIELD));
        }

        @ParameterizedTest
        @EnumSource(PMSSModule.class)
        @DisplayName("should resolve a topic for every module")
        void shouldResolveTopicForEveryModule(PMSSModule module) {
            String topic = eventRoutingService.resolveTopicForModule(module);
            assertNotNull(topic);
            assertFalse(topic.isBlank());
        }
    }

    @Nested
    @DisplayName("resolveTopicForEvent")
    class ResolveTopicForEventTests {

        @Test
        @DisplayName("should route event based on its module")
        void shouldRouteEventBasedOnModule() {
            SecurityEventDTO event = createTestEvent(PMSSModule.RATSHIELD);
            assertEquals(THREAT_TOPIC, eventRoutingService.resolveTopicForEvent(event));
        }
    }

    @Nested
    @DisplayName("isThreatEvent")
    class IsThreatEventTests {

        @Test
        @DisplayName("should return true for APPSHIELD events")
        void shouldReturnTrueForAppShield() {
            assertTrue(eventRoutingService.isThreatEvent(createTestEvent(PMSSModule.APPSHIELD)));
        }

        @Test
        @DisplayName("should return true for OVERLAYSHIELD events")
        void shouldReturnTrueForOverlayShield() {
            assertTrue(eventRoutingService.isThreatEvent(createTestEvent(PMSSModule.OVERLAYSHIELD)));
        }

        @Test
        @DisplayName("should return true for RATSHIELD events")
        void shouldReturnTrueForRATShield() {
            assertTrue(eventRoutingService.isThreatEvent(createTestEvent(PMSSModule.RATSHIELD)));
        }

        @Test
        @DisplayName("should return false for AUTHSHIELD events")
        void shouldReturnFalseForAuthShield() {
            assertFalse(eventRoutingService.isThreatEvent(createTestEvent(PMSSModule.AUTHSHIELD)));
        }

        @Test
        @DisplayName("should return false for BIOMETRICSHIELD events")
        void shouldReturnFalseForBiometricShield() {
            assertFalse(eventRoutingService.isThreatEvent(createTestEvent(PMSSModule.BIOMETRICSHIELD)));
        }
    }

    private SecurityEventDTO createTestEvent(PMSSModule module) {
        return new SecurityEventDTO(
                UUID.randomUUID(),
                Instant.now(),
                1,
                "com.example.app",
                "device-hash",
                "session-hash",
                module,
                "TEST_THREAT",
                Severity.MEDIUM,
                PMSSAction.REPORT,
                "Android",
                "14",
                "1.0.0",
                null,
                50,
                "test-hmac"
        );
    }
}
