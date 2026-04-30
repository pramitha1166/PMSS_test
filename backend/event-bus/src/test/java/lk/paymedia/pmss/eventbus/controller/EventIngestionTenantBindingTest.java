package lk.paymedia.pmss.eventbus.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import lk.paymedia.pmss.eventbus.config.RateLimitConfig;
import lk.paymedia.pmss.eventbus.service.EventIngestionService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Controller-level unit tests for the tenant-binding check in
 * {@link EventIngestionController}. Verifies that the JWT's
 * {@code pmss.app_id} claim must match the event body's
 * {@code appId} field.
 */
class EventIngestionTenantBindingTest {

    private EventIngestionController controller;
    private RateLimitConfig rateLimitConfig;
    private EventIngestionService ingestionService;

    @BeforeEach
    void setUp() {
        ingestionService = mock(EventIngestionService.class);
        rateLimitConfig = mock(RateLimitConfig.class);
        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(true);
        controller = new EventIngestionController(ingestionService, rateLimitConfig);

        // Sanity-check Jackson setup.
        new ObjectMapper().registerModule(new JavaTimeModule());
    }

    @Test
    void acceptsWhenJwtAppIdMatchesEventAppId() {
        SecurityEventDTO event = createEvent("app-123");
        Authentication auth = jwtAuth("app-123", "sdk.client");

        ResponseEntity<Map<String, Object>> response = controller.ingestEvent(event, auth);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
    }

    @Test
    void rejectsWhenJwtAppIdDiffersFromEventAppId() {
        SecurityEventDTO event = createEvent("app-123");
        Authentication auth = jwtAuth("app-different", "sdk.client");

        ResponseEntity<Map<String, Object>> response = controller.ingestEvent(event, auth);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(response.getBody()).containsEntry("error", "TENANT_BINDING_FAILED");
    }

    @Test
    void allowsConsoleAdminToSpoofAppId() {
        SecurityEventDTO event = createEvent("app-123");
        Authentication auth = jwtAuth("some-admin-app", "console.admin");

        ResponseEntity<Map<String, Object>> response = controller.ingestEvent(event, auth);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
    }

    @Test
    void batchRejectsWhenAnyEventDoesNotMatchJwt() {
        SecurityEventDTO ok = createEvent("app-123");
        SecurityEventDTO bad = createEvent("app-evil");
        Authentication auth = jwtAuth("app-123", "sdk.client");

        ResponseEntity<Map<String, Object>> response =
                controller.ingestBatch(List.of(ok, bad), auth);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    private Authentication jwtAuth(String appId, String scope) {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .issuer("pmss.paymedia.lk")
                .subject("sub")
                .issuedAt(Instant.now().minusSeconds(10))
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("pmss", Map.of("app_id", appId, "scope", scope))
                .build();
        String authority = "SCOPE_" + scope.toUpperCase().replace('.', '_');
        return new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority(authority)));
    }

    private SecurityEventDTO createEvent(String appId) {
        return new SecurityEventDTO(
                UUID.randomUUID(),
                Instant.now(),
                1,
                appId,
                "device-hash",
                "session-hash",
                PMSSModule.APPSHIELD,
                "TAMPER_DETECTED",
                Severity.HIGH,
                PMSSAction.BLOCK,
                "Android",
                "14",
                "1.0.0",
                null,
                50,
                "hmac-placeholder"
        );
    }
}
