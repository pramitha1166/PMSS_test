package lk.paymedia.pmss.eventbus.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.exception.EventValidationException;
import lk.paymedia.pmss.common.exception.InvalidSignatureException;
import lk.paymedia.pmss.common.exception.PMSSException;
import lk.paymedia.pmss.eventbus.config.RateLimitConfig;
import lk.paymedia.pmss.eventbus.service.EventIngestionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST controller for ingesting security events from SDK clients.
 * Supports single event and batch ingestion with HMAC validation and rate limiting.
 */
// Explicit bean name avoids a collision with the identically-named
// class in lk.paymedia.pmss.console.controller when both live in the
// monolith classpath. Standalone mode is unaffected.
@RestController("eventBusEventIngestionController")
@RequestMapping("/api/v1/events")
public class EventIngestionController {

    private static final Logger log = LoggerFactory.getLogger(EventIngestionController.class);

    private final EventIngestionService eventIngestionService;
    private final RateLimitConfig rateLimitConfig;

    public EventIngestionController(
            EventIngestionService eventIngestionService,
            RateLimitConfig rateLimitConfig
    ) {
        this.eventIngestionService = eventIngestionService;
        this.rateLimitConfig = rateLimitConfig;
    }

    /**
     * POST /api/v1/events - Ingest a single security event.
     * Validates HMAC before accepting. Rate limited per appId.
     */
    @PostMapping
    public ResponseEntity<Map<String, Object>> ingestEvent(
            @Valid @RequestBody SecurityEventDTO event,
            Authentication authentication
    ) {
        log.debug("Received event: {} from app: {}", event.eventId(), event.appId());

        ResponseEntity<Map<String, Object>> binding = enforceTenantBinding(authentication, event.appId());
        if (binding != null) {
            return binding;
        }

        // Rate limiting check
        if (!rateLimitConfig.tryAcquire(event.appId())) {
            log.warn("Rate limit exceeded for app: {}", event.appId());
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of(
                            "error", "RATE_LIMIT_EXCEEDED",
                            "message", "Rate limit exceeded for app: " + event.appId(),
                            "limit", rateLimitConfig.getEventsPerMinute() + " events/minute"
                    ));
        }

        eventIngestionService.ingestEvent(event);

        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(Map.of(
                        "status", "accepted",
                        "event_id", event.eventId().toString()
                ));
    }

    /**
     * POST /api/v1/events/batch - Batch ingest security events (for offline queue flush).
     * Rate limited per appId based on the first event in the batch.
     */
    @PostMapping("/batch")
    public ResponseEntity<Map<String, Object>> ingestBatch(
            @Valid @RequestBody List<SecurityEventDTO> events,
            Authentication authentication
    ) {
        if (events == null || events.isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(Map.of(
                            "error", "EMPTY_BATCH",
                            "message", "Batch must contain at least one event"
                    ));
        }

        log.info("Received batch of {} events", events.size());

        // Rate limiting check based on the first event's appId
        String appId = events.getFirst().appId();

        // Tenant binding: every event in the batch must belong to the caller's app.
        for (SecurityEventDTO ev : events) {
            ResponseEntity<Map<String, Object>> binding = enforceTenantBinding(authentication, ev.appId());
            if (binding != null) {
                return binding;
            }
        }
        if (!rateLimitConfig.tryAcquire(appId)) {
            log.warn("Rate limit exceeded for app: {} (batch)", appId);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of(
                            "error", "RATE_LIMIT_EXCEEDED",
                            "message", "Rate limit exceeded for app: " + appId,
                            "limit", rateLimitConfig.getEventsPerMinute() + " events/minute"
                    ));
        }

        EventIngestionService.BatchResult result = eventIngestionService.ingestBatch(events);

        HttpStatus status = result.failureCount() == 0
                ? HttpStatus.ACCEPTED
                : HttpStatus.MULTI_STATUS;

        return ResponseEntity.status(status)
                .body(Map.of(
                        "status", result.failureCount() == 0 ? "accepted" : "partial",
                        "total", events.size(),
                        "success_count", result.successCount(),
                        "failure_count", result.failureCount(),
                        "errors", result.errors()
                ));
    }

    /**
     * Rejects the request when the JWT's {@code pmss.app_id} claim does
     * not match the event's {@code appId}. Returns {@code null} when the
     * binding is valid. Console admins (SCOPE_CONSOLE_ADMIN) bypass.
     */
    private ResponseEntity<Map<String, Object>> enforceTenantBinding(Authentication authentication, String eventAppId) {
        // Tenant binding is only enforced for JWT bearer clients. When the
        // caller authenticated via a non-JWT mechanism (mTLS, API key) or
        // when security is disabled (tests with permitAll()), there is no
        // JWT to compare against and we let the request through. The
        // SecurityFilterChain still guarantees SCOPE_SDK_CLIENT in
        // production.
        if (!(authentication instanceof JwtAuthenticationToken jwtAuth)) {
            return null;
        }

        boolean isAdmin = authentication.getAuthorities().stream()
                .anyMatch(a -> "SCOPE_CONSOLE_ADMIN".equals(a.getAuthority()));
        if (isAdmin) {
            return null;
        }
        Jwt jwt = jwtAuth.getToken();
        String tokenAppId = null;
        Object pmss = jwt.getClaim("pmss");
        if (pmss instanceof Map<?, ?> pmssMap) {
            Object v = pmssMap.get("app_id");
            tokenAppId = v == null ? null : v.toString();
        }
        if (tokenAppId == null) {
            tokenAppId = jwt.getClaimAsString("app_id");
        }

        if (tokenAppId == null || !tokenAppId.equals(eventAppId)) {
            log.warn("Tenant binding failed: token app_id={}, event app_id={}", tokenAppId, eventAppId);
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of(
                            "error", "TENANT_BINDING_FAILED",
                            "message", "JWT app_id does not match event app_id"
                    ));
        }
        return null;
    }

    /**
     * Exception handler for HMAC validation failures.
     */
    @ExceptionHandler(InvalidSignatureException.class)
    public ResponseEntity<Map<String, String>> handleInvalidSignature(InvalidSignatureException ex) {
        log.warn("HMAC validation failed: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of(
                        "error", ex.getErrorCode(),
                        "message", ex.getMessage()
                ));
    }

    /**
     * Exception handler for event validation failures.
     */
    @ExceptionHandler(EventValidationException.class)
    public ResponseEntity<Map<String, String>> handleEventValidation(EventValidationException ex) {
        log.warn("Event validation failed: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of(
                        "error", ex.getErrorCode(),
                        "message", ex.getMessage()
                ));
    }

    /**
     * Generic PMSS exception handler.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePMSSException(PMSSException ex) {
        log.error("PMSS error: {}", ex.getMessage(), ex);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of(
                        "error", ex.getErrorCode(),
                        "message", ex.getMessage()
                ));
    }
}
