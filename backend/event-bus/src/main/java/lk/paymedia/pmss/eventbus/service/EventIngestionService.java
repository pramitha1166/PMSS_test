package lk.paymedia.pmss.eventbus.service;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.events.EventPublisher;
import lk.paymedia.pmss.common.exception.EventValidationException;
import lk.paymedia.pmss.common.exception.InvalidSignatureException;
import lk.paymedia.pmss.common.security.HmacValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * Service responsible for ingesting, validating, and routing security events.
 * Validates HMAC signatures before handing events to the configured
 * {@link EventPublisher} (Kafka or Postgres outbox).
 */
@Service
public class EventIngestionService {

    private static final Logger log = LoggerFactory.getLogger(EventIngestionService.class);

    private final EventPublisher eventPublisher;
    private final EventRoutingService eventRoutingService;
    private final String hmacKey;
    private final boolean hmacEnforced;

    public EventIngestionService(
            EventPublisher eventPublisher,
            EventRoutingService eventRoutingService,
            @Value("${pmss.event-bus.hmac-key}") String hmacKey,
            @Value("${pmss.event-bus.hmac-enforced:true}") boolean hmacEnforced
    ) {
        this.eventPublisher = eventPublisher;
        this.eventRoutingService = eventRoutingService;
        this.hmacKey = hmacKey;
        this.hmacEnforced = hmacEnforced;
    }

    /**
     * Ingests a single security event after HMAC validation.
     *
     * @param event the security event to ingest
     * @throws InvalidSignatureException if the HMAC validation fails
     * @throws EventValidationException  if the event fails validation
     */
    public void ingestEvent(SecurityEventDTO event) {
        validateEvent(event);
        validateHmac(event);
        routeEvent(event);
    }

    /**
     * Ingests a batch of security events.
     * Validates each event individually and collects failures.
     *
     * @param events the list of security events to ingest
     * @return result containing counts of successful and failed ingestions
     */
    public BatchResult ingestBatch(List<SecurityEventDTO> events) {
        if (events == null || events.isEmpty()) {
            throw new EventValidationException("Batch must contain at least one event");
        }

        log.info("Processing batch of {} events", events.size());

        int successCount = 0;
        List<BatchError> errors = new ArrayList<>();

        for (int i = 0; i < events.size(); i++) {
            try {
                ingestEvent(events.get(i));
                successCount++;
            } catch (Exception e) {
                errors.add(new BatchError(i, events.get(i).eventId().toString(), e.getMessage()));
                log.warn("Failed to ingest event at index {}: {}", i, e.getMessage());
            }
        }

        log.info("Batch processing complete: {} succeeded, {} failed", successCount, errors.size());
        return new BatchResult(successCount, errors.size(), errors);
    }

    /**
     * Validates and routes an event to the configured transport.
     */
    private void routeEvent(SecurityEventDTO event) {
        String topic = eventRoutingService.resolveTopicForEvent(event);
        eventPublisher.publish(topic, event.appId(), event);
        log.debug("Routed event {} to topic {} (module: {})", event.eventId(), topic, event.module());
    }

    /**
     * Validates the HMAC signature on the event.
     */
    private void validateHmac(SecurityEventDTO event) {
        if (!HmacValidator.validateEventHmac(event, hmacKey)) {
            if (hmacEnforced) {
                throw new InvalidSignatureException(
                        "HMAC validation failed for event: " + event.eventId()
                );
            }
            log.warn("HMAC validation failed for event {} (soft mode)", event.eventId());
        }
    }

    /**
     * Performs basic validation on the event.
     */
    private void validateEvent(SecurityEventDTO event) {
        if (event == null) {
            throw new EventValidationException("Event must not be null");
        }
        if (event.eventId() == null) {
            throw new EventValidationException("Event ID must not be null");
        }
        if (event.appId() == null || event.appId().isBlank()) {
            throw new EventValidationException("App ID must not be blank");
        }
        if (event.module() == null) {
            throw new EventValidationException("Module must not be null");
        }
    }

    /**
     * Result of a batch ingestion operation.
     */
    public record BatchResult(int successCount, int failureCount, List<BatchError> errors) {
    }

    /**
     * Details about a single failed event in a batch.
     */
    public record BatchError(int index, String eventId, String reason) {
    }
}
