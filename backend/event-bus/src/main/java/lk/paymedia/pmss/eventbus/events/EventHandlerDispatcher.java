package lk.paymedia.pmss.eventbus.events;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Routes an event (identified by logical topic) to the correct domain handler.
 *
 * <p>Shared between the Kafka and Postgres consumers.
 */
@Component
public class EventHandlerDispatcher {

    private static final Logger log = LoggerFactory.getLogger(EventHandlerDispatcher.class);

    private final ThreatEventHandler threatEventHandler;
    private final ObjectMapper objectMapper;
    private final String threatTopic;
    private final String authTopic;
    private final String attestationTopic;
    private final String behaviouralTopic;

    public EventHandlerDispatcher(
            ThreatEventHandler threatEventHandler,
            ObjectMapper objectMapper,
            @Value("${pmss.kafka.topics.threat:pmss.events.threat}") String threatTopic,
            @Value("${pmss.kafka.topics.auth:pmss.events.auth}") String authTopic,
            @Value("${pmss.kafka.topics.attestation:pmss.events.attestation}") String attestationTopic,
            @Value("${pmss.kafka.topics.behavioural:pmss.events.behavioural}") String behaviouralTopic
    ) {
        this.threatEventHandler = threatEventHandler;
        this.objectMapper = objectMapper;
        this.threatTopic = threatTopic;
        this.authTopic = authTopic;
        this.attestationTopic = attestationTopic;
        this.behaviouralTopic = behaviouralTopic;
    }

    /**
     * Dispatches a {@link SecurityEventDTO} to the handler registered for
     * the given logical topic.
     */
    public void dispatch(String topic, SecurityEventDTO event) {
        if (threatTopic.equals(topic)) {
            threatEventHandler.handle(event);
        } else if (authTopic.equals(topic)
                || attestationTopic.equals(topic)
                || behaviouralTopic.equals(topic)) {
            // Not yet wired to a domain handler. Log so the event is
            // observable, but treat as processed.
            log.debug("Event {} on topic {} has no domain handler yet",
                    event.eventId(), topic);
        } else {
            log.warn("Dropping event {} on unknown topic {}",
                    event.eventId(), topic);
        }
    }

    /**
     * Dispatches a JSONB payload pulled out of the Postgres outbox.
     */
    public void dispatch(String topic, JsonNode payload) {
        SecurityEventDTO event;
        try {
            event = objectMapper.treeToValue(payload, SecurityEventDTO.class);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(
                    "Failed to deserialize outbox payload for topic " + topic, e);
        }
        // Handler exceptions propagate unchanged so PostgresEventConsumer's
        // retry / poison-message logic sees the real cause.
        dispatch(topic, event);
    }
}
