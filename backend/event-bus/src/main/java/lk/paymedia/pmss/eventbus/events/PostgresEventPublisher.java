package lk.paymedia.pmss.eventbus.events;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.common.events.EventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Postgres-backed {@link EventPublisher} that writes events into the
 * {@code events_outbox} table (reliable outbox pattern).
 *
 * <p>This is the default transport for PMSS single-tenant deployments.
 * The publish call participates in the caller's transaction when one
 * exists, so the event insert is atomic with the business-state write
 * that triggered it. When the caller has no transaction, we open one
 * ({@code REQUIRED}) so the insert is still durable before the method
 * returns.
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "postgres", matchIfMissing = true)
public class PostgresEventPublisher implements EventPublisher {

    private static final Logger log = LoggerFactory.getLogger(PostgresEventPublisher.class);

    private final EventsOutboxRepository repository;
    private final ObjectMapper objectMapper;

    public PostgresEventPublisher(EventsOutboxRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRED)
    public void publish(String topic, String partitionKey, Object payload) {
        String json;
        try {
            json = objectMapper.writeValueAsString(payload);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException(
                    "Failed to serialize event payload for topic " + topic, e);
        }

        EventsOutboxEntity row = new EventsOutboxEntity(topic, partitionKey, json);
        repository.save(row);

        log.debug("Queued event to outbox: topic={}, key={}, id={}",
                topic, partitionKey, row.getId());
    }
}
