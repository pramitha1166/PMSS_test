package lk.paymedia.pmss.eventbus.events;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.events.EventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.stereotype.Component;

import java.util.concurrent.CompletableFuture;

/**
 * Kafka-backed {@link EventPublisher}. Only active when
 * {@code pmss.events.transport=kafka}.
 *
 * <p>Delegates to {@link KafkaTemplate}. The legacy {@code EventProducer}
 * class is still present for backwards compatibility with any consumer
 * code that injects it directly; both wrap the same {@code KafkaTemplate}.
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "kafka")
public class KafkaEventPublisher implements EventPublisher {

    private static final Logger log = LoggerFactory.getLogger(KafkaEventPublisher.class);

    private final KafkaTemplate<String, SecurityEventDTO> kafkaTemplate;

    public KafkaEventPublisher(KafkaTemplate<String, SecurityEventDTO> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    @Override
    public void publish(String topic, String partitionKey, Object payload) {
        if (!(payload instanceof SecurityEventDTO event)) {
            throw new IllegalArgumentException(
                    "KafkaEventPublisher only supports SecurityEventDTO payloads, got: "
                            + (payload == null ? "null" : payload.getClass().getName()));
        }
        log.debug("Sending event {} to topic {} with key {}", event.eventId(), topic, partitionKey);

        CompletableFuture<SendResult<String, SecurityEventDTO>> future =
                kafkaTemplate.send(topic, partitionKey, event);

        future.whenComplete((result, throwable) -> {
            if (throwable != null) {
                log.error("Failed to send event {} to topic {}: {}",
                        event.eventId(), topic, throwable.getMessage(), throwable);
            } else {
                log.debug("Event {} sent to topic {} partition {} offset {}",
                        event.eventId(),
                        result.getRecordMetadata().topic(),
                        result.getRecordMetadata().partition(),
                        result.getRecordMetadata().offset());
            }
        });
    }
}
