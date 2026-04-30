package lk.paymedia.pmss.eventbus.kafka;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.stereotype.Component;

import java.util.concurrent.CompletableFuture;

/**
 * Kafka producer for sending security events to the appropriate topics.
 * Uses appId as the partition key to ensure events from the same app
 * are processed in order within a partition.
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "kafka")
public class EventProducer {

    private static final Logger log = LoggerFactory.getLogger(EventProducer.class);

    private final KafkaTemplate<String, SecurityEventDTO> kafkaTemplate;

    public EventProducer(KafkaTemplate<String, SecurityEventDTO> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    /**
     * Sends a security event to the specified Kafka topic using appId as the partition key.
     *
     * @param topic the target Kafka topic
     * @param key   the partition key (typically appId)
     * @param event the security event to send
     */
    public void sendEvent(String topic, String key, SecurityEventDTO event) {
        log.debug("Sending event {} to topic {} with key {}", event.eventId(), topic, key);

        CompletableFuture<SendResult<String, SecurityEventDTO>> future =
                kafkaTemplate.send(topic, key, event);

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
