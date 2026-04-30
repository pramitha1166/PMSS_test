package lk.paymedia.pmss.eventbus.kafka;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.eventbus.events.ThreatEventHandler;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

/**
 * Kafka consumer for threat events. Delegates to the shared
 * {@link ThreatEventHandler} so the same domain logic runs under both
 * Kafka and Postgres transports.
 *
 * <p>Only active when {@code pmss.events.transport=kafka}.
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "kafka")
public class EventConsumer {

    private static final Logger log = LoggerFactory.getLogger(EventConsumer.class);

    private final ThreatEventHandler threatEventHandler;

    public EventConsumer(ThreatEventHandler threatEventHandler) {
        this.threatEventHandler = threatEventHandler;
    }

    /**
     * Consumes threat events from the pmss.events.threat topic and
     * dispatches them to the shared threat handler.
     */
    @KafkaListener(
            topics = "${pmss.kafka.topics.threat:pmss.events.threat}",
            groupId = "pmss-threat-processor",
            containerFactory = "kafkaListenerContainerFactory"
    )
    public void consumeThreatEvent(
            ConsumerRecord<String, SecurityEventDTO> record,
            Acknowledgment acknowledgment
    ) {
        SecurityEventDTO event = record.value();
        try {
            threatEventHandler.handle(event);
            acknowledgment.acknowledge();
        } catch (Exception e) {
            log.error("Failed to process threat event {}: {}", event.eventId(), e.getMessage(), e);
            // Do not acknowledge; Kafka will redeliver after rebalance / restart.
        }
    }
}
