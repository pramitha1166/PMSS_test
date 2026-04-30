package lk.paymedia.pmss.eventbus.events;

import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Business logic for processing a threat event.
 *
 * <p>Invoked by both {@link KafkaEventConsumer} and {@link PostgresEventConsumer}
 * so the transport choice does not leak into the domain logic.
 *
 * <p>Handlers MUST be idempotent: the Postgres consumer marks the outbox
 * row as processed in the same transaction as the handler call, and the
 * Kafka consumer may redeliver on ack failure. A retry that re-invokes
 * {@link #handle(SecurityEventDTO)} must not double-apply side effects.
 */
@Component
public class ThreatEventHandler {

    private static final Logger log = LoggerFactory.getLogger(ThreatEventHandler.class);

    /**
     * Process a threat event. Logs and (TODO) forwards high-severity events
     * to the alerting pipeline. Idempotent.
     */
    public void handle(SecurityEventDTO event) {
        log.info("Received threat event: id={}, module={}, severity={}, threatClass={}, appId={}",
                event.eventId(),
                event.module(),
                event.severity(),
                event.threatClass(),
                event.appId()
        );

        if (event.severity().isAtLeast(Severity.HIGH)) {
            log.warn("HIGH/CRITICAL threat detected: eventId={}, module={}, threatClass={}, " +
                            "appId={}, deviceHash={}, action={}",
                    event.eventId(),
                    event.module(),
                    event.threatClass(),
                    event.appId(),
                    event.deviceHash(),
                    event.actionTaken()
            );
            // TODO: Forward to alerting service (Slack, PagerDuty, etc.)
        }

        // TODO: Persist to time-series database for analytics
        // TODO: Update real-time dashboard metrics
    }
}
