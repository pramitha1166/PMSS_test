package lk.paymedia.pmss.eventbus.events;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Polls the {@code events_outbox} table and dispatches pending rows to
 * the shared {@link EventHandlerDispatcher}.
 *
 * <p>Uses {@code FOR UPDATE SKIP LOCKED} (via
 * {@link EventsOutboxRepository#lockNextBatch}) so that multiple replicas
 * of event-bus can poll concurrently without double-processing.
 *
 * <p>Delivery semantics: <b>at-least-once</b>. A row is only marked
 * {@code processed_at = NOW()} after the handler returns successfully,
 * inside the same transaction that holds the pessimistic lock. If the
 * process crashes mid-handler, the lock is released and another replica
 * will pick the row up on the next tick. Handlers must be idempotent.
 *
 * <p>Poison-message handling: a row that fails 5 times is marked as
 * processed with its final error stored in {@code last_error}; the row
 * then falls out of the pending set (visible in audit via the stored
 * error) and a WARN line is emitted so operators notice.
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "postgres", matchIfMissing = true)
public class PostgresEventConsumer {

    private static final Logger log = LoggerFactory.getLogger(PostgresEventConsumer.class);
    private static final int MAX_RETRIES = 5;

    private final EventsOutboxRepository repository;
    private final EventHandlerDispatcher dispatcher;
    private final ObjectMapper objectMapper;
    private final int batchSize;
    private final int retentionDays;

    public PostgresEventConsumer(
            EventsOutboxRepository repository,
            EventHandlerDispatcher dispatcher,
            ObjectMapper objectMapper,
            @Value("${pmss.events.batch-size:500}") int batchSize,
            @Value("${pmss.events.retention-days:7}") int retentionDays
    ) {
        this.repository = repository;
        this.dispatcher = dispatcher;
        this.objectMapper = objectMapper;
        this.batchSize = batchSize;
        this.retentionDays = retentionDays;
    }

    /**
     * Polls the outbox every 500ms. Each tick locks up to {@code batchSize}
     * rows and processes them sequentially.
     */
    @Scheduled(fixedDelayString = "${pmss.events.poll-interval-ms:500}")
    @Transactional
    public void poll() {
        List<EventsOutboxEntity> batch = repository.lockNextBatch(PageRequest.of(0, batchSize));
        if (batch.isEmpty()) {
            return;
        }
        log.debug("Processing outbox batch of {} rows", batch.size());
        for (EventsOutboxEntity row : batch) {
            processRow(row);
        }
    }

    /**
     * Process a single row. Called from within the polling transaction
     * so the state update is committed atomically.
     */
    void processRow(EventsOutboxEntity row) {
        try {
            JsonNode payload = objectMapper.readTree(row.getPayload());
            dispatcher.dispatch(row.getTopic(), payload);
            row.setProcessedAt(Instant.now());
            row.setLastError(null);
            repository.save(row);
        } catch (Exception e) {
            int nextCount = row.getErrorCount() + 1;
            row.setErrorCount(nextCount);
            row.setLastError(truncate(e.getMessage()));

            if (nextCount >= MAX_RETRIES) {
                log.warn("POISON MESSAGE: abandoning outbox row id={} topic={} after {} failures. last_error={}",
                        row.getId(), row.getTopic(), nextCount, e.getMessage(), e);
                // Mark processed to drop out of the pending set; last_error is preserved for audit.
                row.setProcessedAt(Instant.now());
            } else {
                log.warn("Failed to process outbox row id={} topic={} (attempt {}): {}",
                        row.getId(), row.getTopic(), nextCount, e.getMessage());
                // Leave processed_at = NULL so the row is retried on the next tick.
            }
            repository.save(row);
        }
    }

    /**
     * Nightly cleanup of processed rows older than the retention window.
     * Default 7 days; override with {@code PMSS_EVENTS_RETENTION_DAYS}.
     */
    @Scheduled(cron = "${pmss.events.cleanup-cron:0 0 3 * * *}")
    @Transactional
    public void cleanup() {
        Instant cutoff = Instant.now().minus(retentionDays, ChronoUnit.DAYS);
        int deleted = repository.deleteProcessedOlderThan(cutoff);
        if (deleted > 0) {
            log.info("Outbox cleanup: deleted {} processed rows older than {} days",
                    deleted, retentionDays);
        }
    }

    private static String truncate(String s) {
        if (s == null) {
            return null;
        }
        return s.length() > 2000 ? s.substring(0, 2000) : s;
    }
}
