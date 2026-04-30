package lk.paymedia.pmss.eventbus.events;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * Reliable-outbox row for the Postgres-backed event queue.
 *
 * <p>The {@link #processedAt} column is NULL for pending rows and set to
 * the processing timestamp once a consumer successfully handles the row.
 * A partial index on {@code (created_at) WHERE processed_at IS NULL} is
 * defined in {@code OutboxSchemaInitializer} so that the consumer's
 * "find the next batch" query is O(log n) on the pending subset regardless
 * of total table size (the bulk of which is processed history).
 *
 * <p>Payload is stored as a JSON string (TEXT). On Postgres the column
 * type is {@code JSONB} via the schema migration; on H2 (tests) it is
 * CLOB. Hibernate handles both transparently because we serialize to a
 * String at the Java level.
 */
@Entity
@Table(
        name = "events_outbox",
        indexes = {
                @Index(name = "idx_events_outbox_created_at", columnList = "created_at")
        }
)
public class EventsOutboxEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "topic", nullable = false, length = 64)
    private String topic;

    @Column(name = "partition_key", length = 128)
    private String partitionKey;

    @Column(name = "payload", nullable = false, columnDefinition = "TEXT")
    private String payload;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "processed_at")
    private Instant processedAt;

    @Column(name = "error_count", nullable = false)
    private int errorCount;

    @Column(name = "last_error", columnDefinition = "TEXT")
    private String lastError;

    public EventsOutboxEntity() {
    }

    public EventsOutboxEntity(String topic, String partitionKey, String payload) {
        this.topic = topic;
        this.partitionKey = partitionKey;
        this.payload = payload;
        this.createdAt = Instant.now();
        this.errorCount = 0;
    }

    public Long getId() {
        return id;
    }

    public String getTopic() {
        return topic;
    }

    public String getPartitionKey() {
        return partitionKey;
    }

    public String getPayload() {
        return payload;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getProcessedAt() {
        return processedAt;
    }

    public void setProcessedAt(Instant processedAt) {
        this.processedAt = processedAt;
    }

    public int getErrorCount() {
        return errorCount;
    }

    public void setErrorCount(int errorCount) {
        this.errorCount = errorCount;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String lastError) {
        this.lastError = lastError;
    }
}
