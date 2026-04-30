package lk.paymedia.pmss.eventbus.events;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Adds a partial index on {@code events_outbox(created_at) WHERE processed_at IS NULL}
 * when running against Postgres. The partial index keeps the consumer's
 * "SELECT ... WHERE processed_at IS NULL ORDER BY created_at LIMIT N"
 * query at O(log n) on the pending subset independent of the size of the
 * processed-history tail.
 *
 * <p>Hibernate's DDL cannot express a partial index, so we add it via
 * JDBC after Hibernate has created the table. H2 and other non-Postgres
 * databases are skipped (they get the full index from the @Index
 * annotation on the entity, which is sufficient for test scale).
 */
@Component
@ConditionalOnProperty(name = "pmss.events.transport", havingValue = "postgres", matchIfMissing = true)
public class OutboxSchemaInitializer {

    private static final Logger log = LoggerFactory.getLogger(OutboxSchemaInitializer.class);

    private final JdbcTemplate jdbcTemplate;

    public OutboxSchemaInitializer(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @PostConstruct
    public void ensurePartialIndex() {
        try {
            String dbProductName = jdbcTemplate.execute(
                    (java.sql.Connection c) -> c.getMetaData().getDatabaseProductName()
            );
            if (dbProductName != null && dbProductName.toLowerCase().contains("postgres")) {
                jdbcTemplate.execute(
                        "CREATE INDEX IF NOT EXISTS idx_events_outbox_unprocessed " +
                                "ON events_outbox (created_at) WHERE processed_at IS NULL"
                );
                log.info("Ensured partial index idx_events_outbox_unprocessed on events_outbox");
            } else {
                log.debug("Skipping partial-index creation on non-Postgres database: {}", dbProductName);
            }
        } catch (Exception e) {
            // Non-fatal: the full index from @Index still makes the query workable.
            log.warn("Failed to create partial index on events_outbox: {}", e.getMessage());
        }
    }
}
