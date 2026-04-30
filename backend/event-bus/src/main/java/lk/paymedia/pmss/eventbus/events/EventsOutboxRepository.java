package lk.paymedia.pmss.eventbus.events;

import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface EventsOutboxRepository extends JpaRepository<EventsOutboxEntity, Long> {

    /**
     * Pops the next batch of unprocessed rows using {@code FOR UPDATE SKIP LOCKED}
     * so that multiple consumer instances can safely poll in parallel.
     *
     * <p>On H2 the {@code skip locked} hint is ignored but pessimistic-write
     * still serializes the read, which is sufficient for single-JVM tests.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @QueryHints({
            @QueryHint(name = "jakarta.persistence.lock.timeout", value = "-2") // SKIP_LOCKED
    })
    @Query("SELECT e FROM EventsOutboxEntity e WHERE e.processedAt IS NULL ORDER BY e.createdAt ASC")
    List<EventsOutboxEntity> lockNextBatch(Pageable pageable);

    @Modifying
    @Query("DELETE FROM EventsOutboxEntity e WHERE e.processedAt IS NOT NULL AND e.processedAt < :cutoff")
    int deleteProcessedOlderThan(Instant cutoff);
}
