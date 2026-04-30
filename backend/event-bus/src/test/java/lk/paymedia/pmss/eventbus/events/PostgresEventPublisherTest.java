package lk.paymedia.pmss.eventbus.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Publishes 10 events through {@link PostgresEventPublisher} and asserts
 * that 10 rows land in {@code events_outbox}.
 */
@DataJpaTest
@Import({PostgresEventPublisherTest.TestConfig.class})
class PostgresEventPublisherTest {

    @Autowired
    EventsOutboxRepository repository;

    @Autowired
    PostgresEventPublisher publisher;

    @Test
    void publishingTenEventsPersistsTenOutboxRows() {
        for (int i = 0; i < 10; i++) {
            publisher.publish("pmss.events.threat", "app-" + i, sampleEvent("app-" + i));
        }
        assertThat(repository.count()).isEqualTo(10L);
        repository.findAll().forEach(row -> {
            assertThat(row.getProcessedAt()).isNull();
            assertThat(row.getErrorCount()).isZero();
            assertThat(row.getPayload()).contains("event_id");
        });
    }

    private SecurityEventDTO sampleEvent(String appId) {
        return new SecurityEventDTO(
                UUID.randomUUID(),
                Instant.now(),
                1,
                appId,
                "device-hash",
                "session-hash",
                PMSSModule.APPSHIELD,
                "TAMPER_DETECTED",
                Severity.HIGH,
                PMSSAction.BLOCK,
                "Android",
                "14",
                "1.0.0",
                null,
                50,
                "hmac"
        );
    }

    @org.springframework.boot.test.context.TestConfiguration
    static class TestConfig {
        @org.springframework.context.annotation.Bean
        ObjectMapper objectMapper() {
            ObjectMapper m = new ObjectMapper();
            m.registerModule(new JavaTimeModule());
            return m;
        }

        @org.springframework.context.annotation.Bean
        PostgresEventPublisher postgresEventPublisher(EventsOutboxRepository repo, ObjectMapper om) {
            return new PostgresEventPublisher(repo, om);
        }
    }
}
