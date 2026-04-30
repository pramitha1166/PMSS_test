package lk.paymedia.pmss.eventbus.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Exercises {@link PostgresEventConsumer} with a real H2 schema.
 * Seeds unprocessed outbox rows, runs one poll tick, asserts rows are
 * marked processed and the handler was invoked.
 */
@DataJpaTest
@Import({PostgresEventConsumerTest.TestConfig.class})
class PostgresEventConsumerTest {

    @Autowired
    EventsOutboxRepository repository;

    @Autowired
    PostgresEventPublisher publisher;

    @Autowired
    PostgresEventConsumer consumer;

    @Autowired
    RecordingThreatHandler recordingHandler;

    @BeforeEach
    void reset() {
        recordingHandler.invocations.clear();
        recordingHandler.mode = RecordingThreatHandler.Mode.OK;
    }

    @Test
    void pollMarksUnprocessedRowsProcessedAndInvokesHandlerFiveTimes() {
        for (int i = 0; i < 5; i++) {
            publisher.publish("pmss.events.threat", "app-" + i, sample("app-" + i));
        }
        assertThat(repository.count()).isEqualTo(5L);

        consumer.poll();

        assertThat(recordingHandler.invocations).hasSize(5);
        repository.findAll().forEach(row -> {
            assertThat(row.getProcessedAt()).isNotNull();
            assertThat(row.getErrorCount()).isZero();
            assertThat(row.getLastError()).isNull();
        });
    }

    @Test
    void poisonMessageIsAbandonedAfterFiveFailedAttempts() {
        recordingHandler.mode = RecordingThreatHandler.Mode.ALWAYS_FAIL;

        publisher.publish("pmss.events.threat", "app", sample("app"));

        for (int i = 0; i < 5; i++) {
            consumer.poll();
        }

        List<EventsOutboxEntity> rows = repository.findAll();
        assertThat(rows).hasSize(1);
        EventsOutboxEntity row = rows.get(0);
        assertThat(row.getErrorCount()).isEqualTo(5);
        assertThat(row.getProcessedAt())
                .as("poison message should be dropped out of the pending set")
                .isNotNull();
        assertThat(row.getLastError()).contains("boom");
    }

    private SecurityEventDTO sample(String appId) {
        return new SecurityEventDTO(
                UUID.randomUUID(), Instant.now(), 1,
                appId, "dh", "sh",
                PMSSModule.APPSHIELD, "TAMPER_DETECTED",
                Severity.HIGH, PMSSAction.BLOCK,
                "Android", "14", "1.0.0", null, 50, "hmac"
        );
    }

    /** Test-only handler: records calls and optionally throws. */
    static class RecordingThreatHandler extends ThreatEventHandler {
        enum Mode { OK, ALWAYS_FAIL }
        final List<SecurityEventDTO> invocations = new ArrayList<>();
        Mode mode = Mode.OK;

        @Override
        public void handle(SecurityEventDTO event) {
            invocations.add(event);
            if (mode == Mode.ALWAYS_FAIL) {
                throw new RuntimeException("boom");
            }
        }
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
        RecordingThreatHandler recordingThreatHandler() {
            return new RecordingThreatHandler();
        }

        @org.springframework.context.annotation.Bean
        EventHandlerDispatcher dispatcher(RecordingThreatHandler handler, ObjectMapper om) {
            return new EventHandlerDispatcher(
                    handler, om,
                    "pmss.events.threat",
                    "pmss.events.auth",
                    "pmss.events.attestation",
                    "pmss.events.behavioural"
            );
        }

        @org.springframework.context.annotation.Bean
        PostgresEventPublisher publisher(EventsOutboxRepository repo, ObjectMapper om) {
            return new PostgresEventPublisher(repo, om);
        }

        @org.springframework.context.annotation.Bean
        PostgresEventConsumer consumer(
                EventsOutboxRepository repo,
                EventHandlerDispatcher dispatcher,
                ObjectMapper om
        ) {
            return new PostgresEventConsumer(repo, dispatcher, om, 500, 7);
        }
    }
}
