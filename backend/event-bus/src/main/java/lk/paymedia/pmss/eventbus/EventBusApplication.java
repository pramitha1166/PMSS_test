package lk.paymedia.pmss.eventbus;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Main application class for the PMSS Security Event Bus.
 * Ingests, validates, and routes security events to the configured
 * transport (Postgres outbox by default; Kafka opt-in).
 */
@SpringBootApplication
@EnableScheduling
public class EventBusApplication {

    public static void main(String[] args) {
        SpringApplication.run(EventBusApplication.class, args);
    }
}
