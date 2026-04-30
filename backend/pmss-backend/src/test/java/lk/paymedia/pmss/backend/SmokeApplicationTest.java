package lk.paymedia.pmss.backend;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ActiveProfiles;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Minimal smoke test: boots the merged monolith context on a random
 * port and pings {@code /actuator/health}. Validates that the four
 * services' component scans, JPA repositories, and security chains
 * all wire up without collisions.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                // Redis is allowed to auto-configure a (lazy) connection factory so
// that RedisConfig can be wired. Kafka is excluded because it eagerly
// attempts to connect at startup.
"spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                "pmss.config.api-key=test-key",
                "pmss.config-signing.key-path=/tmp/pmss-nonexistent-signing.pem",
                "pmss.jwt.signing-key-path=/tmp/pmss-nonexistent-jwt.pem"
        }
)
@ActiveProfiles("monolith")
class SmokeApplicationTest {

    @LocalServerPort
    int port;

    @Autowired
    TestRestTemplate rest;

    @Test
    void healthEndpointResponds() {
        ResponseEntity<String> resp = rest.getForEntity(
                "http://localhost:" + port + "/actuator/health", String.class);
        assertThat(resp.getStatusCode().value())
                .as("health endpoint should be reachable")
                .isIn(200, 503);
    }
}
