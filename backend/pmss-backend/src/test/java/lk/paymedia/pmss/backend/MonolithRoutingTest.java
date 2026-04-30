package lk.paymedia.pmss.backend;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * Routing smoke test: verifies that at least one endpoint from each
 * of the four merged services is registered in the monolith. A 404
 * means the controller wasn't component-scanned; anything else
 * (200/401/403/500) proves the mapping exists.
 */
@SpringBootTest(
        properties = {
                "spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                "pmss.config.api-key=test-key",
                "pmss.config-signing.key-path=/tmp/pmss-nonexistent-signing.pem",
                "pmss.jwt.signing-key-path=/tmp/pmss-nonexistent-jwt.pem"
        }
)
@AutoConfigureMockMvc
@ActiveProfiles("monolith")
class MonolithRoutingTest {

    @Autowired
    MockMvc mvc;

    @Test
    void policyEndpointRegistered() throws Exception {
        MvcResult r = mvc.perform(get("/api/v1/policy/any-app")).andReturn();
        assertThat(r.getResponse().getStatus()).isNotEqualTo(404);
    }

    @Test
    void eventEndpointRegistered() throws Exception {
        // GET on the events endpoint produces 405 (POST-only) when the
        // mapping exists, never 404.
        MvcResult r = mvc.perform(get("/api/v1/events")).andReturn();
        assertThat(r.getResponse().getStatus()).isNotEqualTo(404);
    }

    @Test
    void adminOnboardingEndpointRegistered() throws Exception {
        MvcResult r = mvc.perform(get("/api/v1/admin/organizations")).andReturn();
        assertThat(r.getResponse().getStatus()).isNotEqualTo(404);
    }

    @Test
    void signaturesEndpointRegistered() throws Exception {
        MvcResult r = mvc.perform(get("/api/v1/signatures/any-app")).andReturn();
        assertThat(r.getResponse().getStatus()).isNotEqualTo(404);
    }

    @Test
    void jwksEndpointRegistered() throws Exception {
        MvcResult r = mvc.perform(get("/.well-known/jwks.json")).andReturn();
        assertThat(r.getResponse().getStatus()).isNotEqualTo(404);
    }
}
