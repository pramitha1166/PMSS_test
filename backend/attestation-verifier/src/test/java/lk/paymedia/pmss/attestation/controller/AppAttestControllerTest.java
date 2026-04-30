package lk.paymedia.pmss.attestation.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.attestation.dto.AppAttestAssertRequest;
import lk.paymedia.pmss.attestation.dto.AppAttestVerifyRequest;
import lk.paymedia.pmss.attestation.service.AppAttestService;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.Map;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * MockMvc integration tests for AppAttestController.
 */
@WebMvcTest(AppAttestController.class)
class AppAttestControllerTest {

    private static final String TEST_APP_ID = "TEAM123.com.example.testapp";
    private static final String TEST_DEVICE_HASH = "abc123def456";
    private static final String TEST_KEY_ID = "test-key-id-123";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AppAttestService appAttestService;

    private ObjectMapper objectMapper;

    /**
     * Override security to permit all for controller tests.
     */
    @TestConfiguration
    static class TestSecurityConfig {
        @Bean
        public SecurityFilterChain testFilterChain(HttpSecurity http) throws Exception {
            http
                    .csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
            return http.build();
        }
    }

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());
    }

    @Test
    @DisplayName("POST /verify - should return attestation verification result")
    void shouldReturnAttestationResult() throws Exception {
        Map<String, Object> result = Map.of(
                "verified", true,
                "keyId", TEST_KEY_ID,
                "deviceHash", TEST_DEVICE_HASH,
                "signCount", 0L,
                "trustScoreImpact", 80,
                "verifiedAt", Instant.now().toString()
        );

        when(appAttestService.verifyAttestation(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(result);

        AppAttestVerifyRequest request = new AppAttestVerifyRequest(
                "dGVzdC1hdHRlc3RhdGlvbg==",
                TEST_KEY_ID,
                TEST_APP_ID,
                TEST_DEVICE_HASH,
                "dGVzdC1jbGllbnQtZGF0YS1oYXNo"
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.keyId").value(TEST_KEY_ID))
                .andExpect(jsonPath("$.trustScoreImpact").value(80));
    }

    @Test
    @DisplayName("POST /verify - should return 400 when request is invalid")
    void shouldReturn400WhenRequestInvalid() throws Exception {
        String invalidRequest = "{}";

        mockMvc.perform(post("/api/v1/attestation/app-attest/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidRequest))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("POST /verify - should return 400 on invalid CBOR")
    void shouldReturn400OnInvalidCbor() throws Exception {
        when(appAttestService.verifyAttestation(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("APP_ATTEST_CBOR_ERROR",
                        "Failed to decode CBOR attestation object"));

        AppAttestVerifyRequest request = new AppAttestVerifyRequest(
                "invalid-base64",
                TEST_KEY_ID,
                TEST_APP_ID,
                TEST_DEVICE_HASH,
                "dGVzdA=="
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("APP_ATTEST_CBOR_ERROR"));
    }

    @Test
    @DisplayName("POST /verify - should return 422 on certificate chain failure")
    void shouldReturn422OnChainFailure() throws Exception {
        when(appAttestService.verifyAttestation(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("APP_ATTEST_CHAIN_VALIDATION_FAILED",
                        "Certificate chain validation failed"));

        AppAttestVerifyRequest request = new AppAttestVerifyRequest(
                "dGVzdA==",
                TEST_KEY_ID,
                TEST_APP_ID,
                TEST_DEVICE_HASH,
                "dGVzdA=="
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error").value("APP_ATTEST_CHAIN_VALIDATION_FAILED"));
    }

    @Test
    @DisplayName("POST /assert - should return assertion verification result")
    void shouldReturnAssertionResult() throws Exception {
        Map<String, Object> result = Map.of(
                "verified", true,
                "keyId", TEST_KEY_ID,
                "signCount", 5L,
                "verifiedAt", Instant.now().toString()
        );

        when(appAttestService.verifyAssertion(anyString(), anyString(), anyString()))
                .thenReturn(result);

        AppAttestAssertRequest request = new AppAttestAssertRequest(
                "dGVzdC1hc3NlcnRpb24=",
                "dGVzdC1jbGllbnQtZGF0YQ==",
                TEST_KEY_ID
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/assert")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.signCount").value(5));
    }

    @Test
    @DisplayName("POST /assert - should return 404 when credential not found")
    void shouldReturn404WhenCredentialNotFound() throws Exception {
        when(appAttestService.verifyAssertion(anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("APP_ATTEST_CREDENTIAL_NOT_FOUND",
                        "No App Attest credential found"));

        AppAttestAssertRequest request = new AppAttestAssertRequest(
                "dGVzdA==",
                "dGVzdA==",
                "unknown-key"
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/assert")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("APP_ATTEST_CREDENTIAL_NOT_FOUND"));
    }

    @Test
    @DisplayName("POST /assert - should return 401 on invalid signature")
    void shouldReturn401OnInvalidSignature() throws Exception {
        when(appAttestService.verifyAssertion(anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("APP_ATTEST_ASSERTION_SIGNATURE_INVALID",
                        "Assertion signature verification failed"));

        AppAttestAssertRequest request = new AppAttestAssertRequest(
                "dGVzdA==",
                "dGVzdA==",
                TEST_KEY_ID
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/assert")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("APP_ATTEST_ASSERTION_SIGNATURE_INVALID"));
    }

    @Test
    @DisplayName("POST /assert - should return 409 on counter error")
    void shouldReturn409OnCounterError() throws Exception {
        when(appAttestService.verifyAssertion(anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("APP_ATTEST_COUNTER_ERROR",
                        "Sign counter did not increment"));

        AppAttestAssertRequest request = new AppAttestAssertRequest(
                "dGVzdA==",
                "dGVzdA==",
                TEST_KEY_ID
        );

        mockMvc.perform(post("/api/v1/attestation/app-attest/assert")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("APP_ATTEST_COUNTER_ERROR"));
    }
}
