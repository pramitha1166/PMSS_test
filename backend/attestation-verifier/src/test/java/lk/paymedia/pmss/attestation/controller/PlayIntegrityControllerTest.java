package lk.paymedia.pmss.attestation.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyRequest;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.AccountDetails;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.AppIntegrity;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.DeviceIntegrity;
import lk.paymedia.pmss.attestation.model.PlayIntegrityVerdictEntity;
import lk.paymedia.pmss.attestation.service.PlayIntegrityService;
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
import java.util.List;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * MockMvc integration tests for PlayIntegrityController.
 */
@WebMvcTest(PlayIntegrityController.class)
class PlayIntegrityControllerTest {

    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_DEVICE_HASH = "abc123def456";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private PlayIntegrityService playIntegrityService;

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
    @DisplayName("POST /verify - should return verification result on success")
    void shouldReturnVerificationResult() throws Exception {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(3600);

        PlayIntegrityVerifyResponse response = new PlayIntegrityVerifyResponse(
                new DeviceIntegrity(
                        List.of("MEETS_DEVICE_INTEGRITY", "MEETS_BASIC_INTEGRITY"),
                        true, true, false
                ),
                new AppIntegrity("PLAY_RECOGNIZED", "com.example.app", List.of("SHA256"), "10"),
                new AccountDetails("LICENSED"),
                "MEETS_DEVICE_INTEGRITY",
                80,
                now,
                expiresAt
        );

        when(playIntegrityService.verifyToken(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(response);

        PlayIntegrityVerifyRequest request = new PlayIntegrityVerifyRequest(
                "test-token", "test-nonce", TEST_APP_ID, TEST_DEVICE_HASH
        );

        mockMvc.perform(post("/api/v1/attestation/play-integrity/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("MEETS_DEVICE_INTEGRITY"))
                .andExpect(jsonPath("$.trust_score_impact").value(80))
                .andExpect(jsonPath("$.device_integrity.meets_device_integrity").value(true))
                .andExpect(jsonPath("$.device_integrity.meets_strong_integrity").value(false))
                .andExpect(jsonPath("$.app_integrity.app_recognition_verdict").value("PLAY_RECOGNIZED"));
    }

    @Test
    @DisplayName("POST /verify - should return 400 when request is invalid")
    void shouldReturn400WhenRequestInvalid() throws Exception {
        // Missing required fields
        String invalidRequest = "{}";

        mockMvc.perform(post("/api/v1/attestation/play-integrity/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidRequest))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("POST /verify - should return 400 on nonce mismatch")
    void shouldReturn400OnNonceMismatch() throws Exception {
        when(playIntegrityService.verifyToken(anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("PLAY_INTEGRITY_NONCE_MISMATCH",
                        "Nonce in verdict does not match expected nonce"));

        PlayIntegrityVerifyRequest request = new PlayIntegrityVerifyRequest(
                "test-token", "wrong-nonce", TEST_APP_ID, TEST_DEVICE_HASH
        );

        mockMvc.perform(post("/api/v1/attestation/play-integrity/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("PLAY_INTEGRITY_NONCE_MISMATCH"));
    }

    @Test
    @DisplayName("POST /verify - should return 502 on Google API error")
    void shouldReturn502OnGoogleApiError() throws Exception {
        when(playIntegrityService.verifyToken(anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new PMSSException("PLAY_INTEGRITY_API_ERROR",
                        "Google Play Integrity API returned error"));

        PlayIntegrityVerifyRequest request = new PlayIntegrityVerifyRequest(
                "test-token", "test-nonce", TEST_APP_ID, TEST_DEVICE_HASH
        );

        mockMvc.perform(post("/api/v1/attestation/play-integrity/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.error").value("PLAY_INTEGRITY_API_ERROR"));
    }

    @Test
    @DisplayName("GET /verdicts/{deviceHash} - should return cached verdicts")
    void shouldReturnCachedVerdicts() throws Exception {
        PlayIntegrityVerdictEntity verdict = PlayIntegrityVerdictEntity.builder()
                .id(UUID.randomUUID())
                .deviceHash(TEST_DEVICE_HASH)
                .appId(TEST_APP_ID)
                .verdictJson("{}")
                .deviceIntegrity("MEETS_DEVICE_INTEGRITY")
                .verdictTimestamp(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(playIntegrityService.getVerdictsByDeviceHash(TEST_DEVICE_HASH))
                .thenReturn(List.of(verdict));

        mockMvc.perform(get("/api/v1/attestation/play-integrity/verdicts/{deviceHash}", TEST_DEVICE_HASH)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].deviceIntegrity").value("MEETS_DEVICE_INTEGRITY"));
    }

    @Test
    @DisplayName("GET /verdicts/{deviceHash} - should return empty list when no verdicts")
    void shouldReturnEmptyListWhenNoVerdicts() throws Exception {
        when(playIntegrityService.getVerdictsByDeviceHash(TEST_DEVICE_HASH))
                .thenReturn(List.of());

        mockMvc.perform(get("/api/v1/attestation/play-integrity/verdicts/{deviceHash}", TEST_DEVICE_HASH)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$.length()").value(0));
    }
}
