package lk.paymedia.pmss.eventbus.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.SecurityEventDTO;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;
import lk.paymedia.pmss.common.exception.InvalidSignatureException;
import lk.paymedia.pmss.eventbus.config.RateLimitConfig;
import lk.paymedia.pmss.eventbus.service.EventIngestionService;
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

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * MockMvc integration tests for EventIngestionController.
 */
@WebMvcTest(EventIngestionController.class)
class EventIngestionControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private EventIngestionService eventIngestionService;

    @MockitoBean
    private RateLimitConfig rateLimitConfig;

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
    @DisplayName("POST /api/v1/events - should accept valid event")
    void shouldAcceptValidEvent() throws Exception {
        SecurityEventDTO event = createTestEvent();

        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(true);
        doNothing().when(eventIngestionService).ingestEvent(any(SecurityEventDTO.class));

        mockMvc.perform(post("/api/v1/events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(event)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("accepted"))
                .andExpect(jsonPath("$.event_id").exists());
    }

    @Test
    @DisplayName("POST /api/v1/events - should return 429 when rate limited")
    void shouldReturn429WhenRateLimited() throws Exception {
        SecurityEventDTO event = createTestEvent();

        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(false);
        when(rateLimitConfig.getEventsPerMinute()).thenReturn(1000);

        mockMvc.perform(post("/api/v1/events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(event)))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error").value("RATE_LIMIT_EXCEEDED"));
    }

    @Test
    @DisplayName("POST /api/v1/events - should return 401 for invalid HMAC")
    void shouldReturn401ForInvalidHmac() throws Exception {
        SecurityEventDTO event = createTestEvent();

        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(true);
        doThrow(new InvalidSignatureException("HMAC validation failed"))
                .when(eventIngestionService).ingestEvent(any(SecurityEventDTO.class));

        mockMvc.perform(post("/api/v1/events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(event)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("PMSS_INVALID_SIGNATURE"));
    }

    @Test
    @DisplayName("POST /api/v1/events/batch - should accept valid batch")
    void shouldAcceptValidBatch() throws Exception {
        List<SecurityEventDTO> events = List.of(createTestEvent(), createTestEvent());

        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(true);
        when(eventIngestionService.ingestBatch(any()))
                .thenReturn(new EventIngestionService.BatchResult(2, 0, List.of()));

        mockMvc.perform(post("/api/v1/events/batch")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(events)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("accepted"))
                .andExpect(jsonPath("$.success_count").value(2))
                .andExpect(jsonPath("$.failure_count").value(0));
    }

    @Test
    @DisplayName("POST /api/v1/events/batch - should return 207 for partial success")
    void shouldReturn207ForPartialSuccess() throws Exception {
        List<SecurityEventDTO> events = List.of(createTestEvent(), createTestEvent());

        when(rateLimitConfig.tryAcquire(anyString())).thenReturn(true);
        when(eventIngestionService.ingestBatch(any()))
                .thenReturn(new EventIngestionService.BatchResult(1, 1,
                        List.of(new EventIngestionService.BatchError(1, "uuid", "HMAC failed"))));

        mockMvc.perform(post("/api/v1/events/batch")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(events)))
                .andExpect(status().isMultiStatus())
                .andExpect(jsonPath("$.status").value("partial"))
                .andExpect(jsonPath("$.success_count").value(1))
                .andExpect(jsonPath("$.failure_count").value(1));
    }

    private SecurityEventDTO createTestEvent() {
        return new SecurityEventDTO(
                UUID.randomUUID(),
                Instant.now(),
                1,
                "com.example.app",
                "device-hash-abc",
                "session-hash-def",
                PMSSModule.APPSHIELD,
                "TAMPER_DETECTED",
                Severity.HIGH,
                PMSSAction.BLOCK,
                "Android",
                "14",
                "1.0.0",
                "com.malware.app",
                85,
                "valid-hmac-placeholder"
        );
    }
}
