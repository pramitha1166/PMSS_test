package lk.paymedia.pmss.config.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.PolicyConfigDTO;
import lk.paymedia.pmss.common.exception.PolicyNotFoundException;
import lk.paymedia.pmss.config.service.ConfigSigningService;
import lk.paymedia.pmss.config.service.KillSwitchClient;
import lk.paymedia.pmss.config.service.PolicyService;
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
import org.springframework.test.web.servlet.MvcResult;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * MockMvc integration tests for PolicyController.
 */
@WebMvcTest(PolicyController.class)
class PolicyControllerTest {

    private static final String TEST_APP_ID = "com.example.testapp";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private PolicyService policyService;

    @MockitoBean
    private KillSwitchClient killSwitchClient;

    @MockitoBean
    private ConfigSigningService configSigningService;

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
        when(killSwitchClient.getActiveKillSwitch(any())).thenReturn(Optional.empty());
    }

    @Test
    @DisplayName("GET /api/v1/policy/{appId} - should return policy body with ECDSA signature header")
    void shouldReturnPolicyWithEcdsaSignatureHeader() throws Exception {
        PolicyConfigDTO policy = createTestPolicy();
        when(policyService.getPolicyForApp(TEST_APP_ID)).thenReturn(policy);
        when(configSigningService.sign(any(byte[].class))).thenReturn("mock-base64-signature");

        MvcResult mvcResult = mockMvc.perform(get("/api/v1/policy/{appId}", TEST_APP_ID)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(header().string("X-PMSS-Signature", "mock-base64-signature"))
                .andExpect(jsonPath("$.version").value(1))
                .andExpect(jsonPath("$.modules").exists())
                .andReturn();

        String body = mvcResult.getResponse().getContentAsString();
        assertNotNull(body);
        assertTrue(body.contains("\"version\""));
    }

    @Test
    @DisplayName("GET /api/v1/policy/{appId} - signature header must verify with the real ConfigSigningService public key")
    void signatureHeaderVerifiesWithPublicKey() throws Exception {
        // Build a real ConfigSigningService-like signer using a tempkey.
        java.nio.file.Path tmp = java.nio.file.Files.createTempFile("pmss-test-key-", ".pem");
        java.nio.file.Files.deleteIfExists(tmp);
        ConfigSigningService real = new ConfigSigningService();
        java.lang.reflect.Field f = ConfigSigningService.class.getDeclaredField("keyPath");
        f.setAccessible(true);
        f.set(real, tmp.toString());
        java.lang.reflect.Method init = ConfigSigningService.class.getDeclaredMethod("init");
        init.setAccessible(true);
        init.invoke(real);

        PolicyConfigDTO policy = createTestPolicy();
        when(policyService.getPolicyForApp(TEST_APP_ID)).thenReturn(policy);
        when(configSigningService.sign(any(byte[].class))).thenAnswer(inv -> real.sign(inv.getArgument(0)));

        MvcResult result = mockMvc.perform(get("/api/v1/policy/{appId}", TEST_APP_ID)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andReturn();

        String body = result.getResponse().getContentAsString();
        String sigB64 = result.getResponse().getHeader("X-PMSS-Signature");
        assertNotNull(sigB64);

        byte[] pubDer = Base64.getDecoder().decode(real.getPublicKeyDerBase64());
        PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pubDer));
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(pub);
        verifier.update(body.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(verifier.verify(Base64.getDecoder().decode(sigB64)));

        // Cleanup.
        java.nio.file.Files.deleteIfExists(tmp);
        java.nio.file.Files.deleteIfExists(java.nio.file.Paths.get(tmp + ".pub.pem"));
    }

    @Test
    @DisplayName("GET /api/v1/policy/{appId} - should return 404 when policy not found")
    void shouldReturn404WhenPolicyNotFound() throws Exception {
        when(policyService.getPolicyForApp(TEST_APP_ID))
                .thenThrow(new PolicyNotFoundException(TEST_APP_ID));

        mockMvc.perform(get("/api/v1/policy/{appId}", TEST_APP_ID)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("PMSS_POLICY_NOT_FOUND"));
    }

    @Test
    @DisplayName("PUT /api/v1/policy/{appId} - should update policy")
    void shouldUpdatePolicy() throws Exception {
        PolicyConfigDTO policy = createTestPolicy();
        PolicyConfigDTO updatedPolicy = new PolicyConfigDTO(
                policy.policyId(), TEST_APP_ID, 2,
                policy.sessionRiskThresholds(),
                policy.transactionSigning(),
                policy.moduleConfigs()
        );

        when(policyService.updatePolicy(eq(TEST_APP_ID), any(PolicyConfigDTO.class)))
                .thenReturn(updatedPolicy);

        mockMvc.perform(put("/api/v1/policy/{appId}", TEST_APP_ID)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(policy)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(2));
    }

    @Test
    @DisplayName("POST /api/v1/policy/{appId}/validate - should return valid result")
    void shouldReturnValidResult() throws Exception {
        PolicyConfigDTO policy = createTestPolicy();
        PolicyService.ValidationResult validResult = new PolicyService.ValidationResult(true, List.of());

        when(policyService.validatePolicy(any(PolicyConfigDTO.class))).thenReturn(validResult);

        mockMvc.perform(post("/api/v1/policy/{appId}/validate", TEST_APP_ID)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(policy)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    @DisplayName("POST /api/v1/policy/{appId}/validate - should return 422 for invalid policy")
    void shouldReturn422ForInvalidPolicy() throws Exception {
        PolicyConfigDTO policy = createTestPolicy();
        PolicyService.ValidationResult invalidResult = new PolicyService.ValidationResult(
                false, List.of("Warn threshold must be less than block threshold")
        );

        when(policyService.validatePolicy(any(PolicyConfigDTO.class))).thenReturn(invalidResult);

        mockMvc.perform(post("/api/v1/policy/{appId}/validate", TEST_APP_ID)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(policy)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.errors[0]").exists());
    }

    @Test
    @DisplayName("GET /api/v1/policy/{appId}/history - should return policy history")
    void shouldReturnPolicyHistory() throws Exception {
        PolicyConfigDTO policy1 = createTestPolicy();
        PolicyConfigDTO policy2 = new PolicyConfigDTO(
                policy1.policyId(), TEST_APP_ID, 2,
                policy1.sessionRiskThresholds(),
                policy1.transactionSigning(),
                policy1.moduleConfigs()
        );

        when(policyService.getPolicyHistory(TEST_APP_ID))
                .thenReturn(List.of(policy2, policy1));

        mockMvc.perform(get("/api/v1/policy/{appId}/history", TEST_APP_ID)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$.length()").value(2));
    }

    private PolicyConfigDTO createTestPolicy() {
        return new PolicyConfigDTO(
                "policy-1",
                TEST_APP_ID,
                1,
                new PolicyConfigDTO.SessionRiskThresholds(30, 60, 90),
                new PolicyConfigDTO.TransactionSigning("RSA", 2048, true, 60),
                Map.of("appshield", new PolicyConfigDTO.ModuleConfig(
                        true, "APPSHIELD", "high",
                        Map.of("tamper", "KILL"),
                        List.of("com.trusted.app"),
                        null
                ))
        );
    }
}
