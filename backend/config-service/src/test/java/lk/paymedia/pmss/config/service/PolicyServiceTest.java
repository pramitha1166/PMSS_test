package lk.paymedia.pmss.config.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lk.paymedia.pmss.common.dto.PolicyConfigDTO;
import lk.paymedia.pmss.common.exception.PolicyNotFoundException;
import lk.paymedia.pmss.config.model.PolicyEntity;
import lk.paymedia.pmss.config.repository.PolicyRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for PolicyService.
 */
@ExtendWith(MockitoExtension.class)
class PolicyServiceTest {

    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_HMAC_KEY = "test-hmac-key";

    @Mock
    private PolicyRepository policyRepository;

    private PolicyService policyService;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());
        policyService = new PolicyService(policyRepository, objectMapper, TEST_HMAC_KEY);
    }

    @Nested
    @DisplayName("getPolicyForApp")
    class GetPolicyForAppTests {

        @Test
        @DisplayName("should return policy when active policy exists")
        void shouldReturnPolicyWhenExists() throws Exception {
            PolicyConfigDTO expectedPolicy = createTestPolicy();
            String policyJson = objectMapper.writeValueAsString(expectedPolicy);

            PolicyEntity entity = PolicyEntity.builder()
                    .appId(TEST_APP_ID)
                    .version(1)
                    .policyJson(policyJson)
                    .active(true)
                    .build();

            when(policyRepository.findByAppIdAndActiveTrue(TEST_APP_ID))
                    .thenReturn(Optional.of(entity));

            PolicyConfigDTO result = policyService.getPolicyForApp(TEST_APP_ID);

            assertNotNull(result);
            assertEquals(TEST_APP_ID, result.appId());
            assertEquals(expectedPolicy.policyId(), result.policyId());
        }

        @Test
        @DisplayName("should throw PolicyNotFoundException when no active policy exists")
        void shouldThrowWhenNoPolicyExists() {
            when(policyRepository.findByAppIdAndActiveTrue(TEST_APP_ID))
                    .thenReturn(Optional.empty());

            assertThrows(PolicyNotFoundException.class,
                    () -> policyService.getPolicyForApp(TEST_APP_ID));
        }
    }

    @Nested
    @DisplayName("updatePolicy")
    class UpdatePolicyTests {

        @Test
        @DisplayName("should create new policy version and deactivate the old one")
        void shouldCreateNewVersionAndDeactivateOld() throws Exception {
            PolicyConfigDTO newPolicy = createTestPolicy();
            String existingJson = objectMapper.writeValueAsString(newPolicy);

            PolicyEntity existingEntity = PolicyEntity.builder()
                    .appId(TEST_APP_ID)
                    .version(1)
                    .policyJson(existingJson)
                    .active(true)
                    .build();

            when(policyRepository.findByAppIdAndActiveTrue(TEST_APP_ID))
                    .thenReturn(Optional.of(existingEntity));
            when(policyRepository.findMaxVersionByAppId(TEST_APP_ID))
                    .thenReturn(1);
            when(policyRepository.save(any(PolicyEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PolicyConfigDTO result = policyService.updatePolicy(TEST_APP_ID, newPolicy);

            assertNotNull(result);
            assertEquals(2, result.version());

            // Verify old policy was deactivated
            assertFalse(existingEntity.isActive());

            // Verify new entity was saved
            ArgumentCaptor<PolicyEntity> captor = ArgumentCaptor.forClass(PolicyEntity.class);
            verify(policyRepository, org.mockito.Mockito.atLeast(2)).save(captor.capture());

            List<PolicyEntity> savedEntities = captor.getAllValues();
            PolicyEntity newEntity = savedEntities.get(savedEntities.size() - 1);
            assertTrue(newEntity.isActive());
            assertEquals(2, newEntity.getVersion());
        }

        @Test
        @DisplayName("should create version 1 when no existing policy")
        void shouldCreateFirstVersion() {
            PolicyConfigDTO newPolicy = createTestPolicy();

            when(policyRepository.findByAppIdAndActiveTrue(TEST_APP_ID))
                    .thenReturn(Optional.empty());
            when(policyRepository.findMaxVersionByAppId(TEST_APP_ID))
                    .thenReturn(0);
            when(policyRepository.save(any(PolicyEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PolicyConfigDTO result = policyService.updatePolicy(TEST_APP_ID, newPolicy);

            assertNotNull(result);
            assertEquals(1, result.version());
        }
    }

    @Nested
    @DisplayName("validatePolicy")
    class ValidatePolicyTests {

        @Test
        @DisplayName("should return valid for a correct policy")
        void shouldReturnValidForCorrectPolicy() {
            PolicyConfigDTO policy = createTestPolicy();
            PolicyService.ValidationResult result = policyService.validatePolicy(policy);

            assertTrue(result.valid());
            assertTrue(result.errors().isEmpty());
        }

        @Test
        @DisplayName("should return invalid when warn >= block threshold")
        void shouldReturnInvalidWhenWarnGteBlock() {
            PolicyConfigDTO policy = new PolicyConfigDTO(
                    "policy-1", TEST_APP_ID, 1,
                    new PolicyConfigDTO.SessionRiskThresholds(60, 50, 90),
                    new PolicyConfigDTO.TransactionSigning("RSA", 2048, true, 60),
                    null
            );

            PolicyService.ValidationResult result = policyService.validatePolicy(policy);

            assertFalse(result.valid());
            assertTrue(result.errors().stream()
                    .anyMatch(e -> e.contains("Warn threshold must be less than block threshold")));
        }

        @Test
        @DisplayName("should return invalid when block >= kill threshold")
        void shouldReturnInvalidWhenBlockGteKill() {
            PolicyConfigDTO policy = new PolicyConfigDTO(
                    "policy-1", TEST_APP_ID, 1,
                    new PolicyConfigDTO.SessionRiskThresholds(30, 90, 80),
                    new PolicyConfigDTO.TransactionSigning("RSA", 2048, true, 60),
                    null
            );

            PolicyService.ValidationResult result = policyService.validatePolicy(policy);

            assertFalse(result.valid());
            assertTrue(result.errors().stream()
                    .anyMatch(e -> e.contains("Block threshold must be less than kill threshold")));
        }

        @Test
        @DisplayName("should return invalid for null policy")
        void shouldReturnInvalidForNull() {
            PolicyService.ValidationResult result = policyService.validatePolicy(null);
            assertFalse(result.valid());
        }

        @Test
        @DisplayName("should warn about excessive nonce TTL")
        void shouldWarnAboutExcessiveNonceTtl() {
            PolicyConfigDTO policy = new PolicyConfigDTO(
                    "policy-1", TEST_APP_ID, 1,
                    new PolicyConfigDTO.SessionRiskThresholds(30, 60, 90),
                    new PolicyConfigDTO.TransactionSigning("RSA", 2048, true, 600),
                    null
            );

            PolicyService.ValidationResult result = policyService.validatePolicy(policy);

            assertFalse(result.valid());
            assertTrue(result.errors().stream()
                    .anyMatch(e -> e.contains("Nonce TTL should not exceed 300 seconds")));
        }
    }

    @Nested
    @DisplayName("getPolicyHistory")
    class GetPolicyHistoryTests {

        @Test
        @DisplayName("should return empty list when no policies exist")
        void shouldReturnEmptyListWhenNoPolicies() {
            when(policyRepository.findByAppIdOrderByVersionDesc(TEST_APP_ID))
                    .thenReturn(List.of());

            List<PolicyConfigDTO> history = policyService.getPolicyHistory(TEST_APP_ID);

            assertNotNull(history);
            assertTrue(history.isEmpty());
        }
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
