package lk.paymedia.pmss.config.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.common.dto.PolicyConfigDTO;
import lk.paymedia.pmss.common.exception.PMSSException;
import lk.paymedia.pmss.common.exception.PolicyNotFoundException;
import lk.paymedia.pmss.common.security.HmacValidator;
import lk.paymedia.pmss.config.model.PolicyEntity;
import lk.paymedia.pmss.config.repository.PolicyRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Service for managing policy configurations.
 *
 * <p>Provides CRUD operations with caching. Stored policies continue to
 * carry an HMAC signature column for internal integrity tracking within
 * the database, but the SDK-facing signature over outbound responses is
 * now produced by {@link ConfigSigningService} using ECDSA P-256 (F3).
 */
@Service
public class PolicyService {

    private static final Logger log = LoggerFactory.getLogger(PolicyService.class);

    private final PolicyRepository policyRepository;
    private final ObjectMapper objectMapper;
    private final String hmacKey;

    public PolicyService(
            PolicyRepository policyRepository,
            ObjectMapper objectMapper,
            @Value("${pmss.config.hmac-key}") String hmacKey
    ) {
        this.policyRepository = policyRepository;
        this.objectMapper = objectMapper;
        this.hmacKey = hmacKey;
    }

    /**
     * Retrieves the current active policy for the given application.
     * Results are cached in Redis with a configurable TTL.
     *
     * @param appId the application identifier
     * @return the policy configuration
     * @throws PolicyNotFoundException if no active policy exists
     */
    @Cacheable(value = "policies", key = "#appId", unless = "#result == null")
    @Transactional(readOnly = true)
    public PolicyConfigDTO getPolicyForApp(String appId) {
        log.debug("Fetching policy for app: {}", appId);

        PolicyEntity entity = policyRepository.findByAppIdAndActiveTrue(appId)
                .orElseThrow(() -> new PolicyNotFoundException(appId));

        return deserializePolicy(entity.getPolicyJson());
    }

    /**
     * Creates or updates the policy for a given application.
     * Deactivates the current policy and creates a new versioned entry.
     *
     * @param appId  the application identifier
     * @param policy the new policy configuration
     * @return the updated policy
     */
    @CacheEvict(value = "policies", key = "#appId")
    @Transactional
    public PolicyConfigDTO updatePolicy(String appId, PolicyConfigDTO policy) {
        log.info("Updating policy for app: {}", appId);

        // Deactivate current active policy
        policyRepository.findByAppIdAndActiveTrue(appId)
                .ifPresent(existing -> {
                    existing.setActive(false);
                    policyRepository.save(existing);
                });

        // Determine new version
        int newVersion = policyRepository.findMaxVersionByAppId(appId) + 1;

        // Create the versioned policy record
        PolicyConfigDTO versionedPolicy = new PolicyConfigDTO(
                policy.policyId(),
                appId,
                newVersion,
                policy.sessionRiskThresholds(),
                policy.transactionSigning(),
                policy.moduleConfigs()
        );

        String policyJson = serializePolicy(versionedPolicy);
        String hmac = HmacValidator.computeHmac(policyJson, hmacKey);

        PolicyEntity entity = PolicyEntity.builder()
                .appId(appId)
                .version(newVersion)
                .policyJson(policyJson)
                .hmacSignature(hmac)
                .active(true)
                .build();

        policyRepository.save(entity);
        log.info("Policy updated for app: {} (version: {})", appId, newVersion);

        return versionedPolicy;
    }

    /**
     * Validates a policy configuration without persisting it.
     *
     * @param policy the policy to validate
     * @return a validation result with any errors found
     */
    public ValidationResult validatePolicy(PolicyConfigDTO policy) {
        if (policy == null) {
            return new ValidationResult(false, List.of("Policy must not be null"));
        }

        List<String> errors = new java.util.ArrayList<>();

        if (policy.sessionRiskThresholds() != null) {
            var thresholds = policy.sessionRiskThresholds();
            if (thresholds.warn() >= thresholds.block()) {
                errors.add("Warn threshold must be less than block threshold");
            }
            if (thresholds.block() >= thresholds.kill()) {
                errors.add("Block threshold must be less than kill threshold");
            }
        }

        if (policy.transactionSigning() != null) {
            var txSigning = policy.transactionSigning();
            if (txSigning.nonceTtlSeconds() > 300) {
                errors.add("Nonce TTL should not exceed 300 seconds for security");
            }
        }

        if (policy.moduleConfigs() != null) {
            policy.moduleConfigs().forEach((key, config) -> {
                if (config.module() == null || config.module().isBlank()) {
                    errors.add("Module config key '" + key + "' must have a module name");
                }
            });
        }

        return new ValidationResult(errors.isEmpty(), errors);
    }

    /**
     * Returns the version history for a given application's policy.
     *
     * @param appId the application identifier
     * @return list of all policy versions
     */
    @Transactional(readOnly = true)
    public List<PolicyConfigDTO> getPolicyHistory(String appId) {
        return policyRepository.findByAppIdOrderByVersionDesc(appId)
                .stream()
                .map(entity -> deserializePolicy(entity.getPolicyJson()))
                .toList();
    }

    private String serializePolicy(PolicyConfigDTO policy) {
        try {
            return objectMapper.writeValueAsString(policy);
        } catch (JsonProcessingException e) {
            throw new PMSSException("PMSS_SERIALIZATION_ERROR", "Failed to serialize policy", e);
        }
    }

    private PolicyConfigDTO deserializePolicy(String json) {
        try {
            return objectMapper.readValue(json, PolicyConfigDTO.class);
        } catch (JsonProcessingException e) {
            throw new PMSSException("PMSS_DESERIALIZATION_ERROR", "Failed to deserialize policy", e);
        }
    }

    /**
     * Result of policy validation.
     */
    public record ValidationResult(boolean valid, List<String> errors) {
    }
}
