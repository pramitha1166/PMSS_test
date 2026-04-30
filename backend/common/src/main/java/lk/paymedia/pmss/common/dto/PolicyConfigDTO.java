package lk.paymedia.pmss.common.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.Map;

/**
 * Policy configuration DTO representing the full policy document
 * sent to SDK clients for configuring security modules.
 */
public record PolicyConfigDTO(

        @NotBlank(message = "Policy ID is required")
        @JsonProperty("policy_id")
        String policyId,

        @NotBlank(message = "App ID is required")
        @JsonProperty("app_id")
        String appId,

        @Min(value = 1, message = "Version must be at least 1")
        @JsonProperty("version")
        int version,

        @NotNull(message = "Session risk thresholds are required")
        @Valid
        @JsonProperty("session_risk_thresholds")
        SessionRiskThresholds sessionRiskThresholds,

        @NotNull(message = "Transaction signing config is required")
        @Valid
        @JsonProperty("transaction_signing")
        TransactionSigning transactionSigning,

        @JsonProperty("module_configs")
        Map<String, @Valid ModuleConfig> moduleConfigs
) {

    /**
     * Session risk threshold configuration for cumulative risk scoring.
     */
    public record SessionRiskThresholds(

            @Min(value = 0, message = "Warn threshold must be at least 0")
            @Max(value = 100, message = "Warn threshold must not exceed 100")
            @JsonProperty("warn")
            int warn,

            @Min(value = 0, message = "Block threshold must be at least 0")
            @Max(value = 100, message = "Block threshold must not exceed 100")
            @JsonProperty("block")
            int block,

            @Min(value = 0, message = "Kill threshold must be at least 0")
            @Max(value = 100, message = "Kill threshold must not exceed 100")
            @JsonProperty("kill")
            int kill
    ) {
    }

    /**
     * Transaction signing configuration for cryptographic operations.
     */
    public record TransactionSigning(

            @NotBlank(message = "Algorithm is required")
            @JsonProperty("algorithm")
            String algorithm,

            @Min(value = 128, message = "Key size must be at least 128")
            @JsonProperty("key_size")
            int keySize,

            @JsonProperty("require_biometric")
            boolean requireBiometric,

            @Min(value = 30, message = "Nonce TTL must be at least 30 seconds")
            @JsonProperty("nonce_ttl_seconds")
            int nonceTtlSeconds
    ) {
    }

    /**
     * Per-module configuration within the policy.
     */
    public record ModuleConfig(

            @JsonProperty("enabled")
            boolean enabled,

            @NotBlank(message = "Module name is required")
            @JsonProperty("module")
            String module,

            @JsonProperty("sensitivity")
            @Size(max = 16, message = "Sensitivity must not exceed 16 characters")
            String sensitivity,

            @JsonProperty("actions")
            Map<String, String> actions,

            @JsonProperty("allowlist")
            List<String> allowlist,

            @JsonProperty("extra")
            Map<String, Object> extra
    ) {
    }
}
