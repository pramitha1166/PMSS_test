package lk.paymedia.pmss.common.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * DTO for Play Integrity / App Attest verification requests.
 * Submitted by SDK clients to verify device and application integrity.
 */
public record AttestationRequestDTO(

        @NotBlank(message = "App ID is required")
        @Size(max = 128, message = "App ID must not exceed 128 characters")
        @JsonProperty("app_id")
        String appId,

        @NotBlank(message = "Device hash is required")
        @Size(max = 64, message = "Device hash must not exceed 64 characters")
        @JsonProperty("device_hash")
        String deviceHash,

        @NotNull(message = "Platform is required")
        @JsonProperty("platform")
        String platform,

        @NotBlank(message = "Attestation token is required")
        @JsonProperty("attestation_token")
        String attestationToken,

        @NotBlank(message = "Nonce is required")
        @Size(max = 128, message = "Nonce must not exceed 128 characters")
        @JsonProperty("nonce")
        String nonce,

        @JsonProperty("key_id")
        String keyId,

        @JsonProperty("bundle_id")
        String bundleId,

        @JsonProperty("package_name")
        String packageName
) {
}
