package lk.paymedia.pmss.common.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PastOrPresent;
import jakarta.validation.constraints.Size;
import lk.paymedia.pmss.common.enums.PMSSAction;
import lk.paymedia.pmss.common.enums.PMSSModule;
import lk.paymedia.pmss.common.enums.Severity;

import java.time.Instant;
import java.util.UUID;

/**
 * Canonical security event DTO matching the PMSS event schema.
 * Represents a single security event emitted by any PMSS module on a device.
 */
public record SecurityEventDTO(

        @NotNull(message = "Event ID is required")
        @JsonProperty("event_id")
        UUID eventId,

        @NotNull(message = "Timestamp is required")
        @PastOrPresent(message = "Timestamp cannot be in the future")
        @JsonProperty("timestamp")
        Instant timestamp,

        @Min(value = 1, message = "Schema version must be at least 1")
        @JsonProperty("schema_version")
        int schemaVersion,

        @NotBlank(message = "App ID is required")
        @Size(max = 128, message = "App ID must not exceed 128 characters")
        @JsonProperty("app_id")
        String appId,

        @NotBlank(message = "Device hash is required")
        @Size(max = 64, message = "Device hash must not exceed 64 characters")
        @JsonProperty("device_hash")
        String deviceHash,

        @NotBlank(message = "Session hash is required")
        @Size(max = 64, message = "Session hash must not exceed 64 characters")
        @JsonProperty("session_hash")
        String sessionHash,

        @NotNull(message = "Module is required")
        @JsonProperty("module")
        PMSSModule module,

        @NotBlank(message = "Threat class is required")
        @Size(max = 64, message = "Threat class must not exceed 64 characters")
        @JsonProperty("threat_class")
        String threatClass,

        @NotNull(message = "Severity is required")
        @JsonProperty("severity")
        Severity severity,

        @NotNull(message = "Action taken is required")
        @JsonProperty("action_taken")
        PMSSAction actionTaken,

        @NotBlank(message = "OS platform is required")
        @Size(max = 16, message = "OS platform must not exceed 16 characters")
        @JsonProperty("os_platform")
        String osPlatform,

        @NotBlank(message = "OS version is required")
        @Size(max = 32, message = "OS version must not exceed 32 characters")
        @JsonProperty("os_version")
        String osVersion,

        @NotBlank(message = "SDK version is required")
        @Size(max = 16, message = "SDK version must not exceed 16 characters")
        @JsonProperty("sdk_version")
        String sdkVersion,

        @Size(max = 256, message = "Offender package must not exceed 256 characters")
        @JsonProperty("offender_pkg")
        String offenderPkg,

        @Min(value = 0, message = "Risk score must be at least 0")
        @Max(value = 100, message = "Risk score must not exceed 100")
        @JsonProperty("risk_score")
        int riskScore,

        @NotBlank(message = "HMAC-SHA256 is required")
        @JsonProperty("hmac_sha256")
        String hmacSha256
) {
    /**
     * Creates a canonical string representation for HMAC computation.
     * Excludes the hmacSha256 field itself from the computation input.
     */
    public String toHmacPayload() {
        return String.join("|",
                eventId.toString(),
                timestamp.toString(),
                String.valueOf(schemaVersion),
                appId,
                deviceHash,
                sessionHash,
                module.name(),
                threatClass,
                severity.name(),
                actionTaken.name(),
                osPlatform,
                osVersion,
                sdkVersion,
                offenderPkg != null ? offenderPkg : "",
                String.valueOf(riskScore)
        );
    }
}
