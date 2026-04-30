package lk.paymedia.pmss.common.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.Map;

/**
 * DTO for attestation verification results.
 * Returned after verifying a Play Integrity or App Attest token.
 */
public record AttestationResultDTO(

        @JsonProperty("app_id")
        String appId,

        @JsonProperty("device_hash")
        String deviceHash,

        @JsonProperty("verified")
        boolean verified,

        @JsonProperty("verdict")
        String verdict,

        @JsonProperty("device_integrity")
        DeviceIntegrity deviceIntegrity,

        @JsonProperty("app_integrity")
        AppIntegrity appIntegrity,

        @JsonProperty("verified_at")
        Instant verifiedAt,

        @JsonProperty("expiry")
        Instant expiry,

        @JsonProperty("raw_details")
        Map<String, Object> rawDetails
) {

    /**
     * Device integrity details from the attestation response.
     */
    public record DeviceIntegrity(

            @JsonProperty("meets_basic_integrity")
            boolean meetsBasicIntegrity,

            @JsonProperty("meets_device_integrity")
            boolean meetsDeviceIntegrity,

            @JsonProperty("meets_strong_integrity")
            boolean meetsStrongIntegrity
    ) {
    }

    /**
     * Application integrity details from the attestation response.
     */
    public record AppIntegrity(

            @JsonProperty("package_name")
            String packageName,

            @JsonProperty("certificate_sha256")
            String certificateSha256,

            @JsonProperty("version_code")
            long versionCode,

            @JsonProperty("recognized")
            boolean recognized
    ) {
    }
}
