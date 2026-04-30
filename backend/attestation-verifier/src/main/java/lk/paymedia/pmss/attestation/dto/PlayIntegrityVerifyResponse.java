package lk.paymedia.pmss.attestation.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;

/**
 * Response DTO for Play Integrity verification result.
 *
 * @param deviceIntegrity device integrity verdict labels
 * @param appIntegrity    application integrity details
 * @param accountDetails  account licensing details
 * @param verdict         overall verdict summary
 * @param trustScoreImpact  impact on the device trust score (0-100)
 * @param verifiedAt      timestamp of verification
 * @param expiresAt       timestamp when this verdict expires
 */
public record PlayIntegrityVerifyResponse(

        @JsonProperty("device_integrity")
        DeviceIntegrity deviceIntegrity,

        @JsonProperty("app_integrity")
        AppIntegrity appIntegrity,

        @JsonProperty("account_details")
        AccountDetails accountDetails,

        @JsonProperty("verdict")
        String verdict,

        @JsonProperty("trust_score_impact")
        int trustScoreImpact,

        @JsonProperty("verified_at")
        Instant verifiedAt,

        @JsonProperty("expires_at")
        Instant expiresAt
) {

    /**
     * Device integrity verdict details.
     *
     * @param deviceRecognitionVerdict list of device integrity labels
     * @param meetsBasicIntegrity      whether device meets BASIC_INTEGRITY
     * @param meetsDeviceIntegrity     whether device meets DEVICE_INTEGRITY
     * @param meetsStrongIntegrity     whether device meets STRONG_INTEGRITY
     */
    public record DeviceIntegrity(
            @JsonProperty("device_recognition_verdict")
            List<String> deviceRecognitionVerdict,

            @JsonProperty("meets_basic_integrity")
            boolean meetsBasicIntegrity,

            @JsonProperty("meets_device_integrity")
            boolean meetsDeviceIntegrity,

            @JsonProperty("meets_strong_integrity")
            boolean meetsStrongIntegrity
    ) {
    }

    /**
     * Application integrity details.
     *
     * @param appRecognitionVerdict application recognition verdict
     * @param packageName           the application package name
     * @param certificateSha256     SHA-256 of the signing certificate
     * @param versionCode           the application version code
     */
    public record AppIntegrity(
            @JsonProperty("app_recognition_verdict")
            String appRecognitionVerdict,

            @JsonProperty("package_name")
            String packageName,

            @JsonProperty("certificate_sha256")
            List<String> certificateSha256,

            @JsonProperty("version_code")
            String versionCode
    ) {
    }

    /**
     * Account licensing details.
     *
     * @param appLicensingVerdict account licensing verdict
     */
    public record AccountDetails(
            @JsonProperty("app_licensing_verdict")
            String appLicensingVerdict
    ) {
    }
}
