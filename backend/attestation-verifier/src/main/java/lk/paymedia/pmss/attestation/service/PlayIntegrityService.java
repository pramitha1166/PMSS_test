package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lk.paymedia.pmss.attestation.config.CacheConfig;
import lk.paymedia.pmss.attestation.config.GoogleApiConfig.GoogleProperties;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.AccountDetails;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.AppIntegrity;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse.DeviceIntegrity;
import lk.paymedia.pmss.attestation.model.PlayIntegrityVerdictEntity;
import lk.paymedia.pmss.attestation.repository.PlayIntegrityVerdictRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.cache.annotation.CachePut;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Service for verifying Google Play Integrity tokens server-side.
 * <p>
 * Calls the Google Play Integrity API to decode integrity tokens,
 * validates nonces, parses verdicts (device integrity, app integrity,
 * account details), and caches results per device with a configurable TTL.
 * </p>
 */
@Service
public class PlayIntegrityService {

    private static final Logger log = LoggerFactory.getLogger(PlayIntegrityService.class);

    private static final String VERDICT_MEETS_STRONG = "MEETS_STRONG_INTEGRITY";
    private static final String VERDICT_MEETS_DEVICE = "MEETS_DEVICE_INTEGRITY";
    private static final String VERDICT_MEETS_BASIC = "MEETS_BASIC_INTEGRITY";

    private final PlayIntegrityVerdictRepository verdictRepository;
    private final WebClient googleWebClient;
    private final GoogleProperties googleProperties;
    private final ObjectMapper objectMapper;

    public PlayIntegrityService(
            PlayIntegrityVerdictRepository verdictRepository,
            @Qualifier("googleWebClient") WebClient googleWebClient,
            GoogleProperties googleProperties,
            ObjectMapper objectMapper
    ) {
        this.verdictRepository = verdictRepository;
        this.googleWebClient = googleWebClient;
        this.googleProperties = googleProperties;
        this.objectMapper = objectMapper;
    }

    /**
     * Verifies a Play Integrity token by calling the Google Play Integrity API,
     * validates the nonce, parses the verdict, caches the result, and returns
     * a structured response.
     *
     * @param integrityToken the integrity token from the client
     * @param expectedNonce  the nonce that was sent with the integrity request
     * @param appId          the application identifier
     * @param deviceHash     SHA-256 hash of the device fingerprint
     * @return the parsed verification response
     */
    @Transactional
    @CachePut(value = CacheConfig.PLAY_INTEGRITY_VERDICTS_CACHE, key = "#deviceHash")
    public PlayIntegrityVerifyResponse verifyToken(
            String integrityToken,
            String expectedNonce,
            String appId,
            String deviceHash
    ) {
        log.debug("Verifying Play Integrity token for device: {}, app: {}", deviceHash, appId);

        // Call Google Play Integrity API to decode the token
        String verdictJson = decodeIntegrityToken(integrityToken);

        // Parse the verdict JSON
        JsonNode verdictNode;
        try {
            verdictNode = objectMapper.readTree(verdictJson);
        } catch (JsonProcessingException e) {
            throw new PMSSException("PLAY_INTEGRITY_PARSE_ERROR",
                    "Failed to parse Play Integrity verdict JSON", e);
        }

        // Validate the nonce
        validateNonce(verdictNode, expectedNonce);

        // Parse device integrity
        DeviceIntegrity deviceIntegrity = parseDeviceIntegrity(verdictNode);

        // Parse app integrity
        AppIntegrity appIntegrity = parseAppIntegrity(verdictNode);

        // Parse account details
        AccountDetails accountDetails = parseAccountDetails(verdictNode);

        // Determine overall verdict
        String overallVerdict = determineOverallVerdict(deviceIntegrity);

        // Calculate trust score impact
        int trustScoreImpact = calculateTrustScoreImpact(deviceIntegrity, appIntegrity);

        // Determine expiry
        int ttlMinutes = googleProperties != null && googleProperties.verdictTtlMinutes() > 0
                ? googleProperties.verdictTtlMinutes() : 60;
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds((long) ttlMinutes * 60);

        // Persist the verdict
        PlayIntegrityVerdictEntity entity = PlayIntegrityVerdictEntity.builder()
                .deviceHash(deviceHash)
                .appId(appId)
                .verdictJson(verdictJson)
                .deviceIntegrity(overallVerdict)
                .appIntegrity(appIntegrity != null ? appIntegrity.appRecognitionVerdict() : null)
                .accountDetails(accountDetails != null ? accountDetails.appLicensingVerdict() : null)
                .verdictTimestamp(now)
                .expiresAt(expiresAt)
                .build();
        verdictRepository.save(entity);

        log.info("Play Integrity verdict for device {}: {}", deviceHash, overallVerdict);

        return new PlayIntegrityVerifyResponse(
                deviceIntegrity,
                appIntegrity,
                accountDetails,
                overallVerdict,
                trustScoreImpact,
                now,
                expiresAt
        );
    }

    /**
     * Retrieves cached verdicts for a given device hash.
     *
     * @param deviceHash SHA-256 hash of the device fingerprint
     * @return list of cached verdicts ordered by timestamp descending
     */
    @Transactional(readOnly = true)
    @Cacheable(value = CacheConfig.PLAY_INTEGRITY_VERDICTS_CACHE, key = "#deviceHash", unless = "#result == null")
    public List<PlayIntegrityVerdictEntity> getVerdictsByDeviceHash(String deviceHash) {
        log.debug("Fetching Play Integrity verdicts for device: {}", deviceHash);
        return verdictRepository.findByDeviceHashOrderByVerdictTimestampDesc(deviceHash);
    }

    /**
     * Decodes an integrity token by calling the Google Play Integrity API.
     *
     * @param integrityToken the integrity token to decode
     * @return the raw verdict JSON string
     */
    private String decodeIntegrityToken(String integrityToken) {
        String projectNumber = googleProperties != null ? googleProperties.projectNumber() : null;
        if (projectNumber == null || projectNumber.isBlank()) {
            throw new PMSSException("PLAY_INTEGRITY_CONFIG_ERROR",
                    "Google Cloud project number is not configured");
        }

        try {
            Map<String, String> requestBody = Map.of("integrity_token", integrityToken);

            String responseBody = googleWebClient.post()
                    .uri("/{packageName}:decodeIntegrityToken", projectNumber)
                    .bodyValue(requestBody)
                    .retrieve()
                    .bodyToMono(String.class)
                    .block();

            if (responseBody == null || responseBody.isBlank()) {
                throw new PMSSException("PLAY_INTEGRITY_EMPTY_RESPONSE",
                        "Empty response from Google Play Integrity API");
            }

            return responseBody;

        } catch (WebClientResponseException e) {
            log.error("Google Play Integrity API error: {} {}", e.getStatusCode(), e.getResponseBodyAsString());
            throw new PMSSException("PLAY_INTEGRITY_API_ERROR",
                    "Google Play Integrity API returned error: " + e.getStatusCode(), e);
        } catch (PMSSException e) {
            throw e;
        } catch (Exception e) {
            throw new PMSSException("PLAY_INTEGRITY_API_ERROR",
                    "Failed to call Google Play Integrity API: " + e.getMessage(), e);
        }
    }

    /**
     * Validates the nonce in the verdict response matches the expected nonce.
     * The nonce in the verdict is the Base64-encoded SHA-256 of the original nonce.
     *
     * @param verdictNode   the parsed verdict JSON
     * @param expectedNonce the expected nonce value
     */
    private void validateNonce(JsonNode verdictNode, String expectedNonce) {
        JsonNode requestDetails = verdictNode.path("requestDetails");
        String receivedNonce = requestDetails.path("nonce").asText(null);

        if (receivedNonce == null || receivedNonce.isBlank()) {
            throw new PMSSException("PLAY_INTEGRITY_NONCE_MISSING",
                    "Nonce not found in Play Integrity verdict");
        }

        // The nonce in the verdict is Base64-encoded; compare with expected
        String expectedNonceHash = computeNonceHash(expectedNonce);
        if (!receivedNonce.equals(expectedNonceHash) && !receivedNonce.equals(expectedNonce)) {
            throw new PMSSException("PLAY_INTEGRITY_NONCE_MISMATCH",
                    "Nonce in verdict does not match expected nonce");
        }

        log.debug("Play Integrity nonce validated successfully");
    }

    /**
     * Computes the Base64-encoded SHA-256 hash of the nonce for comparison.
     */
    private String computeNonceHash(String nonce) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(nonce.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("PLAY_INTEGRITY_INTERNAL_ERROR",
                    "SHA-256 algorithm not available", e);
        }
    }

    /**
     * Parses device integrity labels from the verdict JSON.
     */
    private DeviceIntegrity parseDeviceIntegrity(JsonNode verdictNode) {
        JsonNode deviceIntegrityNode = verdictNode.path("deviceIntegrity");
        JsonNode recognitionVerdict = deviceIntegrityNode.path("deviceRecognitionVerdict");

        List<String> labels;
        if (recognitionVerdict.isArray()) {
            labels = new java.util.ArrayList<>();
            recognitionVerdict.forEach(node -> labels.add(node.asText()));
        } else {
            labels = Collections.emptyList();
        }

        boolean meetsBasic = labels.contains(VERDICT_MEETS_BASIC);
        boolean meetsDevice = labels.contains(VERDICT_MEETS_DEVICE);
        boolean meetsStrong = labels.contains(VERDICT_MEETS_STRONG);

        return new DeviceIntegrity(labels, meetsBasic, meetsDevice, meetsStrong);
    }

    /**
     * Parses application integrity from the verdict JSON.
     */
    private AppIntegrity parseAppIntegrity(JsonNode verdictNode) {
        JsonNode appIntegrityNode = verdictNode.path("appIntegrity");

        if (appIntegrityNode.isMissingNode()) {
            return null;
        }

        String appRecognitionVerdict = appIntegrityNode.path("appRecognitionVerdict").asText(null);
        String packageName = appIntegrityNode.path("packageName").asText(null);
        String versionCode = appIntegrityNode.path("versionCode").asText(null);

        List<String> certSha256 = Collections.emptyList();
        JsonNode certNode = appIntegrityNode.path("certificateSha256Digest");
        if (certNode.isArray()) {
            certSha256 = new java.util.ArrayList<>();
            List<String> finalCertSha = certSha256;
            certNode.forEach(node -> finalCertSha.add(node.asText()));
        }

        return new AppIntegrity(appRecognitionVerdict, packageName, certSha256, versionCode);
    }

    /**
     * Parses account details from the verdict JSON.
     */
    private AccountDetails parseAccountDetails(JsonNode verdictNode) {
        JsonNode accountNode = verdictNode.path("accountDetails");

        if (accountNode.isMissingNode()) {
            return null;
        }

        String licensingVerdict = accountNode.path("appLicensingVerdict").asText(null);
        return new AccountDetails(licensingVerdict);
    }

    /**
     * Determines the overall verdict string from device integrity labels.
     */
    private String determineOverallVerdict(DeviceIntegrity deviceIntegrity) {
        if (deviceIntegrity.meetsStrongIntegrity()) {
            return VERDICT_MEETS_STRONG;
        } else if (deviceIntegrity.meetsDeviceIntegrity()) {
            return VERDICT_MEETS_DEVICE;
        } else if (deviceIntegrity.meetsBasicIntegrity()) {
            return VERDICT_MEETS_BASIC;
        } else {
            return "NO_INTEGRITY";
        }
    }

    /**
     * Calculates the trust score impact based on device and app integrity.
     * Returns a value 0-100 where higher means more trustworthy.
     */
    int calculateTrustScoreImpact(DeviceIntegrity deviceIntegrity, AppIntegrity appIntegrity) {
        int score = 0;

        // Device integrity scoring
        if (deviceIntegrity.meetsStrongIntegrity()) {
            score += 40;
        } else if (deviceIntegrity.meetsDeviceIntegrity()) {
            score += 30;
        } else if (deviceIntegrity.meetsBasicIntegrity()) {
            score += 15;
        }

        // App integrity scoring
        if (appIntegrity != null) {
            String appVerdict = appIntegrity.appRecognitionVerdict();
            if ("PLAY_RECOGNIZED".equals(appVerdict)) {
                score += 30;
            } else if ("UNRECOGNIZED_VERSION".equals(appVerdict)) {
                score += 10;
            }
            // UNEVALUATED or missing = 0
        }

        // Bonus for strong combined integrity
        if (deviceIntegrity.meetsStrongIntegrity() && appIntegrity != null
                && "PLAY_RECOGNIZED".equals(appIntegrity.appRecognitionVerdict())) {
            score += 30;
        } else if (deviceIntegrity.meetsDeviceIntegrity() && appIntegrity != null
                && "PLAY_RECOGNIZED".equals(appIntegrity.appRecognitionVerdict())) {
            score += 20;
        }

        return Math.min(score, 100);
    }
}
