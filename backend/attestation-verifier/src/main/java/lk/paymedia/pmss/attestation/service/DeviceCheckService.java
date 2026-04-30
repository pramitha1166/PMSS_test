package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lk.paymedia.pmss.attestation.config.AppleApiConfig.AppleProperties;
import lk.paymedia.pmss.attestation.model.DeviceCheckStateEntity;
import lk.paymedia.pmss.attestation.repository.DeviceCheckStateRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

/**
 * Service for interacting with Apple's DeviceCheck API.
 * <p>
 * Handles:
 * 1. Validating device tokens against Apple's DeviceCheck API
 * 2. Managing per-device two-bit state (fraud flag, trusted flag)
 * 3. JWT generation for Apple API authentication (ES256 with AuthKey)
 * 4. Token validation and caching
 * </p>
 */
@Service
public class DeviceCheckService {

    private static final Logger log = LoggerFactory.getLogger(DeviceCheckService.class);

    private static final String DEVICE_CHECK_QUERY_PATH = "/query_two_bits";
    private static final String DEVICE_CHECK_UPDATE_PATH = "/update_two_bits";
    private static final String DEVICE_CHECK_VALIDATE_PATH = "/validate_device_token";

    private final DeviceCheckStateRepository stateRepository;
    private final WebClient appleWebClient;
    private final AppleProperties appleProperties;
    private final ObjectMapper objectMapper;

    public DeviceCheckService(
            DeviceCheckStateRepository stateRepository,
            @Qualifier("appleWebClient") WebClient appleWebClient,
            AppleProperties appleProperties,
            ObjectMapper objectMapper
    ) {
        this.stateRepository = stateRepository;
        this.appleWebClient = appleWebClient;
        this.appleProperties = appleProperties;
        this.objectMapper = objectMapper;
    }

    /**
     * Validates a device token by calling Apple's DeviceCheck API.
     * Also queries the current two-bit state if the device token is valid.
     *
     * @param deviceToken   the device token from DCDevice
     * @param appId         the application identifier
     * @param transactionId unique transaction identifier
     * @return a map with validation result and current bit state
     */
    @Transactional
    public Map<String, Object> validateDeviceToken(String deviceToken, String appId, String transactionId) {
        log.debug("Validating DeviceCheck token for app: {}, txn: {}", appId, transactionId);

        // Generate JWT for Apple API authentication
        String jwt = generateAppleJwt();

        // Validate the device token with Apple
        validateTokenWithApple(deviceToken, jwt, transactionId);

        // Compute a device hash from the token for local storage
        String deviceHash = computeDeviceHash(deviceToken);

        // Query or create device state
        DeviceCheckStateEntity state = stateRepository
                .findByDeviceHashAndAppId(deviceHash, appId)
                .orElseGet(() -> {
                    DeviceCheckStateEntity newState = DeviceCheckStateEntity.builder()
                            .deviceHash(deviceHash)
                            .appId(appId)
                            .bit0(false)
                            .bit1(false)
                            .build();
                    return stateRepository.save(newState);
                });

        log.info("DeviceCheck token validated for device: {}", deviceHash);

        return Map.of(
                "valid", true,
                "deviceHash", deviceHash,
                "bit0", state.isBit0(),
                "bit1", state.isBit1(),
                "lastUpdated", state.getLastUpdated().toString()
        );
    }

    /**
     * Updates the per-device two-bit state.
     *
     * @param deviceToken the device token from DCDevice
     * @param appId       the application identifier
     * @param bit0        fraud flag value
     * @param bit1        trusted flag value
     * @return a map with the updated state
     */
    @Transactional
    public Map<String, Object> updateBits(String deviceToken, String appId, boolean bit0, boolean bit1) {
        log.debug("Updating DeviceCheck bits for app: {}", appId);

        String jwt = generateAppleJwt();
        String deviceHash = computeDeviceHash(deviceToken);

        // Update bits via Apple API
        updateBitsWithApple(deviceToken, jwt, bit0, bit1);

        // Update local state
        DeviceCheckStateEntity state = stateRepository
                .findByDeviceHashAndAppId(deviceHash, appId)
                .orElseGet(() -> DeviceCheckStateEntity.builder()
                        .deviceHash(deviceHash)
                        .appId(appId)
                        .build());

        state.setBit0(bit0);
        state.setBit1(bit1);
        stateRepository.save(state);

        log.info("DeviceCheck bits updated for device: {} -> bit0={}, bit1={}", deviceHash, bit0, bit1);

        return Map.of(
                "deviceHash", deviceHash,
                "bit0", bit0,
                "bit1", bit1,
                "updatedAt", Instant.now().toString()
        );
    }

    /**
     * Queries the current two-bit state for a device.
     *
     * @param deviceToken the device token from DCDevice
     * @param appId       the application identifier
     * @return a map with the current bit state
     */
    @Transactional(readOnly = true)
    public Map<String, Object> queryBits(String deviceToken, String appId) {
        String deviceHash = computeDeviceHash(deviceToken);
        log.debug("Querying DeviceCheck bits for device: {}", deviceHash);

        DeviceCheckStateEntity state = stateRepository
                .findByDeviceHashAndAppId(deviceHash, appId)
                .orElseThrow(() -> new PMSSException("DEVICE_CHECK_STATE_NOT_FOUND",
                        "No DeviceCheck state found for device: " + deviceHash));

        return Map.of(
                "deviceHash", deviceHash,
                "bit0", state.isBit0(),
                "bit1", state.isBit1(),
                "lastUpdated", state.getLastUpdated().toString()
        );
    }

    /**
     * Generates a JWT for Apple API authentication using ES256 algorithm.
     * The JWT is signed with the AuthKey .p8 file.
     *
     * @return signed JWT string
     */
    String generateAppleJwt() {
        String teamId = appleProperties != null ? appleProperties.teamId() : null;
        String keyId = appleProperties != null ? appleProperties.keyId() : null;
        String authKeyPath = appleProperties != null ? appleProperties.authKeyPath() : null;

        if (teamId == null || teamId.isBlank() || keyId == null || keyId.isBlank()) {
            throw new PMSSException("DEVICE_CHECK_CONFIG_ERROR",
                    "Apple TeamID and KeyID must be configured");
        }

        try {
            ECPrivateKey privateKey = loadAuthKey(authKeyPath);

            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                    .keyID(keyId)
                    .build();

            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(teamId)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(1800))) // 30 minutes
                    .build();

            SignedJWT signedJWT = new SignedJWT(header, claims);
            JWSSigner signer = new ECDSASigner(privateKey);
            signedJWT.sign(signer);

            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new PMSSException("DEVICE_CHECK_JWT_ERROR",
                    "Failed to sign JWT for Apple API: " + e.getMessage(), e);
        }
    }

    /**
     * Loads the Apple AuthKey (.p8) private key from the filesystem.
     *
     * @param authKeyPath path to the .p8 file
     * @return the EC private key
     */
    private ECPrivateKey loadAuthKey(String authKeyPath) {
        if (authKeyPath == null || authKeyPath.isBlank()) {
            throw new PMSSException("DEVICE_CHECK_CONFIG_ERROR",
                    "Apple AuthKey path is not configured");
        }

        try {
            String keyContent = Files.readString(Path.of(authKeyPath));

            // Strip PEM headers/footers
            String keyBase64 = keyContent
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .replaceAll("\\s+", "");

            byte[] keyBytes = Base64.getDecoder().decode(keyBase64);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            return (ECPrivateKey) keyFactory.generatePrivate(keySpec);
        } catch (IOException e) {
            throw new PMSSException("DEVICE_CHECK_KEY_ERROR",
                    "Failed to read AuthKey file: " + authKeyPath, e);
        } catch (Exception e) {
            throw new PMSSException("DEVICE_CHECK_KEY_ERROR",
                    "Failed to parse AuthKey: " + e.getMessage(), e);
        }
    }

    /**
     * Validates a device token with Apple's DeviceCheck API.
     */
    private void validateTokenWithApple(String deviceToken, String jwt, String transactionId) {
        try {
            Map<String, Object> requestBody = Map.of(
                    "device_token", deviceToken,
                    "transaction_id", transactionId,
                    "timestamp", System.currentTimeMillis()
            );

            appleWebClient.post()
                    .uri(DEVICE_CHECK_VALIDATE_PATH)
                    .header("Authorization", "Bearer " + jwt)
                    .bodyValue(requestBody)
                    .retrieve()
                    .toBodilessEntity()
                    .block();

            log.debug("Device token validated successfully with Apple");
        } catch (WebClientResponseException e) {
            log.error("Apple DeviceCheck validate error: {} {}", e.getStatusCode(), e.getResponseBodyAsString());
            throw new PMSSException("DEVICE_CHECK_VALIDATION_FAILED",
                    "Apple DeviceCheck validation failed: " + e.getStatusCode(), e);
        } catch (Exception e) {
            if (e instanceof PMSSException) {
                throw (PMSSException) e;
            }
            throw new PMSSException("DEVICE_CHECK_API_ERROR",
                    "Failed to call Apple DeviceCheck API: " + e.getMessage(), e);
        }
    }

    /**
     * Updates the two-bit state via Apple's DeviceCheck API.
     */
    private void updateBitsWithApple(String deviceToken, String jwt, boolean bit0, boolean bit1) {
        try {
            Map<String, Object> requestBody = Map.of(
                    "device_token", deviceToken,
                    "transaction_id", UUID.randomUUID().toString(),
                    "timestamp", System.currentTimeMillis(),
                    "bit0", bit0,
                    "bit1", bit1
            );

            appleWebClient.post()
                    .uri(DEVICE_CHECK_UPDATE_PATH)
                    .header("Authorization", "Bearer " + jwt)
                    .bodyValue(requestBody)
                    .retrieve()
                    .toBodilessEntity()
                    .block();

            log.debug("Device bits updated successfully with Apple");
        } catch (WebClientResponseException e) {
            log.error("Apple DeviceCheck update error: {} {}", e.getStatusCode(), e.getResponseBodyAsString());
            throw new PMSSException("DEVICE_CHECK_UPDATE_FAILED",
                    "Apple DeviceCheck update failed: " + e.getStatusCode(), e);
        } catch (Exception e) {
            if (e instanceof PMSSException) {
                throw (PMSSException) e;
            }
            throw new PMSSException("DEVICE_CHECK_API_ERROR",
                    "Failed to call Apple DeviceCheck API: " + e.getMessage(), e);
        }
    }

    /**
     * Computes a SHA-256 hash of the device token for local storage.
     * The raw device token is not stored for privacy.
     */
    String computeDeviceHash(String deviceToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(deviceToken.getBytes());
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("DEVICE_CHECK_INTERNAL_ERROR",
                    "SHA-256 algorithm not available", e);
        }
    }
}
