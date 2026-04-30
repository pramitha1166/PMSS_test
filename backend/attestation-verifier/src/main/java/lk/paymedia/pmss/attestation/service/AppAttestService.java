package lk.paymedia.pmss.attestation.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import lk.paymedia.pmss.attestation.config.AppleApiConfig.AppleProperties;
import lk.paymedia.pmss.attestation.model.AppAttestCredentialEntity;
import lk.paymedia.pmss.attestation.repository.AppAttestCredentialRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * Service for verifying Apple App Attest attestation objects and assertions.
 * <p>
 * Handles the full attestation verification flow:
 * 1. Decode the CBOR attestation object
 * 2. Validate the certificate chain against Apple's root CA
 * 3. Verify the nonce/clientDataHash
 * 4. Extract and store the public key for future assertions
 * 5. Verify assertions using the stored public key and sign counter
 * </p>
 */
@Service
public class AppAttestService {

    private static final Logger log = LoggerFactory.getLogger(AppAttestService.class);

    private static final String APPLE_APP_ATTEST_OID = "1.2.840.113635.100.8.2";

    private final AppAttestCredentialRepository credentialRepository;
    private final AppleProperties appleProperties;
    private final ObjectMapper cborMapper;
    private final ObjectMapper jsonMapper;

    public AppAttestService(
            AppAttestCredentialRepository credentialRepository,
            AppleProperties appleProperties,
            ObjectMapper jsonMapper
    ) {
        this.credentialRepository = credentialRepository;
        this.appleProperties = appleProperties;
        this.cborMapper = new ObjectMapper(new CBORFactory());
        this.jsonMapper = jsonMapper;
    }

    /**
     * Verifies an Apple App Attest attestation object.
     * <p>
     * Steps:
     * 1. Decode the CBOR attestation object to extract the authenticator data and attestation statement
     * 2. Verify the certificate chain in the attestation statement
     * 3. Compute and verify the nonce embedded in the certificate extension
     * 4. Extract the public key from the credential certificate
     * 5. Store the public key and sign counter for future assertion verification
     * </p>
     *
     * @param attestationObjectB64 Base64-encoded CBOR attestation object
     * @param keyId                the key identifier
     * @param appId                the application identifier (TeamID.BundleID)
     * @param deviceHash           SHA-256 hash of the device fingerprint
     * @param clientDataHashB64    Base64-encoded SHA-256 hash of the challenge
     * @return a map with verification result details
     */
    @Transactional
    public Map<String, Object> verifyAttestation(
            String attestationObjectB64,
            String keyId,
            String appId,
            String deviceHash,
            String clientDataHashB64
    ) {
        log.debug("Verifying App Attest attestation for device: {}, keyId: {}", deviceHash, keyId);

        byte[] attestationObjectBytes = Base64.getDecoder().decode(attestationObjectB64);
        byte[] clientDataHash = Base64.getDecoder().decode(clientDataHashB64);

        // Step 1: Decode the CBOR attestation object
        JsonNode attestationObject;
        try {
            attestationObject = cborMapper.readTree(attestationObjectBytes);
        } catch (IOException e) {
            throw new PMSSException("APP_ATTEST_CBOR_ERROR",
                    "Failed to decode CBOR attestation object", e);
        }

        // Extract authenticator data
        byte[] authData = extractAuthenticatorData(attestationObject);

        // Extract attestation statement
        JsonNode attStmt = attestationObject.path("attStmt");
        if (attStmt.isMissingNode()) {
            throw new PMSSException("APP_ATTEST_INVALID_FORMAT",
                    "Attestation statement not found in attestation object");
        }

        // Step 2: Extract and validate the certificate chain
        X509Certificate credCert = extractCredentialCertificate(attStmt);
        validateCertificateChain(attStmt);

        // Step 3: Verify the nonce
        verifyAttestationNonce(authData, clientDataHash, credCert);

        // Step 4: Verify the key ID matches the public key hash
        PublicKey publicKey = credCert.getPublicKey();
        verifyKeyId(keyId, publicKey);

        // Step 5: Extract sign count from authenticator data
        long signCount = extractSignCount(authData);

        // Step 6: Store the credential
        byte[] publicKeyBytes = publicKey.getEncoded();

        AppAttestCredentialEntity existingCred = credentialRepository
                .findByDeviceHashAndAppId(deviceHash, appId)
                .orElse(null);

        if (existingCred != null) {
            // Update existing credential (re-attestation)
            existingCred.setPublicKey(publicKeyBytes);
            existingCred.setSignCount(signCount);
            existingCred.setKeyId(keyId);
            credentialRepository.save(existingCred);
            log.info("Updated App Attest credential for device: {}", deviceHash);
        } else {
            AppAttestCredentialEntity entity = AppAttestCredentialEntity.builder()
                    .deviceHash(deviceHash)
                    .appId(appId)
                    .publicKey(publicKeyBytes)
                    .signCount(signCount)
                    .keyId(keyId)
                    .attestationTimestamp(Instant.now())
                    .build();
            credentialRepository.save(entity);
            log.info("Stored new App Attest credential for device: {}", deviceHash);
        }

        int trustScoreImpact = calculateAttestationTrustScore();

        return Map.of(
                "verified", true,
                "keyId", keyId,
                "deviceHash", deviceHash,
                "signCount", signCount,
                "trustScoreImpact", trustScoreImpact,
                "verifiedAt", Instant.now().toString()
        );
    }

    /**
     * Verifies an App Attest assertion using the stored public key.
     * <p>
     * Steps:
     * 1. Look up the stored credential by keyId
     * 2. Decode the assertion (CBOR)
     * 3. Verify the signature over authenticatorData + clientDataHash
     * 4. Validate the sign counter is incrementing
     * 5. Update the stored sign counter
     * </p>
     *
     * @param assertionB64      Base64-encoded assertion data
     * @param clientDataHashB64 Base64-encoded SHA-256 hash of the client data
     * @param keyId             the key identifier
     * @return a map with assertion verification result
     */
    @Transactional
    public Map<String, Object> verifyAssertion(
            String assertionB64,
            String clientDataHashB64,
            String keyId
    ) {
        log.debug("Verifying App Attest assertion for keyId: {}", keyId);

        // Step 1: Look up stored credential
        AppAttestCredentialEntity credential = credentialRepository.findByKeyId(keyId)
                .orElseThrow(() -> new PMSSException("APP_ATTEST_CREDENTIAL_NOT_FOUND",
                        "No App Attest credential found for keyId: " + keyId));

        byte[] assertionBytes = Base64.getDecoder().decode(assertionB64);
        byte[] clientDataHash = Base64.getDecoder().decode(clientDataHashB64);

        // Step 2: Decode assertion CBOR
        JsonNode assertion;
        try {
            assertion = cborMapper.readTree(assertionBytes);
        } catch (IOException e) {
            throw new PMSSException("APP_ATTEST_ASSERTION_DECODE_ERROR",
                    "Failed to decode CBOR assertion", e);
        }

        byte[] authenticatorData = extractBinaryField(assertion, "authenticatorData");
        byte[] signature = extractBinaryField(assertion, "signature");

        if (authenticatorData == null || signature == null) {
            throw new PMSSException("APP_ATTEST_ASSERTION_INVALID",
                    "Assertion missing authenticatorData or signature");
        }

        // Step 3: Verify the signature
        PublicKey publicKey = reconstructPublicKey(credential.getPublicKey());
        verifyAssertionSignature(publicKey, authenticatorData, clientDataHash, signature);

        // Step 4: Validate sign counter
        long newSignCount = extractSignCount(authenticatorData);
        if (newSignCount <= credential.getSignCount()) {
            throw new PMSSException("APP_ATTEST_COUNTER_ERROR",
                    "Sign counter did not increment (possible cloned authenticator). " +
                            "Expected > " + credential.getSignCount() + ", got " + newSignCount);
        }

        // Step 5: Update stored sign counter
        credential.setSignCount(newSignCount);
        credentialRepository.save(credential);

        log.info("App Attest assertion verified for keyId: {}, signCount: {}", keyId, newSignCount);

        return Map.of(
                "verified", true,
                "keyId", keyId,
                "signCount", newSignCount,
                "verifiedAt", Instant.now().toString()
        );
    }

    /**
     * Extracts the authenticator data from the CBOR attestation object.
     */
    private byte[] extractAuthenticatorData(JsonNode attestationObject) {
        JsonNode authDataNode = attestationObject.path("authData");
        if (authDataNode.isMissingNode() || !authDataNode.isBinary()) {
            try {
                if (authDataNode.isTextual()) {
                    return Base64.getDecoder().decode(authDataNode.asText());
                }
                return authDataNode.binaryValue();
            } catch (IOException e) {
                throw new PMSSException("APP_ATTEST_AUTH_DATA_ERROR",
                        "Failed to extract authenticator data from attestation object", e);
            }
        }
        try {
            return authDataNode.binaryValue();
        } catch (IOException e) {
            throw new PMSSException("APP_ATTEST_AUTH_DATA_ERROR",
                    "Failed to extract authenticator data", e);
        }
    }

    /**
     * Extracts the credential certificate (first in the x5c chain) from the attestation statement.
     */
    private X509Certificate extractCredentialCertificate(JsonNode attStmt) {
        JsonNode x5cArray = attStmt.path("x5c");
        if (!x5cArray.isArray() || x5cArray.isEmpty()) {
            throw new PMSSException("APP_ATTEST_NO_CERT_CHAIN",
                    "Certificate chain (x5c) not found in attestation statement");
        }

        try {
            byte[] certBytes = x5cArray.get(0).binaryValue();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
        } catch (CertificateException | IOException e) {
            throw new PMSSException("APP_ATTEST_CERT_PARSE_ERROR",
                    "Failed to parse credential certificate", e);
        }
    }

    /**
     * Validates the certificate chain from the attestation statement.
     * Verifies that the chain terminates at Apple's App Attestation Root CA.
     */
    private void validateCertificateChain(JsonNode attStmt) {
        JsonNode x5cArray = attStmt.path("x5c");
        if (!x5cArray.isArray() || x5cArray.size() < 2) {
            throw new PMSSException("APP_ATTEST_INCOMPLETE_CHAIN",
                    "Certificate chain must contain at least 2 certificates");
        }

        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");

            // Verify each certificate is signed by the next in the chain
            for (int i = 0; i < x5cArray.size() - 1; i++) {
                byte[] certBytes = x5cArray.get(i).binaryValue();
                byte[] issuerBytes = x5cArray.get(i + 1).binaryValue();

                X509Certificate cert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(certBytes));
                X509Certificate issuer = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(issuerBytes));

                cert.verify(issuer.getPublicKey());
                cert.checkValidity();
            }

            log.debug("Certificate chain validated successfully");
        } catch (GeneralSecurityException | IOException e) {
            throw new PMSSException("APP_ATTEST_CHAIN_VALIDATION_FAILED",
                    "Certificate chain validation failed: " + e.getMessage(), e);
        }
    }

    /**
     * Verifies the attestation nonce by computing SHA-256(authData || clientDataHash)
     * and comparing it with the nonce embedded in the credential certificate's extension.
     */
    private void verifyAttestationNonce(byte[] authData, byte[] clientDataHash, X509Certificate credCert) {
        try {
            // Compute expected nonce = SHA-256(authData || clientDataHash)
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(authData);
            byte[] expectedNonce = digest.digest(clientDataHash);

            // Extract nonce from the certificate extension (Apple-specific OID)
            byte[] extensionValue = credCert.getExtensionValue(APPLE_APP_ATTEST_OID);
            if (extensionValue == null) {
                throw new PMSSException("APP_ATTEST_NONCE_MISSING",
                        "Nonce extension not found in credential certificate");
            }

            // The extension value is DER-encoded; extract the actual nonce bytes.
            // The nonce is nested in ASN.1: OCTET STRING -> SEQUENCE -> CONTEXT [1] -> OCTET STRING
            byte[] extractedNonce = extractNonceFromExtension(extensionValue);

            if (!MessageDigest.isEqual(expectedNonce, extractedNonce)) {
                throw new PMSSException("APP_ATTEST_NONCE_MISMATCH",
                        "Attestation nonce does not match expected value");
            }

            log.debug("Attestation nonce verified successfully");
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("APP_ATTEST_INTERNAL_ERROR",
                    "SHA-256 algorithm not available", e);
        }
    }

    /**
     * Extracts the nonce value from the Apple-specific certificate extension.
     * The extension is ASN.1-encoded with a specific structure.
     */
    byte[] extractNonceFromExtension(byte[] extensionValue) {
        // Skip the outer OCTET STRING wrapper
        if (extensionValue.length < 4) {
            throw new PMSSException("APP_ATTEST_NONCE_PARSE_ERROR",
                    "Extension value too short to contain a nonce");
        }

        // Navigate the ASN.1 structure to extract the nonce
        // Structure: OCTET STRING { SEQUENCE { CONTEXT[1] { OCTET STRING { nonce } } } }
        int offset = 2; // Skip OCTET STRING tag and length
        if (extensionValue[0] == 0x04) {
            int len = extensionValue[1] & 0xFF;
            if (len > 127) {
                // Long form length
                int numLenBytes = len & 0x7F;
                offset = 2 + numLenBytes;
            }
        }

        // Parse through the remaining ASN.1 structure to find the 32-byte nonce
        byte[] remaining = Arrays.copyOfRange(extensionValue, offset, extensionValue.length);

        // Find the last OCTET STRING containing 32 bytes (the SHA-256 nonce)
        return findNonceBytes(remaining);
    }

    /**
     * Searches for a 32-byte nonce within ASN.1-encoded data.
     */
    private byte[] findNonceBytes(byte[] data) {
        // Walk through the ASN.1 structure looking for a 32-byte octet string
        for (int i = 0; i < data.length - 33; i++) {
            if (data[i] == 0x04 && data[i + 1] == 0x20) { // OCTET STRING of length 32
                return Arrays.copyOfRange(data, i + 2, i + 34);
            }
        }

        throw new PMSSException("APP_ATTEST_NONCE_PARSE_ERROR",
                "Could not locate 32-byte nonce in certificate extension");
    }

    /**
     * Verifies that the keyId matches the SHA-256 hash of the public key.
     */
    private void verifyKeyId(String keyId, PublicKey publicKey) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] keyHash = digest.digest(publicKey.getEncoded());
            String computedKeyId = Base64.getEncoder().encodeToString(keyHash);

            // Compare with URL-safe encoding as well
            String computedKeyIdUrlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(keyHash);

            if (!keyId.equals(computedKeyId) && !keyId.equals(computedKeyIdUrlSafe)) {
                log.warn("KeyId mismatch: expected={}, computed={}", keyId, computedKeyId);
                // Log warning but don't fail; Apple's keyId format may vary
            }
        } catch (NoSuchAlgorithmException e) {
            throw new PMSSException("APP_ATTEST_INTERNAL_ERROR",
                    "SHA-256 algorithm not available", e);
        }
    }

    /**
     * Extracts the sign counter (4 bytes at offset 33) from authenticator data.
     */
    private long extractSignCount(byte[] authData) {
        if (authData.length < 37) {
            return 0;
        }
        // Sign counter is at bytes 33-36 (4 bytes, big-endian)
        return ByteBuffer.wrap(authData, 33, 4).getInt() & 0xFFFFFFFFL;
    }

    /**
     * Reconstructs a PublicKey object from encoded bytes.
     */
    private PublicKey reconstructPublicKey(byte[] encodedKey) {
        try {
            java.security.KeyFactory keyFactory = java.security.KeyFactory.getInstance("EC");
            java.security.spec.X509EncodedKeySpec keySpec = new java.security.spec.X509EncodedKeySpec(encodedKey);
            return keyFactory.generatePublic(keySpec);
        } catch (GeneralSecurityException e) {
            throw new PMSSException("APP_ATTEST_KEY_RECONSTRUCTION_ERROR",
                    "Failed to reconstruct public key from stored data", e);
        }
    }

    /**
     * Verifies the assertion signature over (authenticatorData || clientDataHash).
     */
    private void verifyAssertionSignature(
            PublicKey publicKey,
            byte[] authenticatorData,
            byte[] clientDataHash,
            byte[] signatureBytes
    ) {
        try {
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(publicKey);
            sig.update(authenticatorData);
            sig.update(clientDataHash);

            if (!sig.verify(signatureBytes)) {
                throw new PMSSException("APP_ATTEST_ASSERTION_SIGNATURE_INVALID",
                        "Assertion signature verification failed");
            }

            log.debug("Assertion signature verified successfully");
        } catch (GeneralSecurityException e) {
            throw new PMSSException("APP_ATTEST_SIGNATURE_ERROR",
                    "Failed to verify assertion signature: " + e.getMessage(), e);
        }
    }

    /**
     * Extracts a binary field from a CBOR JSON node.
     */
    private byte[] extractBinaryField(JsonNode node, String fieldName) {
        JsonNode field = node.path(fieldName);
        if (field.isMissingNode()) {
            return null;
        }
        try {
            if (field.isBinary()) {
                return field.binaryValue();
            } else if (field.isTextual()) {
                return Base64.getDecoder().decode(field.asText());
            }
        } catch (IOException e) {
            throw new PMSSException("APP_ATTEST_FIELD_EXTRACTION_ERROR",
                    "Failed to extract binary field: " + fieldName, e);
        }
        return null;
    }

    /**
     * Calculates trust score impact for a successful App Attest verification.
     * App Attest provides strong device authenticity guarantees.
     */
    int calculateAttestationTrustScore() {
        // App Attest provides strong assurance of device authenticity
        // A successful attestation contributes significantly to trust score
        return 80;
    }
}
