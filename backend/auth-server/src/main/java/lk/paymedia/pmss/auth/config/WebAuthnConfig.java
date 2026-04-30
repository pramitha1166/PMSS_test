package lk.paymedia.pmss.auth.config;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;
import java.util.Set;

/**
 * Configuration for WebAuthn4J library components.
 * Defines the relying party settings, supported algorithms, and validation managers.
 */
@Configuration
public class WebAuthnConfig {

    @Value("${pmss.auth.fido.rp-id}")
    private String rpId;

    @Value("${pmss.auth.fido.rp-name}")
    private String rpName;

    @Value("${pmss.auth.fido.origin}")
    private String origin;

    @Value("${pmss.auth.fido.timeout-ms:60000}")
    private long timeoutMs;

    @Value("${pmss.auth.fido.attestation-conveyance:direct}")
    private String attestationConveyance;

    @Value("${pmss.auth.fido.user-verification:preferred}")
    private String userVerification;

    /**
     * ObjectConverter used by WebAuthn4J for serialization and deserialization
     * of CBOR and JSON data in WebAuthn operations.
     */
    @Bean
    public ObjectConverter objectConverter() {
        return new ObjectConverter();
    }

    /**
     * WebAuthnManager configured for both registration and authentication.
     * Uses default attestation statement validators and trust anchors.
     */
    @Bean
    public WebAuthnManager webAuthnManager(ObjectConverter objectConverter) {
        return WebAuthnManager.createNonStrictWebAuthnManager(objectConverter);
    }

    /**
     * Supported COSE algorithm identifiers for credential creation.
     * ES256 (ECDSA with P-256) is preferred; RS256 (RSASSA-PKCS1-v1_5 with SHA-256)
     * is provided as a fallback for legacy authenticators.
     */
    @Bean
    public List<COSEAlgorithmIdentifier> supportedAlgorithms() {
        return List.of(
                COSEAlgorithmIdentifier.ES256,
                COSEAlgorithmIdentifier.RS256
        );
    }

    @Bean
    public WebAuthnProperties webAuthnProperties() {
        return new WebAuthnProperties(rpId, rpName, origin, timeoutMs, attestationConveyance, userVerification);
    }

    /**
     * Immutable container for WebAuthn relying party configuration.
     */
    public record WebAuthnProperties(
            String rpId,
            String rpName,
            String origin,
            long timeoutMs,
            String attestationConveyance,
            String userVerification
    ) {
    }
}
