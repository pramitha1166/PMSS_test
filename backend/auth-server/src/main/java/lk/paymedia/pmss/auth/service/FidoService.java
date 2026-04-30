package lk.paymedia.pmss.auth.service;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AttestationConveyancePreference;
import com.webauthn4j.data.AuthenticatorAttachment;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.RegistrationRequest;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticationRequest;
import com.webauthn4j.data.UserVerificationRequirement;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.authenticator.Authenticator;
import com.webauthn4j.authenticator.AuthenticatorImpl;
import lk.paymedia.pmss.auth.config.WebAuthnConfig.WebAuthnProperties;
import lk.paymedia.pmss.auth.dto.FidoAuthenticationResponse;
import lk.paymedia.pmss.auth.dto.FidoCredentialInfo;
import lk.paymedia.pmss.auth.dto.FidoRegistrationResponse;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.model.FidoCredentialEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.auth.repository.FidoCredentialRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Service implementing full FIDO2/WebAuthn registration and authentication flows.
 * Uses WebAuthn4J for attestation verification and assertion validation.
 */
@Service
public class FidoService {

    private static final Logger log = LoggerFactory.getLogger(FidoService.class);

    private static final int CHALLENGE_LENGTH = 32;
    private static final long CHALLENGE_EXPIRY_SECONDS = 300;

    private final FidoCredentialRepository credentialRepository;
    private final AuthChallengeRepository challengeRepository;
    private final WebAuthnManager webAuthnManager;
    private final ObjectConverter objectConverter;
    private final List<COSEAlgorithmIdentifier> supportedAlgorithms;
    private final WebAuthnProperties webAuthnProperties;
    private final SecureRandom secureRandom;

    public FidoService(
            FidoCredentialRepository credentialRepository,
            AuthChallengeRepository challengeRepository,
            WebAuthnManager webAuthnManager,
            ObjectConverter objectConverter,
            List<COSEAlgorithmIdentifier> supportedAlgorithms,
            WebAuthnProperties webAuthnProperties
    ) {
        this.credentialRepository = credentialRepository;
        this.challengeRepository = challengeRepository;
        this.webAuthnManager = webAuthnManager;
        this.objectConverter = objectConverter;
        this.supportedAlgorithms = supportedAlgorithms;
        this.webAuthnProperties = webAuthnProperties;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Generates FIDO2 registration options (PublicKeyCredentialCreationOptions).
     * Creates a challenge, stores it, and returns the options for the client.
     *
     * @param userId      the user identifier
     * @param appId       the application identifier
     * @param displayName optional human-readable display name
     * @return registration options to be forwarded to the WebAuthn client
     */
    @Transactional
    public FidoRegistrationResponse generateRegistrationOptions(String userId, String appId, String displayName) {
        log.debug("Generating FIDO2 registration options for user: {}", userId);

        byte[] challengeBytes = generateChallengeBytes();
        String challengeId = UUID.randomUUID().toString();

        // Persist the challenge for later verification
        AuthChallengeEntity challengeEntity = AuthChallengeEntity.builder()
                .challengeId(challengeId)
                .userId(userId)
                .appId(appId)
                .type(AuthChallengeEntity.ChallengeType.FIDO)
                .challenge(challengeBytes)
                .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                .expiresAt(Instant.now().plusSeconds(CHALLENGE_EXPIRY_SECONDS))
                .build();
        challengeRepository.save(challengeEntity);

        // Build the list of existing credential IDs to exclude (prevent re-registration)
        List<String> excludeCredentials = credentialRepository
                .findByUserIdAndAppIdAndRevokedFalse(userId, appId)
                .stream()
                .map(cred -> Base64.getUrlEncoder().withoutPadding().encodeToString(cred.getCredentialId()))
                .toList();

        // Map supported algorithms to public key credential parameters
        List<FidoRegistrationResponse.PubKeyCredParam> pubKeyCredParams = supportedAlgorithms.stream()
                .map(alg -> new FidoRegistrationResponse.PubKeyCredParam("public-key", alg.getValue()))
                .toList();

        String effectiveDisplayName = (displayName != null && !displayName.isBlank()) ? displayName : userId;

        return new FidoRegistrationResponse(
                challengeId,
                Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes),
                webAuthnProperties.rpId(),
                webAuthnProperties.rpName(),
                Base64.getUrlEncoder().withoutPadding().encodeToString(userId.getBytes(StandardCharsets.UTF_8)),
                userId,
                effectiveDisplayName,
                pubKeyCredParams,
                webAuthnProperties.timeoutMs(),
                webAuthnProperties.attestationConveyance(),
                "platform",
                webAuthnProperties.userVerification(),
                excludeCredentials
        );
    }

    /**
     * Verifies a FIDO2 registration response from the client.
     * Validates the attestation object using WebAuthn4J and stores the credential.
     *
     * @param challengeId      the server-side challenge ID
     * @param credentialIdB64  Base64URL-encoded credential ID
     * @param attestationObjB64 Base64URL-encoded attestation object
     * @param clientDataJsonB64 Base64URL-encoded client data JSON
     * @param transports       comma-separated transport hints
     * @return information about the newly registered credential
     */
    @Transactional
    public FidoCredentialInfo verifyRegistration(
            String challengeId,
            String credentialIdB64,
            String attestationObjB64,
            String clientDataJsonB64,
            String transports
    ) {
        log.debug("Verifying FIDO2 registration for challenge: {}", challengeId);

        AuthChallengeEntity challengeEntity = challengeRepository
                .findByChallengeIdAndStatus(challengeId, AuthChallengeEntity.ChallengeStatus.PENDING)
                .orElseThrow(() -> new PMSSException("FIDO_CHALLENGE_NOT_FOUND",
                        "Challenge not found or already used: " + challengeId));

        if (challengeEntity.getExpiresAt().isBefore(Instant.now())) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.EXPIRED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("FIDO_CHALLENGE_EXPIRED", "Registration challenge has expired");
        }

        byte[] clientDataJson = Base64.getUrlDecoder().decode(clientDataJsonB64);
        byte[] attestationObject = Base64.getUrlDecoder().decode(attestationObjB64);

        // Build server property from stored challenge
        Origin origin = new Origin(webAuthnProperties.origin());
        Challenge challenge = new DefaultChallenge(challengeEntity.getChallenge());
        ServerProperty serverProperty = new ServerProperty(origin, webAuthnProperties.rpId(), challenge, null);

        // Construct registration request and parameters
        RegistrationRequest registrationRequest = new RegistrationRequest(attestationObject, clientDataJson);
        RegistrationParameters registrationParameters = new RegistrationParameters(
                serverProperty,
                null,
                false,
                true
        );

        // Validate the registration with WebAuthn4J
        RegistrationData registrationData;
        try {
            registrationData = webAuthnManager.validate(registrationRequest, registrationParameters);
        } catch (Exception e) {
            log.error("FIDO2 registration validation failed for challenge: {}", challengeId, e);
            throw new PMSSException("FIDO_REGISTRATION_FAILED",
                    "Registration validation failed: " + e.getMessage(), e);
        }

        // Extract credential data from the attestation
        AttestationObject attestationObj = registrationData.getAttestationObject();
        AuthenticatorData<?> authData = attestationObj.getAuthenticatorData();
        AttestedCredentialData attestedCredData = authData.getAttestedCredentialData();

        if (attestedCredData == null) {
            throw new PMSSException("FIDO_REGISTRATION_FAILED", "No attested credential data in registration response");
        }

        byte[] credentialId = Base64.getUrlDecoder().decode(credentialIdB64);

        // Serialize the public key for storage
        byte[] publicKeyBytes = objectConverter.getCborConverter()
                .writeValueAsBytes(attestedCredData.getCOSEKey());

        // Persist the credential
        FidoCredentialEntity credentialEntity = FidoCredentialEntity.builder()
                .userId(challengeEntity.getUserId())
                .appId(challengeEntity.getAppId())
                .credentialId(credentialId)
                .publicKey(publicKeyBytes)
                .signCount(authData.getSignCount())
                .attestationType(attestationObj.getAttestationStatement().getFormat())
                .transports(transports)
                .build();
        credentialRepository.save(credentialEntity);

        // Mark challenge as used
        challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.APPROVED);
        challengeRepository.save(challengeEntity);

        log.info("FIDO2 credential registered for user: {}", challengeEntity.getUserId());

        return new FidoCredentialInfo(
                credentialIdB64,
                credentialEntity.getAttestationType(),
                transports,
                credentialEntity.getSignCount(),
                credentialEntity.getCreatedAt(),
                null,
                false
        );
    }

    /**
     * Generates FIDO2 authentication options (PublicKeyCredentialRequestOptions).
     *
     * @param userId the user identifier
     * @param appId  the application identifier
     * @return authentication options to be forwarded to the WebAuthn client
     */
    @Transactional
    public FidoAuthenticationResponse generateAuthenticationOptions(String userId, String appId) {
        log.debug("Generating FIDO2 authentication options for user: {}", userId);

        List<FidoCredentialEntity> credentials = credentialRepository
                .findByUserIdAndAppIdAndRevokedFalse(userId, appId);

        if (credentials.isEmpty()) {
            throw new PMSSException("FIDO_NO_CREDENTIALS",
                    "No registered FIDO credentials found for user: " + userId);
        }

        byte[] challengeBytes = generateChallengeBytes();
        String challengeId = UUID.randomUUID().toString();

        AuthChallengeEntity challengeEntity = AuthChallengeEntity.builder()
                .challengeId(challengeId)
                .userId(userId)
                .appId(appId)
                .type(AuthChallengeEntity.ChallengeType.FIDO)
                .challenge(challengeBytes)
                .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                .expiresAt(Instant.now().plusSeconds(CHALLENGE_EXPIRY_SECONDS))
                .build();
        challengeRepository.save(challengeEntity);

        List<FidoAuthenticationResponse.AllowCredential> allowCredentials = credentials.stream()
                .map(cred -> new FidoAuthenticationResponse.AllowCredential(
                        "public-key",
                        Base64.getUrlEncoder().withoutPadding().encodeToString(cred.getCredentialId()),
                        cred.getTransports() != null
                                ? Arrays.asList(cred.getTransports().split(","))
                                : List.of()
                ))
                .toList();

        return new FidoAuthenticationResponse(
                challengeId,
                Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes),
                webAuthnProperties.rpId(),
                webAuthnProperties.timeoutMs(),
                webAuthnProperties.userVerification(),
                allowCredentials
        );
    }

    /**
     * Verifies a FIDO2 authentication assertion from the client.
     *
     * @param challengeId       the server-side challenge ID
     * @param credentialIdB64   Base64URL-encoded credential ID
     * @param authenticatorDataB64 Base64URL-encoded authenticator data
     * @param clientDataJsonB64 Base64URL-encoded client data JSON
     * @param signatureB64      Base64URL-encoded signature
     * @return true if the assertion is valid
     */
    @Transactional
    public boolean verifyAuthentication(
            String challengeId,
            String credentialIdB64,
            String authenticatorDataB64,
            String clientDataJsonB64,
            String signatureB64
    ) {
        log.debug("Verifying FIDO2 authentication for challenge: {}", challengeId);

        AuthChallengeEntity challengeEntity = challengeRepository
                .findByChallengeIdAndStatus(challengeId, AuthChallengeEntity.ChallengeStatus.PENDING)
                .orElseThrow(() -> new PMSSException("FIDO_CHALLENGE_NOT_FOUND",
                        "Challenge not found or already used: " + challengeId));

        if (challengeEntity.getExpiresAt().isBefore(Instant.now())) {
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.EXPIRED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("FIDO_CHALLENGE_EXPIRED", "Authentication challenge has expired");
        }

        byte[] credentialId = Base64.getUrlDecoder().decode(credentialIdB64);
        byte[] authenticatorData = Base64.getUrlDecoder().decode(authenticatorDataB64);
        byte[] clientDataJson = Base64.getUrlDecoder().decode(clientDataJsonB64);
        byte[] signature = Base64.getUrlDecoder().decode(signatureB64);

        // Look up the stored credential
        FidoCredentialEntity storedCredential = credentialRepository
                .findByCredentialId(credentialId)
                .orElseThrow(() -> new PMSSException("FIDO_CREDENTIAL_NOT_FOUND",
                        "Credential not found for the provided credential ID"));

        if (storedCredential.isRevoked()) {
            throw new PMSSException("FIDO_CREDENTIAL_REVOKED", "Credential has been revoked");
        }

        // Deserialize stored public key
        var coseKey = objectConverter.getCborConverter()
                .readValue(storedCredential.getPublicKey(), com.webauthn4j.data.attestation.authenticator.COSEKey.class);

        // Build the authenticator for verification
        Authenticator authenticator = new AuthenticatorImpl(
                new AttestedCredentialData(
                        new com.webauthn4j.data.attestation.authenticator.AAGUID(new byte[16]),
                        credentialId,
                        coseKey
                ),
                null,
                storedCredential.getSignCount()
        );

        // Build server property
        Origin origin = new Origin(webAuthnProperties.origin());
        Challenge challenge = new DefaultChallenge(challengeEntity.getChallenge());
        ServerProperty serverProperty = new ServerProperty(origin, webAuthnProperties.rpId(), challenge, null);

        AuthenticationRequest authRequest = new AuthenticationRequest(
                credentialId,
                authenticatorData,
                clientDataJson,
                signature
        );
        AuthenticationParameters authParameters = new AuthenticationParameters(
                serverProperty,
                authenticator,
                null,
                true
        );

        // Validate the assertion
        AuthenticationData authenticationData;
        try {
            authenticationData = webAuthnManager.validate(authRequest, authParameters);
        } catch (Exception e) {
            log.error("FIDO2 authentication validation failed for challenge: {}", challengeId, e);
            challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.DENIED);
            challengeRepository.save(challengeEntity);
            throw new PMSSException("FIDO_AUTHENTICATION_FAILED",
                    "Authentication validation failed: " + e.getMessage(), e);
        }

        // Update sign count to detect cloned authenticators
        storedCredential.setSignCount(authenticationData.getAuthenticatorData().getSignCount());
        storedCredential.setLastUsedAt(Instant.now());
        credentialRepository.save(storedCredential);

        // Mark challenge as approved
        challengeEntity.setStatus(AuthChallengeEntity.ChallengeStatus.APPROVED);
        challengeRepository.save(challengeEntity);

        log.info("FIDO2 authentication successful for user: {}", challengeEntity.getUserId());
        return true;
    }

    /**
     * Lists all credentials for a user.
     *
     * @param userId the user identifier
     * @return list of credential information summaries
     */
    @Transactional(readOnly = true)
    public List<FidoCredentialInfo> listCredentials(String userId) {
        return credentialRepository.findByUserId(userId).stream()
                .map(cred -> new FidoCredentialInfo(
                        Base64.getUrlEncoder().withoutPadding().encodeToString(cred.getCredentialId()),
                        cred.getAttestationType(),
                        cred.getTransports(),
                        cred.getSignCount(),
                        cred.getCreatedAt(),
                        cred.getLastUsedAt(),
                        cred.isRevoked()
                ))
                .toList();
    }

    /**
     * Revokes a FIDO credential by its Base64URL-encoded credential ID.
     *
     * @param credentialIdB64 Base64URL-encoded credential ID
     */
    @Transactional
    public void revokeCredential(String credentialIdB64) {
        byte[] credentialId = Base64.getUrlDecoder().decode(credentialIdB64);
        FidoCredentialEntity credential = credentialRepository.findByCredentialId(credentialId)
                .orElseThrow(() -> new PMSSException("FIDO_CREDENTIAL_NOT_FOUND",
                        "Credential not found: " + credentialIdB64));

        credential.setRevoked(true);
        credentialRepository.save(credential);
        log.info("FIDO2 credential revoked: {}", credentialIdB64);
    }

    private byte[] generateChallengeBytes() {
        byte[] challenge = new byte[CHALLENGE_LENGTH];
        secureRandom.nextBytes(challenge);
        return challenge;
    }
}
