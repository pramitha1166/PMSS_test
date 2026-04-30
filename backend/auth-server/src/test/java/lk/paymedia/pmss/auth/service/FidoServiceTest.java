package lk.paymedia.pmss.auth.service;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import lk.paymedia.pmss.auth.config.WebAuthnConfig.WebAuthnProperties;
import lk.paymedia.pmss.auth.dto.FidoAuthenticationResponse;
import lk.paymedia.pmss.auth.dto.FidoCredentialInfo;
import lk.paymedia.pmss.auth.dto.FidoRegistrationResponse;
import lk.paymedia.pmss.auth.model.AuthChallengeEntity;
import lk.paymedia.pmss.auth.model.FidoCredentialEntity;
import lk.paymedia.pmss.auth.repository.AuthChallengeRepository;
import lk.paymedia.pmss.auth.repository.FidoCredentialRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for FidoService covering registration and authentication flows.
 */
@ExtendWith(MockitoExtension.class)
class FidoServiceTest {

    private static final String TEST_USER_ID = "user-123";
    private static final String TEST_APP_ID = "com.example.testapp";
    private static final String TEST_DISPLAY_NAME = "Test User";

    @Mock
    private FidoCredentialRepository credentialRepository;

    @Mock
    private AuthChallengeRepository challengeRepository;

    private FidoService fidoService;

    @BeforeEach
    void setUp() {
        ObjectConverter objectConverter = new ObjectConverter();
        WebAuthnManager webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager(objectConverter);
        List<COSEAlgorithmIdentifier> algorithms = List.of(
                COSEAlgorithmIdentifier.ES256,
                COSEAlgorithmIdentifier.RS256
        );
        WebAuthnProperties properties = new WebAuthnProperties(
                "paymedia.lk",
                "PayMedia Security Suite",
                "https://paymedia.lk",
                60000L,
                "direct",
                "preferred"
        );

        fidoService = new FidoService(
                credentialRepository,
                challengeRepository,
                webAuthnManager,
                objectConverter,
                algorithms,
                properties
        );
    }

    @Nested
    @DisplayName("generateRegistrationOptions")
    class GenerateRegistrationOptionsTests {

        @Test
        @DisplayName("should generate valid registration options")
        void shouldGenerateValidOptions() {
            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of());
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            FidoRegistrationResponse response = fidoService.generateRegistrationOptions(
                    TEST_USER_ID, TEST_APP_ID, TEST_DISPLAY_NAME);

            assertNotNull(response);
            assertNotNull(response.challengeId());
            assertNotNull(response.challengeBase64());
            assertEquals("paymedia.lk", response.rpId());
            assertEquals("PayMedia Security Suite", response.rpName());
            assertEquals(TEST_DISPLAY_NAME, response.userDisplayName());
            assertEquals(60000L, response.timeoutMs());
            assertEquals("direct", response.attestation());
            assertEquals("platform", response.authenticatorAttachment());
            assertEquals("preferred", response.userVerification());
            assertFalse(response.pubKeyCredParams().isEmpty());
        }

        @Test
        @DisplayName("should include exclude credentials for existing registrations")
        void shouldIncludeExcludeCredentials() {
            byte[] existingCredId = new byte[]{1, 2, 3, 4};
            FidoCredentialEntity existing = FidoCredentialEntity.builder()
                    .credentialId(existingCredId)
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .build();

            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of(existing));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            FidoRegistrationResponse response = fidoService.generateRegistrationOptions(
                    TEST_USER_ID, TEST_APP_ID, TEST_DISPLAY_NAME);

            assertNotNull(response.excludeCredentials());
            assertEquals(1, response.excludeCredentials().size());
        }

        @Test
        @DisplayName("should persist challenge entity")
        void shouldPersistChallenge() {
            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of());
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            fidoService.generateRegistrationOptions(TEST_USER_ID, TEST_APP_ID, TEST_DISPLAY_NAME);

            ArgumentCaptor<AuthChallengeEntity> captor = ArgumentCaptor.forClass(AuthChallengeEntity.class);
            verify(challengeRepository).save(captor.capture());

            AuthChallengeEntity saved = captor.getValue();
            assertEquals(TEST_USER_ID, saved.getUserId());
            assertEquals(TEST_APP_ID, saved.getAppId());
            assertEquals(AuthChallengeEntity.ChallengeType.FIDO, saved.getType());
            assertEquals(AuthChallengeEntity.ChallengeStatus.PENDING, saved.getStatus());
            assertNotNull(saved.getChallenge());
            assertNotNull(saved.getExpiresAt());
        }

        @Test
        @DisplayName("should use userId as display name when displayName is null")
        void shouldUseUserIdAsDisplayNameWhenNull() {
            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of());
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            FidoRegistrationResponse response = fidoService.generateRegistrationOptions(
                    TEST_USER_ID, TEST_APP_ID, null);

            assertEquals(TEST_USER_ID, response.userDisplayName());
        }

        @Test
        @DisplayName("should include ES256 and RS256 algorithms")
        void shouldIncludeSupportedAlgorithms() {
            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of());
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            FidoRegistrationResponse response = fidoService.generateRegistrationOptions(
                    TEST_USER_ID, TEST_APP_ID, TEST_DISPLAY_NAME);

            List<FidoRegistrationResponse.PubKeyCredParam> params = response.pubKeyCredParams();
            assertEquals(2, params.size());
            assertTrue(params.stream().anyMatch(p -> p.alg() == -7));  // ES256
            assertTrue(params.stream().anyMatch(p -> p.alg() == -257)); // RS256
        }
    }

    @Nested
    @DisplayName("generateAuthenticationOptions")
    class GenerateAuthenticationOptionsTests {

        @Test
        @DisplayName("should generate valid authentication options")
        void shouldGenerateValidOptions() {
            byte[] credId = new byte[]{5, 6, 7, 8};
            FidoCredentialEntity cred = FidoCredentialEntity.builder()
                    .credentialId(credId)
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .transports("internal")
                    .build();

            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of(cred));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            FidoAuthenticationResponse response = fidoService.generateAuthenticationOptions(
                    TEST_USER_ID, TEST_APP_ID);

            assertNotNull(response);
            assertNotNull(response.challengeId());
            assertNotNull(response.challengeBase64());
            assertEquals("paymedia.lk", response.rpId());
            assertEquals(1, response.allowCredentials().size());
            assertEquals("public-key", response.allowCredentials().get(0).type());
        }

        @Test
        @DisplayName("should throw when user has no registered credentials")
        void shouldThrowWhenNoCredentials() {
            when(credentialRepository.findByUserIdAndAppIdAndRevokedFalse(TEST_USER_ID, TEST_APP_ID))
                    .thenReturn(List.of());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.generateAuthenticationOptions(TEST_USER_ID, TEST_APP_ID));

            assertEquals("FIDO_NO_CREDENTIALS", exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("listCredentials")
    class ListCredentialsTests {

        @Test
        @DisplayName("should return all credentials for a user")
        void shouldReturnAllCredentials() {
            byte[] credId1 = new byte[]{1, 2};
            byte[] credId2 = new byte[]{3, 4};

            Instant now = Instant.now();

            FidoCredentialEntity cred1 = FidoCredentialEntity.builder()
                    .credentialId(credId1)
                    .attestationType("packed")
                    .transports("internal")
                    .signCount(5)
                    .revoked(false)
                    .createdAt(now)
                    .build();

            FidoCredentialEntity cred2 = FidoCredentialEntity.builder()
                    .credentialId(credId2)
                    .attestationType("none")
                    .transports("usb")
                    .signCount(0)
                    .revoked(true)
                    .createdAt(now)
                    .build();

            when(credentialRepository.findByUserId(TEST_USER_ID))
                    .thenReturn(List.of(cred1, cred2));

            List<FidoCredentialInfo> result = fidoService.listCredentials(TEST_USER_ID);

            assertEquals(2, result.size());
            assertFalse(result.get(0).revoked());
            assertTrue(result.get(1).revoked());
        }

        @Test
        @DisplayName("should return empty list when user has no credentials")
        void shouldReturnEmptyList() {
            when(credentialRepository.findByUserId(TEST_USER_ID))
                    .thenReturn(List.of());

            List<FidoCredentialInfo> result = fidoService.listCredentials(TEST_USER_ID);

            assertNotNull(result);
            assertTrue(result.isEmpty());
        }
    }

    @Nested
    @DisplayName("revokeCredential")
    class RevokeCredentialTests {

        @Test
        @DisplayName("should revoke an existing credential")
        void shouldRevokeCredential() {
            byte[] credId = new byte[]{1, 2, 3};
            String credIdB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(credId);

            FidoCredentialEntity entity = FidoCredentialEntity.builder()
                    .credentialId(credId)
                    .revoked(false)
                    .build();

            when(credentialRepository.findByCredentialId(credId))
                    .thenReturn(Optional.of(entity));
            when(credentialRepository.save(any(FidoCredentialEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            fidoService.revokeCredential(credIdB64);

            assertTrue(entity.isRevoked());
            verify(credentialRepository).save(entity);
        }

        @Test
        @DisplayName("should throw when credential not found")
        void shouldThrowWhenNotFound() {
            String credIdB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{9, 9, 9});

            when(credentialRepository.findByCredentialId(any(byte[].class)))
                    .thenReturn(Optional.empty());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.revokeCredential(credIdB64));

            assertEquals("FIDO_CREDENTIAL_NOT_FOUND", exception.getErrorCode());
        }
    }

    @Nested
    @DisplayName("verifyRegistration")
    class VerifyRegistrationTests {

        @Test
        @DisplayName("should throw when challenge not found")
        void shouldThrowWhenChallengeNotFound() {
            when(challengeRepository.findByChallengeIdAndStatus(
                    "invalid-challenge", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.empty());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.verifyRegistration(
                            "invalid-challenge", "credId", "attObj", "clientData", "internal"));

            assertEquals("FIDO_CHALLENGE_NOT_FOUND", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when challenge has expired")
        void shouldThrowWhenChallengeExpired() {
            AuthChallengeEntity expired = AuthChallengeEntity.builder()
                    .challengeId("expired-challenge")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.FIDO)
                    .challenge(new byte[32])
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().minusSeconds(60))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "expired-challenge", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(expired));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.verifyRegistration(
                            "expired-challenge", "credId", "attObj", "clientData", "internal"));

            assertEquals("FIDO_CHALLENGE_EXPIRED", exception.getErrorCode());
            assertEquals(AuthChallengeEntity.ChallengeStatus.EXPIRED, expired.getStatus());
        }
    }

    @Nested
    @DisplayName("verifyAuthentication")
    class VerifyAuthenticationTests {

        @Test
        @DisplayName("should throw when challenge not found")
        void shouldThrowWhenChallengeNotFound() {
            when(challengeRepository.findByChallengeIdAndStatus(
                    "invalid-id", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.empty());

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.verifyAuthentication(
                            "invalid-id", "credId", "authData", "clientData", "sig"));

            assertEquals("FIDO_CHALLENGE_NOT_FOUND", exception.getErrorCode());
        }

        @Test
        @DisplayName("should throw when challenge has expired")
        void shouldThrowWhenChallengeExpired() {
            AuthChallengeEntity expired = AuthChallengeEntity.builder()
                    .challengeId("expired-auth")
                    .userId(TEST_USER_ID)
                    .appId(TEST_APP_ID)
                    .type(AuthChallengeEntity.ChallengeType.FIDO)
                    .challenge(new byte[32])
                    .status(AuthChallengeEntity.ChallengeStatus.PENDING)
                    .expiresAt(Instant.now().minusSeconds(60))
                    .build();

            when(challengeRepository.findByChallengeIdAndStatus(
                    "expired-auth", AuthChallengeEntity.ChallengeStatus.PENDING))
                    .thenReturn(Optional.of(expired));
            when(challengeRepository.save(any(AuthChallengeEntity.class)))
                    .thenAnswer(invocation -> invocation.getArgument(0));

            PMSSException exception = assertThrows(PMSSException.class, () ->
                    fidoService.verifyAuthentication(
                            "expired-auth", "credId", "authData", "clientData", "sig"));

            assertEquals("FIDO_CHALLENGE_EXPIRED", exception.getErrorCode());
        }
    }
}
