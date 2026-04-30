package lk.paymedia.pmss.console.service;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.annotation.PostConstruct;
import lk.paymedia.pmss.console.model.AppEntity;
import lk.paymedia.pmss.console.model.AppEnvironmentEntity;
import lk.paymedia.pmss.console.model.OrganizationEntity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

/**
 * Generates and validates RS256-signed JWT activation tokens for SDK init.
 *
 * The signing key is loaded from a persistent PEM file on disk
 * (configurable via {@code pmss.jwt.signing-key-path}). If the file is
 * missing, a fresh 2048-bit RSA keypair is generated and persisted with
 * 0600 permissions. This ensures that the key survives service restarts
 * and can be shared with downstream resource servers (config-service,
 * event-bus) via the JWKS endpoint.
 */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    private static final String ISSUER = "pmss.paymedia.lk";
    private static final String PRIVATE_PEM_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PRIVATE_PEM_FOOTER = "-----END PRIVATE KEY-----";
    private static final String PUBLIC_PEM_HEADER = "-----BEGIN PUBLIC KEY-----";
    private static final String PUBLIC_PEM_FOOTER = "-----END PUBLIC KEY-----";

    @Value("${pmss.jwt.key-id:${pmss.console.token.key-id:pmss-signing-key-v1}}")
    private String keyId;

    @Value("${pmss.jwt.signing-key-path:/var/lib/pmss/jwt-signing-key.pem}")
    private String signingKeyPath;

    @Value("${pmss.console.token.validity-days:365}")
    private int validityDays;

    @Value("${pmss.console.config-url.sandbox:https://sandbox.pmss.paymedia.lk}")
    private String sandboxConfigUrl;

    @Value("${pmss.console.config-url.staging:https://staging.pmss.paymedia.lk}")
    private String stagingConfigUrl;

    @Value("${pmss.console.config-url.prod:https://api.pmss.paymedia.lk}")
    private String prodConfigUrl;

    private RSAKey rsaKey;
    private JWSSigner signer;

    private final AuditLogService auditLogService;

    public TokenService(AuditLogService auditLogService) {
        this.auditLogService = auditLogService;
    }

    @PostConstruct
    void init() throws JOSEException {
        try {
            Path privatePath = Paths.get(signingKeyPath);
            Path publicPath = Paths.get(signingKeyPath + ".pub.pem");

            if (Files.exists(privatePath)) {
                rsaKey = loadKeyFromPem(privatePath);
                log.info("Loaded existing JWT signing key from {}", privatePath);
            } else {
                rsaKey = generateAndPersistKey(privatePath, publicPath);
                log.info("Generated fresh JWT signing key at {}", privatePath);
            }
            signer = new RSASSASigner(rsaKey);
        } catch (IOException e) {
            throw new JOSEException("Failed to initialize JWT signing key: " + e.getMessage(), e);
        }
    }

    private RSAKey generateAndPersistKey(Path privatePath, Path publicPath) throws JOSEException, IOException {
        KeyPairGenerator gen;
        try {
            gen = KeyPairGenerator.getInstance("RSA");
        } catch (Exception e) {
            throw new JOSEException("RSA unavailable", e);
        }
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) kp.getPublic();
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) kp.getPrivate();

        Path parent = privatePath.toAbsolutePath().getParent();
        if (parent != null && !Files.exists(parent)) {
            Files.createDirectories(parent);
        }

        String privatePem = toPem(PRIVATE_PEM_HEADER, PRIVATE_PEM_FOOTER, privateKey.getEncoded());
        String publicPem = toPem(PUBLIC_PEM_HEADER, PUBLIC_PEM_FOOTER, publicKey.getEncoded());

        Files.writeString(privatePath, privatePem,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        restrictPermissions(privatePath);
        Files.writeString(publicPath, publicPem,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);

        return new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(keyId)
                .build();
    }

    private RSAKey loadKeyFromPem(Path privatePath) throws IOException, JOSEException {
        String pem = Files.readString(privatePath);
        byte[] der = decodePem(pem, PRIVATE_PEM_HEADER, PRIVATE_PEM_FOOTER);
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) kf.generatePrivate(spec);
            RSAPublicKey publicKey = (RSAPublicKey) kf.generatePublic(
                    new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent())
            );
            return new RSAKey.Builder(publicKey)
                    .privateKey(privateKey)
                    .keyID(keyId)
                    .build();
        } catch (Exception e) {
            // Fallback: try X.509 decode for public-key-first PEMs.
            try {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                RSAPublicKey pub = (RSAPublicKey) kf.generatePublic(new X509EncodedKeySpec(der));
                return new RSAKey.Builder(pub).keyID(keyId).build();
            } catch (Exception inner) {
                throw new JOSEException("Unable to parse PEM key at " + privatePath + ": " + e.getMessage(), e);
            }
        }
    }

    private static String toPem(String header, String footer, byte[] der) {
        String base64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder();
        sb.append(header).append('\n');
        for (int i = 0; i < base64.length(); i += 64) {
            sb.append(base64, i, Math.min(i + 64, base64.length())).append('\n');
        }
        sb.append(footer).append('\n');
        return sb.toString();
    }

    private static byte[] decodePem(String pem, String header, String footer) {
        String stripped = pem
                .replace(header, "")
                .replace(footer, "")
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(stripped);
    }

    private static void restrictPermissions(Path path) {
        try {
            Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
            Files.setPosixFilePermissions(path, perms);
        } catch (UnsupportedOperationException | IOException e) {
            // Non-POSIX filesystem (e.g. Windows, CI containers) - best effort only.
            log.debug("Could not apply POSIX permissions to {}: {}", path, e.getMessage());
        }
    }

    /**
     * Generates an activation token for an app environment.
     */
    public ActivationTokenResult generateToken(
            OrganizationEntity org,
            AppEntity app,
            AppEnvironmentEntity.Environment environment,
            List<String> modules
    ) throws JOSEException {
        Instant now = Instant.now();
        Instant expiry = now.plus(validityDays, ChronoUnit.DAYS);
        String configUrl = resolveConfigUrl(environment);
        UUID envId = UUID.randomUUID();

        Map<String, Object> pmssClaims = new LinkedHashMap<>();
        pmssClaims.put("org_id", org.getId().toString());
        pmssClaims.put("org_slug", org.getSlug());
        pmssClaims.put("app_id", app.getId().toString());
        pmssClaims.put("bundle_id", app.getBundleId());
        pmssClaims.put("platform", app.getPlatform().name().toLowerCase());
        pmssClaims.put("environment", environment.name().toLowerCase());
        pmssClaims.put("modules", modules);
        pmssClaims.put("config_url", configUrl);
        pmssClaims.put("mad_quota", org.getMadQuota());
        pmssClaims.put("scope", "sdk.client");

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(envId.toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(expiry))
                .claim("pmss", pmssClaims)
                .claim("scope", "sdk.client")
                .build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keyId)
                .type(JOSEObjectType.JWT)
                .build();

        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(signer);

        // F16: hash-chained audit entry.  NEVER include the JWT itself.
        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("environment", environment.name().toLowerCase());
        auditDetails.put("expires_at", expiry.toString());
        auditDetails.put("modules", modules);
        auditDetails.put("key_id", keyId);
        auditLogService.record("token.issued", "app_id:" + app.getId(), auditDetails);

        return new ActivationTokenResult(
                jwt.serialize(),
                expiry,
                configUrl,
                envId
        );
    }

    /**
     * Returns the public key in JWK format for bundling in SDKs.
     */
    public String getPublicKeyJwk() {
        return rsaKey.toPublicJWK().toJSONString();
    }

    /**
     * Returns the JWKS (public keys only) for remote verification by
     * downstream services (config-service, event-bus).
     */
    public JWKSet getJwkSet() {
        return new JWKSet(rsaKey.toPublicJWK());
    }

    /**
     * Validates a token and returns the claims. Used for debugging/admin.
     */
    public Optional<JWTClaimsSet> validateToken(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            RSASSAVerifier verifier = new RSASSAVerifier(rsaKey.toPublicJWK());
            if (!jwt.verify(verifier)) {
                return Optional.empty();
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (claims.getExpirationTime().before(new Date())) {
                return Optional.empty();
            }
            return Optional.of(claims);
        } catch (Exception e) {
            log.warn("Token validation failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private String resolveConfigUrl(AppEnvironmentEntity.Environment env) {
        return switch (env) {
            case SANDBOX -> sandboxConfigUrl;
            case STAGING -> stagingConfigUrl;
            case PROD -> prodConfigUrl;
        };
    }

    public record ActivationTokenResult(
            String token,
            Instant expiresAt,
            String configUrl,
            UUID environmentId
    ) {}
}
