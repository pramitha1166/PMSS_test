package lk.paymedia.pmss.config.service;

import jakarta.annotation.PostConstruct;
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
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Set;

/**
 * Produces ECDSA P-256 signatures over outbound policy (and any other
 * config-service response body) so the SDK can verify them using an
 * embedded public key.
 *
 * <p>Replaces the old symmetric-HMAC scheme where the "key" lived on the
 * device's AndroidKeystore — architecturally impossible for the backend
 * to share, which left the production SDK either rejecting all signed
 * configs or (non-prod) silently skipping verification.
 *
 * <p>Key management follows the same persistent-PEM pattern as
 * {@code console-api}'s {@code TokenService}: on first boot an ECDSA
 * P-256 keypair is generated and written to
 * {@code pmss.config-signing.key-path} (default
 * {@code /var/lib/pmss/config-signing-key.pem}) with {@code .pub.pem}
 * sibling, both restricted to {@code 0600}. Subsequent boots reload the
 * same private key so signatures remain verifiable with the public key
 * baked into deployed SDK builds.
 */
@Service
public class ConfigSigningService {

    private static final Logger log = LoggerFactory.getLogger(ConfigSigningService.class);

    private static final String PRIVATE_PEM_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PRIVATE_PEM_FOOTER = "-----END PRIVATE KEY-----";
    private static final String PUBLIC_PEM_HEADER = "-----BEGIN PUBLIC KEY-----";
    private static final String PUBLIC_PEM_FOOTER = "-----END PUBLIC KEY-----";
    private static final String EC = "EC";
    private static final String CURVE = "secp256r1";
    private static final String SIG_ALG = "SHA256withECDSA";

    @Value("${pmss.config-signing.key-path:/var/lib/pmss/config-signing-key.pem}")
    private String keyPath;

    private PrivateKey privateKey;
    private PublicKey publicKey;

    @PostConstruct
    void init() {
        try {
            Path privatePath = Paths.get(keyPath);
            Path publicPath = Paths.get(keyPath + ".pub.pem");

            if (Files.exists(privatePath)) {
                loadKeys(privatePath, publicPath);
                log.info("Loaded existing config-signing key from {}", privatePath);
            } else {
                generateAndPersist(privatePath, publicPath);
                log.info("Generated fresh config-signing key at {}", privatePath);
            }

            log.info("Config signing public key SHA-256 fingerprint: {}", publicKeyFingerprint());
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to initialize ConfigSigningService key: " + e.getMessage(), e);
        }
    }

    /**
     * Signs the given payload bytes with the persistent ECDSA P-256 key.
     *
     * @param payload canonical bytes of the response body to sign
     * @return Base64-encoded DER signature, suitable for an HTTP header
     */
    public String sign(byte[] payload) {
        try {
            Signature sig = Signature.getInstance(SIG_ALG);
            sig.initSign(privateKey);
            sig.update(payload);
            byte[] der = sig.sign();
            return Base64.getEncoder().encodeToString(der);
        } catch (Exception e) {
            throw new IllegalStateException("ECDSA signing failed: " + e.getMessage(), e);
        }
    }

    /**
     * Returns the Base64-encoded X.509/DER-encoded public key. This is
     * the exact byte sequence the Android SDK substitutes into
     * {@code ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64} and
     * feeds into {@code X509EncodedKeySpec}.
     */
    public String getPublicKeyDerBase64() {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    /**
     * Returns the public key in PEM format for humans / tooling.
     */
    public String getPublicKeyPem() {
        return toPem(PUBLIC_PEM_HEADER, PUBLIC_PEM_FOOTER, publicKey.getEncoded());
    }

    /**
     * Lowercase hex SHA-256 fingerprint of the DER-encoded public key.
     * Logged at startup so operators can cross-check the key baked into
     * a released SDK matches what the backend actually uses.
     */
    public String publicKeyFingerprint() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(publicKey.getEncoded());
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "<unavailable>";
        }
    }

    // Test-only hook: verify a signature with our public key.
    boolean verifyForTest(byte[] payload, String signatureBase64) {
        try {
            Signature sig = Signature.getInstance(SIG_ALG);
            sig.initVerify(publicKey);
            sig.update(payload);
            return sig.verify(Base64.getDecoder().decode(signatureBase64));
        } catch (Exception e) {
            return false;
        }
    }

    private void generateAndPersist(Path privatePath, Path publicPath) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(EC);
        gen.initialize(new ECGenParameterSpec(CURVE));
        KeyPair kp = gen.generateKeyPair();
        this.privateKey = kp.getPrivate();
        this.publicKey = kp.getPublic();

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
        restrictPermissions(publicPath);
    }

    private void loadKeys(Path privatePath, Path publicPath) throws Exception {
        String privPem = Files.readString(privatePath);
        byte[] privDer = decodePem(privPem, PRIVATE_PEM_HEADER, PRIVATE_PEM_FOOTER);
        KeyFactory kf = KeyFactory.getInstance(EC);
        this.privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));

        if (!Files.exists(publicPath)) {
            // Hard error: regenerating a fresh keypair here would invalidate
            // every deployed SDK that embedded the previous public key.
            // Operators must restore the .pub.pem or intentionally rotate.
            throw new IllegalStateException(
                    "Config signing private key present but public key PEM missing at "
                            + publicPath + "; restore the .pub.pem or rotate the keypair.");
        }
        String pubPem = Files.readString(publicPath);
        byte[] pubDer = decodePem(pubPem, PUBLIC_PEM_HEADER, PUBLIC_PEM_FOOTER);
        this.publicKey = kf.generatePublic(new X509EncodedKeySpec(pubDer));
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
            log.debug("Could not apply POSIX permissions to {}: {}", path, e.getMessage());
        }
    }
}
