package lk.paymedia.pmss.config.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link ConfigSigningService}. Exercises the persistent
 * ECDSA P-256 key lifecycle: generate-on-first-boot, sign/verify, and
 * reload across a simulated restart.
 */
class ConfigSigningServiceTest {

    @TempDir
    Path tempDir;

    private Path keyPath;

    @BeforeEach
    void setUp() {
        keyPath = tempDir.resolve("config-signing-key.pem");
    }

    @AfterEach
    void tearDown() throws Exception {
        Files.deleteIfExists(keyPath);
        Files.deleteIfExists(tempDir.resolve("config-signing-key.pem.pub.pem"));
    }

    @Test
    @DisplayName("sign then verify with public key succeeds")
    void signVerifyRoundTrip() throws Exception {
        ConfigSigningService svc = boot();

        byte[] payload = "{\"version\":7}".getBytes();
        String sig = svc.sign(payload);
        assertNotNull(sig);
        assertFalse(sig.isBlank());

        assertTrue(verifyExternal(svc.getPublicKeyDerBase64(), payload, sig));
    }

    @Test
    @DisplayName("tampered bytes verify=false")
    void tamperedPayloadFailsVerification() throws Exception {
        ConfigSigningService svc = boot();

        byte[] payload = "{\"version\":7}".getBytes();
        String sig = svc.sign(payload);

        byte[] tampered = "{\"version\":8}".getBytes();
        assertFalse(verifyExternal(svc.getPublicKeyDerBase64(), tampered, sig));
    }

    @Test
    @DisplayName("key persists across simulated restart (same key loaded on second boot)")
    void keyPersistsAcrossRestart() throws Exception {
        ConfigSigningService first = boot();
        String fingerprintA = first.publicKeyFingerprint();
        String pubA = first.getPublicKeyDerBase64();

        // Simulate a fresh process: new instance, same key path.
        ConfigSigningService second = boot();
        String fingerprintB = second.publicKeyFingerprint();
        String pubB = second.getPublicKeyDerBase64();

        assertEquals(fingerprintA, fingerprintB);
        assertEquals(pubA, pubB);

        // And a signature from instance A must still verify with instance B's
        // derived public key — i.e. same keypair.
        byte[] payload = "persist-me".getBytes();
        String sigFromFirst = first.sign(payload);
        assertTrue(verifyExternal(pubB, payload, sigFromFirst));
    }

    @Test
    @DisplayName("fingerprint is deterministic and non-empty")
    void fingerprintIsStable() throws Exception {
        ConfigSigningService svc = boot();
        String fp = svc.publicKeyFingerprint();
        assertNotNull(fp);
        assertEquals(64, fp.length()); // sha-256 hex
        assertNotEquals("<unavailable>", fp);
    }

    // ---- helpers ----

    private ConfigSigningService boot() throws Exception {
        ConfigSigningService svc = new ConfigSigningService();
        Field f = ConfigSigningService.class.getDeclaredField("keyPath");
        f.setAccessible(true);
        f.set(svc, keyPath.toString());
        Method init = ConfigSigningService.class.getDeclaredMethod("init");
        init.setAccessible(true);
        init.invoke(svc);
        return svc;
    }

    private boolean verifyExternal(String pubDerB64, byte[] payload, String sigB64) throws Exception {
        byte[] pubDer = Base64.getDecoder().decode(pubDerB64);
        PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pubDer));
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(pub);
        v.update(payload);
        return v.verify(Base64.getDecoder().decode(sigB64));
    }
}
