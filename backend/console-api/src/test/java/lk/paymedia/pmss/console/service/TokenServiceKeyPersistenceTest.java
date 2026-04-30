package lk.paymedia.pmss.console.service;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that the signing key survives a service restart. The
 * vulnerability F2 was that the previous implementation generated a
 * fresh RSA key on every init, invalidating all outstanding tokens.
 */
class TokenServiceKeyPersistenceTest {

    @Test
    void sameKeyIsLoadedAcrossRestarts(@TempDir Path tmp) throws Exception {
        Path keyPath = tmp.resolve("jwt-signing-key.pem");

        TokenService first = new TokenService(null);
        ReflectionTestUtils.setField(first, "signingKeyPath", keyPath.toString());
        ReflectionTestUtils.setField(first, "keyId", "test-key-v1");
        ReflectionTestUtils.invokeMethod(first, "init");

        assertThat(Files.exists(keyPath)).isTrue();
        assertThat(Files.exists(tmp.resolve("jwt-signing-key.pem.pub.pem"))).isTrue();

        JWKSet firstJwks = first.getJwkSet();
        RSAKey firstKey = (RSAKey) firstJwks.getKeys().get(0);

        // Simulate restart: new TokenService instance, same on-disk key.
        TokenService second = new TokenService(null);
        ReflectionTestUtils.setField(second, "signingKeyPath", keyPath.toString());
        ReflectionTestUtils.setField(second, "keyId", "test-key-v1");
        ReflectionTestUtils.invokeMethod(second, "init");

        RSAKey secondKey = (RSAKey) second.getJwkSet().getKeys().get(0);
        assertThat(secondKey.getModulus()).isEqualTo(firstKey.getModulus());
        assertThat(secondKey.getPublicExponent()).isEqualTo(firstKey.getPublicExponent());
        assertThat(secondKey.getKeyID()).isEqualTo("test-key-v1");
    }
}
