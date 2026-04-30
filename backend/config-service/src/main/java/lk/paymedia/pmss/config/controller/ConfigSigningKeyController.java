package lk.paymedia.pmss.config.controller;

import lk.paymedia.pmss.config.service.ConfigSigningService;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Exposes the config-signing public key so CI pipelines (and operators)
 * can extract it for embedding into per-tenant SDK builds.
 *
 * <p>Intentionally permitAll — the endpoint returns only the public
 * half of the ECDSA P-256 config-signing keypair. Leaking it is a
 * non-event; operators need easy programmatic access during the SDK
 * build step that substitutes the key into
 * {@code ConfigSignatureVerifier.EMBEDDED_PUBLIC_KEY_BASE64}.
 */
@RestController
@RequestMapping("/api/v1/admin/config-signing")
public class ConfigSigningKeyController {

    private final ConfigSigningService configSigningService;

    public ConfigSigningKeyController(ConfigSigningService configSigningService) {
        this.configSigningService = configSigningService;
    }

    @GetMapping(value = "/public-key", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, String>> getPublicKey() {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("algorithm", "ECDSA");
        body.put("curve", "P-256");
        body.put("signature_scheme", "SHA256withECDSA");
        body.put("public_key_pem", configSigningService.getPublicKeyPem());
        body.put("public_key_der_base64", configSigningService.getPublicKeyDerBase64());
        body.put("fingerprint_sha256", configSigningService.publicKeyFingerprint());
        return ResponseEntity.ok(body);
    }
}
