package lk.paymedia.pmss.console.controller;

import lk.paymedia.pmss.console.service.TokenService;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/**
 * Exposes the JSON Web Key Set (JWKS) with the public signing key used
 * to verify activation JWTs issued by {@link TokenService}. Resource
 * servers (config-service, event-bus) fetch this endpoint to validate
 * incoming SDK bearer tokens.
 *
 * <p>Unauthenticated by design: the JWKS contains public key material
 * only. Cached for one hour to reduce resource-server load.
 */
@RestController
public class JwksController {

    private final TokenService tokenService;

    public JwksController(TokenService tokenService) {
        this.tokenService = tokenService;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> jwks() {
        Map<String, Object> body = tokenService.getJwkSet().toJSONObject();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic())
                .body(body);
    }
}
