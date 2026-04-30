package lk.paymedia.pmss.auth.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.auth.dto.AuthResult;
import lk.paymedia.pmss.auth.dto.FidoAuthenticationRequest;
import lk.paymedia.pmss.auth.dto.FidoAuthenticationResponse;
import lk.paymedia.pmss.auth.service.FidoService;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * REST controller for FIDO2/WebAuthn authentication (assertion) ceremonies.
 */
@RestController
@RequestMapping("/api/v1/auth/fido/authenticate")
public class FidoAuthenticationController {

    private static final Logger log = LoggerFactory.getLogger(FidoAuthenticationController.class);

    private final FidoService fidoService;

    public FidoAuthenticationController(FidoService fidoService) {
        this.fidoService = fidoService;
    }

    /**
     * POST /api/v1/auth/fido/authenticate/options
     * Generates FIDO2 authentication options (PublicKeyCredentialRequestOptions).
     */
    @PostMapping("/options")
    public ResponseEntity<FidoAuthenticationResponse> generateAuthenticationOptions(
            @Valid @RequestBody FidoAuthenticationRequest request
    ) {
        log.debug("POST /authenticate/options for user: {}", request.userId());

        FidoAuthenticationResponse response = fidoService.generateAuthenticationOptions(
                request.userId(),
                request.appId()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/fido/authenticate/verify
     * Verifies a FIDO2 authentication assertion from the client.
     */
    @PostMapping("/verify")
    public ResponseEntity<AuthResult> verifyAuthentication(
            @Valid @RequestBody FidoAuthenticationRequest request
    ) {
        log.debug("POST /authenticate/verify for challenge: {}", request.challengeId());

        if (request.challengeId() == null || request.credentialId() == null
                || request.authenticatorData() == null || request.clientDataJSON() == null
                || request.signature() == null) {
            return ResponseEntity.badRequest().body(
                    AuthResult.failure(null, "Missing required assertion fields")
            );
        }

        boolean verified = fidoService.verifyAuthentication(
                request.challengeId(),
                request.credentialId(),
                request.authenticatorData(),
                request.clientDataJSON(),
                request.signature()
        );

        if (verified) {
            return ResponseEntity.ok(AuthResult.success(
                    request.challengeId(),
                    "FIDO2 authentication successful"
            ));
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    AuthResult.failure(request.challengeId(), "FIDO2 authentication failed")
            );
        }
    }

    /**
     * Exception handler for PMSS-specific exceptions in FIDO authentication flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "FIDO_NO_CREDENTIALS", "FIDO_CHALLENGE_NOT_FOUND",
                 "FIDO_CREDENTIAL_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "FIDO_CHALLENGE_EXPIRED" -> HttpStatus.GONE;
            case "FIDO_AUTHENTICATION_FAILED", "FIDO_CREDENTIAL_REVOKED" -> HttpStatus.UNAUTHORIZED;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
