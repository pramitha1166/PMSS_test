package lk.paymedia.pmss.auth.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.auth.dto.AuthResult;
import lk.paymedia.pmss.auth.dto.FidoCredentialInfo;
import lk.paymedia.pmss.auth.dto.FidoRegistrationRequest;
import lk.paymedia.pmss.auth.dto.FidoRegistrationResponse;
import lk.paymedia.pmss.auth.dto.FidoVerifyRegistrationRequest;
import lk.paymedia.pmss.auth.service.FidoService;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST controller for FIDO2/WebAuthn credential registration and management.
 */
@RestController
@RequestMapping("/api/v1/auth/fido")
public class FidoRegistrationController {

    private static final Logger log = LoggerFactory.getLogger(FidoRegistrationController.class);

    private final FidoService fidoService;

    public FidoRegistrationController(FidoService fidoService) {
        this.fidoService = fidoService;
    }

    /**
     * POST /api/v1/auth/fido/register/options
     * Generates FIDO2 registration options (PublicKeyCredentialCreationOptions).
     */
    @PostMapping("/register/options")
    public ResponseEntity<FidoRegistrationResponse> generateRegistrationOptions(
            @Valid @RequestBody FidoRegistrationRequest request
    ) {
        log.debug("POST /register/options for user: {}", request.userId());

        FidoRegistrationResponse response = fidoService.generateRegistrationOptions(
                request.userId(),
                request.appId(),
                request.displayName()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/fido/register/verify
     * Verifies a FIDO2 registration response from the client.
     */
    @PostMapping("/register/verify")
    public ResponseEntity<FidoCredentialInfo> verifyRegistration(
            @Valid @RequestBody FidoVerifyRegistrationRequest request
    ) {
        log.debug("POST /register/verify for challenge: {}", request.challengeId());

        FidoCredentialInfo credential = fidoService.verifyRegistration(
                request.challengeId(),
                request.credentialId(),
                request.attestationObject(),
                request.clientDataJSON(),
                request.transports()
        );

        return ResponseEntity.status(HttpStatus.CREATED).body(credential);
    }

    /**
     * DELETE /api/v1/auth/fido/credentials/{credentialId}
     * Revokes a registered FIDO2 credential.
     */
    @DeleteMapping("/credentials/{credentialId}")
    public ResponseEntity<Map<String, String>> revokeCredential(@PathVariable String credentialId) {
        log.debug("DELETE /credentials/{}", credentialId);

        fidoService.revokeCredential(credentialId);

        return ResponseEntity.ok(Map.of(
                "status", "revoked",
                "credentialId", credentialId
        ));
    }

    /**
     * GET /api/v1/auth/fido/credentials/{userId}
     * Lists all FIDO2 credentials registered by a user.
     */
    @GetMapping("/credentials/{userId}")
    public ResponseEntity<List<FidoCredentialInfo>> listCredentials(@PathVariable String userId) {
        log.debug("GET /credentials/{}", userId);

        List<FidoCredentialInfo> credentials = fidoService.listCredentials(userId);
        return ResponseEntity.ok(credentials);
    }

    /**
     * Exception handler for PMSS-specific exceptions in FIDO registration flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "FIDO_CHALLENGE_NOT_FOUND", "FIDO_CREDENTIAL_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "FIDO_CHALLENGE_EXPIRED" -> HttpStatus.GONE;
            case "FIDO_REGISTRATION_FAILED", "FIDO_CREDENTIAL_REVOKED" -> HttpStatus.BAD_REQUEST;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
