package lk.paymedia.pmss.auth.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.auth.dto.AuthResult;
import lk.paymedia.pmss.auth.dto.TotpEnrollRequest;
import lk.paymedia.pmss.auth.dto.TotpEnrollResponse;
import lk.paymedia.pmss.auth.dto.TotpVerifyRequest;
import lk.paymedia.pmss.auth.service.TotpService;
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
 * REST controller for TOTP and HOTP authentication operations.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class TotpController {

    private static final Logger log = LoggerFactory.getLogger(TotpController.class);

    private final TotpService totpService;

    public TotpController(TotpService totpService) {
        this.totpService = totpService;
    }

    /**
     * POST /api/v1/auth/totp/enroll
     * Generates a TOTP secret and provisioning URI for enrollment.
     */
    @PostMapping("/totp/enroll")
    public ResponseEntity<TotpEnrollResponse> enroll(
            @Valid @RequestBody TotpEnrollRequest request
    ) {
        log.debug("POST /totp/enroll for user: {}", request.userId());

        TotpEnrollResponse response = totpService.enroll(
                request.userId(),
                request.appId(),
                request.userEmail()
        );

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * POST /api/v1/auth/totp/verify
     * Verifies a TOTP code against the stored secret.
     */
    @PostMapping("/totp/verify")
    public ResponseEntity<AuthResult> verifyTotp(
            @Valid @RequestBody TotpVerifyRequest request
    ) {
        log.debug("POST /totp/verify for user: {}", request.userId());

        boolean verified = totpService.verifyTotp(
                request.userId(),
                request.appId(),
                request.code()
        );

        if (verified) {
            return ResponseEntity.ok(AuthResult.success(null, "TOTP verification successful"));
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    AuthResult.failure(null, "Invalid TOTP code")
            );
        }
    }

    /**
     * POST /api/v1/auth/hotp/verify
     * Verifies an HOTP code against the stored secret with a given counter.
     */
    @PostMapping("/hotp/verify")
    public ResponseEntity<AuthResult> verifyHotp(
            @Valid @RequestBody TotpVerifyRequest request
    ) {
        log.debug("POST /hotp/verify for user: {}", request.userId());

        if (request.counter() == null) {
            return ResponseEntity.badRequest().body(
                    AuthResult.failure(null, "Counter is required for HOTP verification")
            );
        }

        boolean verified = totpService.verifyHotp(
                request.userId(),
                request.appId(),
                request.code(),
                request.counter()
        );

        if (verified) {
            return ResponseEntity.ok(AuthResult.success(null, "HOTP verification successful"));
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    AuthResult.failure(null, "Invalid HOTP code")
            );
        }
    }

    /**
     * Exception handler for PMSS-specific exceptions in TOTP/HOTP flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "TOTP_NOT_ENROLLED" -> HttpStatus.NOT_FOUND;
            case "TOTP_ALREADY_ENROLLED" -> HttpStatus.CONFLICT;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
