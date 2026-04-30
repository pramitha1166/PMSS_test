package lk.paymedia.pmss.auth.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.auth.dto.AuthResult;
import lk.paymedia.pmss.auth.dto.CrontoGenerateRequest;
import lk.paymedia.pmss.auth.dto.CrontoGenerateResponse;
import lk.paymedia.pmss.auth.dto.CrontoVerifyRequest;
import lk.paymedia.pmss.auth.service.CrontoService;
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
 * REST controller for Cronto QR code transaction signing operations.
 */
@RestController
@RequestMapping("/api/v1/auth/cronto")
public class CrontoController {

    private static final Logger log = LoggerFactory.getLogger(CrontoController.class);

    private final CrontoService crontoService;

    public CrontoController(CrontoService crontoService) {
        this.crontoService = crontoService;
    }

    /**
     * POST /api/v1/auth/cronto/generate
     * Generates a Cronto QR code for transaction signing.
     */
    @PostMapping("/generate")
    public ResponseEntity<CrontoGenerateResponse> generateCrontoQR(
            @Valid @RequestBody CrontoGenerateRequest request
    ) {
        log.debug("POST /cronto/generate for user: {}", request.userId());

        CrontoGenerateResponse response = crontoService.generateCrontoQR(
                request.userId(),
                request.appId(),
                request.transactionData()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/cronto/verify
     * Verifies a Cronto response from the client device.
     */
    @PostMapping("/verify")
    public ResponseEntity<AuthResult> verifyCrontoResponse(
            @Valid @RequestBody CrontoVerifyRequest request
    ) {
        log.debug("POST /cronto/verify for challenge: {}", request.challengeId());

        boolean verified = crontoService.verifyCrontoResponse(
                request.challengeId(),
                request.response()
        );

        if (verified) {
            return ResponseEntity.ok(AuthResult.success(
                    request.challengeId(),
                    "Cronto transaction signing verified"
            ));
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    AuthResult.failure(request.challengeId(), "Cronto verification failed")
            );
        }
    }

    /**
     * Exception handler for PMSS-specific exceptions in Cronto flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "CRONTO_CHALLENGE_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "CRONTO_CHALLENGE_EXPIRED" -> HttpStatus.GONE;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
