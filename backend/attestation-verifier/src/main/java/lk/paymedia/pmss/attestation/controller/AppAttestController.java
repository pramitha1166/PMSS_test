package lk.paymedia.pmss.attestation.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.attestation.dto.AppAttestAssertRequest;
import lk.paymedia.pmss.attestation.dto.AppAttestVerifyRequest;
import lk.paymedia.pmss.attestation.service.AppAttestService;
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
 * REST controller for Apple App Attest attestation and assertion verification.
 * Provides endpoints to verify attestation objects and assertions.
 */
@RestController
@RequestMapping("/api/v1/attestation/app-attest")
public class AppAttestController {

    private static final Logger log = LoggerFactory.getLogger(AppAttestController.class);

    private final AppAttestService appAttestService;

    public AppAttestController(AppAttestService appAttestService) {
        this.appAttestService = appAttestService;
    }

    /**
     * POST /api/v1/attestation/app-attest/verify
     * Verifies an Apple App Attest attestation object.
     * This is called during initial device attestation.
     *
     * @param request the attestation verification request
     * @return the verification result with credential details
     */
    @PostMapping("/verify")
    public ResponseEntity<Map<String, Object>> verifyAttestation(
            @Valid @RequestBody AppAttestVerifyRequest request
    ) {
        log.debug("POST /verify for device: {}, keyId: {}", request.deviceHash(), request.keyId());

        Map<String, Object> result = appAttestService.verifyAttestation(
                request.attestationObject(),
                request.keyId(),
                request.appId(),
                request.deviceHash(),
                request.clientDataHash()
        );

        return ResponseEntity.ok(result);
    }

    /**
     * POST /api/v1/attestation/app-attest/assert
     * Verifies an Apple App Attest assertion.
     * This is called for subsequent requests after initial attestation.
     *
     * @param request the assertion verification request
     * @return the assertion verification result
     */
    @PostMapping("/assert")
    public ResponseEntity<Map<String, Object>> verifyAssertion(
            @Valid @RequestBody AppAttestAssertRequest request
    ) {
        log.debug("POST /assert for keyId: {}", request.keyId());

        Map<String, Object> result = appAttestService.verifyAssertion(
                request.assertion(),
                request.clientDataHash(),
                request.keyId()
        );

        return ResponseEntity.ok(result);
    }

    /**
     * Exception handler for PMSS-specific exceptions in App Attest flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "APP_ATTEST_CREDENTIAL_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "APP_ATTEST_CBOR_ERROR", "APP_ATTEST_INVALID_FORMAT",
                 "APP_ATTEST_ASSERTION_INVALID", "APP_ATTEST_ASSERTION_DECODE_ERROR" ->
                    HttpStatus.BAD_REQUEST;
            case "APP_ATTEST_NONCE_MISMATCH", "APP_ATTEST_NONCE_MISSING",
                 "APP_ATTEST_ASSERTION_SIGNATURE_INVALID" ->
                    HttpStatus.UNAUTHORIZED;
            case "APP_ATTEST_COUNTER_ERROR" -> HttpStatus.CONFLICT;
            case "APP_ATTEST_NO_CERT_CHAIN", "APP_ATTEST_INCOMPLETE_CHAIN",
                 "APP_ATTEST_CHAIN_VALIDATION_FAILED", "APP_ATTEST_CERT_PARSE_ERROR" ->
                    HttpStatus.UNPROCESSABLE_ENTITY;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
