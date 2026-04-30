package lk.paymedia.pmss.attestation.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyRequest;
import lk.paymedia.pmss.attestation.dto.PlayIntegrityVerifyResponse;
import lk.paymedia.pmss.attestation.model.PlayIntegrityVerdictEntity;
import lk.paymedia.pmss.attestation.service.PlayIntegrityService;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
 * REST controller for Google Play Integrity token verification.
 * Provides endpoints to verify Play Integrity tokens and retrieve
 * cached verdicts for devices.
 */
@RestController
@RequestMapping("/api/v1/attestation/play-integrity")
public class PlayIntegrityController {

    private static final Logger log = LoggerFactory.getLogger(PlayIntegrityController.class);

    private final PlayIntegrityService playIntegrityService;

    public PlayIntegrityController(PlayIntegrityService playIntegrityService) {
        this.playIntegrityService = playIntegrityService;
    }

    /**
     * POST /api/v1/attestation/play-integrity/verify
     * Verifies a Google Play Integrity token server-side.
     *
     * @param request the verification request containing the integrity token and metadata
     * @return the parsed verdict response
     */
    @PostMapping("/verify")
    public ResponseEntity<PlayIntegrityVerifyResponse> verifyToken(
            @Valid @RequestBody PlayIntegrityVerifyRequest request
    ) {
        log.debug("POST /verify for device: {}, app: {}", request.deviceHash(), request.appId());

        PlayIntegrityVerifyResponse response = playIntegrityService.verifyToken(
                request.integrityToken(),
                request.nonce(),
                request.appId(),
                request.deviceHash()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * GET /api/v1/attestation/play-integrity/verdicts/{deviceHash}
     * Retrieves cached Play Integrity verdicts for a device.
     *
     * @param deviceHash SHA-256 hash of the device fingerprint
     * @return list of cached verdicts
     */
    @GetMapping("/verdicts/{deviceHash}")
    public ResponseEntity<List<PlayIntegrityVerdictEntity>> getVerdicts(
            @PathVariable String deviceHash
    ) {
        log.debug("GET /verdicts/{}", deviceHash);

        List<PlayIntegrityVerdictEntity> verdicts = playIntegrityService.getVerdictsByDeviceHash(deviceHash);
        return ResponseEntity.ok(verdicts);
    }

    /**
     * Exception handler for PMSS-specific exceptions in Play Integrity flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "PLAY_INTEGRITY_NONCE_MISMATCH", "PLAY_INTEGRITY_NONCE_MISSING" -> HttpStatus.BAD_REQUEST;
            case "PLAY_INTEGRITY_CONFIG_ERROR" -> HttpStatus.INTERNAL_SERVER_ERROR;
            case "PLAY_INTEGRITY_API_ERROR" -> HttpStatus.BAD_GATEWAY;
            case "PLAY_INTEGRITY_EMPTY_RESPONSE" -> HttpStatus.BAD_GATEWAY;
            case "PLAY_INTEGRITY_PARSE_ERROR" -> HttpStatus.UNPROCESSABLE_ENTITY;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
