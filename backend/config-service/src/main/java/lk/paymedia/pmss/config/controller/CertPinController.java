package lk.paymedia.pmss.config.controller;

import lk.paymedia.pmss.config.model.CertPinEntity;
import lk.paymedia.pmss.config.service.CertPinService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * REST controller for managing certificate pins used in SSL/TLS pinning.
 * Supports retrieval and rotation of certificate pins for SDK clients.
 */
@RestController
@RequestMapping("/api/v1/pins")
public class CertPinController {

    private static final Logger log = LoggerFactory.getLogger(CertPinController.class);

    private final CertPinService certPinService;

    public CertPinController(CertPinService certPinService) {
        this.certPinService = certPinService;
    }

    /**
     * GET /api/v1/pins/{appId} - Get current active certificate pins.
     */
    @GetMapping("/{appId}")
    public ResponseEntity<List<CertPinResponse>> getCurrentPins(@PathVariable String appId) {
        log.debug("GET certificate pins for app: {}", appId);

        List<CertPinEntity> pins = certPinService.getCurrentPins(appId);
        List<CertPinResponse> response = pins.stream()
                .map(pin -> new CertPinResponse(
                        pin.getHostname(),
                        pin.getPinSha256(),
                        pin.isBackup(),
                        pin.getExpiryDate()
                ))
                .toList();

        return ResponseEntity.ok(response);
    }

    /**
     * PUT /api/v1/pins/{appId} - Update certificate pins with optional rotation schedule.
     */
    @PutMapping("/{appId}")
    public ResponseEntity<Map<String, Object>> updatePins(
            @PathVariable String appId,
            @RequestBody PinUpdateRequest request
    ) {
        log.info("PUT certificate pins for app: {}", appId);

        List<CertPinEntity> newPins = request.pins().stream()
                .map(pinReq -> CertPinEntity.builder()
                        .hostname(pinReq.hostname())
                        .pinSha256(pinReq.pinSha256())
                        .backup(pinReq.backup())
                        .build())
                .toList();

        Instant rotationDate = request.rotationDate();
        certPinService.rotatePins(appId, newPins, rotationDate);

        return ResponseEntity.ok(Map.of(
                "status", "scheduled",
                "app_id", appId,
                "pin_count", newPins.size(),
                "rotation_date", rotationDate != null ? rotationDate.toString() : "immediate"
        ));
    }

    /**
     * Response DTO for certificate pin data.
     */
    public record CertPinResponse(
            String hostname,
            String pinSha256,
            boolean backup,
            Instant expiryDate
    ) {
    }

    /**
     * Request DTO for pin update operations.
     */
    public record PinUpdateRequest(
            List<PinEntry> pins,
            @RequestParam(required = false) Instant rotationDate
    ) {
    }

    /**
     * Individual pin entry in an update request.
     */
    public record PinEntry(
            String hostname,
            String pinSha256,
            boolean backup
    ) {
    }
}
