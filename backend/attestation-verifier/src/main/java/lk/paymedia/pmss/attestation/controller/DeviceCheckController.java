package lk.paymedia.pmss.attestation.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.attestation.dto.DeviceCheckBitsRequest;
import lk.paymedia.pmss.attestation.dto.DeviceCheckVerifyRequest;
import lk.paymedia.pmss.attestation.service.DeviceCheckService;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * REST controller for Apple DeviceCheck token verification and state management.
 * Provides endpoints to validate device tokens, query per-device bits,
 * and update the two-bit state.
 */
@RestController
@RequestMapping("/api/v1/attestation/device-check")
public class DeviceCheckController {

    private static final Logger log = LoggerFactory.getLogger(DeviceCheckController.class);

    private final DeviceCheckService deviceCheckService;

    public DeviceCheckController(DeviceCheckService deviceCheckService) {
        this.deviceCheckService = deviceCheckService;
    }

    /**
     * POST /api/v1/attestation/device-check/verify
     * Validates a DeviceCheck device token against Apple's API.
     *
     * @param request the verification request containing the device token
     * @return validation result with current bit state
     */
    @PostMapping("/verify")
    public ResponseEntity<Map<String, Object>> verifyDeviceToken(
            @Valid @RequestBody DeviceCheckVerifyRequest request
    ) {
        log.debug("POST /verify for app: {}, txn: {}", request.appId(), request.transactionId());

        Map<String, Object> result = deviceCheckService.validateDeviceToken(
                request.deviceToken(),
                request.appId(),
                request.transactionId()
        );

        return ResponseEntity.ok(result);
    }

    /**
     * POST /api/v1/attestation/device-check/update-bits
     * Updates the per-device two-bit state via Apple's DeviceCheck API.
     *
     * @param request the bits update request
     * @param appId   the application identifier (query parameter)
     * @return updated bit state
     */
    @PostMapping("/update-bits")
    public ResponseEntity<Map<String, Object>> updateBits(
            @Valid @RequestBody DeviceCheckBitsRequest request,
            @RequestParam String appId
    ) {
        log.debug("POST /update-bits for app: {}", appId);

        Map<String, Object> result = deviceCheckService.updateBits(
                request.deviceToken(),
                appId,
                request.bit0(),
                request.bit1()
        );

        return ResponseEntity.ok(result);
    }

    /**
     * GET /api/v1/attestation/device-check/bits/{deviceToken}
     * Queries the current two-bit state for a device.
     *
     * @param deviceToken the device token (URL-encoded)
     * @param appId       the application identifier (query parameter)
     * @return current bit state
     */
    @GetMapping("/bits/{deviceToken}")
    public ResponseEntity<Map<String, Object>> queryBits(
            @PathVariable String deviceToken,
            @RequestParam String appId
    ) {
        log.debug("GET /bits for app: {}", appId);

        Map<String, Object> result = deviceCheckService.queryBits(deviceToken, appId);
        return ResponseEntity.ok(result);
    }

    /**
     * Exception handler for PMSS-specific exceptions in DeviceCheck flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "DEVICE_CHECK_STATE_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "DEVICE_CHECK_VALIDATION_FAILED" -> HttpStatus.BAD_REQUEST;
            case "DEVICE_CHECK_CONFIG_ERROR", "DEVICE_CHECK_KEY_ERROR" -> HttpStatus.INTERNAL_SERVER_ERROR;
            case "DEVICE_CHECK_API_ERROR", "DEVICE_CHECK_UPDATE_FAILED" -> HttpStatus.BAD_GATEWAY;
            case "DEVICE_CHECK_JWT_ERROR" -> HttpStatus.INTERNAL_SERVER_ERROR;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
