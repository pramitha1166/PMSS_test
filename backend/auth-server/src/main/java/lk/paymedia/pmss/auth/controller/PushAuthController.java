package lk.paymedia.pmss.auth.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.auth.dto.AuthResult;
import lk.paymedia.pmss.auth.dto.PushChallengeRequest;
import lk.paymedia.pmss.auth.dto.PushChallengeResponse;
import lk.paymedia.pmss.auth.dto.PushTokenUpdateRequest;
import lk.paymedia.pmss.auth.dto.PushVerifyRequest;
import lk.paymedia.pmss.auth.service.PushAuthService;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * REST controller for push-based authentication operations.
 */
@RestController
@RequestMapping("/api/v1/auth/push")
public class PushAuthController {

    private static final Logger log = LoggerFactory.getLogger(PushAuthController.class);

    private final PushAuthService pushAuthService;

    public PushAuthController(PushAuthService pushAuthService) {
        this.pushAuthService = pushAuthService;
    }

    /**
     * POST /api/v1/auth/push/send
     * Sends a push authentication challenge to the user's registered devices.
     */
    @PostMapping("/send")
    public ResponseEntity<PushChallengeResponse> sendPushChallenge(
            @Valid @RequestBody PushChallengeRequest request
    ) {
        log.debug("POST /push/send for user: {}", request.userId());

        PushChallengeResponse response = pushAuthService.sendPushChallenge(
                request.userId(),
                request.appId(),
                request.transactionDetails(),
                request.transactionHash()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/v1/auth/push/verify
     * Verifies the user's response to a push authentication challenge.
     */
    @PostMapping("/verify")
    public ResponseEntity<AuthResult> verifyPushResponse(
            @Valid @RequestBody PushVerifyRequest request
    ) {
        log.debug("POST /push/verify for challenge: {}", request.challengeId());

        boolean approved = pushAuthService.verifyPushResponse(
                request.challengeId(),
                request.approved(),
                request.signature()
        );

        if (approved) {
            return ResponseEntity.ok(AuthResult.success(
                    request.challengeId(),
                    "Push authentication approved"
            ));
        } else {
            return ResponseEntity.ok(AuthResult.failure(
                    request.challengeId(),
                    "Push authentication denied by user"
            ));
        }
    }

    /**
     * PUT /api/v1/auth/push/token
     * Registers or updates a device push notification token.
     */
    @PutMapping("/token")
    public ResponseEntity<Map<String, String>> updateDeviceToken(
            @Valid @RequestBody PushTokenUpdateRequest request
    ) {
        log.debug("PUT /push/token for user: {}, device: {}", request.userId(), request.deviceId());

        pushAuthService.updateDeviceToken(
                request.userId(),
                request.deviceId(),
                request.token(),
                request.platform()
        );

        return ResponseEntity.ok(Map.of(
                "status", "updated",
                "deviceId", request.deviceId()
        ));
    }

    /**
     * Exception handler for PMSS-specific exceptions in push authentication flows.
     */
    @ExceptionHandler(PMSSException.class)
    public ResponseEntity<Map<String, String>> handlePmssException(PMSSException ex) {
        HttpStatus status = switch (ex.getErrorCode()) {
            case "PUSH_NO_DEVICE", "PUSH_CHALLENGE_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "PUSH_CHALLENGE_EXPIRED" -> HttpStatus.GONE;
            case "PUSH_INVALID_SIGNATURE" -> HttpStatus.UNAUTHORIZED;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };

        return ResponseEntity.status(status).body(Map.of(
                "error", ex.getErrorCode(),
                "message", ex.getMessage()
        ));
    }
}
