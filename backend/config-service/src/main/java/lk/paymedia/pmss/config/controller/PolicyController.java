package lk.paymedia.pmss.config.controller;

import jakarta.validation.Valid;
import lk.paymedia.pmss.common.dto.PolicyConfigDTO;
import lk.paymedia.pmss.common.exception.PolicyNotFoundException;
import lk.paymedia.pmss.config.service.ConfigSigningService;
import lk.paymedia.pmss.config.service.KillSwitchClient;
import lk.paymedia.pmss.config.service.PolicyService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * REST controller for managing policy configurations.
 * Supports retrieval, update, validation, and version history of policies.
 */
@RestController
@RequestMapping("/api/v1/policy")
public class PolicyController {

    private static final Logger log = LoggerFactory.getLogger(PolicyController.class);

    private final PolicyService policyService;
    private final KillSwitchClient killSwitchClient;
    private final ObjectMapper objectMapper;
    private final ConfigSigningService configSigningService;

    public PolicyController(PolicyService policyService, KillSwitchClient killSwitchClient,
                            ObjectMapper objectMapper,
                            ConfigSigningService configSigningService) {
        this.policyService = policyService;
        this.killSwitchClient = killSwitchClient;
        this.objectMapper = objectMapper;
        this.configSigningService = configSigningService;
    }

    /**
     * GET /api/v1/policy/{appId} - Retrieve the current active policy in the
     * SDK-consumable shape. The response body is the policy JSON directly; an
     * ECDSA P-256 signature (DER, Base64) of the body is returned in the
     * {@code X-PMSS-Signature} header. The SDK verifies the signature using
     * its embedded public key (F3).
     */
    @GetMapping("/{appId}")
    public ResponseEntity<String> getPolicy(@PathVariable String appId) {
        log.debug("GET policy for app: {}", appId);

        PolicyConfigDTO policy = policyService.getPolicyForApp(appId);
        Map<String, Object> sdkPayload = toSdkShape(policy);
        killSwitchClient.getActiveKillSwitch(appId).ifPresent(ks ->
                sdkPayload.put("kill_switch", ks)
        );

        String body;
        try {
            body = objectMapper.writeValueAsString(sdkPayload);
        } catch (Exception e) {
            log.error("Failed to serialize policy response", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }

        byte[] bodyBytes = body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String signature = configSigningService.sign(bodyBytes);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-PMSS-Signature", signature)
                .body(body);
    }

    /**
     * Transforms the backend DTO into the shape expected by the SDK's
     * PolicyConfig Moshi adapter: `modules.<key>.threat_rules.<threat>.{action,
     * risk_score_impact, cooldown_ms}`.
     */
    private Map<String, Object> toSdkShape(PolicyConfigDTO policy) {
        Map<String, Object> out = new HashMap<>();
        out.put("version", policy.version());

        Map<String, Object> risk = new HashMap<>();
        risk.put("trusted", 85);
        risk.put("moderate", 65);
        risk.put("low", 40);
        out.put("session_risk_thresholds", risk);

        Map<String, Object> tx = new HashMap<>();
        tx.put("enabled", true);
        tx.put("algorithm", policy.transactionSigning().algorithm());
        tx.put("require_hardware_key", policy.transactionSigning().requireBiometric());
        out.put("transaction_signing", tx);

        Map<String, Object> modules = new HashMap<>();
        if (policy.moduleConfigs() != null) {
            policy.moduleConfigs().forEach((moduleKey, cfg) -> {
                Map<String, Object> threatRules = new HashMap<>();
                if (cfg.actions() != null) {
                    cfg.actions().forEach((threatClass, actionStr) -> {
                        Map<String, Object> rule = new HashMap<>();
                        rule.put("action", actionStr.toLowerCase());
                        rule.put("risk_score_impact", 20);
                        // Suppress duplicate threats for 1 hour so WARN dialogs
                        // don't re-trigger on every periodic scan.
                        rule.put("cooldown_ms", 3_600_000);
                        threatRules.put(threatClass.toLowerCase(), rule);
                    });
                }
                Map<String, Object> modEntry = new HashMap<>();
                modEntry.put("enabled", cfg.enabled());
                modEntry.put("threat_rules", threatRules);
                modEntry.put("settings", new HashMap<>());
                modules.put(moduleKey.toLowerCase(), modEntry);
            });
        }
        out.put("modules", modules);
        return out;
    }

    /**
     * PUT /api/v1/policy/{appId} - Create or update the policy for an app.
     */
    @PutMapping("/{appId}")
    public ResponseEntity<PolicyConfigDTO> updatePolicy(
            @PathVariable String appId,
            @Valid @RequestBody PolicyConfigDTO policy
    ) {
        log.info("PUT policy for app: {}", appId);
        PolicyConfigDTO updated = policyService.updatePolicy(appId, policy);
        return ResponseEntity.ok(updated);
    }

    /**
     * POST /api/v1/policy/{appId}/validate - Validate a policy JSON without persisting.
     */
    @PostMapping(value = "/{appId}/validate", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<PolicyService.ValidationResult> validatePolicy(
            @PathVariable String appId,
            @Valid @RequestBody PolicyConfigDTO policy
    ) {
        log.debug("POST validate policy for app: {}", appId);
        PolicyService.ValidationResult result = policyService.validatePolicy(policy);
        HttpStatus status = result.valid() ? HttpStatus.OK : HttpStatus.UNPROCESSABLE_ENTITY;
        return ResponseEntity.status(status).body(result);
    }

    /**
     * GET /api/v1/policy/{appId}/history - Retrieve the version history of policies.
     */
    @GetMapping("/{appId}/history")
    public ResponseEntity<List<PolicyConfigDTO>> getPolicyHistory(@PathVariable String appId) {
        log.debug("GET policy history for app: {}", appId);
        List<PolicyConfigDTO> history = policyService.getPolicyHistory(appId);
        return ResponseEntity.ok(history);
    }

    /**
     * Exception handler for PolicyNotFoundException.
     */
    @org.springframework.web.bind.annotation.ExceptionHandler(PolicyNotFoundException.class)
    public ResponseEntity<Map<String, String>> handlePolicyNotFound(PolicyNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of(
                        "error", ex.getErrorCode(),
                        "message", ex.getMessage()
                ));
    }
}
