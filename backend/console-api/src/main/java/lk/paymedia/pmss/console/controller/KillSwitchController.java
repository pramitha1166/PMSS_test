package lk.paymedia.pmss.console.controller;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lk.paymedia.pmss.console.security.CurrentUser;
import lk.paymedia.pmss.console.service.KillSwitchService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/kill-switch")
public class KillSwitchController {

    private final KillSwitchService killSwitchService;

    public KillSwitchController(KillSwitchService killSwitchService) {
        this.killSwitchService = killSwitchService;
    }

    /**
     * Upload and activate a signed kill switch payload.
     *
     * <p>Requires SUPER_ADMIN or a TENANT_ADMIN whose org owns {@code appId}.
     */
    @PostMapping
    @PreAuthorize("hasRole('SUPER_ADMIN') or "
            + "(hasRole('TENANT_ADMIN') and @tenantAuthz.canAccessApp(#request.appId(), authentication))")
    public ResponseEntity<?> activate(@Valid @RequestBody ActivateRequest request) {
        try {
            var entity = killSwitchService.activate(
                    request.appId(),
                    request.signedPayload(),
                    request.sdkVersions(),
                    request.reason(),
                    Instant.parse(request.expiresAt()),
                    CurrentUser.email().orElse("unknown")
            );
            return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                    "id", entity.getId(),
                    "app_id", entity.getAppId(),
                    "status", entity.getStatus().name(),
                    "reason", entity.getReason(),
                    "sdk_versions", entity.getSdkVersions(),
                    "expires_at", entity.getExpiresAt().toString(),
                    "activated_by", entity.getActivatedBy(),
                    "created_at", entity.getCreatedAt().toString()
            ));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * List all kill switches (active, expired, revoked).
     *
     * <p>Any of the four roles can read — tenant scoping applies at the row
     * level when tenant filtering is enabled (not yet implemented for the
     * list view; today all callers see all rows, but VIEWER / SEC_ANALYST
     * still can't mutate anything).
     */
    @GetMapping
    @PreAuthorize("hasAnyRole('SUPER_ADMIN','TENANT_ADMIN','SEC_ANALYST','VIEWER')")
    public ResponseEntity<?> listAll() {
        var all = killSwitchService.getAll();
        var list = all.stream().map(ks -> Map.of(
                "id", (Object) ks.getId(),
                "app_id", ks.getAppId(),
                "sdk_versions", ks.getSdkVersions(),
                "reason", ks.getReason(),
                "status", ks.getStatus().name(),
                "activated_by", ks.getActivatedBy(),
                "expires_at", ks.getExpiresAt().toString(),
                "created_at", ks.getCreatedAt().toString(),
                "revoked_at", ks.getRevokedAt() != null ? ks.getRevokedAt().toString() : "",
                "revoked_by", ks.getRevokedBy() != null ? ks.getRevokedBy() : ""
        )).toList();
        return ResponseEntity.ok(Map.of("kill_switches", list));
    }

    /**
     * Get the active kill switch for a specific app.
     * Returns the signed payload that the Config Service embeds in the policy response.
     */
    @GetMapping("/{appId}")
    @PreAuthorize("hasRole('SUPER_ADMIN') or hasRole('SEC_ANALYST') or "
            + "@tenantAuthz.canAccessApp(#appId, authentication)")
    public ResponseEntity<?> getActive(@PathVariable String appId) {
        return killSwitchService.getActive(appId)
                .map(ks -> ResponseEntity.ok(Map.of(
                        "id", (Object) ks.getId(),
                        "app_id", ks.getAppId(),
                        "signed_payload", ks.getSignedPayload(),
                        "status", ks.getStatus().name(),
                        "reason", ks.getReason(),
                        "sdk_versions", ks.getSdkVersions(),
                        "expires_at", ks.getExpiresAt().toString()
                )))
                .orElse(ResponseEntity.noContent().build());
    }

    /**
     * Revoke an active kill switch.
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('SUPER_ADMIN') or hasRole('TENANT_ADMIN')")
    public ResponseEntity<?> revoke(@PathVariable UUID id) {
        try {
            var entity = killSwitchService.revoke(id, CurrentUser.email().orElse("unknown"));
            return ResponseEntity.ok(Map.of(
                    "id", entity.getId(),
                    "status", entity.getStatus().name(),
                    "revoked_at", entity.getRevokedAt().toString()
            ));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.notFound().build();
        } catch (IllegalStateException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    record ActivateRequest(
            @NotBlank String appId,
            @NotBlank String signedPayload,
            @NotBlank String sdkVersions,
            @NotBlank String reason,
            @NotNull String expiresAt
    ) {}
}
