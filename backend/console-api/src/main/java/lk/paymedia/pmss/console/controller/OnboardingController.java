package lk.paymedia.pmss.console.controller;

import com.nimbusds.jose.JOSEException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lk.paymedia.pmss.console.model.AppEntity;
import lk.paymedia.pmss.console.model.AppEnvironmentEntity;
import lk.paymedia.pmss.console.model.UserRole;
import lk.paymedia.pmss.console.security.CurrentUser;
import lk.paymedia.pmss.console.service.OnboardingService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/v1/admin")
public class OnboardingController {

    private final OnboardingService onboardingService;

    public OnboardingController(OnboardingService onboardingService) {
        this.onboardingService = onboardingService;
    }

    // ── Organizations ─────────────────────────────────────────────

    @PostMapping("/organizations")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> createOrganization(@Valid @RequestBody CreateOrgRequest request) {
        var result = onboardingService.createOrganization(
                request.name(), request.slug(), request.madQuota(),
                CurrentUser.email().orElse("unknown"));
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "organization", Map.of(
                        "id", result.organization().getId(),
                        "name", result.organization().getName(),
                        "slug", result.organization().getSlug(),
                        "status", result.organization().getStatus(),
                        "mad_quota", result.organization().getMadQuota()
                ),
                "api_key", result.apiKey(),
                "warning", "Store the API key securely — it cannot be retrieved again."
        ));
    }

    @GetMapping("/organizations")
    @PreAuthorize("hasAnyRole('SUPER_ADMIN','TENANT_ADMIN','SEC_ANALYST','VIEWER')")
    public ResponseEntity<?> listOrganizations() {
        var orgs = onboardingService.listOrganizations().stream().map(o -> Map.of(
                "id", (Object) o.getId(),
                "name", o.getName(),
                "slug", o.getSlug(),
                "status", o.getStatus().name(),
                "mad_quota", o.getMadQuota(),
                "created_at", o.getCreatedAt().toString()
        )).toList();
        return ResponseEntity.ok(Map.of("organizations", orgs));
    }

    @GetMapping("/organizations/{slug}")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#slug, authentication)")
    public ResponseEntity<?> getOrganization(@PathVariable String slug) {
        return onboardingService.getOrganization(slug)
                .map(org -> {
                    var apps = onboardingService.listApps(slug);
                    return ResponseEntity.ok(Map.of(
                            "organization", Map.of(
                                    "id", org.getId(),
                                    "name", org.getName(),
                                    "slug", org.getSlug(),
                                    "status", org.getStatus().name(),
                                    "mad_quota", org.getMadQuota()
                            ),
                            "apps", apps.stream().map(a -> {
                                var envs = onboardingService.getAppEnvironments(a.getId());
                                String prodToken = envs.stream()
                                        .filter(e -> e.getEnvironment().name().equals("PROD"))
                                        .findFirst()
                                        .map(e -> e.getActivationToken())
                                        .orElse(null);
                                Map<String, Object> appMap = new LinkedHashMap<>();
                                appMap.put("id", a.getId());
                                appMap.put("name", a.getName());
                                appMap.put("bundle_id", a.getBundleId());
                                appMap.put("platform", a.getPlatform().name());
                                appMap.put("modules", a.getLicensedModules());
                                appMap.put("status", a.getStatus().name());
                                appMap.put("activation_token", prodToken);
                                appMap.put("environments", envs.stream().map(e -> Map.of(
                                        "environment", e.getEnvironment().name().toLowerCase(),
                                        "activation_token", e.getActivationToken(),
                                        "config_url", e.getConfigUrl() != null ? e.getConfigUrl() : ""
                                )).toList());
                                return appMap;
                            }).toList()
                    ));
                })
                .orElse(ResponseEntity.notFound().build());
    }

    // ── Apps ──────────────────────────────────────────────────────

    @PostMapping("/organizations/{slug}/apps")
    @PreAuthorize("@tenantAuthz.canWriteOrg(#slug, authentication)")
    public ResponseEntity<?> registerApp(
            @PathVariable String slug,
            @Valid @RequestBody RegisterAppRequest request
    ) throws JOSEException {
        var result = onboardingService.registerApp(
                slug, request.name(), request.bundleId(),
                request.platform(), request.modules(),
                CurrentUser.email().orElse("unknown"));
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "app", Map.of(
                        "id", result.app().getId(),
                        "name", result.app().getName(),
                        "bundle_id", result.app().getBundleId(),
                        "platform", result.app().getPlatform().name(),
                        "modules", result.app().getLicensedModules()
                ),
                "environments", result.environments()
        ));
    }

    // ── Token Rotation ────────────────────────────────────────────

    @PostMapping("/organizations/{slug}/apps/{appId}/environments/{env}/rotate-token")
    @PreAuthorize("@tenantAuthz.canWriteOrg(#slug, authentication)")
    public ResponseEntity<?> rotateToken(
            @PathVariable String slug,
            @PathVariable UUID appId,
            @PathVariable String env
    ) throws JOSEException {
        var environment = AppEnvironmentEntity.Environment.valueOf(env.toUpperCase());
        var result = onboardingService.rotateToken(slug, appId, environment,
                CurrentUser.email().orElse("unknown"));
        return ResponseEntity.ok(result);
    }

    // ── Public Key (for SDK bundling) ─────────────────────────────

    @GetMapping("/public-key")
    public ResponseEntity<?> getPublicKey() throws JOSEException {
        return ResponseEntity.ok(Map.of("jwk", onboardingService.getPublicKey()));
    }

    // ── Admin Users ───────────────────────────────────────────────

    @PostMapping("/organizations/{slug}/users")
    @PreAuthorize("hasRole('SUPER_ADMIN') or @tenantAuthz.canWriteOrg(#slug, authentication)")
    public ResponseEntity<?> createAdminUser(
            @PathVariable String slug,
            @Valid @RequestBody CreateUserRequest request
    ) {
        var org = onboardingService.getOrganization(slug)
                .orElseThrow(() -> new IllegalArgumentException("Org not found: " + slug));
        var user = onboardingService.createAdminUser(
                org.getId(), request.email(), request.fullName(),
                request.password(), request.role(),
                CurrentUser.email().orElse("unknown"));
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "id", user.getId(),
                "email", user.getEmail(),
                "full_name", user.getFullName(),
                "role", user.getRole().name()
        ));
    }

    // ── Request DTOs ──────────────────────────────────────────────

    record CreateOrgRequest(
            @NotBlank String name,
            @NotBlank @Pattern(regexp = "^[a-z0-9-]+$") String slug,
            @NotNull Integer madQuota
    ) {}

    record RegisterAppRequest(
            @NotBlank String name,
            @NotBlank String bundleId,
            @NotNull AppEntity.Platform platform,
            @NotNull List<String> modules
    ) {}

    record CreateUserRequest(
            @NotBlank String email,
            @NotBlank String fullName,
            @NotBlank String password,
            @NotNull UserRole role
    ) {}
}
