package lk.paymedia.pmss.console.security;

import lk.paymedia.pmss.console.model.AppEntity;
import lk.paymedia.pmss.console.model.OrganizationEntity;
import lk.paymedia.pmss.console.repository.AppRepository;
import lk.paymedia.pmss.console.repository.OrganizationRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.UUID;

/**
 * Tenant-scope helper used from {@code @PreAuthorize} SpEL expressions.
 *
 * <p>Example:
 * <pre>{@code
 * @PreAuthorize("hasRole('SUPER_ADMIN') or "
 *             + "(hasRole('TENANT_ADMIN') and @tenantAuthz.canAccessApp(#appId, authentication))")
 * }</pre>
 */
@Component("tenantAuthz")
public class TenantAuthz {

    private final AppRepository appRepo;
    private final OrganizationRepository orgRepo;

    public TenantAuthz(AppRepository appRepo, OrganizationRepository orgRepo) {
        this.appRepo = appRepo;
        this.orgRepo = orgRepo;
    }

    /** Returns true if the caller is SUPER_ADMIN, or is scoped to the org that owns the app. */
    public boolean canAccessApp(String appId, Authentication authentication) {
        if (authentication == null) return false;
        if (hasRole(authentication, "SUPER_ADMIN")) return true;

        UUID callerOrg = orgIdClaim(authentication);
        if (callerOrg == null || appId == null) return false;

        try {
            UUID appUuid = UUID.fromString(appId);
            return appRepo.findById(appUuid)
                    .map(AppEntity::getOrgId)
                    .map(ownerOrg -> ownerOrg.equals(callerOrg))
                    .orElse(false);
        } catch (IllegalArgumentException e) {
            // appId isn't a UUID — some endpoints pass bundle-id style. Allow the bundle
            // to resolve through any app owned by the caller's org.
            return appRepo.findByOrgId(callerOrg).stream()
                    .anyMatch(a -> appId.equals(a.getBundleId()));
        }
    }

    /** Returns true if the caller is SUPER_ADMIN, or scoped to the org identified by slug. */
    public boolean canAccessOrg(String slug, Authentication authentication) {
        if (authentication == null) return false;
        if (hasRole(authentication, "SUPER_ADMIN") || hasRole(authentication, "SEC_ANALYST")) {
            return true; // analysts can read across tenants
        }
        UUID callerOrg = orgIdClaim(authentication);
        if (callerOrg == null) return false;
        return orgRepo.findBySlug(slug)
                .map(OrganizationEntity::getId)
                .map(ownerOrg -> ownerOrg.equals(callerOrg))
                .orElse(false);
    }

    /** Returns true if the caller is SUPER_ADMIN or TENANT_ADMIN of the given org slug. */
    public boolean canWriteOrg(String slug, Authentication authentication) {
        if (authentication == null) return false;
        if (hasRole(authentication, "SUPER_ADMIN")) return true;
        if (!hasRole(authentication, "TENANT_ADMIN")) return false;
        UUID callerOrg = orgIdClaim(authentication);
        if (callerOrg == null) return false;
        return orgRepo.findBySlug(slug)
                .map(OrganizationEntity::getId)
                .map(ownerOrg -> ownerOrg.equals(callerOrg))
                .orElse(false);
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static boolean hasRole(Authentication auth, String role) {
        String needle = "ROLE_" + role;
        for (GrantedAuthority a : auth.getAuthorities()) {
            if (needle.equals(a.getAuthority())) return true;
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static UUID orgIdClaim(Authentication auth) {
        Object principal = auth.getPrincipal();
        if (!(principal instanceof Map<?, ?> map)) return null;
        Object orgId = ((Map<String, String>) map).get("orgId");
        if (orgId == null) return null;
        String s = orgId.toString();
        if (s.isBlank()) return null;
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
