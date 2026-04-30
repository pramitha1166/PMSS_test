package lk.paymedia.pmss.console.rbac;

import lk.paymedia.pmss.console.model.AdminUserEntity;
import lk.paymedia.pmss.console.model.OrganizationEntity;
import lk.paymedia.pmss.console.model.UserRole;
import lk.paymedia.pmss.console.repository.AdminUserRepository;
import lk.paymedia.pmss.console.repository.OrganizationRepository;
import lk.paymedia.pmss.console.service.AuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * F17 RBAC matrix test. Exercises every role against every category of
 * endpoint to confirm {@code @PreAuthorize} is wired correctly.
 *
 * <p>This is an end-to-end test: Spring Boot context, real {@link AuthService}
 * signing real JWTs, real {@link lk.paymedia.pmss.console.config.JwtAuthFilter}
 * populating the security context, real method-security interception.
 */
@SpringBootTest
@ActiveProfiles("test")
class RbacMatrixTest {

    @Autowired private WebApplicationContext context;
    @Autowired private AuthService authService;
    @Autowired private AdminUserRepository userRepo;
    @Autowired private OrganizationRepository orgRepo;

    private MockMvc mvc;
    private String tokenSuper;
    private String tokenTenantAdminA;
    private String tokenTenantAdminB;
    private String tokenAnalyst;
    private String tokenViewer;
    private String orgASlug;
    private String orgBSlug;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(springSecurity())
                .build();

        // Two orgs.
        OrganizationEntity orgA = orgRepo.findBySlug("testorga").orElseGet(() -> orgRepo.save(
                OrganizationEntity.builder()
                        .name("Test Org A").slug("testorga")
                        .madQuota(100).hmacKey("k").apiKeyHash("h").build()));
        OrganizationEntity orgB = orgRepo.findBySlug("testorgb").orElseGet(() -> orgRepo.save(
                OrganizationEntity.builder()
                        .name("Test Org B").slug("testorgb")
                        .madQuota(100).hmacKey("k").apiKeyHash("h").build()));
        orgASlug = orgA.getSlug();
        orgBSlug = orgB.getSlug();

        tokenSuper         = tokenFor("t-super@x", null,          UserRole.SUPER_ADMIN);
        tokenTenantAdminA  = tokenFor("t-admin-a@x", orgA.getId(), UserRole.TENANT_ADMIN);
        tokenTenantAdminB  = tokenFor("t-admin-b@x", orgB.getId(), UserRole.TENANT_ADMIN);
        tokenAnalyst       = tokenFor("t-analyst@x", orgA.getId(), UserRole.SEC_ANALYST);
        tokenViewer        = tokenFor("t-viewer@x",  orgA.getId(), UserRole.VIEWER);
    }

    private String tokenFor(String email, UUID orgId, UserRole role) {
        AdminUserEntity u = userRepo.findByEmail(email).orElseGet(() -> userRepo.save(
                AdminUserEntity.builder()
                        .email(email)
                        .fullName(email)
                        .passwordHash(new BCryptPasswordEncoder().encode("pw"))
                        .orgId(orgId)
                        .role(role)
                        .status(AdminUserEntity.UserStatus.ACTIVE)
                        .build()));
        u.setRole(role);
        u.setOrgId(orgId);
        userRepo.save(u);
        return authService.generateToken(u);
    }

    // ── /api/v1/admin/users — SUPER_ADMIN only ────────────────────

    @Test
    void usersListAllowedForSuperAdmin() throws Exception {
        mvc.perform(get("/api/v1/admin/users").header("Authorization", "Bearer " + tokenSuper))
                .andExpect(status().isOk());
    }

    @Test
    void usersListForbiddenForTenantAdmin() throws Exception {
        mvc.perform(get("/api/v1/admin/users").header("Authorization", "Bearer " + tokenTenantAdminA))
                .andExpect(status().isForbidden());
    }

    @Test
    void usersListForbiddenForAnalyst() throws Exception {
        mvc.perform(get("/api/v1/admin/users").header("Authorization", "Bearer " + tokenAnalyst))
                .andExpect(status().isForbidden());
    }

    @Test
    void usersListForbiddenForViewer() throws Exception {
        mvc.perform(get("/api/v1/admin/users").header("Authorization", "Bearer " + tokenViewer))
                .andExpect(status().isForbidden());
    }

    // ── Organization write — SUPER_ADMIN only ─────────────────────

    @Test
    void createOrgAllowedForSuperAdminOnly() throws Exception {
        String body = "{\"name\":\"NewOrg\",\"slug\":\"neworg-super\",\"madQuota\":10}";
        mvc.perform(post("/api/v1/admin/organizations")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body)
                        .header("Authorization", "Bearer " + tokenSuper))
                .andExpect(status().isCreated());

        mvc.perform(post("/api/v1/admin/organizations")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"NewOrg\",\"slug\":\"neworg-viewer\",\"madQuota\":10}")
                        .header("Authorization", "Bearer " + tokenViewer))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/admin/organizations")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"NewOrg\",\"slug\":\"neworg-tenant\",\"madQuota\":10}")
                        .header("Authorization", "Bearer " + tokenTenantAdminA))
                .andExpect(status().isForbidden());
    }

    // ── Tenant isolation ──────────────────────────────────────────

    @Test
    void tenantAdminCannotReadOtherOrg() throws Exception {
        // Admin A reads org A: OK
        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug)
                        .header("Authorization", "Bearer " + tokenTenantAdminA))
                .andExpect(status().isOk());

        // Admin A reads org B: 403
        mvc.perform(get("/api/v1/admin/organizations/" + orgBSlug)
                        .header("Authorization", "Bearer " + tokenTenantAdminA))
                .andExpect(status().isForbidden());

        // Admin B reads org A: 403
        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug)
                        .header("Authorization", "Bearer " + tokenTenantAdminB))
                .andExpect(status().isForbidden());
    }

    // ── Audit log — SUPER_ADMIN or SEC_ANALYST only ───────────────

    @Test
    void auditLogRoleMatrix() throws Exception {
        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug + "/audit")
                        .header("Authorization", "Bearer " + tokenSuper))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug + "/audit")
                        .header("Authorization", "Bearer " + tokenAnalyst))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug + "/audit")
                        .header("Authorization", "Bearer " + tokenTenantAdminA))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/v1/admin/organizations/" + orgASlug + "/audit")
                        .header("Authorization", "Bearer " + tokenViewer))
                .andExpect(status().isForbidden());
    }

    // ── VIEWER redaction on devices list ──────────────────────────

    @Test
    void viewerGetsRedactedDeviceList() throws Exception {
        // Viewer of org A requests device list — redaction metadata must be present.
        mvc.perform(get("/api/v1/analytics/" + orgASlug + "/devices/list")
                        .header("Authorization", "Bearer " + tokenViewer))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.redacted").value(true));
    }

    @Test
    void analystGetsUnredactedDeviceList() throws Exception {
        mvc.perform(get("/api/v1/analytics/" + orgASlug + "/devices/list")
                        .header("Authorization", "Bearer " + tokenAnalyst))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.redacted").doesNotExist());
    }

    // ── Kill switch write — SUPER_ADMIN / TENANT_ADMIN only ───────

    @Test
    void killSwitchReadOpenToAllRoles() throws Exception {
        for (String tok : new String[]{tokenSuper, tokenTenantAdminA, tokenAnalyst, tokenViewer}) {
            mvc.perform(get("/api/v1/admin/kill-switch")
                            .header("Authorization", "Bearer " + tok))
                    .andExpect(status().isOk());
        }
    }

    @Test
    void killSwitchWriteForbiddenForViewerAndAnalyst() throws Exception {
        String body = "{\"appId\":\"" + UUID.randomUUID() + "\","
                + "\"signedPayload\":\"stub\",\"sdkVersions\":\">=1\",\"reason\":\"t\","
                + "\"expiresAt\":\"2099-01-01T00:00:00Z\"}";

        mvc.perform(post("/api/v1/admin/kill-switch")
                        .contentType(MediaType.APPLICATION_JSON).content(body)
                        .header("Authorization", "Bearer " + tokenViewer))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/admin/kill-switch")
                        .contentType(MediaType.APPLICATION_JSON).content(body)
                        .header("Authorization", "Bearer " + tokenAnalyst))
                .andExpect(status().isForbidden());
    }

    // ── Seed path still works for the demo account ────────────────

    @Test
    void legacyAdminAccountStillHasSuperAdminRole() {
        authService.seedDefaultAdmin();
        AdminUserEntity legacy = userRepo.findByEmail("admin@paymedia.lk").orElseThrow();
        assertThat(legacy.getRole()).isEqualTo(UserRole.SUPER_ADMIN);
    }
}
