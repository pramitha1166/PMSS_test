package lk.paymedia.pmss.console.service;

import com.nimbusds.jose.JOSEException;
import lk.paymedia.pmss.console.model.*;
import lk.paymedia.pmss.console.repository.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.*;

/**
 * Handles bank onboarding: creating organizations, registering apps,
 * generating activation tokens, and managing admin users.
 */
@Service
public class OnboardingService {

    private static final Logger log = LoggerFactory.getLogger(OnboardingService.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final OrganizationRepository orgRepo;
    private final AppRepository appRepo;
    private final AppEnvironmentRepository envRepo;
    private final AdminUserRepository userRepo;
    private final AuditLogRepository auditRepo;
    private final TokenService tokenService;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    public OnboardingService(
            OrganizationRepository orgRepo,
            AppRepository appRepo,
            AppEnvironmentRepository envRepo,
            AdminUserRepository userRepo,
            AuditLogRepository auditRepo,
            TokenService tokenService
    ) {
        this.orgRepo = orgRepo;
        this.appRepo = appRepo;
        this.envRepo = envRepo;
        this.userRepo = userRepo;
        this.auditRepo = auditRepo;
        this.tokenService = tokenService;
    }

    // ── Organization ──────────────────────────────────────────────

    @Transactional
    public CreateOrgResult createOrganization(String name, String slug, int madQuota, String actorEmail) {
        if (orgRepo.existsBySlug(slug)) {
            throw new IllegalArgumentException("Organization slug already exists: " + slug);
        }

        String apiKey = generateApiKey();
        String hmacKey = generateHmacKey();

        OrganizationEntity org = OrganizationEntity.builder()
                .name(name)
                .slug(slug)
                .madQuota(madQuota)
                .hmacKey(hmacKey)
                .apiKeyHash(sha256(apiKey))
                .build();

        org = orgRepo.save(org);

        audit(org.getId(), actorEmail, "CREATE", "organization", org.getId().toString(),
                "Created organization: " + name);

        log.info("Organization created: {} ({})", name, slug);
        return new CreateOrgResult(org, apiKey);
    }

    public List<OrganizationEntity> listOrganizations() {
        return orgRepo.findAll();
    }

    public Optional<OrganizationEntity> getOrganization(String slug) {
        return orgRepo.findBySlug(slug);
    }

    // ── App Registration ──────────────────────────────────────────

    @Transactional
    public RegisterAppResult registerApp(
            String orgSlug,
            String appName,
            String bundleId,
            AppEntity.Platform platform,
            List<String> modules,
            String actorEmail
    ) throws JOSEException {
        OrganizationEntity org = orgRepo.findBySlug(orgSlug)
                .orElseThrow(() -> new IllegalArgumentException("Organization not found: " + orgSlug));

        if (appRepo.existsByOrgIdAndBundleIdAndPlatform(org.getId(), bundleId, platform)) {
            throw new IllegalArgumentException("App already registered: " + bundleId + " / " + platform);
        }

        AppEntity app = AppEntity.builder()
                .orgId(org.getId())
                .name(appName)
                .bundleId(bundleId)
                .platform(platform)
                .licensedModules(modules)
                .build();
        app = appRepo.save(app);

        // Create all 3 environments with activation tokens
        Map<String, EnvironmentInfo> environments = new LinkedHashMap<>();
        for (AppEnvironmentEntity.Environment env : AppEnvironmentEntity.Environment.values()) {
            TokenService.ActivationTokenResult tokenResult =
                    tokenService.generateToken(org, app, env, modules);

            AppEnvironmentEntity envEntity = AppEnvironmentEntity.builder()
                    .appId(app.getId())
                    .environment(env)
                    .activationToken(tokenResult.token())
                    .tokenExpiresAt(tokenResult.expiresAt())
                    .configUrl(tokenResult.configUrl())
                    .build();
            envRepo.save(envEntity);

            environments.put(env.name().toLowerCase(), new EnvironmentInfo(
                    tokenResult.token(),
                    tokenResult.expiresAt().toString(),
                    tokenResult.configUrl()
            ));
        }

        audit(org.getId(), actorEmail, "CREATE", "app", app.getId().toString(),
                "Registered app: " + appName + " (" + bundleId + " / " + platform + ")");

        log.info("App registered: {} ({}) for org {}", appName, bundleId, orgSlug);
        return new RegisterAppResult(app, environments);
    }

    public List<AppEntity> listApps(String orgSlug) {
        OrganizationEntity org = orgRepo.findBySlug(orgSlug)
                .orElseThrow(() -> new IllegalArgumentException("Organization not found: " + orgSlug));
        return appRepo.findByOrgId(org.getId());
    }

    public List<AppEnvironmentEntity> getAppEnvironments(UUID appId) {
        return envRepo.findByAppId(appId);
    }

    // ── Token Rotation ────────────────────────────────────────────

    @Transactional
    public EnvironmentInfo rotateToken(
            String orgSlug,
            UUID appId,
            AppEnvironmentEntity.Environment environment,
            String actorEmail
    ) throws JOSEException {
        OrganizationEntity org = orgRepo.findBySlug(orgSlug)
                .orElseThrow(() -> new IllegalArgumentException("Organization not found: " + orgSlug));
        AppEntity app = appRepo.findById(appId)
                .orElseThrow(() -> new IllegalArgumentException("App not found: " + appId));

        AppEnvironmentEntity envEntity = envRepo.findByAppIdAndEnvironment(appId, environment)
                .orElseThrow(() -> new IllegalArgumentException("Environment not found"));

        TokenService.ActivationTokenResult tokenResult =
                tokenService.generateToken(org, app, environment, app.getLicensedModules());

        envEntity.setActivationToken(tokenResult.token());
        envEntity.setTokenExpiresAt(tokenResult.expiresAt());
        envRepo.save(envEntity);

        audit(org.getId(), actorEmail, "ROTATE_TOKEN", "app_environment",
                envEntity.getId().toString(),
                "Rotated " + environment + " token for app: " + app.getName());

        return new EnvironmentInfo(
                tokenResult.token(),
                tokenResult.expiresAt().toString(),
                tokenResult.configUrl()
        );
    }

    // ── Admin Users ───────────────────────────────────────────────

    @Transactional
    public AdminUserEntity createAdminUser(
            UUID orgId,
            String email,
            String fullName,
            String password,
            UserRole role,
            String actorEmail
    ) {
        if (userRepo.existsByEmail(email)) {
            throw new IllegalArgumentException("Email already in use: " + email);
        }

        AdminUserEntity user = AdminUserEntity.builder()
                .orgId(orgId)
                .email(email)
                .fullName(fullName)
                .passwordHash(passwordEncoder.encode(password))
                .role(role)
                .build();
        user = userRepo.save(user);

        audit(orgId, actorEmail, "CREATE", "admin_user", user.getId().toString(),
                "Created admin user: " + email + " (" + role + ")");

        return user;
    }

    // ── Public Key ────────────────────────────────────────────────

    public String getPublicKey() throws JOSEException {
        return tokenService.getPublicKeyJwk();
    }

    // ── Helpers ───────────────────────────────────────────────────

    private void audit(UUID orgId, String actor, String action, String resourceType,
                       String resourceId, String details) {
        auditRepo.save(AuditLogEntity.builder()
                .orgId(orgId)
                .actorEmail(actor)
                .action(action)
                .resourceType(resourceType)
                .resourceId(resourceId)
                .details(details)
                .build());
    }

    private String generateApiKey() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return "pmss_" + HexFormat.of().formatHex(bytes);
    }

    private String generateHmacKey() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    // ── Result Records ────────────────────────────────────────────

    public record CreateOrgResult(OrganizationEntity organization, String apiKey) {}
    public record RegisterAppResult(AppEntity app, Map<String, EnvironmentInfo> environments) {}
    public record EnvironmentInfo(String activationToken, String expiresAt, String configUrl) {}
}
