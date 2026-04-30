package lk.paymedia.pmss.console.service;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lk.paymedia.pmss.console.model.AdminUserEntity;
import lk.paymedia.pmss.console.model.OrganizationEntity;
import lk.paymedia.pmss.console.model.UserRole;
import lk.paymedia.pmss.console.repository.AdminUserRepository;
import lk.paymedia.pmss.console.repository.OrganizationRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.text.ParseException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;

/**
 * Handles email/password authentication and JWT token management
 * for the PMSS Admin Console.
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final AdminUserRepository userRepo;
    private final OrganizationRepository orgRepo;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Value("${pmss.console.jwt.secret:pmss-console-jwt-secret-change-in-production-min-32-chars!!}")
    private String jwtSecret;

    @Value("${pmss.console.jwt.expiry-hours:24}")
    private long expiryHours;

    public AuthService(AdminUserRepository userRepo, OrganizationRepository orgRepo) {
        this.userRepo = userRepo;
        this.orgRepo = orgRepo;
    }

    /**
     * Authenticate a user by email and password.
     * Returns the user entity if credentials are valid, empty otherwise.
     */
    public Optional<AdminUserEntity> authenticate(String email, String password) {
        Optional<AdminUserEntity> userOpt = userRepo.findByEmail(email);
        if (userOpt.isEmpty()) {
            log.debug("Authentication failed: user not found for email {}", email);
            return Optional.empty();
        }

        AdminUserEntity user = userOpt.get();
        if (user.getStatus() != AdminUserEntity.UserStatus.ACTIVE) {
            log.debug("Authentication failed: user {} is disabled", email);
            return Optional.empty();
        }

        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            log.debug("Authentication failed: invalid password for {}", email);
            return Optional.empty();
        }

        log.info("User authenticated: {}", email);
        return Optional.of(user);
    }

    /**
     * Generate a JWT token for an authenticated admin user.
     */
    public String generateToken(AdminUserEntity user) {
        try {
            String orgSlug = user.getOrgId() != null
                    ? orgRepo.findById(user.getOrgId()).map(OrganizationEntity::getSlug).orElse(null)
                    : null;
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject(user.getId().toString())
                    .claim("email", user.getEmail())
                    .claim("role", user.getRole().name())
                    .claim("orgId", user.getOrgId() != null ? user.getOrgId().toString() : null)
                    .claim("orgSlug", orgSlug)
                    .claim("fullName", user.getFullName())
                    .issuer("pmss-console-api")
                    .issueTime(Date.from(Instant.now()))
                    .expirationTime(Date.from(Instant.now().plus(expiryHours, ChronoUnit.HOURS)))
                    .jwtID(UUID.randomUUID().toString())
                    .build();

            JWSSigner signer = new MACSigner(jwtSecret.getBytes());
            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader(JWSAlgorithm.HS256),
                    claims
            );
            signedJWT.sign(signer);

            return signedJWT.serialize();
        } catch (JOSEException e) {
            log.error("Failed to generate JWT token", e);
            throw new RuntimeException("Failed to generate authentication token", e);
        }
    }

    /**
     * Validate a JWT token and return parsed claims.
     * Returns empty if the token is invalid or expired.
     */
    public Optional<JWTClaimsSet> validateToken(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(jwtSecret.getBytes());

            if (!signedJWT.verify(verifier)) {
                log.debug("JWT signature verification failed");
                return Optional.empty();
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            if (claims.getExpirationTime().before(new Date())) {
                log.debug("JWT token expired");
                return Optional.empty();
            }

            return Optional.of(claims);
        } catch (ParseException | JOSEException e) {
            log.debug("JWT token parsing failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Seed a default super admin user if no users exist, plus the four
     * canonical demo users (F17).
     *
     * <p>Migrates the legacy {@code admin@paymedia.lk / admin123} account to
     * {@link UserRole#SUPER_ADMIN} if it already exists.
     *
     * @return true if new users were created, false if all four already exist
     */
    public boolean seedDefaultAdmin() {
        boolean createdAny = false;

        // 1. Legacy super admin — either create or migrate role.
        AdminUserEntity legacy = userRepo.findByEmail("admin@paymedia.lk").orElse(null);
        if (legacy == null) {
            userRepo.save(AdminUserEntity.builder()
                    .email("admin@paymedia.lk")
                    .fullName("PMSS Super Admin (legacy)")
                    .passwordHash(passwordEncoder.encode("admin123"))
                    .role(UserRole.SUPER_ADMIN)
                    .status(AdminUserEntity.UserStatus.ACTIVE)
                    .build());
            createdAny = true;
            System.out.println("[PMSS-SEED] admin@paymedia.lk / admin123 (SUPER_ADMIN)");
        } else if (legacy.getRole() != UserRole.SUPER_ADMIN) {
            legacy.setRole(UserRole.SUPER_ADMIN);
            userRepo.save(legacy);
            log.info("Migrated admin@paymedia.lk to SUPER_ADMIN");
        }

        // 2. Canonical demo users for RBAC (F17).
        createdAny |= seedUser("super@paymedia.lk",          "PMSS Super Admin",     "super123",   UserRole.SUPER_ADMIN, null);

        UUID directpayOrgId = resolveOrCreateDemoOrg();
        createdAny |= seedUser("tenant-admin@directpay.lk", "DirectPay Tenant Admin", "tenant123", UserRole.TENANT_ADMIN, directpayOrgId);
        createdAny |= seedUser("analyst@directpay.lk",      "DirectPay Analyst",      "analyst123", UserRole.SEC_ANALYST, directpayOrgId);
        createdAny |= seedUser("viewer@directpay.lk",       "DirectPay Viewer",       "viewer123",  UserRole.VIEWER,      directpayOrgId);

        return createdAny;
    }

    private boolean seedUser(String email, String fullName, String pwd, UserRole role, UUID orgId) {
        if (userRepo.existsByEmail(email)) return false;
        userRepo.save(AdminUserEntity.builder()
                .email(email)
                .fullName(fullName)
                .passwordHash(passwordEncoder.encode(pwd))
                .role(role)
                .orgId(orgId)
                .status(AdminUserEntity.UserStatus.ACTIVE)
                .build());
        System.out.println("[PMSS-SEED] " + email + " / " + pwd + " (" + role + (orgId != null ? ", org=" + orgId : "") + ")");
        log.info("Seeded {} as {}", email, role);
        return true;
    }

    /** Create/fetch a demo tenant org for the RBAC seed users. */
    private UUID resolveOrCreateDemoOrg() {
        return orgRepo.findBySlug("directpay")
                .map(OrganizationEntity::getId)
                .orElseGet(() -> {
                    OrganizationEntity org = OrganizationEntity.builder()
                            .name("DirectPay (demo)")
                            .slug("directpay")
                            .madQuota(1000)
                            .hmacKey("demo-hmac-key-not-for-production")
                            .apiKeyHash("demo-api-key-hash")
                            .build();
                    return orgRepo.save(org).getId();
                });
    }
}
