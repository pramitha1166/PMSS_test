package lk.paymedia.pmss.console.controller;

import lk.paymedia.pmss.console.model.AdminUserEntity;
import lk.paymedia.pmss.console.service.AuthService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Authentication endpoints for the PMSS Admin Console.
 * Handles login, current user info, and dev seed operations.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /**
     * POST /api/v1/auth/login
     * Authenticate with email and password, returns a JWT token.
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        if (request.email() == null || request.password() == null) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Email and password are required"
            ));
        }

        return authService.authenticate(request.email(), request.password())
                .map(user -> {
                    String token = authService.generateToken(user);
                    return ResponseEntity.ok(Map.of(
                            "token", token,
                            "user", Map.of(
                                    "id", user.getId().toString(),
                                    "email", user.getEmail(),
                                    "fullName", user.getFullName(),
                                    "role", user.getRole().name(),
                                    "orgId", user.getOrgId() != null ? user.getOrgId().toString() : ""
                            )
                    ));
                })
                .orElse(ResponseEntity.status(401).body(Map.of(
                        "error", "Invalid email or password"
                )));
    }

    /**
     * GET /api/v1/auth/me
     * Returns the current authenticated user's info from the JWT.
     */
    @GetMapping("/me")
    public ResponseEntity<?> me() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || !(auth.getPrincipal() instanceof Map)) {
            return ResponseEntity.status(401).body(Map.of(
                    "error", "Not authenticated"
            ));
        }

        @SuppressWarnings("unchecked")
        Map<String, String> userDetails = (Map<String, String>) auth.getPrincipal();
        return ResponseEntity.ok(Map.of(
                "id", userDetails.getOrDefault("userId", ""),
                "email", userDetails.getOrDefault("email", ""),
                "role", userDetails.getOrDefault("role", ""),
                "orgId", userDetails.getOrDefault("orgId", "")
        ));
    }

    /**
     * POST /api/v1/auth/seed
     * Creates a default super admin user if no users exist. DEV ONLY.
     */
    @PostMapping("/seed")
    public ResponseEntity<?> seed() {
        boolean created = authService.seedDefaultAdmin();
        if (created) {
            return ResponseEntity.ok(Map.of(
                    "message", "Default admin created: admin@paymedia.lk / admin123"
            ));
        }
        return ResponseEntity.ok(Map.of(
                "message", "Admin users already exist, seed skipped"
        ));
    }

    public record LoginRequest(String email, String password) {}
}
