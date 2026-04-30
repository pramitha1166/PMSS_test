package lk.paymedia.pmss.console.controller;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lk.paymedia.pmss.console.model.AdminUserEntity;
import lk.paymedia.pmss.console.model.UserRole;
import lk.paymedia.pmss.console.repository.AdminUserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Super-admin-only user management (F17).
 *
 * <p>All endpoints require {@link UserRole#SUPER_ADMIN}.
 */
@RestController
@RequestMapping("/api/v1/admin/users")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class UserManagementController {

    private final AdminUserRepository userRepo;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    public UserManagementController(AdminUserRepository userRepo) {
        this.userRepo = userRepo;
    }

    @GetMapping
    public ResponseEntity<?> list() {
        List<Map<String, Object>> users = userRepo.findAll().stream()
                .map(UserManagementController::toDto)
                .toList();
        return ResponseEntity.ok(Map.of("users", users));
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateRequest req) {
        if (userRepo.existsByEmail(req.email())) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email already in use"));
        }
        if (req.role() != UserRole.SUPER_ADMIN && req.orgId() == null) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "orgId is required for non-SUPER_ADMIN roles"));
        }
        AdminUserEntity user = AdminUserEntity.builder()
                .email(req.email())
                .fullName(req.fullName())
                .passwordHash(passwordEncoder.encode(req.password()))
                .role(req.role())
                .orgId(req.orgId())
                .status(AdminUserEntity.UserStatus.ACTIVE)
                .build();
        user = userRepo.save(user);
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(user));
    }

    @PatchMapping("/{id}/role")
    public ResponseEntity<?> updateRole(@PathVariable UUID id, @Valid @RequestBody UpdateRoleRequest req) {
        return userRepo.findById(id)
                .map(user -> {
                    user.setRole(req.role());
                    if (req.orgId() != null) user.setOrgId(req.orgId());
                    userRepo.save(user);
                    return ResponseEntity.ok(toDto(user));
                })
                .orElse(ResponseEntity.notFound().build());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable UUID id) {
        if (!userRepo.existsById(id)) return ResponseEntity.notFound().build();
        userRepo.deleteById(id);
        return ResponseEntity.noContent().build();
    }

    // ── DTOs ───────────────────────────────────────────────────────

    private static Map<String, Object> toDto(AdminUserEntity u) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", u.getId());
        m.put("email", u.getEmail());
        m.put("full_name", u.getFullName());
        m.put("role", u.getRole().name());
        m.put("org_id", u.getOrgId() != null ? u.getOrgId().toString() : null);
        m.put("status", u.getStatus().name());
        m.put("created_at", u.getCreatedAt() != null ? u.getCreatedAt().toString() : null);
        return m;
    }

    public record CreateRequest(
            @Email @NotBlank String email,
            @NotBlank String fullName,
            @NotBlank String password,
            @NotNull UserRole role,
            UUID orgId
    ) {}

    public record UpdateRoleRequest(@NotNull UserRole role, UUID orgId) {}
}
