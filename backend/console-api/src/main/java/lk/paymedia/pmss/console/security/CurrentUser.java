package lk.paymedia.pmss.console.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Map;
import java.util.Optional;

/**
 * Tiny helper for pulling the currently-authenticated user's claims out of
 * the {@link SecurityContextHolder}. The principal is the map put there by
 * {@link lk.paymedia.pmss.console.config.JwtAuthFilter}.
 */
public final class CurrentUser {
    private CurrentUser() {}

    public static Optional<String> email() {
        return claim("email");
    }

    public static Optional<String> role() {
        return claim("role");
    }

    public static Optional<String> orgId() {
        return claim("orgId");
    }

    @SuppressWarnings("unchecked")
    private static Optional<String> claim(String key) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Map<?, ?> map)) {
            return Optional.empty();
        }
        Object v = ((Map<String, String>) map).get(key);
        if (v == null || v.toString().isBlank()) return Optional.empty();
        return Optional.of(v.toString());
    }

    public static boolean hasRole(String role) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) return false;
        String needle = "ROLE_" + role;
        return auth.getAuthorities().stream().anyMatch(a -> needle.equals(a.getAuthority()));
    }
}
