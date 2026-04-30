package lk.paymedia.pmss.console.config;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lk.paymedia.pmss.console.model.UserRole;
import lk.paymedia.pmss.console.service.AuthService;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * JWT authentication filter that validates Bearer tokens on incoming requests
 * and sets the Spring Security context with the authenticated user details.
 */
@Component
public class JwtAuthFilter extends OncePerRequestFilter {

    private final AuthService authService;

    public JwtAuthFilter(AuthService authService) {
        this.authService = authService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.equals("/api/v1/auth/login")
                || path.equals("/api/v1/auth/seed")
                || path.equals("/.well-known/jwks.json")
                || path.startsWith("/actuator/")
                || path.startsWith("/api/v1/signatures/")
                || path.startsWith("/api/v1/events/")
                || path.startsWith("/h2-console");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authHeader.substring(7);
        Optional<JWTClaimsSet> claimsOpt = authService.validateToken(token);

        if (claimsOpt.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        JWTClaimsSet claims = claimsOpt.get();
        try {
            String userId = claims.getSubject();
            String email = claims.getStringClaim("email");
            String rawRole = claims.getStringClaim("role");
            String orgId = claims.getStringClaim("orgId");
            String orgSlug = claims.getStringClaim("orgSlug");

            // Normalise legacy role names (ORG_ADMIN / ORG_VIEWER) to the F17 canonical set.
            UserRole role = UserRole.fromLegacy(rawRole);

            List<SimpleGrantedAuthority> authorities = List.of(
                    new SimpleGrantedAuthority(role.authority())
            );

            // Store user details as a map in the principal for easy access
            Map<String, String> userDetails = Map.of(
                    "userId", userId,
                    "email", email != null ? email : "",
                    "role", role.name(),
                    "orgId", orgId != null ? orgId : "",
                    "orgSlug", orgSlug != null ? orgSlug : ""
            );

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(userDetails, null, authorities);
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(authentication);
        } catch (Exception e) {
            logger.debug("Failed to extract JWT claims: " + e.getMessage());
        }

        filterChain.doFilter(request, response);
    }
}
