package lk.paymedia.pmss.config.config;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Unit tests for the tenant-binding filter that enforces JWT
 * {@code pmss.app_id} matching against the {@code appId} path variable
 * on policy endpoints.
 */
class TenantBindingFilterTest {

    private final SecurityConfig.TenantBindingFilter filter = new SecurityConfig.TenantBindingFilter();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void allowsWhenNoAuthentication() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/policy/app-123");
        req.setRequestURI("/api/v1/policy/app-123");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verify(chain).doFilter(req, res);
        assertThat(res.getStatus()).isEqualTo(200);
    }

    @Test
    void allowsMatchingAppId() throws Exception {
        setJwtAuth("app-123", "sdk.client");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/policy/app-123");
        req.setRequestURI("/api/v1/policy/app-123");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verify(chain).doFilter(req, res);
        assertThat(res.getStatus()).isEqualTo(200);
    }

    @Test
    void rejectsMismatchedAppId() throws Exception {
        setJwtAuth("app-123", "sdk.client");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/policy/other-app");
        req.setRequestURI("/api/v1/policy/other-app");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verifyNoInteractions(chain);
        assertThat(res.getStatus()).isEqualTo(403);
        assertThat(res.getContentAsString()).contains("TENANT_BINDING_FAILED");
    }

    @Test
    void allowsConsoleAdminBypass() throws Exception {
        setJwtAuth("app-999", "console.admin");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/policy/other-app");
        req.setRequestURI("/api/v1/policy/other-app");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verify(chain).doFilter(req, res);
    }

    @Test
    void allowsNonPolicyPaths() throws Exception {
        setJwtAuth("app-123", "sdk.client");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/other/thing");
        req.setRequestURI("/api/v1/other/thing");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verify(chain).doFilter(req, res);
    }

    @Test
    void allowsNonJwtAuthentication() throws Exception {
        Authentication auth = new TestingAuthenticationToken("api-key", "creds", "SDK_CLIENT");
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/policy/app-xyz");
        req.setRequestURI("/api/v1/policy/app-xyz");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, res, chain);

        verify(chain).doFilter(req, res);
    }

    private void setJwtAuth(String appId, String scope) {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .issuer("pmss.paymedia.lk")
                .subject("sub")
                .issuedAt(Instant.now().minusSeconds(10))
                .expiresAt(Instant.now().plusSeconds(300))
                .claim("pmss", Map.of("app_id", appId, "scope", scope))
                .build();
        String authority = "SCOPE_" + scope.toUpperCase().replace('.', '_');
        JwtAuthenticationToken auth = new JwtAuthenticationToken(
                jwt,
                List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority(authority))
        );
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
