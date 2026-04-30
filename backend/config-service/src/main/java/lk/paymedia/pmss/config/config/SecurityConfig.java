package lk.paymedia.pmss.config.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Spring Security configuration for the Config Service.
 *
 * <p>Two authentication mechanisms are supported:
 * <ul>
 *   <li>API key authentication for back-office/integration callers
 *       (X-PMSS-API-Key header).</li>
 *   <li>OAuth2 Resource Server for SDK clients presenting an activation
 *       JWT as a Bearer token. The JWT is RS256-signed by the console-api
 *       and verified against the JWKS endpoint exposed there.</li>
 * </ul>
 *
 * <p>Tenant binding: for any request under {@code /api/v1/policy/{appId}},
 * the {@code pmss.app_id} claim in the JWT must equal the {@code appId}
 * path variable. This is enforced by {@link TenantBindingFilter}.
 */
@Configuration
@EnableWebSecurity
@Profile("!monolith")
public class SecurityConfig {

    private static final String POLICY_PATH_PATTERN = "/api/v1/policy/{appId}/**";

    @Value("${pmss.config.api-key}")
    private String configuredApiKey;

    @Value("${pmss.security.api-key-header:X-PMSS-API-Key}")
    private String apiKeyHeader;

    @Value("${pmss.console.jwks-uri:${spring.security.oauth2.resourceserver.jwt.jwk-set-uri:http://console-api:8086/.well-known/jwks.json}}")
    private String jwksUri;

    @Value("${pmss.jwt.issuer:pmss.paymedia.lk}")
    private String expectedIssuer;

    /**
     * SDK traffic authenticated via JWT bearer token (Resource Server).
     * This chain runs only for requests carrying an {@code Authorization:
     * Bearer <jwt>} header; requests with an API-key header fall through
     * to the {@link #apiKeyFilterChain(HttpSecurity)} chain.
     */
    @Bean
    @Order(1)
    public SecurityFilterChain jwtFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(request -> {
                    String authz = request.getHeader("Authorization");
                    return authz != null && authz.regionMatches(true, 0, "Bearer ", 0, 7);
                })
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterAfter(tenantBindingFilter(), UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/policy/*/history").hasAuthority("SCOPE_CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/*/validate")
                                .hasAnyAuthority("SCOPE_SDK_CLIENT", "SCOPE_CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/**")
                                .hasAnyAuthority("SCOPE_SDK_CLIENT", "SCOPE_CONSOLE_ADMIN")
                        .anyRequest().authenticated()
                )
                .oauth2ResourceServer(o -> o
                        .jwt(j -> j
                                .decoder(jwtDecoder())
                                .jwtAuthenticationConverter(jwtAuthenticationConverter())
                        )
                );
        return http.build();
    }

    /**
     * Publicly accessible chain for the config-signing public key
     * endpoint (F3). Returns only the public half of the ECDSA P-256
     * signing keypair so CI can embed it into per-tenant SDK builds.
     */
    @Bean
    @Order(0)
    public SecurityFilterChain publicKeyFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/api/v1/admin/config-signing/public-key")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }

    /**
     * API-key chain for back-office callers and legacy integrations.
     */
    @Bean
    @Order(2)
    public SecurityFilterChain apiKeyFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/api/v1/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(apiKeyAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/v1/policy/*/history").hasAuthority("CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/*/validate").hasAnyAuthority("SDK_CLIENT", "CONSOLE_ADMIN")
                        .anyRequest().authenticated()
                );

        return http.build();
    }

    /**
     * Default security filter chain for non-API endpoints.
     */
    @Bean
    @Order(3)
    public SecurityFilterChain defaultFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/actuator/health").permitAll()
                        .anyRequest().authenticated()
                );

        return http.build();
    }

    @Bean
    public JwtDecoder jwtDecoder() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUri).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(expectedIssuer));
        return decoder;
    }

    /**
     * Extracts authorities from the JWT. Recognises both a flat
     * {@code scope} claim (space-delimited) and the nested
     * {@code pmss.scope} used by activation tokens. Each scope yields a
     * {@code SCOPE_<name>} authority in upper-case with dots converted
     * to underscores (e.g. {@code sdk.client} -> {@code SCOPE_SDK_CLIENT}).
     */
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new PmssScopeAuthoritiesConverter());
        return converter;
    }

    @Bean
    public TenantBindingFilter tenantBindingFilter() {
        return new TenantBindingFilter();
    }

    /**
     * Enforces that, for policy endpoints, the JWT's {@code pmss.app_id}
     * claim matches the {@code appId} path variable. Applied only to
     * authenticated JWT requests; API-key-authenticated requests bypass
     * this because they authenticate a trusted back-office caller rather
     * than a specific tenant.
     */
    public static class TenantBindingFilter extends OncePerRequestFilter {

        private final AntPathMatcher matcher = new AntPathMatcher();

        @Override
        protected void doFilterInternal(HttpServletRequest request,
                                        HttpServletResponse response,
                                        FilterChain chain) throws ServletException, IOException {
            var authentication = SecurityContextHolder.getContext().getAuthentication();
            if (authentication == null || !(authentication.getPrincipal() instanceof Jwt jwt)) {
                chain.doFilter(request, response);
                return;
            }

            String path = request.getRequestURI();
            if (matcher.match(POLICY_PATH_PATTERN, path)) {
                Map<String, String> vars = matcher.extractUriTemplateVariables(POLICY_PATH_PATTERN, path);
                String pathAppId = vars.get("appId");

                String tokenAppId = extractAppId(jwt);

                // Console admins (not scoped to a single tenant) are allowed
                // through based on authority check elsewhere.
                boolean isAdmin = authentication.getAuthorities().stream()
                        .anyMatch(a -> "SCOPE_CONSOLE_ADMIN".equals(a.getAuthority()));

                if (!isAdmin && (tokenAppId == null || !tokenAppId.equals(pathAppId))) {
                    response.setStatus(HttpStatus.FORBIDDEN.value());
                    response.setContentType("application/json");
                    response.getWriter().write(
                            "{\"error\":\"TENANT_BINDING_FAILED\",\"message\":\"JWT app_id does not match path\"}");
                    return;
                }
            }
            chain.doFilter(request, response);
        }

        private String extractAppId(Jwt jwt) {
            Object pmss = jwt.getClaim("pmss");
            if (pmss instanceof Map<?, ?> pmssMap) {
                Object appId = pmssMap.get("app_id");
                return appId == null ? null : appId.toString();
            }
            Object direct = jwt.getClaim("app_id");
            return direct == null ? null : direct.toString();
        }
    }

    /**
     * API key authentication filter that validates the X-PMSS-API-Key header.
     */
    private OncePerRequestFilter apiKeyAuthenticationFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(
                    HttpServletRequest request,
                    HttpServletResponse response,
                    FilterChain filterChain
            ) throws ServletException, IOException {
                String apiKey = request.getHeader(apiKeyHeader);
                if (apiKey == null || apiKey.isBlank()) {
                    response.setStatus(HttpStatus.UNAUTHORIZED.value());
                    response.setContentType("application/json");
                    response.getWriter().write("{\"error\":\"Missing API key\"}");
                    return;
                }

                if (!apiKey.equals(configuredApiKey)) {
                    response.setStatus(HttpStatus.FORBIDDEN.value());
                    response.setContentType("application/json");
                    response.getWriter().write("{\"error\":\"Invalid API key\"}");
                    return;
                }

                AbstractAuthenticationToken authentication = new ApiKeyAuthenticationToken(apiKey);
                SecurityContextHolder.getContext().setAuthentication(authentication);
                filterChain.doFilter(request, response);
            }
        };
    }

    /**
     * Authentication token for API key-based authentication.
     */
    private static class ApiKeyAuthenticationToken extends AbstractAuthenticationToken {

        private final String apiKey;

        public ApiKeyAuthenticationToken(String apiKey) {
            super(List.of(
                    new SimpleGrantedAuthority("SDK_CLIENT"),
                    new SimpleGrantedAuthority("CONSOLE_ADMIN")
            ));
            this.apiKey = apiKey;
            setAuthenticated(true);
        }

        @Override
        public Object getCredentials() {
            return apiKey;
        }

        @Override
        public Object getPrincipal() {
            return "api-key-client";
        }
    }

    /**
     * Converts activation-token scope claims into Spring Security
     * authorities. Activation tokens issued by the console-api carry
     * {@code scope} either at the top level or nested under the
     * {@code pmss} claim; both are accepted.
     */
    public static final class PmssScopeAuthoritiesConverter
            implements org.springframework.core.convert.converter.Converter<Jwt, Collection<org.springframework.security.core.GrantedAuthority>> {

        private final JwtGrantedAuthoritiesConverter delegate = new JwtGrantedAuthoritiesConverter();

        @Override
        public Collection<org.springframework.security.core.GrantedAuthority> convert(Jwt jwt) {
            Set<org.springframework.security.core.GrantedAuthority> authorities = new HashSet<>(delegate.convert(jwt));
            // Pull scope from nested pmss claim too.
            Object pmss = jwt.getClaim("pmss");
            if (pmss instanceof Map<?, ?> pmssMap) {
                Object scope = pmssMap.get("scope");
                if (scope instanceof String s) {
                    for (String token : s.split("\\s+")) {
                        if (!token.isBlank()) {
                            authorities.add(new SimpleGrantedAuthority(
                                    "SCOPE_" + token.toUpperCase().replace('.', '_')));
                        }
                    }
                }
            }
            return new ArrayList<>(authorities);
        }
    }
}
