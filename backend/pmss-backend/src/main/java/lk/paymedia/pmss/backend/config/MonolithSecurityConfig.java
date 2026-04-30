package lk.paymedia.pmss.backend.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lk.paymedia.pmss.config.config.SecurityConfig.PmssScopeAuthoritiesConverter;
import lk.paymedia.pmss.config.config.SecurityConfig.TenantBindingFilter;
import lk.paymedia.pmss.console.config.JwtAuthFilter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Consolidated Spring Security configuration for the monolith.
 *
 * <p>Active only under the {@code monolith} profile; the per-service
 * {@code SecurityConfig} beans are annotated {@code @Profile("!monolith")}
 * and therefore skipped when this one is active.
 *
 * <p>Chain ordering (lowest order wins):
 * <ol>
 *   <li>{@code @Order(0)} - public endpoints (JWKS, config-signing public
 *       key, actuator health, login/seed).</li>
 *   <li>{@code @Order(1)} - SDK JWT Resource Server for
 *       {@code /api/v1/policy/**} and {@code /api/v1/events/**}.</li>
 *   <li>{@code @Order(2)} - API-key chain for legacy back-office callers.</li>
 *   <li>{@code @Order(3)} - Console JWT chain
 *       ({@code /api/v1/admin/**}, {@code /api/v1/analytics/**}).</li>
 *   <li>{@code @Order(4)} - fall-through default chain.</li>
 * </ol>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@Profile("monolith")
public class MonolithSecurityConfig {

    private final JwtAuthFilter consoleJwtAuthFilter;

    @Value("${pmss.config.api-key:dev-api-key-change-in-production}")
    private String configuredApiKey;

    @Value("${pmss.security.api-key-header:X-PMSS-API-Key}")
    private String apiKeyHeader;

    @Value("${pmss.console.jwks-uri:${spring.security.oauth2.resourceserver.jwt.jwk-set-uri:http://localhost:8080/.well-known/jwks.json}}")
    private String jwksUri;

    @Value("${pmss.jwt.issuer:pmss.paymedia.lk}")
    private String expectedIssuer;

    public MonolithSecurityConfig(JwtAuthFilter consoleJwtAuthFilter) {
        this.consoleJwtAuthFilter = consoleJwtAuthFilter;
    }

    /** Public endpoints: JWKS, config-signing public key, actuator health,
     *  console login/seed. */
    @Bean
    @Order(0)
    public SecurityFilterChain monolithPublicChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(
                        "/actuator/health",
                        "/actuator/health/**",
                        "/actuator/info",
                        "/actuator/prometheus",
                        "/.well-known/jwks.json",
                        "/api/v1/admin/config-signing/public-key",
                        "/api/v1/auth/login",
                        "/api/v1/auth/seed"
                )
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }

    /** SDK JWT chain for policy and event ingestion endpoints. */
    @Bean
    @Order(1)
    public SecurityFilterChain monolithSdkJwtChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(request -> {
                    String path = request.getRequestURI();
                    if (path == null) return false;
                    boolean sdkPath = path.startsWith("/api/v1/policy")
                            || path.startsWith("/api/v1/events")
                            || path.startsWith("/api/v1/signatures");
                    if (!sdkPath) return false;
                    String authz = request.getHeader("Authorization");
                    return authz != null && authz.regionMatches(true, 0, "Bearer ", 0, 7);
                })
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterAfter(monolithTenantBindingFilter(), UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/policy/*/history").hasAuthority("SCOPE_CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/*/validate")
                                .hasAnyAuthority("SCOPE_SDK_CLIENT", "SCOPE_CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/**")
                                .hasAnyAuthority("SCOPE_SDK_CLIENT", "SCOPE_CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/events/**").hasAuthority("SCOPE_SDK_CLIENT")
                        .requestMatchers("/api/v1/signatures/**").permitAll()
                        .anyRequest().authenticated()
                )
                .oauth2ResourceServer(o -> o
                        .jwt(j -> j
                                .decoder(sdkJwtDecoder())
                                .jwtAuthenticationConverter(sdkJwtAuthenticationConverter())
                        )
                );
        return http.build();
    }

    /** API-key chain for back-office integrations on policy endpoints. */
    @Bean
    @Order(2)
    public SecurityFilterChain monolithApiKeyChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(request -> {
                    String path = request.getRequestURI();
                    if (path == null) return false;
                    if (!path.startsWith("/api/v1/policy")
                            && !path.startsWith("/api/v1/pins")) {
                        return false;
                    }
                    return request.getHeader(apiKeyHeader) != null;
                })
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(apiKeyAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/policy/*/history").hasAuthority("CONSOLE_ADMIN")
                        .requestMatchers("/api/v1/policy/*/validate")
                                .hasAnyAuthority("SDK_CLIENT", "CONSOLE_ADMIN")
                        .anyRequest().authenticated()
                );
        return http.build();
    }

    /** Console JWT chain for admin + analytics traffic. Reuses the
     *  console-api {@link JwtAuthFilter}. */
    @Bean
    @Order(3)
    public SecurityFilterChain monolithConsoleChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/api/v1/admin/**", "/api/v1/analytics/**", "/api/v1/auth/**")
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(monolithCorsSource()))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(consoleJwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/auth/login").permitAll()
                        .requestMatchers("/api/v1/auth/seed").permitAll()
                        .requestMatchers("/api/v1/admin/public-key").permitAll()
                        .requestMatchers("/api/v1/admin/config-signing/public-key").permitAll()
                        .requestMatchers("/api/v1/admin/signatures/**").permitAll()
                        .requestMatchers("/api/v1/admin/**").authenticated()
                        .requestMatchers("/api/v1/analytics/**").authenticated()
                        .anyRequest().authenticated()
                )
                .headers(h -> h.frameOptions(f -> f.sameOrigin()));
        return http.build();
    }

    /** Default fall-through: permit events ingest/signatures when no auth
     *  header was presented (console-api's historical behaviour), and
     *  require auth for anything else. */
    @Bean
    @Order(4)
    public SecurityFilterChain monolithDefaultChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(monolithCorsSource()))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/**").permitAll()
                        .requestMatchers("/api/v1/signatures/**").permitAll()
                        .requestMatchers("/api/v1/events/**").permitAll()
                        .requestMatchers("/h2-console/**").permitAll()
                        .requestMatchers("/.well-known/jwks.json").permitAll()
                        .anyRequest().authenticated()
                )
                .headers(h -> h.frameOptions(f -> f.sameOrigin()));
        return http.build();
    }

    @Bean
    public TenantBindingFilter monolithTenantBindingFilter() {
        return new TenantBindingFilter();
    }

    /** SDK resource-server JWT decoder (issued & signed by console-api). */
    @Bean
    public JwtDecoder sdkJwtDecoder() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUri).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(expectedIssuer));
        return decoder;
    }

    @Bean
    public JwtAuthenticationConverter sdkJwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new PmssScopeAuthoritiesConverter());
        return converter;
    }

    @Bean
    public CorsConfigurationSource monolithCorsSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of(
                "http://localhost:3000",
                "http://localhost:3001",
                "https://console.pmss.paymedia.lk"
        ));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        config.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

    private OncePerRequestFilter apiKeyAuthenticationFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request,
                                            HttpServletResponse response,
                                            FilterChain chain) throws ServletException, IOException {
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
                chain.doFilter(request, response);
            }
        };
    }

    /** Minimal token that grants both SDK_CLIENT and CONSOLE_ADMIN
     *  for back-office callers that authenticate via shared API key. */
    private static final class ApiKeyAuthenticationToken extends AbstractAuthenticationToken {
        private final String apiKey;

        ApiKeyAuthenticationToken(String apiKey) {
            super(List.of(
                    new SimpleGrantedAuthority("SDK_CLIENT"),
                    new SimpleGrantedAuthority("CONSOLE_ADMIN")
            ));
            this.apiKey = apiKey;
            setAuthenticated(true);
        }

        @Override public Object getCredentials() { return apiKey; }
        @Override public Object getPrincipal() { return "api-key-client"; }
    }
}
