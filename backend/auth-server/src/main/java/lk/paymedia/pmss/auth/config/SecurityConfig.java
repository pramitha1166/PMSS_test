package lk.paymedia.pmss.auth.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Spring Security configuration for the Auth Server.
 * Provides two authentication mechanisms:
 * 1. API key authentication for SDK endpoints (X-PMSS-API-Key header)
 * 2. Default filter chain for actuator and non-API endpoints
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Value("${pmss.auth.api-key}")
    private String configuredApiKey;

    @Value("${pmss.security.api-key-header:X-PMSS-API-Key}")
    private String apiKeyHeader;

    /**
     * Security filter chain for SDK API endpoints authenticated via API key.
     */
    @Bean
    @Order(1)
    public SecurityFilterChain apiKeyFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/api/v1/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(apiKeyAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/v1/auth/fido/credentials/**").hasAnyAuthority("SDK_CLIENT", "CONSOLE_ADMIN")
                        .anyRequest().authenticated()
                );

        return http.build();
    }

    /**
     * Default security filter chain for non-API endpoints (actuator, health).
     */
    @Bean
    @Order(2)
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
}
