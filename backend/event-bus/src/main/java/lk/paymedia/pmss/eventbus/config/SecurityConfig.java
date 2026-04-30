package lk.paymedia.pmss.eventbus.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Spring Security configuration for the Event Bus service.
 *
 * <p>Acts as an OAuth2 Resource Server: SDK clients present their
 * activation JWT (signed by console-api) as an {@code Authorization:
 * Bearer} token. The JWT is verified against console-api's JWKS
 * endpoint; only tokens carrying the {@code sdk.client} scope are
 * permitted to ingest events.
 *
 * <p>Tenant binding (JWT {@code pmss.app_id} must equal the event
 * body's {@code appId}) is enforced at the controller via
 * {@code @PreAuthorize}, since it requires inspecting the deserialized
 * request body.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@Profile("!monolith")
public class SecurityConfig {

    @Value("${pmss.console.jwks-uri:${spring.security.oauth2.resourceserver.jwt.jwk-set-uri:http://console-api:8086/.well-known/jwks.json}}")
    private String jwksUri;

    @Value("${pmss.jwt.issuer:pmss.paymedia.lk}")
    private String expectedIssuer;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/health").permitAll()
                        .requestMatchers("/api/v1/events/**").hasAuthority("SCOPE_SDK_CLIENT")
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

    @Bean
    public JwtDecoder jwtDecoder() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUri).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(expectedIssuer));
        return decoder;
    }

    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new PmssScopeAuthoritiesConverter());
        return converter;
    }

    /**
     * Reads scopes from either the top-level {@code scope} claim or the
     * nested {@code pmss.scope} claim used by activation tokens, and
     * turns them into {@code SCOPE_*} authorities.
     */
    static final class PmssScopeAuthoritiesConverter
            implements org.springframework.core.convert.converter.Converter<Jwt, Collection<GrantedAuthority>> {

        private final JwtGrantedAuthoritiesConverter delegate = new JwtGrantedAuthoritiesConverter();

        @Override
        public Collection<GrantedAuthority> convert(Jwt jwt) {
            Set<GrantedAuthority> authorities = new HashSet<>(delegate.convert(jwt));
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
