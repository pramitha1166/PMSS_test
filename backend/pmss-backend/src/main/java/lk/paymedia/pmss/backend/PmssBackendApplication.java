package lk.paymedia.pmss.backend;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Entry point for the PMSS backend monolith.
 *
 * <p>Bundles four services (config-service, event-bus, console-api,
 * rat-signature-updater) into a single Spring Boot application for
 * single-tenant / on-prem deployments. The four services are still
 * published as standalone executable JARs (classifier=exec) and can
 * run independently; this module is an additional deployment option.
 *
 * <p>Activated with {@code --spring.profiles.active=monolith}, which
 * deactivates the per-service {@code SecurityConfig} beans so that
 * {@link lk.paymedia.pmss.backend.config.MonolithSecurityConfig}
 * owns the filter chains end-to-end.
 */
@SpringBootApplication(scanBasePackages = {
        "lk.paymedia.pmss.common",
        "lk.paymedia.pmss.config",
        "lk.paymedia.pmss.eventbus",
        "lk.paymedia.pmss.console",
        "lk.paymedia.pmss.signature",
        "lk.paymedia.pmss.backend"
})
@EntityScan(basePackages = {
        "lk.paymedia.pmss.config.model",
        "lk.paymedia.pmss.console.model",
        "lk.paymedia.pmss.signature.model",
        "lk.paymedia.pmss.eventbus.events"
})
@EnableJpaRepositories(basePackages = {
        "lk.paymedia.pmss.config.repository",
        "lk.paymedia.pmss.console.repository",
        "lk.paymedia.pmss.signature.repository",
        "lk.paymedia.pmss.eventbus.events"
})
@EnableScheduling
public class PmssBackendApplication {

    public static void main(String[] args) {
        SpringApplication.run(PmssBackendApplication.class, args);
    }
}
