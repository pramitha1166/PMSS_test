package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "app_environments", uniqueConstraints = {
    @UniqueConstraint(columnNames = {"app_id", "environment"})
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class AppEnvironmentEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "app_id", nullable = false)
    private UUID appId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Environment environment;

    @Column(name = "activation_token", nullable = false, columnDefinition = "TEXT")
    private String activationToken;

    @Column(name = "token_expires_at", nullable = false)
    private Instant tokenExpiresAt;

    @Column(name = "config_url", nullable = false, length = 512)
    private String configUrl;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    protected void onCreate() {
        createdAt = Instant.now();
        updatedAt = Instant.now();
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }

    public enum Environment { SANDBOX, STAGING, PROD }
}
