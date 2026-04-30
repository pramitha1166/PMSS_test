package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "kill_switches", indexes = {
    @Index(name = "idx_ks_app_id", columnList = "app_id"),
    @Index(name = "idx_ks_status", columnList = "status"),
    @Index(name = "idx_ks_expires", columnList = "expires_at")
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class KillSwitchEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Column(name = "signed_payload", nullable = false, columnDefinition = "TEXT")
    private String signedPayload;

    @Column(name = "sdk_versions", nullable = false, length = 64)
    private String sdkVersions;

    @Column(nullable = false, length = 512)
    private String reason;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private KillSwitchStatus status;

    @Column(name = "activated_by", nullable = false)
    private String activatedBy;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revoked_by")
    private String revokedBy;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = Instant.now();
        }
    }

    public enum KillSwitchStatus {
        ACTIVE,
        EXPIRED,
        REVOKED
    }
}
