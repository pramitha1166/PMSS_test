package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "threat_events", indexes = {
    @Index(name = "idx_threat_org", columnList = "org_id"),
    @Index(name = "idx_threat_app", columnList = "app_id"),
    @Index(name = "idx_threat_created", columnList = "created_at"),
    @Index(name = "idx_threat_class", columnList = "threat_class"),
    @Index(name = "idx_threat_device_hash", columnList = "org_id, device_hash")
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class ThreatEventEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "org_id", nullable = false)
    private UUID orgId;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Column(name = "event_id", nullable = false, length = 64)
    private String eventId;

    @Column(name = "device_hash", nullable = false, length = 64)
    private String deviceHash;

    @Column(name = "session_hash", nullable = false, length = 64)
    private String sessionHash;

    @Column(nullable = false, length = 64)
    private String module;

    @Column(name = "threat_class", nullable = false, length = 64)
    private String threatClass;

    @Column(nullable = false, length = 16)
    private String severity;

    @Column(name = "action_taken", nullable = false, length = 16)
    private String actionTaken;

    @Column(name = "os_platform", nullable = false, length = 16)
    private String osPlatform;

    @Column(name = "os_version", nullable = false, length = 32)
    private String osVersion;

    @Column(name = "sdk_version", nullable = false, length = 16)
    private String sdkVersion;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = Instant.now();
        }
    }
}
