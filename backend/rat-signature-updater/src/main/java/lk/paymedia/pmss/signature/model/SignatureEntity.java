package lk.paymedia.pmss.signature.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "rat_signatures")
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class SignatureEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "org_id")
    private UUID orgId;

    @Column(name = "app_id", nullable = false)
    private String appId;

    @Column(name = "family_name", nullable = false)
    private String familyName;

    @Column(name = "package_patterns", columnDefinition = "TEXT")
    @Convert(converter = StringListConverter.class)
    private List<String> packagePatterns;

    @Column(name = "cert_hashes", columnDefinition = "TEXT")
    @Convert(converter = StringListConverter.class)
    private List<String> certHashes;

    @Column(name = "detection_vectors", columnDefinition = "TEXT")
    @Convert(converter = StringListConverter.class)
    private List<String> detectionVectors;

    @Column(nullable = false)
    @Builder.Default
    private String severity = "high";

    @Column(nullable = false)
    @Builder.Default
    private boolean active = true;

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
}
