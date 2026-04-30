package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "apps", uniqueConstraints = {
    @UniqueConstraint(columnNames = {"org_id", "bundle_id", "platform"})
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class AppEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "org_id", nullable = false)
    private UUID orgId;

    @Column(nullable = false)
    private String name;

    @Column(name = "bundle_id", nullable = false)
    private String bundleId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Platform platform;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    @Builder.Default
    private AppStatus status = AppStatus.ACTIVE;

    @Column(name = "licensed_modules", columnDefinition = "TEXT")
    @Convert(converter = StringListConverter.class)
    private List<String> licensedModules;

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

    public enum Platform { ANDROID, IOS }
    public enum AppStatus { ACTIVE, DISABLED }
}
