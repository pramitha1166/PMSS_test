package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(name = "mad_usage", uniqueConstraints = {
    @UniqueConstraint(columnNames = {"org_id", "month"})
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class MadUsageEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "org_id", nullable = false)
    private UUID orgId;

    @Column(name = "usage_month", nullable = false)
    private LocalDate month;

    @Column(name = "device_count", nullable = false)
    @Builder.Default
    private int deviceCount = 0;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    protected void onCreate() {
        updatedAt = Instant.now();
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }
}
