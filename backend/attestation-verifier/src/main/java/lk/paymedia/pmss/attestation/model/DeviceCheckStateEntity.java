package lk.paymedia.pmss.attestation.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA entity representing the Apple DeviceCheck two-bit state for a device.
 * Manages the per-device fraud flag (bit0) and trusted flag (bit1) used
 * to track device reputation across application installs.
 */
@Entity
@Table(name = "device_check_states", uniqueConstraints = {
        @UniqueConstraint(columnNames = {"device_hash", "app_id"})
}, indexes = {
        @Index(name = "idx_dc_device_hash", columnList = "device_hash"),
        @Index(name = "idx_dc_app_id", columnList = "app_id")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class DeviceCheckStateEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "device_hash", nullable = false, length = 128)
    private String deviceHash;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Column(name = "bit0", nullable = false)
    @Builder.Default
    private boolean bit0 = false;

    @Column(name = "bit1", nullable = false)
    @Builder.Default
    private boolean bit1 = false;

    @Column(name = "last_updated", nullable = false)
    private Instant lastUpdated;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        if (this.createdAt == null) {
            this.createdAt = now;
        }
        if (this.lastUpdated == null) {
            this.lastUpdated = now;
        }
    }

    @PreUpdate
    protected void onUpdate() {
        this.lastUpdated = Instant.now();
    }
}
