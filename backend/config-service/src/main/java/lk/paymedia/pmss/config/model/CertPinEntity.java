package lk.paymedia.pmss.config.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA entity representing a certificate pin for SSL/TLS pinning.
 * Supports pin rotation with scheduled activation dates.
 */
@Entity
@Table(name = "cert_pins")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class CertPinEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Column(name = "hostname", nullable = false, length = 256)
    private String hostname;

    @Column(name = "pin_sha256", nullable = false, length = 64)
    private String pinSha256;

    @Column(name = "is_backup", nullable = false)
    @Builder.Default
    private boolean backup = false;

    @Column(name = "is_active", nullable = false)
    @Builder.Default
    private boolean active = true;

    @Column(name = "activation_date")
    private Instant activationDate;

    @Column(name = "expiry_date")
    private Instant expiryDate;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = Instant.now();
    }
}
