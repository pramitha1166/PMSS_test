package lk.paymedia.pmss.attestation.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Lob;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA entity representing a cached Google Play Integrity verdict.
 * Stores the parsed verdict details and request metadata for auditing
 * and fast lookups by device hash.
 */
@Entity
@Table(name = "play_integrity_verdicts", indexes = {
        @Index(name = "idx_pi_device_hash", columnList = "device_hash"),
        @Index(name = "idx_pi_app_id", columnList = "app_id"),
        @Index(name = "idx_pi_expires_at", columnList = "expires_at")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PlayIntegrityVerdictEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "device_hash", nullable = false, length = 128)
    private String deviceHash;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Lob
    @Column(name = "verdict_json", nullable = false)
    private String verdictJson;

    @Lob
    @Column(name = "request_details")
    private String requestDetails;

    @Column(name = "device_integrity", length = 64)
    private String deviceIntegrity;

    @Column(name = "app_integrity", length = 64)
    private String appIntegrity;

    @Column(name = "account_details", length = 64)
    private String accountDetails;

    @Column(name = "verdict_timestamp", nullable = false)
    private Instant verdictTimestamp;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @PrePersist
    protected void onCreate() {
        if (this.verdictTimestamp == null) {
            this.verdictTimestamp = Instant.now();
        }
    }
}
