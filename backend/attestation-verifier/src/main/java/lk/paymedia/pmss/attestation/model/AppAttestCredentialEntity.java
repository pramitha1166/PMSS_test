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
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA entity representing an Apple App Attest credential.
 * Stores the public key extracted during attestation verification for
 * subsequent assertion validations, along with the sign counter to
 * detect cloned authenticators.
 */
@Entity
@Table(name = "app_attest_credentials", uniqueConstraints = {
        @UniqueConstraint(columnNames = {"device_hash", "app_id"})
}, indexes = {
        @Index(name = "idx_aa_device_hash", columnList = "device_hash"),
        @Index(name = "idx_aa_app_id", columnList = "app_id")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AppAttestCredentialEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "device_hash", nullable = false, length = 128)
    private String deviceHash;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Lob
    @Column(name = "public_key", nullable = false)
    private byte[] publicKey;

    @Lob
    @Column(name = "receipt_data")
    private byte[] receiptData;

    @Column(name = "sign_count", nullable = false)
    @Builder.Default
    private long signCount = 0;

    @Column(name = "key_id", length = 256)
    private String keyId;

    @Column(name = "attestation_timestamp", nullable = false, updatable = false)
    private Instant attestationTimestamp;

    @PrePersist
    protected void onCreate() {
        if (this.attestationTimestamp == null) {
            this.attestationTimestamp = Instant.now();
        }
    }
}
