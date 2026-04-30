package lk.paymedia.pmss.auth.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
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
 * JPA entity representing a TOTP/HOTP credential enrolled by a user.
 * The secret key is stored encrypted at rest; the encryption/decryption
 * is handled by the service layer before persistence.
 */
@Entity
@Table(name = "totp_credentials", uniqueConstraints = {
        @UniqueConstraint(columnNames = {"user_id", "app_id"})
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TotpCredentialEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false, length = 128)
    private String userId;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Column(name = "secret_key", nullable = false, length = 512)
    private String secretKey;

    @Column(name = "algorithm", nullable = false, length = 16)
    @Builder.Default
    private String algorithm = "SHA1";

    @Column(name = "digits", nullable = false)
    @Builder.Default
    private int digits = 6;

    @Column(name = "period", nullable = false)
    @Builder.Default
    private int period = 30;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "enabled", nullable = false)
    @Builder.Default
    private boolean enabled = true;

    @PrePersist
    protected void onCreate() {
        this.createdAt = Instant.now();
    }
}
