package lk.paymedia.pmss.auth.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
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
 * JPA entity representing an authentication challenge issued to a user.
 * Challenges are created for FIDO, TOTP, Push, and Cronto authentication flows.
 * Each challenge has a limited lifetime and transitions through defined states.
 */
@Entity
@Table(name = "auth_challenges", indexes = {
        @Index(name = "idx_challenge_id", columnList = "challenge_id"),
        @Index(name = "idx_user_status", columnList = "user_id, status")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AuthChallengeEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "challenge_id", nullable = false, unique = true, length = 64)
    private String challengeId;

    @Column(name = "user_id", nullable = false, length = 128)
    private String userId;

    @Column(name = "app_id", nullable = false, length = 128)
    private String appId;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 16)
    private ChallengeType type;

    @Lob
    @Column(name = "challenge")
    private byte[] challenge;

    @Column(name = "transaction_hash", length = 128)
    private String transactionHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    @Builder.Default
    private ChallengeStatus status = ChallengeStatus.PENDING;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @PrePersist
    protected void onCreate() {
        this.createdAt = Instant.now();
    }

    /**
     * Types of authentication challenges supported by the auth server.
     */
    public enum ChallengeType {
        FIDO,
        TOTP,
        PUSH,
        CRONTO
    }

    /**
     * Lifecycle states for an authentication challenge.
     */
    public enum ChallengeStatus {
        PENDING,
        APPROVED,
        DENIED,
        EXPIRED
    }
}
