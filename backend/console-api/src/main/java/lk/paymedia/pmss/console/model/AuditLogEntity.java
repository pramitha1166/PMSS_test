package lk.paymedia.pmss.console.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

/**
 * Tamper-evident audit log entry (F16).
 *
 * Each row is hash-chained to the previous row via {@code prevHash}.
 * The {@code currHash} is SHA-256 of the canonical JSON of the row
 * with {@code curr_hash} excluded.  A unique constraint on
 * {@code (prev_hash, curr_hash)} prevents any duplicate chain link.
 */
@Entity
@Table(name = "audit_log", indexes = {
    @Index(name = "idx_audit_org", columnList = "org_id"),
    @Index(name = "idx_audit_actor", columnList = "actor_email"),
    @Index(name = "idx_audit_created", columnList = "created_at"),
    @Index(name = "idx_audit_created_desc", columnList = "created_at DESC")
}, uniqueConstraints = {
    @UniqueConstraint(name = "uq_audit_chain", columnNames = {"prev_hash", "curr_hash"})
})
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
public class AuditLogEntity {

    /** 64-char hex SHA-256 of all zeros - used as {@code prevHash} for genesis. */
    public static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "org_id")
    private UUID orgId;

    @Column(name = "actor_email", nullable = false)
    private String actorEmail;

    /** Client IP captured from the servlet request (nullable for system actors). */
    @Column(name = "actor_ip", length = 64)
    private String actorIp;

    @Column(nullable = false, length = 50)
    private String action;

    @Column(name = "resource_type", nullable = false, length = 50)
    private String resourceType;

    @Column(name = "resource_id")
    private String resourceId;

    /** Action-specific payload as canonical JSON.  Must not contain secrets/PII. */
    @Column(columnDefinition = "TEXT")
    private String details;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /** hex SHA-256 of the previous entry's {@code currHash}, or 64 zeros for genesis. */
    @Column(name = "prev_hash", length = 64)
    private String prevHash;

    /** hex SHA-256 of the canonical JSON of this entry excluding this field. */
    @Column(name = "curr_hash", length = 64)
    private String currHash;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = Instant.now();
        }
    }
}
