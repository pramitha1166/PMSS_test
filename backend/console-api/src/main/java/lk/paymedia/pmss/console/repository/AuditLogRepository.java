package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.AuditLogEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AuditLogRepository extends JpaRepository<AuditLogEntity, UUID> {

    Page<AuditLogEntity> findByOrgIdOrderByCreatedAtDesc(UUID orgId, Pageable pageable);

    Page<AuditLogEntity> findAllByOrderByCreatedAtDesc(Pageable pageable);

    /** O(1) fetch of the tail of the hash chain (uses idx_audit_created_desc). */
    Optional<AuditLogEntity> findTopByOrderByCreatedAtDesc();

    /** Ordered forward walk used by {@code verifyChain(...)}. */
    List<AuditLogEntity> findAllByOrderByCreatedAtAsc();
}
