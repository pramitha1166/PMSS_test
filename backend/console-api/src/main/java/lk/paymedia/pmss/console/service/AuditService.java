package lk.paymedia.pmss.console.service;

import lk.paymedia.pmss.console.model.AuditLogEntity;
import lk.paymedia.pmss.console.repository.AuditLogRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Provides paginated access to the audit log for an organization.
 */
@Service
public class AuditService {

    private final AuditLogRepository auditLogRepo;

    public AuditService(AuditLogRepository auditLogRepo) {
        this.auditLogRepo = auditLogRepo;
    }

    /**
     * Returns a paginated audit log for the given organization.
     */
    public Page<AuditLogEntity> getAuditLog(UUID orgId, int page, int size) {
        return auditLogRepo.findByOrgIdOrderByCreatedAtDesc(orgId, PageRequest.of(page, size));
    }
}
