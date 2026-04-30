package lk.paymedia.pmss.console.service;

import lk.paymedia.pmss.console.model.AuditLogEntity;
import lk.paymedia.pmss.console.model.KillSwitchEntity;
import lk.paymedia.pmss.console.model.KillSwitchEntity.KillSwitchStatus;
import lk.paymedia.pmss.console.repository.AuditLogRepository;
import lk.paymedia.pmss.console.repository.KillSwitchRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class KillSwitchService {

    private static final Logger log = LoggerFactory.getLogger(KillSwitchService.class);

    private final KillSwitchRepository killSwitchRepo;
    private final AuditLogRepository auditRepo;
    private final AuditLogService auditLogService;

    public KillSwitchService(KillSwitchRepository killSwitchRepo,
                             AuditLogRepository auditRepo,
                             AuditLogService auditLogService) {
        this.killSwitchRepo = killSwitchRepo;
        this.auditRepo = auditRepo;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public KillSwitchEntity activate(
            String appId,
            String signedPayload,
            String sdkVersions,
            String reason,
            Instant expiresAt,
            String actorEmail
    ) {
        // Revoke any existing active kill switch for this app
        killSwitchRepo.findByAppIdAndStatus(appId, KillSwitchStatus.ACTIVE)
                .ifPresent(existing -> {
                    existing.setStatus(KillSwitchStatus.REVOKED);
                    existing.setRevokedAt(Instant.now());
                    existing.setRevokedBy(actorEmail);
                    killSwitchRepo.save(existing);
                    log.info("Revoked previous kill switch {} for app {}", existing.getId(), appId);
                });

        KillSwitchEntity entity = KillSwitchEntity.builder()
                .appId(appId)
                .signedPayload(signedPayload)
                .sdkVersions(sdkVersions)
                .reason(reason)
                .status(KillSwitchStatus.ACTIVE)
                .activatedBy(actorEmail)
                .expiresAt(expiresAt)
                .build();

        entity = killSwitchRepo.save(entity);

        audit(actorEmail, "ACTIVATE_KILL_SWITCH", "kill_switch",
                entity.getId().toString(),
                "app=" + appId + ", versions=" + sdkVersions + ", reason=" + reason
                        + ", expires=" + expiresAt);

        // F16: hash-chained tamper-evident audit entry (same transaction as the write above).
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("reason", reason);
        details.put("sdk_versions", sdkVersions);
        details.put("expires_at", expiresAt != null ? expiresAt.toString() : null);
        auditLogService.record(actorEmail, null, "killswitch.activate", "app_id:" + appId, details);

        log.warn("Kill switch ACTIVATED for app {} by {}: {}", appId, actorEmail, reason);
        return entity;
    }

    @Transactional
    public KillSwitchEntity revoke(UUID killSwitchId, String actorEmail) {
        KillSwitchEntity entity = killSwitchRepo.findById(killSwitchId)
                .orElseThrow(() -> new IllegalArgumentException("Kill switch not found: " + killSwitchId));

        if (entity.getStatus() != KillSwitchStatus.ACTIVE) {
            throw new IllegalStateException("Kill switch is not active (status=" + entity.getStatus() + ")");
        }

        entity.setStatus(KillSwitchStatus.REVOKED);
        entity.setRevokedAt(Instant.now());
        entity.setRevokedBy(actorEmail);
        entity = killSwitchRepo.save(entity);

        audit(actorEmail, "REVOKE_KILL_SWITCH", "kill_switch",
                entity.getId().toString(),
                "app=" + entity.getAppId() + ", reason=" + entity.getReason());

        // F16: hash-chained tamper-evident audit entry.
        Map<String, Object> revokeDetails = new LinkedHashMap<>();
        revokeDetails.put("kill_switch_id", entity.getId().toString());
        revokeDetails.put("reason", entity.getReason());
        auditLogService.record(actorEmail, null, "killswitch.revoke",
                "app_id:" + entity.getAppId(), revokeDetails);

        log.info("Kill switch REVOKED for app {} by {}", entity.getAppId(), actorEmail);
        return entity;
    }

    public Optional<KillSwitchEntity> getActive(String appId) {
        return killSwitchRepo.findByAppIdAndStatus(appId, KillSwitchStatus.ACTIVE)
                .filter(ks -> ks.getExpiresAt().isAfter(Instant.now()));
    }

    @Transactional(readOnly = true)
    public List<KillSwitchEntity> getAll() {
        return killSwitchRepo.findAllByOrderByCreatedAtDesc();
    }

    public List<KillSwitchEntity> getHistory(String appId) {
        return killSwitchRepo.findByAppIdOrderByCreatedAtDesc(appId);
    }

    /**
     * Auto-expires active kill switches that have passed their expiresAt.
     * Runs every 60 seconds via Spring scheduler.
     */
    @Scheduled(fixedRate = 60_000)
    @Transactional
    public void expireStale() {
        List<KillSwitchEntity> expired = killSwitchRepo
                .findByStatusAndExpiresAtBefore(KillSwitchStatus.ACTIVE, Instant.now());

        for (KillSwitchEntity ks : expired) {
            ks.setStatus(KillSwitchStatus.EXPIRED);
            killSwitchRepo.save(ks);
            log.info("Kill switch auto-expired for app {}: {}", ks.getAppId(), ks.getId());
        }
    }

    private void audit(String actor, String action, String resourceType,
                       String resourceId, String details) {
        auditRepo.save(AuditLogEntity.builder()
                .actorEmail(actor)
                .action(action)
                .resourceType(resourceType)
                .resourceId(resourceId)
                .details(details)
                .build());
    }
}
