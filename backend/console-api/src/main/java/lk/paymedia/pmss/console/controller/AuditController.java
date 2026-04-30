package lk.paymedia.pmss.console.controller;

import lk.paymedia.pmss.console.repository.OrganizationRepository;
import lk.paymedia.pmss.console.service.AuditService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/admin/organizations")
public class AuditController {

    private final AuditService auditService;
    private final OrganizationRepository orgRepo;

    public AuditController(AuditService auditService,
                           OrganizationRepository orgRepo) {
        this.auditService = auditService;
        this.orgRepo = orgRepo;
    }

    /**
     * Audit log. F17: only SUPER_ADMIN or SEC_ANALYST can read the audit
     * trail. TENANT_ADMIN and VIEWER are explicitly forbidden — they get
     * a clean 403 from Spring method security.
     */
    @GetMapping("/{slug}/audit")
    @PreAuthorize("hasRole('SUPER_ADMIN') or hasRole('SEC_ANALYST')")
    public ResponseEntity<?> getAuditLog(
            @PathVariable String slug,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return orgRepo.findBySlug(slug)
                .map(org -> {
                    var auditPage = auditService.getAuditLog(org.getId(), page, size);
                    var entries = auditPage.getContent().stream().map(e -> Map.of(
                            "id", (Object) e.getId(),
                            "actor_email", e.getActorEmail(),
                            "action", e.getAction(),
                            "resource_type", e.getResourceType(),
                            "resource_id", e.getResourceId() != null ? e.getResourceId() : "",
                            "details", e.getDetails() != null ? e.getDetails() : "",
                            "created_at", e.getCreatedAt().toString()
                    )).toList();
                    return ResponseEntity.ok(Map.of(
                            "entries", entries,
                            "page", auditPage.getNumber(),
                            "size", auditPage.getSize(),
                            "total_elements", auditPage.getTotalElements(),
                            "total_pages", auditPage.getTotalPages()
                    ));
                })
                .orElse(ResponseEntity.notFound().build());
    }
}
