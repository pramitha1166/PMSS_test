package lk.paymedia.pmss.console.controller;

import lk.paymedia.pmss.console.model.AuditLogEntity;
import lk.paymedia.pmss.console.repository.AuditLogRepository;
import lk.paymedia.pmss.console.service.AuditLogService;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Tamper-evident audit log read API (F16).
 *
 * Restricted to CONSOLE_ADMIN — mapped to {@code SUPER_ADMIN} / {@code ORG_ADMIN}
 * authorities produced by {@code JwtAuthFilter}.
 */
@RestController
@RequestMapping("/api/v1/admin/audit-log")
@PreAuthorize("hasAnyRole('SUPER_ADMIN','ORG_ADMIN')")
public class AuditLogController {

    private final AuditLogRepository repo;
    private final AuditLogService service;

    public AuditLogController(AuditLogRepository repo, AuditLogService service) {
        this.repo = repo;
        this.service = service;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> list(
            @RequestParam(required = false) String cursor,
            @RequestParam(defaultValue = "100") int limit) {

        int safeLimit = Math.max(1, Math.min(limit, 500));
        Pageable pageable = PageRequest.of(0, safeLimit, Sort.by(Sort.Direction.DESC, "createdAt"));
        var all = repo.findAllByOrderByCreatedAtDesc(pageable).getContent();

        // Cursor: return entries strictly older than the cursor id's timestamp.
        List<AuditLogEntity> page = all;
        if (cursor != null && !cursor.isBlank()) {
            UUID cursorId;
            try {
                cursorId = UUID.fromString(cursor);
            } catch (IllegalArgumentException e) {
                return ResponseEntity.badRequest().body(Map.of("error", "invalid cursor"));
            }
            var cursorRow = repo.findById(cursorId).orElse(null);
            if (cursorRow != null) {
                var ts = cursorRow.getCreatedAt();
                page = all.stream().filter(e -> e.getCreatedAt().isBefore(ts)).toList();
            }
        }

        List<Map<String, Object>> entries = page.stream().map(AuditLogController::toDto).toList();
        String nextCursor = entries.isEmpty()
                ? null
                : entries.get(entries.size() - 1).get("id").toString();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("entries", entries);
        body.put("limit", safeLimit);
        body.put("next_cursor", nextCursor);
        return ResponseEntity.ok(body);
    }

    @GetMapping("/verify")
    public ResponseEntity<Map<String, Object>> verify() {
        var breakOpt = service.verifyChain();
        Map<String, Object> body = new LinkedHashMap<>();
        if (breakOpt.isEmpty()) {
            body.put("ok", true);
            return ResponseEntity.ok(body);
        }
        var br = breakOpt.get();
        body.put("ok", false);
        body.put("entry_id", br.entryId().toString());
        body.put("reason", br.reason());
        body.put("expected", br.expected());
        body.put("actual", br.actual());
        return ResponseEntity.ok(body);
    }

    private static Map<String, Object> toDto(AuditLogEntity e) {
        Map<String, Object> m = new HashMap<>();
        m.put("id", e.getId());
        m.put("timestamp", e.getCreatedAt().toString());
        m.put("actor", e.getActorEmail());
        m.put("actor_ip", e.getActorIp());
        m.put("action", e.getAction());
        m.put("resource", e.getResourceId() != null ? e.getResourceId() : "");
        m.put("details", e.getDetails() != null ? e.getDetails() : "{}");
        m.put("prev_hash", e.getPrevHash());
        m.put("curr_hash", e.getCurrHash());
        return m;
    }
}
