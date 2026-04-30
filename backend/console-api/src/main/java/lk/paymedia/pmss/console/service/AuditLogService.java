package lk.paymedia.pmss.console.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.servlet.http.HttpServletRequest;
import lk.paymedia.pmss.console.model.AuditLogEntity;
import lk.paymedia.pmss.console.repository.AuditLogRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;

/**
 * F16 — Tamper-evident audit log.
 *
 * <p>Every call to {@link #record} appends one row to the audit log, with:
 * <ul>
 *   <li>{@code prev_hash} = previous row's {@code curr_hash}, or 64 zeros for genesis.</li>
 *   <li>{@code curr_hash} = hex SHA-256 over the canonical JSON of the row with
 *       {@code curr_hash} itself excluded.</li>
 * </ul>
 *
 * <p>{@link #record} MUST run inside the caller's transaction so that a business
 * write and its audit entry commit (or roll back) atomically.  The method is
 * declared {@link Propagation#MANDATORY}; callers without an active transaction
 * will receive a {@link org.springframework.transaction.IllegalTransactionStateException}.
 *
 * <p>{@link #verifyChain} is a non-transactional forward walk that returns the
 * first broken link (if any) for the auditors' tamper check.
 */
@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);

    private final AuditLogRepository repo;
    private final ObjectMapper canonicalMapper;

    @PersistenceContext
    private EntityManager entityManager;

    public AuditLogService(AuditLogRepository repo) {
        this.repo = repo;
        // Canonical JSON: sorted keys, no whitespace, UTF-8.
        this.canonicalMapper = new ObjectMapper()
                .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true)
                .configure(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS, false);
    }

    /**
     * Appends an entry to the audit log inside the caller's transaction.
     *
     * @param actor    user email or {@code "system"} / {@code "anonymous"}
     * @param actorIp  remote address (nullable)
     * @param action   dotted action key, e.g. {@code "killswitch.activate"}
     * @param resource stable identifier of the target, e.g. {@code "app_id:<uuid>"}
     * @param details  sanitised payload - MUST NOT contain secrets or PII
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public AuditLogEntity record(String actor,
                                 String actorIp,
                                 String action,
                                 String resource,
                                 Map<String, Object> details) {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(resource, "resource");

        String resolvedActor = (actor == null || actor.isBlank()) ? "system" : actor;
        Instant now = Instant.now();
        UUID id = UUID.randomUUID();

        String prevHash = repo.findTopByOrderByCreatedAtDesc()
                .map(AuditLogEntity::getCurrHash)
                .filter(h -> h != null && !h.isBlank())
                .orElse(AuditLogEntity.GENESIS_HASH);

        String detailsJson = serialiseDetails(details);

        String currHash = computeHash(id, now, resolvedActor, actorIp, action, resource, detailsJson, prevHash);

        AuditLogEntity entity = AuditLogEntity.builder()
                .id(id)
                .actorEmail(resolvedActor)
                .actorIp(actorIp)
                .action(action)
                .resourceType(deriveResourceType(resource))
                .resourceId(resource)
                .details(detailsJson)
                .createdAt(now)
                .prevHash(prevHash)
                .currHash(currHash)
                .build();

        // Native INSERT: both repo.save() (→ merge, fails with StaleObjectStateException)
        // and em.persist() (→ "detached entity") reject a pre-populated UUID under
        // @GeneratedValue(UUID). The id MUST be caller-assigned here because it
        // participates in curr_hash, so we issue the INSERT directly and then
        // flush+refresh to populate the persistence context so callers (including
        // the next findTopByOrderByCreatedAtDesc() in the same tx) see the row.
        entityManager.createNativeQuery(
                "INSERT INTO audit_log " +
                "(id, org_id, actor_email, actor_ip, action, resource_type, resource_id, " +
                " details, created_at, prev_hash, curr_hash) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .setParameter(1, entity.getId())
            .setParameter(2, entity.getOrgId())
            .setParameter(3, entity.getActorEmail())
            .setParameter(4, entity.getActorIp())
            .setParameter(5, entity.getAction())
            .setParameter(6, entity.getResourceType())
            .setParameter(7, entity.getResourceId())
            .setParameter(8, entity.getDetails())
            .setParameter(9, entity.getCreatedAt())
            .setParameter(10, entity.getPrevHash())
            .setParameter(11, entity.getCurrHash())
            .executeUpdate();
        entityManager.flush();
        AuditLogEntity saved = entity;
        log.debug("Audit entry {} recorded ({} by {}) prev={} curr={}",
                saved.getId(), action, resolvedActor, prevHash, currHash);
        return saved;
    }

    /**
     * Convenience overload that resolves the actor from the Spring Security
     * context and the IP from the current servlet request (if any).
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public AuditLogEntity record(String action, String resource, Map<String, Object> details) {
        return record(resolveActor(), resolveActorIp(), action, resource, details);
    }

    /**
     * Walks the chain from first to last and returns the first broken link.
     * An empty {@link Optional} means the chain is intact.
     *
     * <p>Runs outside any transaction of the caller: it only reads.
     */
    public Optional<ChainBreak> verifyChain() {
        List<AuditLogEntity> all = repo.findAllByOrderByCreatedAtAsc();
        String expectedPrev = AuditLogEntity.GENESIS_HASH;
        for (AuditLogEntity row : all) {
            if (!expectedPrev.equals(row.getPrevHash())) {
                return Optional.of(new ChainBreak(row.getId(), "prev_hash mismatch",
                        expectedPrev, row.getPrevHash()));
            }
            String recomputed = computeHash(
                    row.getId(), row.getCreatedAt(), row.getActorEmail(), row.getActorIp(),
                    row.getAction(), row.getResourceId() != null ? row.getResourceId() : "",
                    row.getDetails(), row.getPrevHash());
            if (!recomputed.equals(row.getCurrHash())) {
                return Optional.of(new ChainBreak(row.getId(), "curr_hash mismatch",
                        recomputed, row.getCurrHash()));
            }
            expectedPrev = row.getCurrHash();
        }
        return Optional.empty();
    }

    // ── Canonical hashing ──────────────────────────────────────────────

    private String serialiseDetails(Map<String, Object> details) {
        if (details == null || details.isEmpty()) {
            return "{}";
        }
        try {
            // Build a canonical JsonNode tree (sorted keys) so Jackson can serialise
            // deterministically regardless of input Map ordering.
            JsonNode tree = canonicalise(canonicalMapper.valueToTree(details));
            return canonicalMapper.writeValueAsString(tree);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Unable to serialise audit details: " + e.getMessage(), e);
        }
    }

    private JsonNode canonicalise(JsonNode node) {
        if (node.isObject()) {
            ObjectNode src = (ObjectNode) node;
            ObjectNode dst = JsonNodeFactory.instance.objectNode();
            List<String> keys = new ArrayList<>();
            src.fieldNames().forEachRemaining(keys::add);
            Collections.sort(keys);
            for (String k : keys) {
                dst.set(k, canonicalise(src.get(k)));
            }
            return dst;
        }
        if (node.isArray()) {
            ArrayNode src = (ArrayNode) node;
            ArrayNode dst = JsonNodeFactory.instance.arrayNode();
            src.forEach(child -> dst.add(canonicalise(child)));
            return dst;
        }
        return node;
    }

    private String computeHash(UUID id, Instant timestamp, String actor, String actorIp,
                               String action, String resource, String detailsJson, String prevHash) {
        ObjectNode record = JsonNodeFactory.instance.objectNode();
        // Keys are inserted in alphabetical order; Jackson preserves insertion order.
        record.put("action", action);
        record.put("actor", actor);
        if (actorIp == null) {
            record.putNull("actor_ip");
        } else {
            record.put("actor_ip", actorIp);
        }
        // Parse the details JSON back into a tree so that it hashes as nested JSON,
        // not as an opaque string, satisfying the "recursive canonical form" spec.
        try {
            record.set("details", canonicalMapper.readTree(detailsJson == null ? "{}" : detailsJson));
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid details JSON: " + e.getMessage(), e);
        }
        record.put("id", id.toString());
        record.put("prev_hash", prevHash);
        record.put("resource", resource);
        record.put("timestamp", timestamp.toString());

        byte[] canonical;
        try {
            canonical = canonicalMapper.writeValueAsBytes(record);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Canonical JSON serialisation failed", e);
        }
        return sha256Hex(canonical);
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    // ── Context resolution ────────────────────────────────────────────

    @SuppressWarnings("unchecked")
    private String resolveActor() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return "anonymous";
        }
        Object principal = auth.getPrincipal();
        if (principal instanceof Map<?, ?> m) {
            Object email = m.get("email");
            if (email instanceof String s && !s.isBlank()) return s;
            Object sub = m.get("sub");
            if (sub instanceof String s && !s.isBlank()) return s;
            Object userId = m.get("userId");
            if (userId instanceof String s && !s.isBlank()) return s;
        }
        String name = auth.getName();
        return (name == null || name.isBlank()) ? "anonymous" : name;
    }

    private String resolveActorIp() {
        try {
            var attrs = RequestContextHolder.getRequestAttributes();
            if (attrs instanceof ServletRequestAttributes sra) {
                HttpServletRequest req = sra.getRequest();
                return req != null ? req.getRemoteAddr() : null;
            }
        } catch (Exception ignored) {
            // no request context - e.g. scheduled task
        }
        return null;
    }

    private String deriveResourceType(String resource) {
        if (resource == null) return "";
        int idx = resource.indexOf(':');
        return idx > 0 ? resource.substring(0, idx) : resource;
    }

    /** Details of the first broken link discovered by {@link #verifyChain()}. */
    public record ChainBreak(UUID entryId, String reason, String expected, String actual) {}
}
