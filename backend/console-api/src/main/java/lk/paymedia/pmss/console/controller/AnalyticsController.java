package lk.paymedia.pmss.console.controller;

import lk.paymedia.pmss.console.repository.OrganizationRepository;
import lk.paymedia.pmss.console.security.CurrentUser;
import lk.paymedia.pmss.console.service.AnalyticsService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.*;
import java.util.function.Function;

@RestController
@RequestMapping("/api/v1/analytics")
public class AnalyticsController {

    private static final Set<String> PII_FIELDS = Set.of(
            "device_hash_full", "device_hash", "session_hash", "offender_pkg"
    );

    private final AnalyticsService analyticsService;
    private final OrganizationRepository orgRepo;

    public AnalyticsController(AnalyticsService analyticsService,
                               OrganizationRepository orgRepo) {
        this.analyticsService = analyticsService;
        this.orgRepo = orgRepo;
    }

    @GetMapping("/{orgSlug}/summary")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getThreatSummary(@PathVariable String orgSlug) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getThreatSummary(orgId)));
    }

    @GetMapping("/{orgSlug}/threats")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getThreatTimeSeries(
            @PathVariable String orgSlug,
            @RequestParam(defaultValue = "7") int days) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getThreatTimeSeries(orgId, days)));
    }

    @GetMapping("/{orgSlug}/devices")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getDeviceSummary(@PathVariable String orgSlug) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getDeviceSummary(orgId)));
    }

    @GetMapping("/{orgSlug}/mad")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getMadUsage(@PathVariable String orgSlug) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getMadUsage(orgId)));
    }

    // ── Device Insights ──────────────────────────────────────────

    /**
     * Device list.
     *
     * <p>VIEWER role receives a PII-redacted payload — {@code device_hash_full},
     * {@code session_hash}, {@code offender_pkg} are stripped and the short
     * {@code device_hash} is replaced with an opaque ordinal ID. SEC_ANALYST
     * and above get the full payload.
     */
    @GetMapping("/{orgSlug}/devices/list")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getDeviceList(
            @PathVariable String orgSlug,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return withOrgId(orgSlug, orgId -> {
            Map<String, Object> response = analyticsService.getDeviceList(orgId, page, size);
            if (CurrentUser.hasRole("VIEWER") && !CurrentUser.hasRole("SEC_ANALYST")
                    && !CurrentUser.hasRole("TENANT_ADMIN") && !CurrentUser.hasRole("SUPER_ADMIN")) {
                response = redactDeviceList(response);
            }
            return ResponseEntity.ok(response);
        });
    }

    @GetMapping("/{orgSlug}/devices/{deviceHash}/events")
    @PreAuthorize("hasAnyRole('SUPER_ADMIN','SEC_ANALYST') or "
            + "(@tenantAuthz.canAccessOrg(#orgSlug, authentication) and !hasRole('VIEWER'))")
    public ResponseEntity<?> getDeviceEvents(
            @PathVariable String orgSlug,
            @PathVariable String deviceHash,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getDeviceEvents(orgId, deviceHash, page, size)));
    }

    @GetMapping("/{orgSlug}/devices/breakdown")
    @PreAuthorize("@tenantAuthz.canAccessOrg(#orgSlug, authentication)")
    public ResponseEntity<?> getDeviceBreakdown(@PathVariable String orgSlug) {
        return withOrgId(orgSlug, orgId ->
                ResponseEntity.ok(analyticsService.getDeviceBreakdown(orgId)));
    }

    private ResponseEntity<?> withOrgId(String slug, Function<UUID, ResponseEntity<?>> handler) {
        return orgRepo.findBySlug(slug)
                .map(org -> handler.apply(org.getId()))
                .orElse(ResponseEntity.notFound().build());
    }

    /**
     * Strip PII fields from the device list payload for {@code VIEWER}.
     * We replace the raw hash with a deterministic opaque index (device_ref)
     * so the KPI card keeps working but the device identity is obscured.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> redactDeviceList(Map<String, Object> raw) {
        List<Map<String, Object>> devices = (List<Map<String, Object>>) raw.get("devices");
        List<Map<String, Object>> redacted = new ArrayList<>(devices.size());
        int idx = 0;
        for (Map<String, Object> d : devices) {
            Map<String, Object> copy = new LinkedHashMap<>(d);
            for (String k : PII_FIELDS) copy.remove(k);
            copy.put("device_ref", "dev-" + (++idx));
            redacted.add(copy);
        }
        Map<String, Object> out = new LinkedHashMap<>(raw);
        out.put("devices", redacted);
        out.put("redacted", true);
        return out;
    }
}
