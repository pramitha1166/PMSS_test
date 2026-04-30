package lk.paymedia.pmss.console.service;

import lk.paymedia.pmss.console.repository.DeviceListProjection;
import lk.paymedia.pmss.console.repository.MadUsageRepository;
import lk.paymedia.pmss.console.repository.ThreatEventRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Provides analytics and summary data for threat events, devices, and MAD usage.
 */
@Service
public class AnalyticsService {

    private final ThreatEventRepository threatEventRepo;
    private final MadUsageRepository madUsageRepo;

    public AnalyticsService(ThreatEventRepository threatEventRepo,
                            MadUsageRepository madUsageRepo) {
        this.threatEventRepo = threatEventRepo;
        this.madUsageRepo = madUsageRepo;
    }

    /**
     * Returns an overall threat summary: total events, events in last 24h/7d,
     * breakdown by severity and module, and top threat classes.
     */
    public Map<String, Object> getThreatSummary(UUID orgId) {
        Instant now = Instant.now();
        long total = threatEventRepo.countByOrgId(orgId);
        long last24h = threatEventRepo.countByOrgIdAndCreatedAtAfter(orgId, now.minus(1, ChronoUnit.DAYS));
        long last7d = threatEventRepo.countByOrgIdAndCreatedAtAfter(orgId, now.minus(7, ChronoUnit.DAYS));

        Map<String, Long> bySeverity = toMap(threatEventRepo.countBySeverityForOrg(orgId));
        Map<String, Long> byModule = toMap(threatEventRepo.countByModuleForOrg(orgId));

        List<Object[]> topClassesRaw = threatEventRepo.topThreatClassesForOrg(orgId);
        List<Map<String, Object>> topClasses = topClassesRaw.stream()
                .limit(10)
                .map(row -> Map.<String, Object>of(
                        "threat_class", row[0],
                        "count", row[1]))
                .toList();

        return Map.of(
                "total_events", total,
                "events_last_24h", last24h,
                "events_last_7d", last7d,
                "by_severity", bySeverity,
                "by_module", byModule,
                "top_threat_classes", topClasses
        );
    }

    /**
     * Returns daily event counts for the given number of days.
     */
    public List<Map<String, Object>> getThreatTimeSeries(UUID orgId, int days) {
        Instant from = Instant.now().minus(days, ChronoUnit.DAYS);
        List<Object[]> rows = threatEventRepo.countByDayForOrg(orgId, from);
        return rows.stream()
                .map(row -> Map.<String, Object>of(
                        "date", row[0].toString(),
                        "count", row[1]))
                .toList();
    }

    /**
     * Returns unique device count from threat events.
     */
    public Map<String, Object> getDeviceSummary(UUID orgId) {
        long uniqueDevices = threatEventRepo.countDistinctDevicesByOrgId(orgId);
        return Map.of("unique_devices", uniqueDevices);
    }

    /**
     * Returns MAD (Monthly Active Devices) usage history from mad_usage table.
     */
    public List<Map<String, Object>> getMadUsage(UUID orgId) {
        return madUsageRepo.findByOrgIdOrderByMonthDesc(orgId).stream()
                .map(u -> Map.<String, Object>of(
                        "month", u.getMonth().toString(),
                        "device_count", u.getDeviceCount(),
                        "updated_at", u.getUpdatedAt().toString()))
                .toList();
    }

    // ── Device Insights ────────────────────────────────────────────

    /**
     * Returns a paginated list of unique devices with aggregated stats.
     */
    public Map<String, Object> getDeviceList(UUID orgId, int page, int size) {
        Page<DeviceListProjection> devices = threatEventRepo
                .findDevicesWithStatsByOrgId(orgId, PageRequest.of(page, size));

        List<Map<String, Object>> content = devices.getContent().stream()
                .map(d -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    String hash = d.getDeviceHash();
                    m.put("device_hash", hash.substring(0, Math.min(8, hash.length())));
                    m.put("device_hash_full", hash);
                    m.put("os_platform", d.getOsPlatform());
                    m.put("os_version", d.getOsVersion());
                    m.put("sdk_version", d.getSdkVersion());
                    m.put("avg_risk_score", d.getAvgRiskScore() != null ? Math.round(d.getAvgRiskScore()) : 0);
                    m.put("max_risk_score", d.getMaxRiskScore() != null ? d.getMaxRiskScore() : 0);
                    m.put("threat_count", d.getThreatCount());
                    m.put("last_seen", d.getLastSeen() != null ? d.getLastSeen().toString() : "");
                    return m;
                })
                .toList();

        return Map.of(
                "devices", content,
                "total_elements", devices.getTotalElements(),
                "total_pages", devices.getTotalPages(),
                "page", page,
                "size", size
        );
    }

    /**
     * Returns paginated events for a specific device hash.
     */
    public Map<String, Object> getDeviceEvents(UUID orgId, String deviceHash, int page, int size) {
        var events = threatEventRepo
                .findByOrgIdAndDeviceHashOrderByCreatedAtDesc(orgId, deviceHash, PageRequest.of(page, size));

        List<Map<String, Object>> content = events.getContent().stream()
                .map(e -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("event_id", e.getEventId());
                    m.put("module", e.getModule());
                    m.put("threat_class", e.getThreatClass());
                    m.put("severity", e.getSeverity());
                    m.put("action_taken", e.getActionTaken());
                    m.put("risk_score", e.getRiskScore());
                    m.put("created_at", e.getCreatedAt().toString());
                    return m;
                })
                .toList();

        return Map.of(
                "events", content,
                "total_elements", events.getTotalElements(),
                "total_pages", events.getTotalPages(),
                "page", page,
                "size", size
        );
    }

    /**
     * Returns aggregate device breakdown: totals, platform split, OS distribution, risk distribution.
     */
    public Map<String, Object> getDeviceBreakdown(UUID orgId) {
        long totalDevices = threatEventRepo.countDistinctDevicesByOrgId(orgId);
        long highRiskDevices = threatEventRepo.countHighRiskDevicesByOrgId(orgId);

        Map<String, Long> byPlatform = toMap(threatEventRepo.countDevicesByPlatformForOrg(orgId));

        List<Map<String, Object>> osDist = threatEventRepo.countDevicesByOsForOrg(orgId).stream()
                .map(row -> Map.<String, Object>of(
                        "platform", row[0],
                        "os_version", row[1],
                        "device_count", row[2]))
                .toList();

        List<Map<String, Object>> riskDist = threatEventRepo.countDevicesByRiskBucketForOrg(orgId).stream()
                .map(row -> Map.<String, Object>of(
                        "risk_bucket", row[0],
                        "device_count", row[1]))
                .toList();

        return Map.of(
                "total_devices", totalDevices,
                "high_risk_devices", highRiskDevices,
                "by_platform", byPlatform,
                "os_distribution", osDist,
                "risk_distribution", riskDist
        );
    }

    private Map<String, Long> toMap(List<Object[]> rows) {
        return rows.stream().collect(Collectors.toMap(
                row -> (String) row[0],
                row -> (Long) row[1],
                (a, b) -> a,
                LinkedHashMap::new));
    }
}
