package lk.paymedia.pmss.console.repository;

import lk.paymedia.pmss.console.model.ThreatEventEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface ThreatEventRepository extends JpaRepository<ThreatEventEntity, UUID> {

    long countByOrgId(UUID orgId);

    long countByOrgIdAndCreatedAtAfter(UUID orgId, Instant after);

    Page<ThreatEventEntity> findByOrgIdAndCreatedAtBetweenOrderByCreatedAtDesc(
            UUID orgId, Instant from, Instant to, Pageable pageable);

    long countByOrgIdAndThreatClass(UUID orgId, String threatClass);

    // Count events grouped by severity for an org
    @Query("SELECT e.severity, COUNT(e) FROM ThreatEventEntity e " +
           "WHERE e.orgId = :orgId GROUP BY e.severity")
    List<Object[]> countBySeverityForOrg(@Param("orgId") UUID orgId);

    // Count events grouped by module for an org
    @Query("SELECT e.module, COUNT(e) FROM ThreatEventEntity e " +
           "WHERE e.orgId = :orgId GROUP BY e.module")
    List<Object[]> countByModuleForOrg(@Param("orgId") UUID orgId);

    // Count events grouped by day for time-series (within a date range)
    @Query("SELECT CAST(e.createdAt AS date), COUNT(e) FROM ThreatEventEntity e " +
           "WHERE e.orgId = :orgId AND e.createdAt >= :from " +
           "GROUP BY CAST(e.createdAt AS date) ORDER BY CAST(e.createdAt AS date)")
    List<Object[]> countByDayForOrg(@Param("orgId") UUID orgId, @Param("from") Instant from);

    // Count distinct devices for an org
    @Query("SELECT COUNT(DISTINCT e.deviceHash) FROM ThreatEventEntity e WHERE e.orgId = :orgId")
    long countDistinctDevicesByOrgId(@Param("orgId") UUID orgId);

    // Top threat classes for an org
    @Query("SELECT e.threatClass, COUNT(e) FROM ThreatEventEntity e " +
           "WHERE e.orgId = :orgId GROUP BY e.threatClass ORDER BY COUNT(e) DESC")
    List<Object[]> topThreatClassesForOrg(@Param("orgId") UUID orgId);

    // ── Device Insights Queries ──────────────────────────────────

    // Paginated device list with aggregated stats
    @Query(value = """
            SELECT e.device_hash AS deviceHash,
                   e.os_platform AS osPlatform,
                   MAX(e.os_version) AS osVersion,
                   MAX(e.sdk_version) AS sdkVersion,
                   AVG(e.risk_score) AS avgRiskScore,
                   MAX(e.risk_score) AS maxRiskScore,
                   COUNT(*) AS threatCount,
                   MAX(e.created_at) AS lastSeen
            FROM threat_events e
            WHERE e.org_id = :orgId
            GROUP BY e.device_hash, e.os_platform
            ORDER BY MAX(e.created_at) DESC
            """,
            countQuery = "SELECT COUNT(DISTINCT e.device_hash) FROM threat_events e WHERE e.org_id = :orgId",
            nativeQuery = true)
    Page<DeviceListProjection> findDevicesWithStatsByOrgId(
            @Param("orgId") UUID orgId, Pageable pageable);

    // Events for a specific device
    Page<ThreatEventEntity> findByOrgIdAndDeviceHashOrderByCreatedAtDesc(
            UUID orgId, String deviceHash, Pageable pageable);

    // Device count by platform (Android vs iOS)
    @Query("SELECT e.osPlatform, COUNT(DISTINCT e.deviceHash) " +
           "FROM ThreatEventEntity e WHERE e.orgId = :orgId GROUP BY e.osPlatform")
    List<Object[]> countDevicesByPlatformForOrg(@Param("orgId") UUID orgId);

    // Device count by OS version
    @Query("SELECT e.osPlatform, e.osVersion, COUNT(DISTINCT e.deviceHash) " +
           "FROM ThreatEventEntity e WHERE e.orgId = :orgId " +
           "GROUP BY e.osPlatform, e.osVersion ORDER BY COUNT(DISTINCT e.deviceHash) DESC")
    List<Object[]> countDevicesByOsForOrg(@Param("orgId") UUID orgId);

    // Risk score distribution by bucket
    @Query(value = """
            SELECT CASE
                WHEN max_score BETWEEN 0 AND 20 THEN 'LOW'
                WHEN max_score BETWEEN 21 AND 50 THEN 'MEDIUM'
                WHEN max_score BETWEEN 51 AND 80 THEN 'HIGH'
                ELSE 'CRITICAL'
            END AS riskBucket,
            COUNT(*) AS deviceCount
            FROM (
                SELECT e.device_hash, MAX(e.risk_score) AS max_score
                FROM threat_events e
                WHERE e.org_id = :orgId
                GROUP BY e.device_hash
            ) sub
            GROUP BY riskBucket
            """, nativeQuery = true)
    List<Object[]> countDevicesByRiskBucketForOrg(@Param("orgId") UUID orgId);

    // Count high-risk devices (max risk > 70)
    @Query(value = """
            SELECT COUNT(*) FROM (
                SELECT e.device_hash
                FROM threat_events e
                WHERE e.org_id = :orgId
                GROUP BY e.device_hash
                HAVING MAX(e.risk_score) > 70
            ) sub
            """, nativeQuery = true)
    long countHighRiskDevicesByOrgId(@Param("orgId") UUID orgId);
}
