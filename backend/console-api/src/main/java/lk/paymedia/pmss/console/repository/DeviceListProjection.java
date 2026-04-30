package lk.paymedia.pmss.console.repository;

import java.time.Instant;

public interface DeviceListProjection {
    String getDeviceHash();
    String getOsPlatform();
    String getOsVersion();
    String getSdkVersion();
    Double getAvgRiskScore();
    Integer getMaxRiskScore();
    Long getThreatCount();
    Instant getLastSeen();
}
