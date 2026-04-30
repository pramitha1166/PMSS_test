// PMSS - PayMedia Mobile Security Suite
// RATShieldConfig.swift - Configuration for the RATShield module
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Configuration parameters for the RATShield module.
///
/// Controls which detection subsystems are enabled and their scanning intervals.
/// Default values provide a balanced trade-off between detection coverage and
/// battery/performance impact.
///
/// ```swift
/// var config = RATShieldConfig()
/// config.enableC2Monitoring = true
/// config.c2ScanInterval = 30
/// ```
public struct RATShieldConfig: Sendable, Codable, Equatable {

    // MARK: - C2 Traffic Monitoring

    /// Whether command-and-control traffic monitoring is enabled.
    ///
    /// When `true`, the ``C2TrafficMonitor`` periodically scans network
    /// interfaces and DNS resolution patterns for known C2 indicators.
    public var enableC2Monitoring: Bool

    /// Interval in seconds between C2 traffic scans.
    ///
    /// Lower values increase detection responsiveness at the cost of
    /// higher CPU and battery usage. Minimum effective value is 10 seconds.
    public var c2ScanInterval: TimeInterval

    // MARK: - Process Injection

    /// Whether process injection detection is enabled.
    ///
    /// When `true`, the ``ProcessInjectionMonitor`` enumerates loaded
    /// dylibs at startup and periodically to detect injection artifacts.
    public var enableProcessInjectionDetection: Bool

    /// Interval in seconds between process injection scans.
    public var processInjectionScanInterval: TimeInterval

    // MARK: - Remote Desktop

    /// Whether remote desktop/screen sharing detection is enabled.
    ///
    /// When `true`, the ``RemoteDesktopDetector`` monitors for screen
    /// mirroring, AirPlay, and remote access URL schemes.
    public var enableRemoteDesktopDetection: Bool

    /// Interval in seconds between remote desktop scans.
    public var remoteDesktopScanInterval: TimeInterval

    // MARK: - Network Anomaly

    /// Whether network anomaly detection is enabled.
    ///
    /// When `true`, the ``NetworkAnomalyDetector`` tracks connection
    /// patterns for RAT heartbeat signatures, Tor exit nodes, and
    /// suspicious VPN configurations.
    public var enableNetworkAnomalyDetection: Bool

    /// Interval in seconds between network anomaly scans.
    public var networkAnomalyScanInterval: TimeInterval

    // MARK: - Signature Database

    /// The current version of the locally cached RAT signature database.
    ///
    /// Updated automatically when new signatures are fetched from the
    /// Config Service. A value of `0` indicates the bundled default database.
    public var signatureDbVersion: Int

    /// Maximum number of detection results to retain in memory for analysis.
    public var maxCachedResults: Int

    // MARK: - Initialization

    /// Creates a RATShield configuration with sensible defaults.
    ///
    /// - Parameters:
    ///   - enableC2Monitoring: Enable C2 traffic monitoring. Default: `true`.
    ///   - c2ScanInterval: Seconds between C2 scans. Default: `60`.
    ///   - enableProcessInjectionDetection: Enable dylib injection detection. Default: `true`.
    ///   - processInjectionScanInterval: Seconds between injection scans. Default: `120`.
    ///   - enableRemoteDesktopDetection: Enable remote desktop detection. Default: `true`.
    ///   - remoteDesktopScanInterval: Seconds between remote desktop scans. Default: `30`.
    ///   - enableNetworkAnomalyDetection: Enable network anomaly detection. Default: `true`.
    ///   - networkAnomalyScanInterval: Seconds between anomaly scans. Default: `60`.
    ///   - signatureDbVersion: Signature database version. Default: `0`.
    ///   - maxCachedResults: Maximum cached detection results. Default: `50`.
    public init(
        enableC2Monitoring: Bool = true,
        c2ScanInterval: TimeInterval = 60,
        enableProcessInjectionDetection: Bool = true,
        processInjectionScanInterval: TimeInterval = 120,
        enableRemoteDesktopDetection: Bool = true,
        remoteDesktopScanInterval: TimeInterval = 30,
        enableNetworkAnomalyDetection: Bool = true,
        networkAnomalyScanInterval: TimeInterval = 60,
        signatureDbVersion: Int = 0,
        maxCachedResults: Int = 50
    ) {
        self.enableC2Monitoring = enableC2Monitoring
        self.c2ScanInterval = max(c2ScanInterval, 10)
        self.enableProcessInjectionDetection = enableProcessInjectionDetection
        self.processInjectionScanInterval = max(processInjectionScanInterval, 10)
        self.enableRemoteDesktopDetection = enableRemoteDesktopDetection
        self.remoteDesktopScanInterval = max(remoteDesktopScanInterval, 5)
        self.enableNetworkAnomalyDetection = enableNetworkAnomalyDetection
        self.networkAnomalyScanInterval = max(networkAnomalyScanInterval, 10)
        self.signatureDbVersion = signatureDbVersion
        self.maxCachedResults = max(maxCachedResults, 10)
    }

    /// The default configuration with all detectors enabled at standard intervals.
    public static let `default` = RATShieldConfig()
}
