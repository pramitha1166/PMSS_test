// PMSS - PayMedia Mobile Security Suite
// DeviceShieldConfig.swift - DeviceShield module configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Configuration for the DeviceShield module.
///
/// Controls detection toggles, scoring weights, refresh intervals,
/// and attestation feature flags.
///
/// ```swift
/// let config = DeviceShieldConfig(
///     scoreRefreshInterval: 600,
///     enableAppAttest: true,
///     enableDeviceCheck: true
/// )
/// ```
public struct DeviceShieldConfig: Sendable {

    // MARK: - Refresh Behavior

    /// The interval in seconds between automatic trust score refreshes.
    ///
    /// The module recomputes the Device Trust Score at this cadence.
    /// Defaults to 300 seconds (5 minutes). Minimum value is 30 seconds.
    public let scoreRefreshInterval: TimeInterval

    // MARK: - Attestation Toggles

    /// Whether Apple App Attest integration is enabled.
    ///
    /// When `true`, the module uses `DCAppAttestService` to attest
    /// the device and create assertions for high-value transactions.
    /// Requires iOS 14.0+. Defaults to `true`.
    public let enableAppAttest: Bool

    /// Whether Apple DeviceCheck integration is enabled.
    ///
    /// When `true`, the module uses `DCDevice` to generate device
    /// tokens and manage per-device two-bit state via the backend.
    /// Defaults to `true`.
    public let enableDeviceCheck: Bool

    // MARK: - Signal Weights

    /// Custom weights for each scoring signal.
    ///
    /// Keys are signal identifiers; values are weights from 0.0 to 1.0.
    /// All weights must sum to 1.0. If `nil`, default weights are used.
    ///
    /// Default weights:
    /// - `jailbreak`: 0.25
    /// - `osVersion`: 0.15
    /// - `appInstallSource`: 0.15
    /// - `screenLock`: 0.10
    /// - `developerMode`: 0.10
    /// - `hardwareSecurity`: 0.10
    /// - `knownThreat`: 0.10
    /// - `networkSecurity`: 0.05
    public let signalWeights: [String: Double]?

    // MARK: - Detection Toggles

    /// Whether jailbreak detection is enabled. Defaults to `true`.
    public let enableJailbreakDetection: Bool

    /// Whether OS version scoring is enabled. Defaults to `true`.
    public let enableOSVersionCheck: Bool

    /// Whether install source verification is enabled. Defaults to `true`.
    public let enableInstallSourceCheck: Bool

    /// Whether screen lock detection is enabled. Defaults to `true`.
    public let enableScreenLockCheck: Bool

    /// Whether Secure Enclave verification is enabled. Defaults to `true`.
    public let enableSecureEnclaveCheck: Bool

    /// Whether network security assessment is enabled. Defaults to `true`.
    public let enableNetworkSecurityCheck: Bool

    /// Whether threat indicator checking is enabled. Defaults to `true`.
    public let enableThreatIndicatorCheck: Bool

    // MARK: - Initialization

    /// Creates a DeviceShield configuration.
    ///
    /// - Parameters:
    ///   - scoreRefreshInterval: Interval between trust score refreshes in seconds. Defaults to 300.
    ///   - enableAppAttest: Enable Apple App Attest. Defaults to `true`.
    ///   - enableDeviceCheck: Enable Apple DeviceCheck. Defaults to `true`.
    ///   - signalWeights: Custom signal weights. Defaults to `nil` (use defaults).
    ///   - enableJailbreakDetection: Enable jailbreak detection. Defaults to `true`.
    ///   - enableOSVersionCheck: Enable OS version scoring. Defaults to `true`.
    ///   - enableInstallSourceCheck: Enable install source verification. Defaults to `true`.
    ///   - enableScreenLockCheck: Enable screen lock detection. Defaults to `true`.
    ///   - enableSecureEnclaveCheck: Enable Secure Enclave verification. Defaults to `true`.
    ///   - enableNetworkSecurityCheck: Enable network security assessment. Defaults to `true`.
    ///   - enableThreatIndicatorCheck: Enable threat indicator checking. Defaults to `true`.
    public init(
        scoreRefreshInterval: TimeInterval = 300,
        enableAppAttest: Bool = true,
        enableDeviceCheck: Bool = true,
        signalWeights: [String: Double]? = nil,
        enableJailbreakDetection: Bool = true,
        enableOSVersionCheck: Bool = true,
        enableInstallSourceCheck: Bool = true,
        enableScreenLockCheck: Bool = true,
        enableSecureEnclaveCheck: Bool = true,
        enableNetworkSecurityCheck: Bool = true,
        enableThreatIndicatorCheck: Bool = true
    ) {
        self.scoreRefreshInterval = max(30, scoreRefreshInterval)
        self.enableAppAttest = enableAppAttest
        self.enableDeviceCheck = enableDeviceCheck
        self.signalWeights = signalWeights
        self.enableJailbreakDetection = enableJailbreakDetection
        self.enableOSVersionCheck = enableOSVersionCheck
        self.enableInstallSourceCheck = enableInstallSourceCheck
        self.enableScreenLockCheck = enableScreenLockCheck
        self.enableSecureEnclaveCheck = enableSecureEnclaveCheck
        self.enableNetworkSecurityCheck = enableNetworkSecurityCheck
        self.enableThreatIndicatorCheck = enableThreatIndicatorCheck
    }

    /// Default configuration with all detections enabled and standard weights.
    public static let `default` = DeviceShieldConfig()

    // MARK: - Default Weights

    /// The default signal weights used when ``signalWeights`` is `nil`.
    public static let defaultWeights: [String: Double] = [
        SignalKey.jailbreak: 0.25,
        SignalKey.osVersion: 0.15,
        SignalKey.appInstallSource: 0.15,
        SignalKey.screenLock: 0.10,
        SignalKey.developerMode: 0.10,
        SignalKey.hardwareSecurity: 0.10,
        SignalKey.knownThreat: 0.10,
        SignalKey.networkSecurity: 0.05
    ]

    /// Resolves the effective weights by merging custom weights with defaults.
    public var effectiveWeights: [String: Double] {
        signalWeights ?? Self.defaultWeights
    }
}

// MARK: - Signal Keys

extension DeviceShieldConfig {
    /// Canonical keys for scoring signals.
    public enum SignalKey {
        public static let jailbreak = "jailbreak"
        public static let osVersion = "osVersion"
        public static let appInstallSource = "appInstallSource"
        public static let screenLock = "screenLock"
        public static let developerMode = "developerMode"
        public static let hardwareSecurity = "hardwareSecurity"
        public static let knownThreat = "knownThreat"
        public static let networkSecurity = "networkSecurity"
    }
}
