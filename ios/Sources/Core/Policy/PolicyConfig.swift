// PMSS - PayMedia Mobile Security Suite
// PolicyConfig.swift - Policy configuration model
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Policy configuration loaded from the PMSS Config Service.
///
/// The policy defines how the SDK responds to each threat class, including
/// the action to take and severity override. Policies are versioned and
/// signed with HMAC to ensure integrity during transmission.
///
/// ## JSON Schema
///
/// ```json
/// {
///     "version": "2.0",
///     "policyId": "policy-abc-123",
///     "updatedAt": "2025-01-15T10:30:00Z",
///     "rules": [
///         {
///             "module": "appShield",
///             "threatClass": "fridaDetected",
///             "action": "kill",
///             "severity": "critical",
///             "enabled": true
///         }
///     ],
///     "globalSettings": {
///         "reportingEnabled": true,
///         "reportingEndpoint": "https://telemetry.pmss.io/v1/events",
///         "refreshIntervalSeconds": 3600,
///         "killOnCritical": true
///     },
///     "hmac": "abcdef1234567890..."
/// }
/// ```
public struct PolicyConfig: Codable, Sendable {

    /// Schema version of this policy configuration.
    public let version: String

    /// Unique identifier for this policy revision.
    public let policyId: String

    /// Timestamp when this policy was last updated.
    public let updatedAt: Date

    /// Individual threat response rules.
    public let rules: [PolicyRule]

    /// Global SDK settings.
    public let globalSettings: GlobalSettings

    /// HMAC-SHA256 signature for integrity verification.
    public let hmac: String?

    /// Creates a policy configuration.
    public init(
        version: String = "2.0",
        policyId: String,
        updatedAt: Date = Date(),
        rules: [PolicyRule],
        globalSettings: GlobalSettings = GlobalSettings(),
        hmac: String? = nil
    ) {
        self.version = version
        self.policyId = policyId
        self.updatedAt = updatedAt
        self.rules = rules
        self.globalSettings = globalSettings
        self.hmac = hmac
    }
}

// MARK: - Policy Rule

/// A single policy rule mapping a threat class to an action.
public struct PolicyRule: Codable, Sendable {

    /// The module this rule applies to.
    public let module: PMSSModuleType

    /// The threat class this rule targets.
    public let threatClass: ThreatClass

    /// The action to take when this threat is detected.
    public let action: PMSSAction

    /// The severity to assign to events matching this rule.
    public let severity: Severity

    /// Whether this rule is active.
    public let enabled: Bool

    /// Creates a policy rule.
    public init(
        module: PMSSModuleType,
        threatClass: ThreatClass,
        action: PMSSAction,
        severity: Severity,
        enabled: Bool = true
    ) {
        self.module = module
        self.threatClass = threatClass
        self.action = action
        self.severity = severity
        self.enabled = enabled
    }
}

// MARK: - Global Settings

/// Global SDK settings from the policy configuration.
public struct GlobalSettings: Codable, Sendable {

    /// Whether telemetry reporting is enabled.
    public let reportingEnabled: Bool

    /// Endpoint URL for telemetry event submission.
    public let reportingEndpoint: String?

    /// How often (in seconds) the SDK should refresh its policy.
    public let refreshIntervalSeconds: Int

    /// Whether to terminate the app on critical severity threats.
    public let killOnCritical: Bool

    /// Creates global settings with defaults.
    public init(
        reportingEnabled: Bool = true,
        reportingEndpoint: String? = nil,
        refreshIntervalSeconds: Int = 3600,
        killOnCritical: Bool = false
    ) {
        self.reportingEnabled = reportingEnabled
        self.reportingEndpoint = reportingEndpoint
        self.refreshIntervalSeconds = refreshIntervalSeconds
        self.killOnCritical = killOnCritical
    }
}

// MARK: - Default Policy

extension PolicyConfig {
    /// A default policy with sensible rules for all known threat classes.
    ///
    /// This policy is used when no remote policy has been fetched or when
    /// the Config Service is unreachable.
    public static let `default`: PolicyConfig = PolicyConfig(
        policyId: "default-embedded-v1",
        rules: [
            // App Integrity - Critical threats
            PolicyRule(module: .appShield, threatClass: .fridaDetected, action: .kill, severity: .critical),
            PolicyRule(module: .appShield, threatClass: .debuggerAttached, action: .block, severity: .high),
            PolicyRule(module: .appShield, threatClass: .appSignatureMismatch, action: .kill, severity: .critical),
            PolicyRule(module: .appShield, threatClass: .binaryTampered, action: .kill, severity: .critical),
            PolicyRule(module: .appShield, threatClass: .emulatorDetected, action: .warn, severity: .medium),
            PolicyRule(module: .appShield, threatClass: .xposedDetected, action: .block, severity: .high),

            // Overlay / Screen
            PolicyRule(module: .overlayShield, threatClass: .overlayDetected, action: .block, severity: .high),
            PolicyRule(module: .overlayShield, threatClass: .accessibilityAbuse, action: .warn, severity: .medium),
            PolicyRule(module: .overlayShield, threatClass: .tapjacking, action: .block, severity: .high),
            PolicyRule(module: .overlayShield, threatClass: .screenRecording, action: .warn, severity: .medium),
            PolicyRule(module: .overlayShield, threatClass: .customKeyboard, action: .report, severity: .low),

            // Remote Access
            PolicyRule(module: .ratShield, threatClass: .knownRatInstalled, action: .block, severity: .critical),
            PolicyRule(module: .ratShield, threatClass: .accessibilityRat, action: .block, severity: .high),
            PolicyRule(module: .ratShield, threatClass: .c2Traffic, action: .block, severity: .critical),
            PolicyRule(module: .ratShield, threatClass: .processInjection, action: .kill, severity: .critical),
            PolicyRule(module: .ratShield, threatClass: .remoteDesktopActive, action: .warn, severity: .medium),

            // Device Posture
            PolicyRule(module: .deviceShield, threatClass: .jailbreakDetected, action: .block, severity: .critical),
            PolicyRule(module: .deviceShield, threatClass: .rootDetected, action: .block, severity: .critical),
            PolicyRule(module: .deviceShield, threatClass: .osOutdated, action: .warn, severity: .medium),
            PolicyRule(module: .deviceShield, threatClass: .sideloadedApp, action: .report, severity: .low),
            PolicyRule(module: .deviceShield, threatClass: .noScreenLock, action: .warn, severity: .medium),
            PolicyRule(module: .deviceShield, threatClass: .developerOptions, action: .report, severity: .info),
            PolicyRule(module: .deviceShield, threatClass: .noHsm, action: .warn, severity: .medium),
            PolicyRule(module: .deviceShield, threatClass: .insecureNetwork, action: .warn, severity: .medium),
            PolicyRule(module: .deviceShield, threatClass: .deviceAdminAbuse, action: .block, severity: .high),
            PolicyRule(module: .deviceShield, threatClass: .suspiciousPermissions, action: .report, severity: .low),

            // Attestation / Crypto
            PolicyRule(module: .cryptoShield, threatClass: .appAttestFail, action: .block, severity: .high),
            PolicyRule(module: .cryptoShield, threatClass: .playIntegrityFail, action: .block, severity: .high),
            PolicyRule(module: .cryptoShield, threatClass: .tlsDowngrade, action: .block, severity: .high),
            PolicyRule(module: .cryptoShield, threatClass: .certPinFailure, action: .block, severity: .critical),
            PolicyRule(module: .cryptoShield, threatClass: .cleartextTraffic, action: .block, severity: .high),

            // Authentication
            PolicyRule(module: .authShield, threatClass: .authFailure, action: .report, severity: .medium),
            PolicyRule(module: .authShield, threatClass: .credentialCompromised, action: .block, severity: .critical),
            PolicyRule(module: .authShield, threatClass: .replayAttack, action: .block, severity: .critical),
            PolicyRule(module: .biometricShield, threatClass: .biometricSpoof, action: .block, severity: .high),
            PolicyRule(module: .authShield, threatClass: .behaviouralAnomaly, action: .report, severity: .medium),
        ],
        globalSettings: GlobalSettings(
            reportingEnabled: true,
            reportingEndpoint: nil,
            refreshIntervalSeconds: 3600,
            killOnCritical: true
        )
    )
}
