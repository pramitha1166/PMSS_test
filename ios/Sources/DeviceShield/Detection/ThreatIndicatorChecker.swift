// PMSS - PayMedia Mobile Security Suite
// ThreatIndicatorChecker.swift - Known threat indicator assessment
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Checks for known threat indicators on the device for trust scoring.
///
/// Cross-references jailbreak detection results and checks for additional
/// indicators such as malicious configuration profiles and suspicious
/// MDM enrollment.
///
/// ## Scoring
///
/// | Condition               | Score |
/// |-------------------------|-------|
/// | No threats detected     | 100   |
/// | Suspicious indicators   |  50   |
/// | Confirmed threats       |   0   |
///
/// ## Thread Safety
///
/// All methods are synchronous and thread-safe.
public final class ThreatIndicatorChecker: Sendable {

    // MARK: - Constants

    /// Known suspicious configuration profile payload types.
    private static let suspiciousProfileIndicators: [String] = [
        "/Library/ConfigurationProfiles",
        "/var/db/ConfigurationProfiles"
    ]

    /// Known malicious file indicators beyond jailbreak artifacts.
    private static let maliciousIndicators: [String] = [
        "/usr/sbin/frida-server",
        "/usr/bin/frida-server",
        "/usr/local/bin/frida-server",
        "/usr/lib/frida",
        "/Library/MobileSubstrate/DynamicLibraries/SSLKillSwitch2.plist",
        "/Library/MobileSubstrate/DynamicLibraries/SSLKillSwitch.plist",
        "/Library/MobileSubstrate/DynamicLibraries/xCon.plist",
        "/Library/MobileSubstrate/DynamicLibraries/Liberty.plist"
    ]

    // MARK: - Initialization

    /// Creates a new threat indicator checker.
    public init() {}

    // MARK: - Check

    /// Evaluates the device for known threat indicators.
    ///
    /// Combines jailbreak detection results with additional checks
    /// for malicious profiles and threat artifacts.
    ///
    /// - Parameter jailbreakResult: The jailbreak detection result to cross-reference.
    /// - Returns: A ``ThreatIndicatorResult`` with the assessment.
    public func check(jailbreakResult: JailbreakDetectionResult) -> ThreatIndicatorResult {
        var threats: [ThreatIndicator] = []

        // 1. Cross-reference jailbreak detection
        if jailbreakResult.isJailbroken {
            threats.append(ThreatIndicator(
                type: .jailbreakCorrelation,
                description: "Device is jailbroken (\(jailbreakResult.signals.count) signals, confidence: \(String(format: "%.0f%%", jailbreakResult.confidence * 100)))",
                severity: .confirmed
            ))
        }

        // 2. Check for malicious file indicators
        let maliciousFileThreats = checkMaliciousFiles()
        threats.append(contentsOf: maliciousFileThreats)

        // 3. Check for suspicious configuration profiles
        let profileThreats = checkConfigurationProfiles()
        threats.append(contentsOf: profileThreats)

        // 4. Check for suspicious environment variables
        let envThreats = checkEnvironmentVariables()
        threats.append(contentsOf: envThreats)

        // Compute score based on threat severity
        let score: Int
        let details: String

        let hasConfirmed = threats.contains { $0.severity == .confirmed }
        let hasSuspicious = threats.contains { $0.severity == .suspicious }

        if hasConfirmed {
            score = 0
            details = "Confirmed threat indicators detected (\(threats.count) indicators)"
        } else if hasSuspicious {
            score = 50
            details = "Suspicious indicators detected (\(threats.count) indicators)"
        } else {
            score = 100
            details = "No threat indicators detected"
        }

        PMSSLogger.shared.debug(
            "Threat indicator check: \(threats.count) indicators -> score \(score)",
            module: "DeviceShield"
        )

        return ThreatIndicatorResult(
            score: score,
            threats: threats,
            details: details
        )
    }

    // MARK: - Private Checks

    /// Checks for known malicious files on the filesystem.
    private func checkMaliciousFiles() -> [ThreatIndicator] {
        var threats: [ThreatIndicator] = []
        let fileManager = FileManager.default

        for path in Self.maliciousIndicators {
            if fileManager.fileExists(atPath: path) {
                let isFrida = path.contains("frida")

                threats.append(ThreatIndicator(
                    type: isFrida ? .fridaPresence : .maliciousArtifact,
                    description: "Malicious artifact found: \(path)",
                    severity: isFrida ? .confirmed : .suspicious
                ))
            }
        }

        return threats
    }

    /// Checks for suspicious configuration profiles.
    private func checkConfigurationProfiles() -> [ThreatIndicator] {
        var threats: [ThreatIndicator] = []
        let fileManager = FileManager.default

        for profilePath in Self.suspiciousProfileIndicators {
            if fileManager.fileExists(atPath: profilePath) {
                // Check if the directory contains non-standard profiles
                if let contents = try? fileManager.contentsOfDirectory(atPath: profilePath),
                   !contents.isEmpty {
                    // Configuration profiles exist - this is suspicious if not expected
                    threats.append(ThreatIndicator(
                        type: .suspiciousProfile,
                        description: "Configuration profiles found at \(profilePath) (\(contents.count) profiles)",
                        severity: .suspicious
                    ))
                }
            }
        }

        return threats
    }

    /// Checks for suspicious environment variables.
    private func checkEnvironmentVariables() -> [ThreatIndicator] {
        var threats: [ThreatIndicator] = []

        let suspiciousEnvVars = [
            "DYLD_INSERT_LIBRARIES",
            "_MSSafeMode"
        ]

        let environment = ProcessInfo.processInfo.environment

        for envVar in suspiciousEnvVars {
            if let value = environment[envVar], !value.isEmpty {
                threats.append(ThreatIndicator(
                    type: .suspiciousEnvironment,
                    description: "Suspicious environment variable set: \(envVar)",
                    severity: .confirmed
                ))
            }
        }

        return threats
    }
}

// MARK: - Threat Indicator Result

/// The result of a threat indicator assessment.
public struct ThreatIndicatorResult: Sendable {

    /// Trust score for the known threat signal (0-100).
    public let score: Int

    /// Individual threat indicators detected.
    public let threats: [ThreatIndicator]

    /// Human-readable description of the assessment.
    public let details: String
}

// MARK: - Threat Indicator

/// A single threat indicator detected on the device.
public struct ThreatIndicator: Sendable {

    /// The category of this threat indicator.
    public let type: ThreatIndicatorType

    /// Human-readable description of the finding.
    public let description: String

    /// The severity classification of this indicator.
    public let severity: IndicatorSeverity
}

// MARK: - Threat Indicator Type

/// Categories of threat indicators.
public enum ThreatIndicatorType: String, Sendable {
    /// Threat correlated from jailbreak detection findings.
    case jailbreakCorrelation

    /// Frida instrumentation framework presence detected.
    case fridaPresence

    /// A known malicious file artifact was found.
    case maliciousArtifact

    /// A suspicious configuration profile was detected.
    case suspiciousProfile

    /// A suspicious environment variable is set.
    case suspiciousEnvironment
}

// MARK: - Indicator Severity

/// Severity classification for threat indicators.
public enum IndicatorSeverity: String, Sendable {
    /// The indicator is suspicious but not conclusive.
    case suspicious

    /// The indicator confirms a threat.
    case confirmed
}
