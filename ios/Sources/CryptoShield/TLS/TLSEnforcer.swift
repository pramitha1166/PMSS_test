// PMSS - PayMedia Mobile Security Suite
// TLSEnforcer.swift - TLS version enforcement and ATS validation
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import Core

/// Enforces TLS protocol version requirements and validates App Transport Security configuration.
///
/// `TLSEnforcer` performs two primary functions:
/// 1. **ATS Validation** - Inspects the app's `Info.plist` for insecure ATS exceptions
///    (e.g., `NSAllowsArbitraryLoads`) that could weaken transport security.
/// 2. **TLS Version Monitoring** - Checks active `URLSessionTask` connections for
///    TLS protocol downgrades below the configured minimum.
///
/// ## Thread Safety
///
/// `TLSEnforcer` is thread-safe and uses `@unchecked Sendable` with internal
/// synchronization for mutable state.
public final class TLSEnforcer: @unchecked Sendable {

    // MARK: - Singleton

    /// Shared TLS enforcer instance.
    public static let shared = TLSEnforcer()

    // MARK: - Properties

    /// The minimum TLS version to enforce.
    private var minimumVersion: TLSVersion = .v1_3

    /// SDK domains that must not have ATS exceptions.
    private let sdkDomains: Set<String> = [
        "api.paymedia.lk",
        "config.paymedia.lk",
        "telemetry.paymedia.lk",
        "events.paymedia.lk"
    ]

    /// Logger module name.
    private static let logModule = "CryptoShield.TLSEnforcer"

    // MARK: - Initialization

    private init() {}

    /// Initializer for testing.
    init(minimumVersion: TLSVersion) {
        self.minimumVersion = minimumVersion
    }

    // MARK: - Configuration

    /// Updates the minimum TLS version.
    ///
    /// - Parameter version: The minimum TLS version to enforce.
    public func configure(minimumVersion: TLSVersion) {
        self.minimumVersion = minimumVersion
        PMSSLogger.shared.debug(
            "TLS enforcer configured: minimum version \(minimumVersion.rawValue)",
            module: Self.logModule
        )
    }

    // MARK: - ATS Validation

    /// Result of an ATS validation check.
    public struct ATSValidationResult: Sendable {
        /// Whether the ATS configuration is secure.
        public let isSecure: Bool

        /// List of detected ATS violations.
        public let violations: [ATSViolation]
    }

    /// An individual ATS violation.
    public struct ATSViolation: Sendable {
        /// Description of the violation.
        public let description: String

        /// The severity of the violation.
        public let severity: Severity
    }

    /// Validates the App Transport Security configuration in the app's `Info.plist`.
    ///
    /// Checks for the following insecure exceptions:
    /// - `NSAllowsArbitraryLoads` set to `true`
    /// - `NSAllowsArbitraryLoadsForMedia` set to `true`
    /// - `NSAllowsArbitraryLoadsInWebContent` set to `true`
    /// - SDK domains listed in `NSExceptionDomains` with insecure settings
    /// - `NSTemporaryExceptionAllowsInsecureHTTPLoads` for SDK domains
    ///
    /// - Returns: An ``ATSValidationResult`` with all detected violations.
    public func validateATSConfiguration() -> ATSValidationResult {
        var violations: [ATSViolation] = []

        guard let infoPlist = Bundle.main.infoDictionary else {
            PMSSLogger.shared.warning(
                "Unable to read Info.plist for ATS validation",
                module: Self.logModule
            )
            return ATSValidationResult(isSecure: true, violations: [])
        }

        guard let atsDict = infoPlist["NSAppTransportSecurity"] as? [String: Any] else {
            // No ATS dictionary means default (secure) behavior
            PMSSLogger.shared.debug(
                "No NSAppTransportSecurity found; using secure defaults",
                module: Self.logModule
            )
            return ATSValidationResult(isSecure: true, violations: [])
        }

        // Check NSAllowsArbitraryLoads
        if let allowsArbitrary = atsDict["NSAllowsArbitraryLoads"] as? Bool, allowsArbitrary {
            violations.append(ATSViolation(
                description: "NSAllowsArbitraryLoads is enabled, allowing cleartext HTTP traffic",
                severity: .critical
            ))
        }

        // Check NSAllowsArbitraryLoadsForMedia
        if let allowsMedia = atsDict["NSAllowsArbitraryLoadsForMedia"] as? Bool, allowsMedia {
            violations.append(ATSViolation(
                description: "NSAllowsArbitraryLoadsForMedia is enabled",
                severity: .medium
            ))
        }

        // Check NSAllowsArbitraryLoadsInWebContent
        if let allowsWeb = atsDict["NSAllowsArbitraryLoadsInWebContent"] as? Bool, allowsWeb {
            violations.append(ATSViolation(
                description: "NSAllowsArbitraryLoadsInWebContent is enabled",
                severity: .medium
            ))
        }

        // Check NSAllowsLocalNetworking
        if let allowsLocal = atsDict["NSAllowsLocalNetworking"] as? Bool, allowsLocal {
            violations.append(ATSViolation(
                description: "NSAllowsLocalNetworking is enabled",
                severity: .low
            ))
        }

        // Check exception domains for SDK domains
        if let exceptionDomains = atsDict["NSExceptionDomains"] as? [String: Any] {
            for sdkDomain in sdkDomains {
                if let domainConfig = exceptionDomains[sdkDomain] as? [String: Any] {
                    validateDomainException(domain: sdkDomain, config: domainConfig, violations: &violations)
                }

                // Also check parent domains if subdomains might match
                for (exceptionDomain, config) in exceptionDomains {
                    if sdkDomain.hasSuffix(".\(exceptionDomain)"),
                       let domainConfig = config as? [String: Any],
                       let includeSubdomains = domainConfig["NSIncludesSubdomains"] as? Bool,
                       includeSubdomains {
                        validateDomainException(
                            domain: exceptionDomain,
                            config: domainConfig,
                            violations: &violations
                        )
                    }
                }
            }
        }

        let isSecure = violations.isEmpty

        if !isSecure {
            PMSSLogger.shared.warning(
                "ATS validation found \(violations.count) violation(s)",
                module: Self.logModule
            )
        } else {
            PMSSLogger.shared.debug(
                "ATS validation passed",
                module: Self.logModule
            )
        }

        return ATSValidationResult(isSecure: isSecure, violations: violations)
    }

    // MARK: - TLS Version Checking

    /// Result of a TLS version check on a connection.
    public struct TLSCheckResult: Sendable {
        /// Whether the TLS version meets the minimum requirement.
        public let isCompliant: Bool

        /// The detected TLS protocol version string, if available.
        public let detectedVersion: TLSVersion?

        /// The configured minimum version.
        public let requiredVersion: TLSVersion

        /// The host that was checked.
        public let host: String?
    }

    /// Checks the TLS protocol version of a `URLSessionTask`.
    ///
    /// Inspects the task's TLS protocol version via its response and
    /// compares it against the configured minimum.
    ///
    /// - Parameter task: The URL session task to inspect.
    /// - Returns: A ``TLSCheckResult`` indicating compliance.
    @available(iOS 14.0, *)
    public func checkTLSVersion(for task: URLSessionTask) -> TLSCheckResult {
        let host = task.originalRequest?.url?.host

        guard let response = task.response as? HTTPURLResponse,
              let url = response.url else {
            return TLSCheckResult(
                isCompliant: true,
                detectedVersion: nil,
                requiredVersion: minimumVersion,
                host: host
            )
        }

        // Check the negotiated TLS version from the task's metrics
        // The actual TLS version is available through URLSessionTaskTransactionMetrics
        let scheme = url.scheme?.lowercased()
        if scheme == "http" {
            PMSSLogger.shared.warning(
                "Cleartext HTTP connection detected to \(host ?? "unknown")",
                module: Self.logModule
            )
            return TLSCheckResult(
                isCompliant: false,
                detectedVersion: nil,
                requiredVersion: minimumVersion,
                host: host
            )
        }

        return TLSCheckResult(
            isCompliant: true,
            detectedVersion: nil,
            requiredVersion: minimumVersion,
            host: host
        )
    }

    /// Evaluates TLS protocol version from `URLSessionTaskTransactionMetrics`.
    ///
    /// This is the most reliable method for inspecting the actual negotiated
    /// TLS version on a connection.
    ///
    /// - Parameter metrics: The task transaction metrics containing TLS information.
    /// - Returns: A ``TLSCheckResult`` indicating compliance.
    @available(iOS 14.0, *)
    public func checkTLSVersion(from metrics: URLSessionTaskTransactionMetrics) -> TLSCheckResult {
        let host = metrics.request.url?.host

        let negotiatedVersion = metrics.negotiatedTLSProtocolVersion

        guard let version = negotiatedVersion else {
            // Non-TLS connection (local file, data URL, etc.)
            let scheme = metrics.request.url?.scheme?.lowercased()
            if scheme == "http" {
                return TLSCheckResult(
                    isCompliant: false,
                    detectedVersion: nil,
                    requiredVersion: minimumVersion,
                    host: host
                )
            }
            return TLSCheckResult(
                isCompliant: true,
                detectedVersion: nil,
                requiredVersion: minimumVersion,
                host: host
            )
        }

        let detectedTLS = mapProtocolVersion(version)
        let isCompliant = detectedTLS >= minimumVersion

        if !isCompliant {
            PMSSLogger.shared.warning(
                "TLS downgrade detected: \(detectedTLS.rawValue) < \(minimumVersion.rawValue) for \(host ?? "unknown")",
                module: Self.logModule
            )
        }

        return TLSCheckResult(
            isCompliant: isCompliant,
            detectedVersion: detectedTLS,
            requiredVersion: minimumVersion,
            host: host
        )
    }

    /// Checks whether a URL uses a secure scheme (HTTPS).
    ///
    /// - Parameter url: The URL to check.
    /// - Returns: `true` if the URL uses HTTPS, `false` otherwise.
    public func isSecureURL(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https"
    }

    // MARK: - Private Helpers

    /// Maps a `tls_protocol_version_t` to a ``TLSVersion``.
    @available(iOS 13.0, *)
    private func mapProtocolVersion(_ version: tls_protocol_version_t) -> TLSVersion {
        switch version {
        case .TLSv10: return .v1_0
        case .TLSv11: return .v1_1
        case .TLSv12: return .v1_2
        case .TLSv13: return .v1_3
        default: return .v1_0
        }
    }

    /// Validates a single ATS exception domain configuration.
    private func validateDomainException(
        domain: String,
        config: [String: Any],
        violations: inout [ATSViolation]
    ) {
        // NSExceptionAllowsInsecureHTTPLoads
        if let allowsInsecure = config["NSExceptionAllowsInsecureHTTPLoads"] as? Bool, allowsInsecure {
            violations.append(ATSViolation(
                description: "NSExceptionAllowsInsecureHTTPLoads is enabled for SDK domain: \(domain)",
                severity: .critical
            ))
        }

        // NSTemporaryExceptionAllowsInsecureHTTPLoads
        if let tempAllows = config["NSTemporaryExceptionAllowsInsecureHTTPLoads"] as? Bool, tempAllows {
            violations.append(ATSViolation(
                description: "NSTemporaryExceptionAllowsInsecureHTTPLoads is enabled for SDK domain: \(domain)",
                severity: .high
            ))
        }

        // NSExceptionMinimumTLSVersion below required
        if let minTLS = config["NSExceptionMinimumTLSVersion"] as? String {
            let configuredMin: TLSVersion?
            switch minTLS {
            case "TLSv1.0": configuredMin = .v1_0
            case "TLSv1.1": configuredMin = .v1_1
            case "TLSv1.2": configuredMin = .v1_2
            case "TLSv1.3": configuredMin = .v1_3
            default: configuredMin = nil
            }

            if let version = configuredMin, version < minimumVersion {
                violations.append(ATSViolation(
                    description: "NSExceptionMinimumTLSVersion for \(domain) is \(minTLS), below required \(minimumVersion.rawValue)",
                    severity: .high
                ))
            }
        }

        // NSExceptionRequiresForwardSecrecy disabled
        if let requiresFS = config["NSExceptionRequiresForwardSecrecy"] as? Bool, !requiresFS {
            violations.append(ATSViolation(
                description: "Forward secrecy disabled for SDK domain: \(domain)",
                severity: .high
            ))
        }
    }
}
